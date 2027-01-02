/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 The H Project Contributors
 *
 * Minimal OS syscall shim for HV Dual-Plane Broker / Target isolation:
 * - Anonymous shared-memory SPSC payload ring + AF_UNIX SOCK_SEQPACKET IPC
 * - Pre-fork Broker-exclusive /dev/tty presence descriptor
 * - Target kernel lockdown (Linux seccomp-bpf + Landlock LSM, FreeBSD Capsicum,
 *   macOS Seatbelt, Windows Restricted Token / Job Object)
 * - Path-scoped directory FD resolution (openat2 RESOLVE_BENEATH / O_RESOLVE_BENEATH)
 * - Copy-on-write shadow staging (FICLONE / clonefileat / sibling shadow + renameat + fsync)
 */

#define _GNU_SOURCE
#if defined(_WIN32)
#define _CRT_SECURE_NO_WARNINGS 1
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "kernel32.lib")
#endif
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hv_host.h"

#define HV_SHM_RING_BYTES (128 * 1024)
#define HV_MAX_PATH_LEN 1024

typedef struct HvRawSliceU8 {
    uint8_t *ptr;
    size_t len;
} HvRawSliceU8;

HvRawSliceU8 hv_os_make_slice_u8(uint8_t *ptr, size_t len) {
    HvRawSliceU8 s;
    s.ptr = ptr;
    s.len = len;
    return s;
}

/* Strip optional transport scheme prefix ("tcp://", "udp://", "tls://", "tls+insecure://"). */
static const char *hv_strip_net_scheme(const char *s) {
    if (!s) return "";
    if (strncmp(s, "tcp://", 6) == 0) return s + 6;
    if (strncmp(s, "udp://", 6) == 0) return s + 6;
    if (strncmp(s, "tls://", 6) == 0) return s + 6;
    if (strncmp(s, "tls+insecure://", 15) == 0) return s + 15;
    return s;
}

/* Check whether target ("host:port" or "scheme://host:port") is permitted by comma-separated allow_csv.
 * If an allowlist entry includes a scheme (e.g. "tls://host:443"), the scheme must match exactly.
 * If an allowlist entry omits a scheme (e.g. "127.0.0.1:9000"), it permits tcp/udp/tls to that host:port
 * (except tls+insecure:// which must be explicitly allowlisted by scheme). */
static int hv_net_host_allowed(const char *allow_csv, const char *host_port) {
    if (!allow_csv || !host_port || host_port[0] == '\0') return 0;
    size_t tlen = strlen(host_port);
    int is_tls_insec = (strncmp(host_port, "tls+insecure://", 15) == 0);
    const char *bare = hv_strip_net_scheme(host_port);
    size_t blen = strlen(bare);
    const char *p = allow_csv;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t slen = comma ? (size_t)(comma - p) : strlen(p);
        if (slen == tlen && memcmp(p, host_port, tlen) == 0) {
            return 1;
        }
        if (!is_tls_insec && bare != host_port && slen == blen && memcmp(p, bare, blen) == 0) {
            return 1;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int hv_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int hv_decode_key_bytes(const uint8_t *raw, size_t n, uint8_t out_seed[32]) {
    if (n == 32) {
        memcpy(out_seed, raw, 32);
        return 0;
    }
    while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r' || raw[n - 1] == ' ' || raw[n - 1] == '\t')) {
        n--;
    }
    if (n == 64) {
        for (size_t i = 0; i < 32; i++) {
            int hi = hv_hex_nibble((char)raw[i * 2]);
            int lo = hv_hex_nibble((char)raw[i * 2 + 1]);
            if (hi < 0 || lo < 0) return -1;
            out_seed[i] = (uint8_t)((hi << 4) | lo);
        }
        return 0;
    }
    return -1;
}

static uint32_t hv_unpack_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

#define HV_SPAWN_DEFAULT_MAX_FILE_BYTES (512ULL * 1024ULL * 1024ULL)
#define HV_SPAWN_DEFAULT_MAX_MEM_BYTES  (2048ULL * 1024ULL * 1024ULL)
#define HV_SPAWN_DEFAULT_MAX_CPU_SECS   60ULL
#define HV_SPAWN_DEFAULT_MAX_NOFILE     1024ULL
#define HV_SPAWN_DEFAULT_MAX_PROCS      16ULL
#define HV_SPAWN_DEFAULT_TIMEOUT_MS     120000ULL

typedef struct HvSpawnLimits {
    uint64_t max_file_bytes;
    uint64_t max_mem_bytes;
    uint64_t max_cpu_secs;
    uint64_t max_nofile;
    uint64_t max_procs;
    uint64_t timeout_ms;
} HvSpawnLimits;

static int hv_parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || s[0] == '\0') return -1;
    uint64_t val = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return -1;
        uint64_t d = (uint64_t)(*p - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return -1;
        val = val * 10ULL + d;
    }
    *out = val;
    return 0;
}

static int hv_parse_host_port(const char *bare, char *host, size_t host_cap, char *port, size_t port_cap) {
    if (!bare || bare[0] == '\0') return -1;
    if (bare[0] == '[') {
        const char *rb = strchr(bare + 1, ']');
        if (!rb || rb[1] != ':' || rb[2] == '\0') return -1;
        size_t hlen = (size_t)(rb - (bare + 1));
        size_t plen = strlen(rb + 2);
        if (hlen == 0 || hlen >= host_cap || plen >= port_cap) return -1;
        memcpy(host, bare + 1, hlen);
        host[hlen] = '\0';
        memcpy(port, rb + 2, plen + 1);
        return 0;
    }
    const char *colon = strrchr(bare, ':');
    if (!colon || colon == bare || colon[1] == '\0') return -1;
    size_t hlen = (size_t)(colon - bare);
    size_t plen = strlen(colon + 1);
    if (hlen >= host_cap || plen >= port_cap) return -1;
    memcpy(host, bare, hlen);
    host[hlen] = '\0';
    memcpy(port, colon + 1, plen + 1);
    return 0;
}

static int hv_ipv4_is_private_or_special(const uint8_t ip[4]) {
    if (ip[0] == 0) return 1;                                    /* RFC 1122 /8 current network */
    if (ip[0] == 10) return 1;                                   /* RFC 1918 /8 private */
    if (ip[0] == 100 && (ip[1] & 0xC0) == 64) return 1;          /* RFC 6598 /10 CGNAT */
    if (ip[0] == 127) return 1;                                  /* RFC 1122 /8 loopback */
    if (ip[0] == 169 && ip[1] == 254) return 1;                  /* RFC 3927 /16 link-local / IMDS */
    if (ip[0] == 172 && (ip[1] & 0xF0) == 16) return 1;          /* RFC 1918 /12 private */
    if (ip[0] == 192 && ip[1] == 168) return 1;                  /* RFC 1918 /16 private */
    if (ip[0] == 192 && ip[1] == 0 && ip[2] == 0) return 1;      /* RFC 6890 /24 IETF protocol */
    if (ip[0] >= 224) return 1;                                  /* multicast + reserved */
    return 0;
}

static int hv_ipv6_is_private_or_special(const uint8_t ip[16]) {
    if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return 1;       /* fe80::/10 link-local */
    if ((ip[0] & 0xFE) == 0xFC) return 1;                        /* fc00::/7 ULA */
    if (ip[0] == 0xFF) return 1;                                 /* ff00::/8 multicast */
    /* NAT64 well-known (64:ff9b::/96, RFC 6052) and local-use (64:ff9b:1::/48, RFC 8215). */
    if (ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xFF && ip[3] == 0x9B) {
        if (ip[4] == 0x00 && ip[5] == 0x01) return 1;
        int z = 1;
        for (int i = 4; i < 12; i++) {
            if (ip[i] != 0) { z = 0; break; }
        }
        if (z) return hv_ipv4_is_private_or_special(ip + 12);
    }
    /* ::/96 (unspecified, loopback, deprecated IPv4-compatible RFC 4291),
     * ::ffff:0:0/96 (IPv4-mapped), and ::ffff:0:0:0/96 (IPv4-translated RFC 2765). */
    int z8 = 1;
    for (int i = 0; i < 8; i++) {
        if (ip[i] != 0) { z8 = 0; break; }
    }
    if (z8) {
        if (ip[8] == 0x00 && ip[9] == 0x00 && ip[10] == 0x00 && ip[11] == 0x00) {
            return hv_ipv4_is_private_or_special(ip + 12);
        }
        if (ip[8] == 0x00 && ip[9] == 0x00 && ip[10] == 0xFF && ip[11] == 0xFF) {
            return hv_ipv4_is_private_or_special(ip + 12);
        }
        if (ip[8] == 0xFF && ip[9] == 0xFF && ip[10] == 0x00 && ip[11] == 0x00) {
            return hv_ipv4_is_private_or_special(ip + 12);
        }
    }
    return 0;
}

static int hv_decode_hex_buf(const char *s, size_t slen, uint8_t *out, size_t out_cap, uint32_t *out_len) {
    while (slen > 0 && (s[slen - 1] == '\n' || s[slen - 1] == '\r' || s[slen - 1] == ' ' || s[slen - 1] == '\t')) slen--;
    if (slen == 0 || (slen & 1) != 0) return -1;
    size_t n = slen / 2;
    if (n > out_cap) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hv_hex_nibble(s[i * 2]);
        int lo = hv_hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    if (out_len) *out_len = (uint32_t)n;
    return 0;
}

/* Parse key=value FIDO2 credential file:
 *   rp_id=hv.local
 *   cred_id=<hex>
 *   ed25519_pubkey=<64-hex> */
static int hv_parse_fido_cred_text(
    const char *buf,
    size_t len,
    char *out_rp_id,
    uint32_t rp_cap,
    uint8_t *out_cred_id,
    uint32_t cred_cap,
    uint32_t *out_cred_len,
    uint8_t out_pk[32]
) {
    int has_cred = 0, has_pk = 0;
    if (rp_cap <= 8) return -1;
    memcpy(out_rp_id, "hv.local", 9);
    size_t pos = 0;
    while (pos < len) {
        size_t nl = pos;
        while (nl < len && buf[nl] != '\n' && buf[nl] != '\r') nl++;
        size_t lstart = pos;
        while (lstart < nl && (buf[lstart] == ' ' || buf[lstart] == '\t')) lstart++;
        size_t lend = nl;
        while (lend > lstart && (buf[lend - 1] == ' ' || buf[lend - 1] == '\t')) lend--;
        if (lend > lstart && buf[lstart] != '#') {
            const char *line = buf + lstart;
            size_t llen = lend - lstart;
            if (llen > 6 && memcmp(line, "rp_id=", 6) == 0) {
                size_t vlen = llen - 6;
                if (vlen == 0 || vlen >= (size_t)rp_cap) {
                    return -1;
                }
                memcpy(out_rp_id, line + 6, vlen);
                out_rp_id[vlen] = '\0';
            } else if (llen > 8 && memcmp(line, "cred_id=", 8) == 0) {
                if (hv_decode_hex_buf(line + 8, llen - 8, out_cred_id, (size_t)cred_cap, out_cred_len) == 0) {
                    has_cred = 1;
                }
            } else if (llen > 15 && memcmp(line, "ed25519_pubkey=", 15) == 0) {
                uint32_t pk_n = 0;
                if (hv_decode_hex_buf(line + 15, llen - 15, out_pk, 32, &pk_n) == 0 && pk_n == 32) {
                    has_pk = 1;
                }
            }
        }
        pos = nl;
        while (pos < len && (buf[pos] == '\n' || buf[pos] == '\r')) pos++;
    }
    return (has_cred && has_pk) ? 1 : 0;
}

/* Minimal CBOR encoding helpers for CTAP2 authenticatorGetAssertion (command 0x02). */
static int hv_cbor_put_hdr(uint8_t *out, size_t cap, size_t *off, uint8_t major, uint64_t val) {
    uint8_t mt = (uint8_t)(major << 5);
    if (val < 24) {
        if (*off + 1 > cap) return -1;
        out[(*off)++] = (uint8_t)(mt | (uint8_t)val);
    } else if (val <= 0xFF) {
        if (*off + 2 > cap) return -1;
        out[(*off)++] = (uint8_t)(mt | 24);
        out[(*off)++] = (uint8_t)val;
    } else if (val <= 0xFFFF) {
        if (*off + 3 > cap) return -1;
        out[(*off)++] = (uint8_t)(mt | 25);
        out[(*off)++] = (uint8_t)(val >> 8);
        out[(*off)++] = (uint8_t)(val & 0xFF);
    } else {
        return -1;
    }
    return 0;
}

static int hv_cbor_put_bytes(uint8_t *out, size_t cap, size_t *off, uint8_t major, const uint8_t *data, size_t len) {
    if (hv_cbor_put_hdr(out, cap, off, major, (uint64_t)len) != 0) return -1;
    if (*off + len > cap) return -1;
    if (len > 0) memcpy(out + *off, data, len);
    *off += len;
    return 0;
}

/* Encode CTAP2 command 0x02 (authenticatorGetAssertion):
 * { 1: rpId, 2: clientDataHash, 3: [{ "id": cred_id, "type": "public-key" }], 5: { "up": true } } */
static int hv_ctap2_encode_get_assertion(
    const uint8_t client_hash32[32],
    const char *rp_id,
    const uint8_t *cred_id,
    uint32_t cred_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
) {
    size_t off = 0;
    if (out_cap < 16 || !rp_id || !cred_id || cred_len == 0) return -1;
    out_buf[off++] = 0x02; /* CTAP2 authenticatorGetAssertion */
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 5, 4) != 0) return -1; /* 4-entry map */
    /* 1: rpId (tstr) */
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 0, 1) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 3, (const uint8_t *)rp_id, strlen(rp_id)) != 0) return -1;
    /* 2: clientDataHash (bstr 32) */
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 0, 2) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 2, client_hash32, 32) != 0) return -1;
    /* 3: allowList (array of 1 PublicKeyCredentialDescriptor) */
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 0, 3) != 0) return -1;
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 4, 1) != 0) return -1;
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 5, 2) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 3, (const uint8_t *)"id", 2) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 2, cred_id, (size_t)cred_len) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 3, (const uint8_t *)"type", 4) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 3, (const uint8_t *)"public-key", 10) != 0) return -1;
    /* 5: options { "up": true } */
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 0, 5) != 0) return -1;
    if (hv_cbor_put_hdr(out_buf, out_cap, &off, 5, 1) != 0) return -1;
    if (hv_cbor_put_bytes(out_buf, out_cap, &off, 3, (const uint8_t *)"up", 2) != 0) return -1;
    if (off + 1 > out_cap) return -1;
    out_buf[off++] = 0xF5; /* CBOR true */
    *out_len = off;
    return 0;
}

static int hv_cbor_read_hdr(const uint8_t *buf, size_t len, size_t *off, uint8_t *out_major, uint64_t *out_val) {
    if (*off >= len) return -1;
    uint8_t b = buf[(*off)++];
    *out_major = (uint8_t)(b >> 5);
    uint8_t ai = (uint8_t)(b & 0x1F);
    if (ai < 24) {
        *out_val = (uint64_t)ai;
    } else if (ai == 24) {
        if (*off + 1 > len) return -1;
        *out_val = (uint64_t)buf[(*off)++];
    } else if (ai == 25) {
        if (*off + 2 > len) return -1;
        *out_val = ((uint64_t)buf[*off] << 8) | (uint64_t)buf[*off + 1];
        *off += 2;
    } else if (ai == 26) {
        if (*off + 4 > len) return -1;
        *out_val = ((uint64_t)buf[*off] << 24) | ((uint64_t)buf[*off + 1] << 16)
                 | ((uint64_t)buf[*off + 2] << 8) | (uint64_t)buf[*off + 3];
        *off += 4;
    } else {
        return -1;
    }
    return 0;
}

static int hv_cbor_skip_item(const uint8_t *buf, size_t len, size_t *off, int depth) {
    if (depth > 8) return -1;
    uint8_t major = 0;
    uint64_t val = 0;
    if (hv_cbor_read_hdr(buf, len, off, &major, &val) != 0) return -1;
    if (major == 0 || major == 1 || major == 7) {
        return 0;
    }
    if (major == 2 || major == 3) {
        if (val > (uint64_t)(len - *off)) return -1;
        *off += (size_t)val;
        return 0;
    }
    if (major == 4) {
        if (val > 64) return -1;
        for (uint64_t i = 0; i < val; i++) {
            if (hv_cbor_skip_item(buf, len, off, depth + 1) != 0) return -1;
        }
        return 0;
    }
    if (major == 5) {
        if (val > 64) return -1;
        for (uint64_t i = 0; i < val; i++) {
            if (hv_cbor_skip_item(buf, len, off, depth + 1) != 0) return -1;
            if (hv_cbor_skip_item(buf, len, off, depth + 1) != 0) return -1;
        }
        return 0;
    }
    return -1;
}

/* Parse CTAP2 GetAssertion CBOR response (starting with 1-byte status code):
 * Extracts map key 2 (authData bstr) and key 3 (signature bstr). */
static int hv_ctap2_parse_get_assertion_resp(
    const uint8_t *payload,
    size_t plen,
    uint8_t *out_auth_data,
    uint32_t auth_cap,
    uint32_t *out_auth_len,
    uint8_t *out_sig,
    uint32_t sig_cap,
    uint32_t *out_sig_len
) {
    if (!payload || plen < 2) return -1;
    if (payload[0] != 0x00) return -2; /* Non-OK CTAP2 status (e.g. 0x2D UP denied / 0x2E no creds) */
    size_t off = 1;
    uint8_t major = 0;
    uint64_t map_len = 0;
    if (hv_cbor_read_hdr(payload, plen, &off, &major, &map_len) != 0 || major != 5 || map_len > 16) {
        return -1;
    }
    int got_auth = 0, got_sig = 0;
    for (uint64_t i = 0; i < map_len; i++) {
        uint8_t km = 0;
        uint64_t kv = 0;
        if (hv_cbor_read_hdr(payload, plen, &off, &km, &kv) != 0) return -1;
        if (km == 0 && kv == 2) {
            uint8_t vm = 0;
            uint64_t vl = 0;
            if (hv_cbor_read_hdr(payload, plen, &off, &vm, &vl) != 0 || vm != 2) return -1;
            if (vl > (uint64_t)(plen - off) || vl > (uint64_t)auth_cap) return -1;
            if (vl > 0) memcpy(out_auth_data, payload + off, (size_t)vl);
            *out_auth_len = (uint32_t)vl;
            off += (size_t)vl;
            got_auth = 1;
        } else if (km == 0 && kv == 3) {
            uint8_t vm = 0;
            uint64_t vl = 0;
            if (hv_cbor_read_hdr(payload, plen, &off, &vm, &vl) != 0 || vm != 2) return -1;
            if (vl > (uint64_t)(plen - off) || vl > (uint64_t)sig_cap) return -1;
            if (vl > 0) memcpy(out_sig, payload + off, (size_t)vl);
            *out_sig_len = (uint32_t)vl;
            off += (size_t)vl;
            got_sig = 1;
        } else {
            if (hv_cbor_skip_item(payload, plen, &off, 0) != 0) return -1;
        }
    }
    return (got_auth && got_sig) ? 0 : -1;
}

#if defined(_WIN32)

#define HV_WIN_MAX_SCOPES 16

typedef struct HvWinIpc {
    int is_target;
    HANDLE rd_pipe;
    HANDLE wr_pipe;
    HANDLE child_t2b_w;
    HANDLE child_b2t_r;
    HANDLE shm_map;
    HANDLE job_handle;
    HANDLE child_proc;
    HANDLE con_in;
    HANDLE con_out;
    HANDLE ledger_h;
    HANDLE ledger_sig_h;
    uint8_t *shm_ring;
    size_t shm_size;
} HvWinIpc;

static HvWinIpc g_hv_win = { 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0 };
static SRWLOCK g_hv_win_ipc_mu = SRWLOCK_INIT;
static __declspec(thread) uint8_t g_hv_win_dyn_orig = 0;
static __declspec(thread) uint16_t g_hv_win_dyn_pc_q8 = 0;
static __declspec(thread) uint16_t g_hv_win_dyn_res_q8 = 0;
static HANDLE g_hv_win_host_rx = NULL;
static HANDLE g_hv_win_host_tx = NULL;
static char g_win_scopes[HV_WIN_MAX_SCOPES][HV_MAX_PATH_LEN];
static int g_win_scope_used[HV_WIN_MAX_SCOPES];
#define HV_WIN_MAX_STREAMS 8
static HANDLE g_win_streams[HV_WIN_MAX_STREAMS];
typedef struct HvWinNetStream {
    int used;
    SOCKET sock;
    int is_tls;
    void *tls_conn;
} HvWinNetStream;
static HvWinNetStream g_win_net_streams[4];

void hv_os_ipc_lock(void) { AcquireSRWLockExclusive(&g_hv_win_ipc_mu); }
void hv_os_ipc_unlock(void) { ReleaseSRWLockExclusive(&g_hv_win_ipc_mu); }
void hv_os_dyn_flow_set(uint8_t orig, uint16_t pc_q8, uint16_t res_q8) {
    g_hv_win_dyn_orig = orig;
    g_hv_win_dyn_pc_q8 = pc_q8;
    g_hv_win_dyn_res_q8 = res_q8;
}
void hv_os_dyn_flow_clear(void) {
    g_hv_win_dyn_orig = 0;
    g_hv_win_dyn_pc_q8 = 0;
    g_hv_win_dyn_res_q8 = 0;
}
uint8_t hv_os_dyn_flow_origin(void) { return g_hv_win_dyn_orig; }
uint16_t hv_os_dyn_flow_pc_q8(void) { return g_hv_win_dyn_pc_q8; }
uint16_t hv_os_dyn_flow_res_q8(void) { return g_hv_win_dyn_res_q8; }

static int hv_win_is_explicit_ip_or_localhost(const char *host) {
    if (!host || host[0] == '\0') return 0;
    if (_stricmp(host, "localhost") == 0 || _stricmp(host, "localhost.") == 0) return 1;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &v6) == 1) return 1;
    return 0;
}

static int hv_win_sockaddr_is_private(const struct sockaddr *sa) {
    if (!sa) return 1;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        return hv_ipv4_is_private_or_special((const uint8_t *)&sin->sin_addr);
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        return hv_ipv6_is_private_or_special((const uint8_t *)&sin6->sin6_addr);
    }
    return 1;
}

int32_t hv_os_check_resolved_ip_allowed(const char *host, const char *resolved_ip) {
    if (!host || !resolved_ip) return -1;
    if (hv_win_is_explicit_ip_or_localhost(host)) return 1;
    struct in_addr v4;
    if (inet_pton(AF_INET, resolved_ip, &v4) == 1) {
        return hv_ipv4_is_private_or_special((const uint8_t *)&v4) ? 0 : 1;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, resolved_ip, &v6) == 1) {
        return hv_ipv6_is_private_or_special((const uint8_t *)&v6) ? 0 : 1;
    }
    return -1;
}

int32_t hv_os_get_trust_pubkey(uint8_t out_pk[32]) {
    char val[HV_MAX_PATH_LEN];
    DWORD vn = GetEnvironmentVariableA("HV_TRUST_PUBKEY", val, (DWORD)sizeof(val));
    if (vn == 0) return 0;
    if (vn >= sizeof(val)) return -1;
    if (hv_decode_key_bytes((const uint8_t *)val, (size_t)vn, out_pk) == 0) return 1;
    HANDLE h = CreateFileA(val, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint8_t buf[128];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)sizeof(buf), &got, NULL);
    CloseHandle(h);
    if (!ok || hv_decode_key_bytes(buf, (size_t)got, out_pk) != 0) return -1;
    return 1;
}

static int hv_win_write_all(HANDLE h, const void *buf, uint32_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    uint32_t off = 0;
    while (off < len) {
        DWORD wn = 0;
        if (!WriteFile(h, p + off, (DWORD)(len - off), &wn, NULL) || wn == 0) {
            return -1;
        }
        off += (uint32_t)wn;
    }
    return 0;
}

static int hv_win_read_all(HANDLE h, void *buf, uint32_t len) {
    uint8_t *p = (uint8_t *)buf;
    uint32_t off = 0;
    while (off < len) {
        DWORD rn = 0;
        if (!ReadFile(h, p + off, (DWORD)(len - off), &rn, NULL) || rn == 0) {
            return -1;
        }
        off += (uint32_t)rn;
    }
    return 0;
}

int32_t hv_os_broker_has_host(void) {
    return (g_hv_win_host_rx != NULL && g_hv_win_host_tx != NULL) ? 1 : 0;
}

int32_t hv_os_broker_host_send(uint32_t msg_type, const uint8_t *data, uint32_t len) {
    if (!g_hv_win_host_tx || len > HV_HOST_MSG_MAX_BYTES) return -1;
    HvHostMsgHdr hdr;
    hdr.magic = HV_HOST_MSG_MAGIC;
    hdr.msg_type = msg_type;
    hdr.len = len;
    hdr.reserved = 0;
    if (hv_win_write_all(g_hv_win_host_tx, &hdr, (uint32_t)sizeof(hdr)) != 0) return -1;
    if (len > 0 && hv_win_write_all(g_hv_win_host_tx, data, len) != 0) return -1;
    return 0;
}

int64_t hv_os_broker_host_recv(uint32_t *out_msg_type, uint8_t *out_buf, uint32_t cap) {
    if (!g_hv_win_host_rx) return -1;
    HvHostMsgHdr hdr;
    if (hv_win_read_all(g_hv_win_host_rx, &hdr, (uint32_t)sizeof(hdr)) != 0) return -1;
    if (hdr.magic != HV_HOST_MSG_MAGIC || hdr.len > HV_HOST_MSG_MAX_BYTES) return -1;
    if (hdr.len > cap) return -2;
    if (hdr.len > 0 && hv_win_read_all(g_hv_win_host_rx, out_buf, hdr.len) != 0) return -1;
    if (out_msg_type) *out_msg_type = hdr.msg_type;
    return (int64_t)hdr.len;
}

static char *hv_win_build_host_spawn_env(const char *host_ipc_val, const char *trust_pubkey_hex) {
    char ipc_entry[160];
    int in = snprintf(ipc_entry, sizeof(ipc_entry), "HV_HOST_IPC=%s", host_ipc_val);
    if (in <= 0 || (size_t)in >= sizeof(ipc_entry)) return NULL;
    char trust_entry[HV_MAX_PATH_LEN + 32];
    size_t trust_len = 0;
    if (trust_pubkey_hex) {
        int tn = snprintf(trust_entry, sizeof(trust_entry), "HV_TRUST_PUBKEY=%s", trust_pubkey_hex);
        if (tn <= 0 || (size_t)tn >= sizeof(trust_entry)) return NULL;
        trust_len = (size_t)tn;
    }
    LPCH raw = GetEnvironmentStringsA();
    if (!raw) return NULL;
    size_t need = (size_t)in + 1 + (trust_pubkey_hex ? (trust_len + 1) : 0) + 2;
    const char *p = raw;
    while (*p != '\0') {
        size_t len = strlen(p);
        int skip = (_strnicmp(p, "HV_HOST_IPC=", 12) == 0);
        if (!skip && trust_pubkey_hex && _strnicmp(p, "HV_TRUST_PUBKEY=", 16) == 0) skip = 1;
        if (!skip) need += len + 1;
        p += len + 1;
    }
    char *blk = (char *)malloc(need);
    if (!blk) { FreeEnvironmentStringsA(raw); return NULL; }
    size_t off = 0;
    p = raw;
    while (*p != '\0') {
        size_t len = strlen(p);
        int skip = (_strnicmp(p, "HV_HOST_IPC=", 12) == 0);
        if (!skip && trust_pubkey_hex && _strnicmp(p, "HV_TRUST_PUBKEY=", 16) == 0) skip = 1;
        if (!skip) {
            memcpy(blk + off, p, len + 1);
            off += len + 1;
        }
        p += len + 1;
    }
    memcpy(blk + off, ipc_entry, (size_t)in + 1);
    off += (size_t)in + 1;
    if (trust_pubkey_hex) {
        memcpy(blk + off, trust_entry, trust_len + 1);
        off += trust_len + 1;
    }
    blk[off++] = '\0';
    blk[off] = '\0';
    FreeEnvironmentStringsA(raw);
    return blk;
}

static SRWLOCK g_hv_win_host_spawn_mu = SRWLOCK_INIT;

static int32_t hv_os_host_spawn_ex(
    const char *worker_path,
    const char *arg1,
    const char *trust_pubkey_hex,
    HvHostConn *out_conn
) {
    if (!worker_path || !out_conn) return -1;
    out_conn->proc_handle = -1;
    out_conn->tx_handle = -1;
    out_conn->rx_handle = -1;
    char cmdline[2048];
    if (arg1 && arg1[0] != '\0') {
        snprintf(cmdline, sizeof(cmdline), "\"%s\" \"%s\"", worker_path, arg1);
    } else {
        snprintf(cmdline, sizeof(cmdline), "\"%s\"", worker_path);
    }
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    AcquireSRWLockExclusive(&g_hv_win_host_spawn_mu);
    HANDLE h2w_r = NULL, h2w_w = NULL, w2h_r = NULL, w2h_w = NULL;
    if (!CreatePipe(&h2w_r, &h2w_w, &sa, 0)) {
        ReleaseSRWLockExclusive(&g_hv_win_host_spawn_mu);
        return -1;
    }
    if (!CreatePipe(&w2h_r, &w2h_w, &sa, 0)) {
        CloseHandle(h2w_r); CloseHandle(h2w_w);
        ReleaseSRWLockExclusive(&g_hv_win_host_spawn_mu);
        return -1;
    }
    SetHandleInformation(h2w_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(w2h_r, HANDLE_FLAG_INHERIT, 0);
    char env_val[128];
    snprintf(env_val, sizeof(env_val), "%llu,%llu",
             (unsigned long long)(uintptr_t)h2w_r,
             (unsigned long long)(uintptr_t)w2h_w);
    char *env_block = hv_win_build_host_spawn_env(env_val, trust_pubkey_hex);
    if (!env_block) {
        CloseHandle(h2w_r); CloseHandle(h2w_w);
        CloseHandle(w2h_r); CloseHandle(w2h_w);
        ReleaseSRWLockExclusive(&g_hv_win_host_spawn_mu);
        return -1;
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(worker_path, cmdline, NULL, NULL, TRUE, 0, env_block, NULL, &si, &pi);
    CloseHandle(h2w_r);
    CloseHandle(w2h_w);
    ReleaseSRWLockExclusive(&g_hv_win_host_spawn_mu);
    free(env_block);
    if (!ok) {
        CloseHandle(h2w_w);
        CloseHandle(w2h_r);
        return -1;
    }
    CloseHandle(pi.hThread);
    out_conn->proc_handle = (int64_t)(intptr_t)pi.hProcess;
    out_conn->tx_handle = (int64_t)(intptr_t)h2w_w;
    out_conn->rx_handle = (int64_t)(intptr_t)w2h_r;
    return 0;
}

int32_t hv_os_host_spawn(const char *worker_path, const char *arg1, HvHostConn *out_conn) {
    return hv_os_host_spawn_ex(worker_path, arg1, NULL, out_conn);
}

int32_t hv_os_host_spawn_verified(
    const char *worker_path,
    const char *arg1,
    const char *expected_pubkey_hex,
    HvHostConn *out_conn
) {
    uint8_t pk[32];
    if (!expected_pubkey_hex || hv_decode_key_bytes((const uint8_t *)expected_pubkey_hex, strlen(expected_pubkey_hex), pk) != 0) {
        return -1;
    }
    return hv_os_host_spawn_ex(worker_path, arg1, expected_pubkey_hex, out_conn);
}

int32_t hv_os_host_send(const HvHostConn *conn, uint32_t msg_type, const uint8_t *data, uint32_t len) {
    if (!conn || conn->tx_handle < 0 || len > HV_HOST_MSG_MAX_BYTES) return -1;
    HANDLE h = (HANDLE)(intptr_t)conn->tx_handle;
    HvHostMsgHdr hdr;
    hdr.magic = HV_HOST_MSG_MAGIC;
    hdr.msg_type = msg_type;
    hdr.len = len;
    hdr.reserved = 0;
    if (hv_win_write_all(h, &hdr, (uint32_t)sizeof(hdr)) != 0) return -1;
    if (len > 0 && hv_win_write_all(h, data, len) != 0) return -1;
    return 0;
}

int64_t hv_os_host_recv(const HvHostConn *conn, uint32_t *out_msg_type, uint8_t *out_buf, uint32_t cap) {
    if (!conn || conn->rx_handle < 0) return -1;
    HANDLE h = (HANDLE)(intptr_t)conn->rx_handle;
    HvHostMsgHdr hdr;
    if (hv_win_read_all(h, &hdr, (uint32_t)sizeof(hdr)) != 0) return -1;
    if (hdr.magic != HV_HOST_MSG_MAGIC || hdr.len > HV_HOST_MSG_MAX_BYTES) return -1;
    if (hdr.len > cap) return -2;
    if (hdr.len > 0 && hv_win_read_all(h, out_buf, hdr.len) != 0) return -1;
    if (out_msg_type) *out_msg_type = hdr.msg_type;
    return (int64_t)hdr.len;
}

int32_t hv_os_host_close(HvHostConn *conn) {
    if (!conn) return -1;
    if (conn->tx_handle >= 0) { CloseHandle((HANDLE)(intptr_t)conn->tx_handle); conn->tx_handle = -1; }
    if (conn->rx_handle >= 0) { CloseHandle((HANDLE)(intptr_t)conn->rx_handle); conn->rx_handle = -1; }
    DWORD code = 1;
    if (conn->proc_handle >= 0) {
        HANDLE p = (HANDLE)(intptr_t)conn->proc_handle;
        WaitForSingleObject(p, INFINITE);
        (void)GetExitCodeProcess(p, &code);
        CloseHandle(p);
        conn->proc_handle = -1;
    }
    return (int32_t)code;
}

uint64_t hv_os_monotonic_ns(void) {
    LARGE_INTEGER freq, cnt;
    if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&cnt) && freq.QuadPart > 0) {
        return (uint64_t)((cnt.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
    }
    return (uint64_t)GetTickCount64() * 1000000ULL;
}

void hv_os_sleep_ms(uint32_t ms) {
    if (ms > 0) Sleep((DWORD)ms);
}

int32_t hv_os_ipc_init(void) {
    char env_buf[128];
    DWORD n = GetEnvironmentVariableA("_HV_TARGET_IPC", env_buf, (DWORD)sizeof(env_buf));
    if (n > 0 && n < sizeof(env_buf)) {
        unsigned long long wr_v = 0, rd_v = 0, shm_v = 0;
        if (sscanf(env_buf, "%llu,%llu,%llu", &wr_v, &rd_v, &shm_v) != 3) {
            return -1;
        }
        SetEnvironmentVariableA("_HV_TARGET_IPC", NULL);
        HANDLE shm_h = (HANDLE)(uintptr_t)shm_v;
        void *mem = MapViewOfFile(shm_h, FILE_MAP_ALL_ACCESS, 0, 0, HV_SHM_RING_BYTES);
        if (!mem) return -1;
        g_hv_win.is_target = 1;
        g_hv_win.wr_pipe = (HANDLE)(uintptr_t)wr_v;
        g_hv_win.rd_pipe = (HANDLE)(uintptr_t)rd_v;
        g_hv_win.shm_map = shm_h;
        g_hv_win.shm_ring = (uint8_t *)mem;
        g_hv_win.shm_size = HV_SHM_RING_BYTES;
        return 0;
    }

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE shm_h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, HV_SHM_RING_BYTES, NULL);
    if (!shm_h) return -1;
    void *mem = MapViewOfFile(shm_h, FILE_MAP_ALL_ACCESS, 0, 0, HV_SHM_RING_BYTES);
    if (!mem) {
        CloseHandle(shm_h);
        return -1;
    }
    memset(mem, 0, HV_SHM_RING_BYTES);

    HANDLE t2b_r = NULL, t2b_w = NULL, b2t_r = NULL, b2t_w = NULL;
    if (!CreatePipe(&t2b_r, &t2b_w, &sa, 0) || !CreatePipe(&b2t_r, &b2t_w, &sa, 0)) {
        if (t2b_r) CloseHandle(t2b_r);
        if (t2b_w) CloseHandle(t2b_w);
        if (b2t_r) CloseHandle(b2t_r);
        if (b2t_w) CloseHandle(b2t_w);
        UnmapViewOfFile(mem);
        CloseHandle(shm_h);
        return -1;
    }
    /* Keep Broker-only pipe ends non-inheritable. */
    SetHandleInformation(t2b_r, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(b2t_w, HANDLE_FLAG_INHERIT, 0);

    /* Open pre-fork Broker-only CONIN$/CONOUT$ handles (non-inheritable) for CausalAuth.live_human. */
    SECURITY_ATTRIBUTES sa_noinh;
    memset(&sa_noinh, 0, sizeof(sa_noinh));
    sa_noinh.nLength = sizeof(sa_noinh);
    sa_noinh.bInheritHandle = FALSE;
    HANDLE ci = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            &sa_noinh, OPEN_EXISTING, 0, NULL);
    HANDLE co = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            &sa_noinh, OPEN_EXISTING, 0, NULL);
    if (ci != INVALID_HANDLE_VALUE && co != INVALID_HANDLE_VALUE) {
        g_hv_win.con_in = ci;
        g_hv_win.con_out = co;
    } else {
        if (ci != INVALID_HANDLE_VALUE) CloseHandle(ci);
        if (co != INVALID_HANDLE_VALUE) CloseHandle(co);
    }

    /* Open pre-fork Broker-only HV_LEDGER_OUT audit sink if requested (fail closed on error). */
    {
        char lpath[HV_MAX_PATH_LEN];
        char sig_flag[32];
        char ck_path[HV_MAX_PATH_LEN];
        DWORD ln = GetEnvironmentVariableA("HV_LEDGER_OUT", lpath, (DWORD)sizeof(lpath));
        DWORD cn = GetEnvironmentVariableA("HV_LEDGER_CHECKPOINT", ck_path, (DWORD)sizeof(ck_path));
        DWORD sf = GetEnvironmentVariableA("HV_LEDGER_SIGN", sig_flag, (DWORD)sizeof(sig_flag));
        int ledger_err = 0;
        if (ln > 0) {
            if (ln >= sizeof(lpath)) {
                ledger_err = 1;
            } else {
                HANDLE lh = CreateFileA(lpath, GENERIC_WRITE, FILE_SHARE_READ,
                                        &sa_noinh, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (lh == INVALID_HANDLE_VALUE) {
                    ledger_err = 1;
                } else {
                    const uint8_t hdr[8] = { 'H', 'V', 'L', 'G', 0x04, 0x00, 0x00, 0x00 };
                    DWORD wn = 0;
                    if (!WriteFile(lh, hdr, 8, &wn, NULL) || wn != 8) {
                        CloseHandle(lh);
                        ledger_err = 1;
                    } else {
                        g_hv_win.ledger_h = lh;
                    }
                }
            }
            if (!ledger_err) {
                int want_sig = 0;
                if (cn > 0) {
                    if (cn >= sizeof(ck_path)) {
                        ledger_err = 1;
                    } else {
                        want_sig = 1;
                    }
                } else if (sf > 0 && sig_flag[0] == '1') {
                    int spn = snprintf(ck_path, sizeof(ck_path), "%s.sig", lpath);
                    if (spn <= 0 || (size_t)spn >= sizeof(ck_path)) {
                        ledger_err = 1;
                    } else {
                        want_sig = 1;
                    }
                }
                if (!ledger_err && want_sig) {
                    HANDLE sh = CreateFileA(ck_path, GENERIC_WRITE, FILE_SHARE_READ,
                                            &sa_noinh, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                    if (sh == INVALID_HANDLE_VALUE) {
                        ledger_err = 1;
                    } else {
                        g_hv_win.ledger_sig_h = sh;
                    }
                }
            }
        } else if (cn > 0 || (sf > 0 && sig_flag[0] == '1')) {
            ledger_err = 1;
        }
        if (ledger_err) {
            if (g_hv_win.ledger_sig_h) { CloseHandle(g_hv_win.ledger_sig_h); g_hv_win.ledger_sig_h = NULL; }
            if (g_hv_win.ledger_h) { CloseHandle(g_hv_win.ledger_h); g_hv_win.ledger_h = NULL; }
            if (g_hv_win.con_in) { CloseHandle(g_hv_win.con_in); g_hv_win.con_in = NULL; }
            if (g_hv_win.con_out) { CloseHandle(g_hv_win.con_out); g_hv_win.con_out = NULL; }
            CloseHandle(t2b_r);
            CloseHandle(t2b_w);
            CloseHandle(b2t_r);
            CloseHandle(b2t_w);
            UnmapViewOfFile(mem);
            CloseHandle(shm_h);
            return -1;
        }
    }

    g_hv_win.is_target = 0;
    g_hv_win.rd_pipe = t2b_r;
    g_hv_win.wr_pipe = b2t_w;
    g_hv_win.child_t2b_w = t2b_w;
    g_hv_win.child_b2t_r = b2t_r;
    g_hv_win.shm_map = shm_h;
    g_hv_win.shm_ring = (uint8_t *)mem;
    g_hv_win.shm_size = HV_SHM_RING_BYTES;
    {
        char hbuf[128];
        DWORD hn = GetEnvironmentVariableA("HV_HOST_IPC", hbuf, (DWORD)sizeof(hbuf));
        if (hn > 0 && hn < sizeof(hbuf)) {
            unsigned long long hrx = 0, htx = 0;
            if (sscanf(hbuf, "%llu,%llu", &hrx, &htx) == 2) {
                g_hv_win_host_rx = (HANDLE)(uintptr_t)hrx;
                g_hv_win_host_tx = (HANDLE)(uintptr_t)htx;
                SetHandleInformation(g_hv_win_host_rx, HANDLE_FLAG_INHERIT, 0);
                SetHandleInformation(g_hv_win_host_tx, HANDLE_FLAG_INHERIT, 0);
            }
            SetEnvironmentVariableA("HV_HOST_IPC", NULL);
        }
    }
    return 0;
}

uint8_t *hv_os_shm_ptr(void) {
    return g_hv_win.shm_ring;
}

uint64_t hv_os_shm_size(void) {
    return (uint64_t)g_hv_win.shm_size;
}

int32_t hv_os_fork_target(void) {
    if (g_hv_win.is_target) {
        return 0;
    }
    fflush(stdout);
    fflush(stderr);

    HANDLE job = CreateJobObjectA(NULL, NULL);
    if (!job) return -1;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    jeli.BasicLimitInformation.ActiveProcessLimit = 1;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(job);
        return -1;
    }
    JOBOBJECT_BASIC_UI_RESTRICTIONS uir;
    memset(&uir, 0, sizeof(uir));
    uir.UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL;
    (void)SetInformationJobObject(job, JobObjectBasicUIRestrictions, &uir, sizeof(uir));

    char exe_path[HV_MAX_PATH_LEN];
    DWORD elen = GetModuleFileNameA(NULL, exe_path, (DWORD)sizeof(exe_path));
    if (elen == 0 || elen >= sizeof(exe_path)) {
        CloseHandle(job);
        return -1;
    }

    char ipc_env[128];
    snprintf(ipc_env, sizeof(ipc_env), "%llu,%llu,%llu",
             (unsigned long long)(uintptr_t)g_hv_win.child_t2b_w,
             (unsigned long long)(uintptr_t)g_hv_win.child_b2t_r,
             (unsigned long long)(uintptr_t)g_hv_win.shm_map);
    SetEnvironmentVariableA("_HV_TARGET_IPC", ipc_env);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    BOOL spawned = FALSE;
    HANDLE cur_tok = NULL, rest_tok = NULL;
    if (OpenProcessToken(GetCurrentProcess(),
                         TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                         &cur_tok)) {
        if (CreateRestrictedToken(cur_tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rest_tok)) {
            spawned = CreateProcessAsUserA(rest_tok, exe_path, GetCommandLineA(),
                                           NULL, NULL, TRUE, CREATE_SUSPENDED,
                                           NULL, NULL, &si, &pi);
            CloseHandle(rest_tok);
        }
        CloseHandle(cur_tok);
    }
    SetEnvironmentVariableA("_HV_TARGET_IPC", NULL);

    if (!spawned) {
        CloseHandle(job);
        return -1;
    }

    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 126);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        return -1;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    if (g_hv_win.child_t2b_w) { CloseHandle(g_hv_win.child_t2b_w); g_hv_win.child_t2b_w = NULL; }
    if (g_hv_win.child_b2t_r) { CloseHandle(g_hv_win.child_b2t_r); g_hv_win.child_b2t_r = NULL; }

    g_hv_win.job_handle = job;
    g_hv_win.child_proc = pi.hProcess;
    return (int32_t)pi.dwProcessId;
}

int32_t hv_os_lockdown_target(void) {
    BOOL in_job = FALSE;
    if (!IsProcessInJob(GetCurrentProcess(), NULL, &in_job) || !in_job) {
        return -1;
    }
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY shcp;
    memset(&shcp, 0, sizeof(shcp));
    shcp.RaiseExceptionOnInvalidHandleReference = 1;
    shcp.HandleExceptionsPermanentlyEnabled = 1;
    (void)SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &shcp, sizeof(shcp));

    PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY scdp;
    memset(&scdp, 0, sizeof(scdp));
    scdp.DisallowWin32kSystemCalls = 1;
    (void)SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy, &scdp, sizeof(scdp));
    return 0;
}

int32_t hv_os_probe_ambient_open(const char *path) {
    (void)path;
    return -EPERM;
}

int32_t hv_os_probe_ambient_socket(void) {
    return -EPERM;
}

int32_t hv_os_probe_ambient_io_uring(void) {
    return -EPERM;
}

int32_t hv_os_probe_ambient_memfd(void) {
    return -EPERM;
}

int32_t hv_os_probe_ambient_fork(void) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    char cmd[] = "C:\\Windows\\System32\\cmd.exe /c exit 0";
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }
    return -EPERM;
}

static int32_t hv_win_pipe_write_exact(HANDLE h, const uint8_t *buf, uint32_t len) {
    if (!h) return -1;
    uint32_t sent = 0;
    while (sent < len) {
        DWORD n = 0;
        if (!WriteFile(h, buf + sent, (DWORD)(len - sent), &n, NULL) || n == 0) {
            return -1;
        }
        sent += (uint32_t)n;
    }
    return 0;
}

static int32_t hv_win_pipe_read_exact(HANDLE h, uint8_t *buf, uint32_t len) {
    if (!h) return -1;
    uint32_t got = 0;
    while (got < len) {
        DWORD n = 0;
        if (!ReadFile(h, buf + got, (DWORD)(len - got), &n, NULL)) {
            DWORD err = GetLastError();
            if (got == 0 && (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED)) {
                return 1;
            }
            return -1;
        }
        if (n == 0) {
            return (got == 0) ? 1 : -1;
        }
        got += (uint32_t)n;
    }
    return 0;
}

int32_t hv_os_target_send(const uint8_t *buf, uint32_t len) {
    return hv_win_pipe_write_exact(g_hv_win.wr_pipe, buf, len);
}

int32_t hv_os_target_recv(uint8_t *buf, uint32_t len) {
    return hv_win_pipe_read_exact(g_hv_win.rd_pipe, buf, len);
}

int32_t hv_os_broker_recv(uint8_t *buf, uint32_t len) {
    return hv_win_pipe_read_exact(g_hv_win.rd_pipe, buf, len);
}

int32_t hv_os_broker_send(const uint8_t *buf, uint32_t len) {
    return hv_win_pipe_write_exact(g_hv_win.wr_pipe, buf, len);
}

void hv_os_kill_target(void) {
    if (g_hv_win.child_proc) {
        TerminateProcess(g_hv_win.child_proc, 137);
    }
}

int32_t hv_os_wait_target(void) {
    if (!g_hv_win.child_proc) return 0;
    WaitForSingleObject(g_hv_win.child_proc, INFINITE);
    DWORD code = 1;
    (void)GetExitCodeProcess(g_hv_win.child_proc, &code);
    CloseHandle(g_hv_win.child_proc);
    g_hv_win.child_proc = NULL;
    if (g_hv_win.job_handle) {
        CloseHandle(g_hv_win.job_handle);
        g_hv_win.job_handle = NULL;
    }
    return (int32_t)code;
}

void hv_os_exit(int32_t code) {
    fflush(stdout);
    fflush(stderr);
    ExitProcess((UINT)code);
}

static int hv_ascii_eq_ci(char a, char b) {
    if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
    if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
    return a == b;
}

static int hv_win_extract_rel(const char *prefix, const char *full_path, char *out_rel, size_t out_cap) {
    size_t plen = strlen(prefix);
    size_t flen = strlen(full_path);
    while (plen > 0 && (prefix[plen - 1] == '/' || prefix[plen - 1] == '\\')) plen--;
    if (plen == 0 || flen <= plen) return -1;
    for (size_t i = 0; i < plen; i++) {
        char a = (prefix[i] == '/') ? '\\' : prefix[i];
        char b = (full_path[i] == '/') ? '\\' : full_path[i];
        if (!hv_ascii_eq_ci(a, b)) return -1;
    }
    if (full_path[plen] != '/' && full_path[plen] != '\\') return -1;
    const char *rel = full_path + plen;
    while (*rel == '/' || *rel == '\\') rel++;
    if (*rel == '\0') return -1;
    size_t out_i = 0;
    const char *p = rel;
    while (*p != '\0') {
        if (*p == ':') return -1; /* Block drive letters and NTFS ADS */
        if (p[0] == '.' && (p[1] == '/' || p[1] == '\\' || p[1] == '\0')) return -1;
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\\' || p[2] == '\0')) {
            return -1;
        }
        if (_strnicmp(p, ".hv_stage.", 10) == 0) return -1; /* Block access to Broker shadow files */
        if (out_i > 0) {
            if (out_i + 2 >= out_cap) return -1;
            out_rel[out_i++] = '\\';
        }
        while (*p != '\0' && *p != '/' && *p != '\\') {
            if (*p == ':') return -1;
            if (out_i + 2 >= out_cap) return -1;
            out_rel[out_i++] = *p++;
        }
        while (*p == '/' || *p == '\\') p++;
    }
    out_rel[out_i] = '\0';
    return (out_i > 0) ? 0 : -1;
}

static int hv_win_build_scoped_path(int32_t dir_fd, const char *rel, char *out_full, size_t out_cap) {
    if (dir_fd < 1 || dir_fd > HV_WIN_MAX_SCOPES) return -1;
    int idx = dir_fd - 1;
    if (!g_win_scope_used[idx]) return -1;
    const char *root = g_win_scopes[idx];
    size_t root_len = strlen(root);
    if (!rel || rel[0] == '\0') {
        if (root_len + 1 > out_cap) return -1;
        memcpy(out_full, root, root_len + 1);
        DWORD rattr = GetFileAttributesA(out_full);
        if (rattr != INVALID_FILE_ATTRIBUTES && (rattr & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return -2;
        }
        return 0;
    }
    int n = snprintf(out_full, out_cap, "%s\\%s", root, rel);
    if (n <= 0 || (size_t)n >= out_cap) return -1;
    /* Walk every path component under root and reject intermediate or final reparse points. */
    char probe[HV_MAX_PATH_LEN];
    if ((size_t)n >= sizeof(probe)) return -1;
    memcpy(probe, out_full, (size_t)n + 1);
    for (size_t i = root_len + 1; i <= (size_t)n; i++) {
        if (probe[i] == '\\' || probe[i] == '\0') {
            char saved = probe[i];
            probe[i] = '\0';
            DWORD attr = GetFileAttributesA(probe);
            probe[i] = saved;
            if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
                return -2;
            }
        }
    }
    return 0;
}

static int hv_win_extract_rel_allow_empty(const char *prefix, const char *full_path, char *out_rel, size_t out_cap) {
    size_t plen = strlen(prefix);
    size_t flen = strlen(full_path);
    if (plen == 0) return -1;
    while (plen > 0 && (prefix[plen - 1] == '/' || prefix[plen - 1] == '\\')) plen--;
    if (flen < plen) return -1;
    for (size_t i = 0; i < plen; i++) {
        char a = (prefix[i] == '/') ? '\\' : prefix[i];
        char b = (full_path[i] == '/') ? '\\' : full_path[i];
        if (!hv_ascii_eq_ci(a, b)) return -1;
    }
    const char *rest = full_path + plen;
    if (*rest == '\0' || (*rest == '/' && rest[1] == '\0') || (*rest == '\\' && rest[1] == '\0')) {
        if (out_cap < 1) return -1;
        out_rel[0] = '\0';
        return 0;
    }
    if (*rest != '/' && *rest != '\\') return -1;
    return hv_win_extract_rel(prefix, full_path, out_rel, out_cap);
}

int32_t hv_os_open_dir_scope(const char *prefix) {
    if (!prefix || prefix[0] == '\0') return -1;
    char canon[HV_MAX_PATH_LEN];
    DWORD n = GetFullPathNameA(prefix, (DWORD)sizeof(canon), canon, NULL);
    if (n == 0 || n >= sizeof(canon)) return -1;
    while (n > 3 && (canon[n - 1] == '\\' || canon[n - 1] == '/')) {
        canon[--n] = '\0';
    }
    DWORD attr = GetFileAttributesA(canon);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return -1;
    }
    for (int i = 0; i < HV_WIN_MAX_SCOPES; i++) {
        if (!g_win_scope_used[i]) {
            g_win_scope_used[i] = 1;
            memcpy(g_win_scopes[i], canon, (size_t)n + 1);
            return (int32_t)(i + 1);
        }
    }
    return -1;
}

void hv_os_close_fd(int32_t fd) {
    if (fd >= 1 && fd <= HV_WIN_MAX_SCOPES) {
        g_win_scope_used[fd - 1] = 0;
        g_win_scopes[fd - 1][0] = '\0';
    }
}

int64_t hv_os_read_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint8_t *out_buf, uint32_t max_len) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_win_extract_rel(prefix, full_path, rel, sizeof(rel)) != 0) return -2;
    char target[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target, sizeof(target));
    if (brc != 0) return brc;
    HANDLE h = CreateFileA(target, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint32_t total = 0;
    while (total < max_len) {
        DWORD n = 0;
        if (!ReadFile(h, out_buf + total, (DWORD)(max_len - total), &n, NULL)) {
            CloseHandle(h);
            return -1;
        }
        if (n == 0) break;
        total += (uint32_t)n;
    }
    CloseHandle(h);
    return (int64_t)total;
}

int32_t hv_os_stage_write(
    int32_t dir_fd,
    const char *prefix,
    const char *full_path,
    uint64_t causal_id,
    const uint8_t *data,
    uint32_t data_len,
    char *out_rel,
    uint32_t rel_cap,
    char *out_stage,
    uint32_t stage_cap
) {
    if (hv_win_extract_rel(prefix, full_path, out_rel, (size_t)rel_cap) != 0) return -2;
    char dest_check[HV_MAX_PATH_LEN];
    int drc = hv_win_build_scoped_path(dir_fd, out_rel, dest_check, sizeof(dest_check));
    if (drc != 0) return drc;
    int sn = snprintf(out_stage, (size_t)stage_cap, ".hv_stage.%lu.%llu",
                      (unsigned long)GetCurrentProcessId(), (unsigned long long)causal_id);
    if (sn <= 0 || (uint32_t)sn >= stage_cap) return -1;
    char stage_full[HV_MAX_PATH_LEN];
    if (hv_win_build_scoped_path(dir_fd, out_stage, stage_full, sizeof(stage_full)) != 0) return -1;
    HANDLE h = CreateFileA(stage_full, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint32_t off = 0;
    while (off < data_len) {
        DWORD n = 0;
        if (!WriteFile(h, data + off, (DWORD)(data_len - off), &n, NULL) || n == 0) {
            CloseHandle(h);
            DeleteFileA(stage_full);
            return -1;
        }
        off += (uint32_t)n;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return 0;
}

int32_t hv_os_promote_staged(int32_t dir_fd, const char *stage_name, const char *target_rel) {
    char stage_full[HV_MAX_PATH_LEN], target_full[HV_MAX_PATH_LEN];
    if (hv_win_build_scoped_path(dir_fd, stage_name, stage_full, sizeof(stage_full)) != 0) return -1;
    int trc = hv_win_build_scoped_path(dir_fd, target_rel, target_full, sizeof(target_full));
    if (trc != 0) return trc;
    if (!MoveFileExA(stage_full, target_full, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return -1;
    }
    return 0;
}

int32_t hv_os_discard_staged(int32_t dir_fd, const char *stage_name) {
    if (!stage_name || stage_name[0] == '\0') return 0;
    char stage_full[HV_MAX_PATH_LEN];
    if (hv_win_build_scoped_path(dir_fd, stage_name, stage_full, sizeof(stage_full)) != 0) return -1;
    (void)DeleteFileA(stage_full);
    return 0;
}

int32_t hv_os_delete_scoped(int32_t dir_fd, const char *prefix, const char *full_path) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_win_extract_rel(prefix, full_path, rel, sizeof(rel)) != 0) return -2;
    char target_full[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target_full, sizeof(target_full));
    if (brc != 0) return brc;
    return DeleteFileA(target_full) ? 0 : -1;
}

int32_t hv_os_delete_rel(int32_t dir_fd, const char *rel) {
    if (!rel || rel[0] == '\0') return -1;
    char target_full[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target_full, sizeof(target_full));
    if (brc != 0) return brc;
    return DeleteFileA(target_full) ? 0 : -1;
}

int64_t hv_os_read_raw_at(int32_t dir_fd, const char *rel, uint8_t *out_buf, uint32_t max_len) {
    if (!rel || rel[0] == '\0') return -1;
    char target[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target, sizeof(target));
    if (brc != 0) return brc;
    HANDLE h = CreateFileA(target, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    uint32_t total = 0;
    while (total < max_len) {
        DWORD n = 0;
        if (!ReadFile(h, out_buf + total, (DWORD)(max_len - total), &n, NULL)) {
            CloseHandle(h);
            return -1;
        }
        if (n == 0) break;
        total += (uint32_t)n;
    }
    CloseHandle(h);
    return (int64_t)total;
}

int32_t hv_os_validate_scoped_path(int32_t dir_fd, const char *prefix, const char *full_path, char *out_rel, uint32_t rel_cap) {
    if (hv_win_extract_rel(prefix, full_path, out_rel, (size_t)rel_cap) != 0) return -2;
    char target_full[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, out_rel, target_full, sizeof(target_full));
    if (brc != 0) return brc;
    DWORD attr = GetFileAttributesA(target_full);
    if (attr == INVALID_FILE_ATTRIBUTES) return -1;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) return -1;
    return 0;
}

int32_t hv_os_stat_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint8_t *out_stat24) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_win_extract_rel_allow_empty(prefix, full_path, rel, sizeof(rel)) != 0) return -2;
    char target[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target, sizeof(target));
    if (brc != 0) return brc;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(target, GetFileExInfoStandard, &fad)) return -1;
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) return -2;
    uint64_t sz = ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
    uint64_t ft = ((uint64_t)fad.ftLastWriteTime.dwHighDateTime << 32) | (uint64_t)fad.ftLastWriteTime.dwLowDateTime;
    int64_t mtime = (ft >= 116444736000000000ULL) ? (int64_t)((ft - 116444736000000000ULL) / 10000000ULL) : 0;
    uint32_t mode = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 0040755U : 0100644U;
    uint8_t is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
    uint8_t is_file = is_dir ? 0 : 1;
    memset(out_stat24, 0, 24);
    memcpy(out_stat24 + 0, &sz, 8);
    memcpy(out_stat24 + 8, &mtime, 8);
    memcpy(out_stat24 + 16, &mode, 4);
    out_stat24[20] = is_dir;
    out_stat24[21] = is_file;
    return 0;
}

int64_t hv_os_list_dir_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint8_t *out_buf, uint32_t max_len) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_win_extract_rel_allow_empty(prefix, full_path, rel, sizeof(rel)) != 0) return -2;
    char dir_full[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, dir_full, sizeof(dir_full));
    if (brc != 0) return brc;
    char pat[HV_MAX_PATH_LEN];
    int pn = snprintf(pat, sizeof(pat), "%s\\*", dir_full);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return -1;
    WIN32_FIND_DATAA fd;
    HANDLE fh = FindFirstFileA(pat, &fd);
    if (fh == INVALID_HANDLE_VALUE) return -1;
    uint32_t off = 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (strncmp(fd.cFileName, ".hv_stage.", 10) == 0) continue;
        size_t nlen = strlen(fd.cFileName);
        if (off + nlen + 1 > max_len) break;
        memcpy(out_buf + off, fd.cFileName, nlen);
        off += (uint32_t)nlen;
        out_buf[off++] = '\n';
    } while (FindNextFileA(fh, &fd));
    FindClose(fh);
    return (int64_t)off;
}

int32_t hv_os_ledger_write(const uint8_t *entries_ptr, uint32_t byte_len) {
    if (!g_hv_win.ledger_h || !entries_ptr || byte_len == 0) return 0;
    return hv_win_write_all(g_hv_win.ledger_h, entries_ptr, byte_len);
}

int32_t hv_os_ledger_has_sig(void) {
    return g_hv_win.ledger_sig_h ? 1 : 0;
}

int32_t hv_os_ledger_sig_write(const uint8_t *buf, uint32_t byte_len) {
    if (!g_hv_win.ledger_sig_h || !buf || byte_len == 0) return -1;
    int rc = hv_win_write_all(g_hv_win.ledger_sig_h, buf, byte_len);
    FlushFileBuffers(g_hv_win.ledger_sig_h);
    return rc;
}

static int32_t hv_win_alloc_stream(HANDLE h) {
    for (int i = 0; i < HV_WIN_MAX_STREAMS; i++) {
        if (!g_win_streams[i]) {
            g_win_streams[i] = h;
            return i;
        }
    }
    return -1;
}

int32_t hv_os_open_read_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint64_t *out_size) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_win_extract_rel(prefix, full_path, rel, sizeof(rel)) != 0) return -2;
    char target[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target, sizeof(target));
    if (brc != 0) return brc;
    HANDLE h = CreateFileA(target, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER fsz;
    if (out_size) {
        *out_size = GetFileSizeEx(h, &fsz) && fsz.QuadPart >= 0 ? (uint64_t)fsz.QuadPart : 0;
    }
    int32_t id = hv_win_alloc_stream(h);
    if (id < 0) { CloseHandle(h); return -1; }
    return id;
}

int32_t hv_os_open_read_raw_at(int32_t dir_fd, const char *rel, uint64_t *out_size) {
    if (!rel || rel[0] == '\0') return -1;
    char target[HV_MAX_PATH_LEN];
    int brc = hv_win_build_scoped_path(dir_fd, rel, target, sizeof(target));
    if (brc != 0) return brc;
    HANDLE h = CreateFileA(target, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER fsz;
    if (out_size) {
        *out_size = GetFileSizeEx(h, &fsz) && fsz.QuadPart >= 0 ? (uint64_t)fsz.QuadPart : 0;
    }
    int32_t id = hv_win_alloc_stream(h);
    if (id < 0) { CloseHandle(h); return -1; }
    return id;
}

int64_t hv_os_read_fd_chunk(int32_t sfd, uint8_t *out_buf, uint32_t max_len) {
    if (sfd < 0 || sfd >= HV_WIN_MAX_STREAMS || !g_win_streams[sfd]) return -1;
    HANDLE h = g_win_streams[sfd];
    uint32_t total = 0;
    while (total < max_len) {
        DWORD n = 0;
        if (!ReadFile(h, out_buf + total, (DWORD)(max_len - total), &n, NULL)) return -1;
        if (n == 0) break;
        total += (uint32_t)n;
    }
    return (int64_t)total;
}

void hv_os_close_stream_fd(int32_t sfd) {
    if (sfd >= 0 && sfd < HV_WIN_MAX_STREAMS && g_win_streams[sfd]) {
        CloseHandle(g_win_streams[sfd]);
        g_win_streams[sfd] = NULL;
    }
}

int32_t hv_os_stage_begin(
    int32_t dir_fd,
    const char *prefix,
    const char *full_path,
    uint64_t causal_id,
    char *out_rel,
    uint32_t rel_cap,
    char *out_stage,
    uint32_t stage_cap
) {
    if (hv_win_extract_rel(prefix, full_path, out_rel, (size_t)rel_cap) != 0) return -2;
    char dest_check[HV_MAX_PATH_LEN];
    int drc = hv_win_build_scoped_path(dir_fd, out_rel, dest_check, sizeof(dest_check));
    if (drc != 0) return drc;
    int sn = snprintf(out_stage, (size_t)stage_cap, ".hv_stage.%lu.%llu",
                      (unsigned long)GetCurrentProcessId(), (unsigned long long)causal_id);
    if (sn <= 0 || (uint32_t)sn >= stage_cap) return -1;
    char stage_full[HV_MAX_PATH_LEN];
    if (hv_win_build_scoped_path(dir_fd, out_stage, stage_full, sizeof(stage_full)) != 0) return -1;
    HANDLE h = CreateFileA(stage_full, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int32_t id = hv_win_alloc_stream(h);
    if (id < 0) { CloseHandle(h); DeleteFileA(stage_full); return -1; }
    return id;
}

int32_t hv_os_stage_write_chunk(int32_t sfd, const uint8_t *data, uint32_t len) {
    if (sfd < 0 || sfd >= HV_WIN_MAX_STREAMS || !g_win_streams[sfd]) return -1;
    return hv_win_write_all(g_win_streams[sfd], data, len);
}

int32_t hv_os_stage_finish(int32_t sfd) {
    if (sfd < 0 || sfd >= HV_WIN_MAX_STREAMS || !g_win_streams[sfd]) return -1;
    FlushFileBuffers(g_win_streams[sfd]);
    CloseHandle(g_win_streams[sfd]);
    g_win_streams[sfd] = NULL;
    return 0;
}

void hv_os_stage_abort(int32_t dir_fd, int32_t sfd, const char *stage_name) {
    hv_os_close_stream_fd(sfd);
    (void)hv_os_discard_staged(dir_fd, stage_name);
}

extern void *hl_tls_connect(int64_t tcp_handle, const char *server_name, int32_t insecure_skip_verify, char *err_buf, size_t err_cap);
extern int64_t hl_tls_read(void *tls_conn, uint8_t *buf, size_t len);
extern int64_t hl_tls_write(void *tls_conn, const uint8_t *buf, size_t len);
extern void hl_tls_close(void *tls_conn);

int32_t hv_os_load_fido_cred(
    char *out_rp_id,
    uint32_t rp_cap,
    uint8_t *out_cred_id,
    uint32_t cred_cap,
    uint32_t *out_cred_len,
    uint8_t out_ed25519_pk[32]
) {
    char cpath[HV_MAX_PATH_LEN];
    DWORD cn = GetEnvironmentVariableA("HV_FIDO_CRED_FILE", cpath, (DWORD)sizeof(cpath));
    if (cn > 0) {
        if (cn >= sizeof(cpath)) return -1;
        HANDLE h = CreateFileA(cpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return -1;
        char buf[2048];
        DWORD got = 0;
        BOOL ok = ReadFile(h, buf, (DWORD)(sizeof(buf) - 1), &got, NULL);
        CloseHandle(h);
        if (!ok || got == 0) return -1;
        buf[got] = '\0';
        return hv_parse_fido_cred_text(buf, (size_t)got, out_rp_id, rp_cap, out_cred_id, cred_cap, out_cred_len, out_ed25519_pk) == 1 ? 1 : -1;
    }
    char pk_env[160], cred_env[512], rp_env[128];
    DWORD pkn = GetEnvironmentVariableA("HV_FIDO_PUBKEY", pk_env, (DWORD)sizeof(pk_env));
    DWORD crn = GetEnvironmentVariableA("HV_FIDO_CRED_ID", cred_env, (DWORD)sizeof(cred_env));
    if (pkn > 0 || crn > 0) {
        if (pkn == 0 || pkn >= sizeof(pk_env) || crn == 0 || crn >= sizeof(cred_env)) return -1;
        uint32_t pk_len = 0;
        if (hv_decode_hex_buf(pk_env, (size_t)pkn, out_ed25519_pk, 32, &pk_len) != 0 || pk_len != 32) return -1;
        if (hv_decode_hex_buf(cred_env, (size_t)crn, out_cred_id, (size_t)cred_cap, out_cred_len) != 0 || *out_cred_len == 0) return -1;
        DWORD rpn = GetEnvironmentVariableA("HV_FIDO_RP_ID", rp_env, (DWORD)sizeof(rp_env));
        if (rpn > 0) {
            if (rpn >= sizeof(rp_env) || rpn >= rp_cap) return -1;
            memcpy(out_rp_id, rp_env, (size_t)rpn + 1);
        } else if (rp_cap > 8) {
            memcpy(out_rp_id, "hv.local", 9);
        } else {
            return -1;
        }
        return 1;
    }
    return 0;
}

int32_t hv_os_fido_ctap2_assert(
    const uint8_t client_hash32[32],
    const char *rp_id,
    const uint8_t *cred_id,
    uint32_t cred_len,
    uint8_t *out_auth_data,
    uint32_t auth_cap,
    uint32_t *out_auth_len,
    uint8_t *out_sig,
    uint32_t sig_cap,
    uint32_t *out_sig_len
) {
    (void)client_hash32; (void)rp_id; (void)cred_id; (void)cred_len;
    (void)out_auth_data; (void)auth_cap; (void)out_auth_len;
    (void)out_sig; (void)sig_cap; (void)out_sig_len;
    return -1;
}

int32_t hv_os_ctap2_roundtrip_on_fd(
    int32_t fd,
    const uint8_t client_hash32[32],
    const char *rp_id,
    const uint8_t *cred_id,
    uint32_t cred_len,
    uint8_t *out_auth_data,
    uint32_t auth_cap,
    uint32_t *out_auth_len,
    uint8_t *out_sig,
    uint32_t sig_cap,
    uint32_t *out_sig_len
) {
    (void)fd; (void)client_hash32; (void)rp_id; (void)cred_id; (void)cred_len;
    (void)out_auth_data; (void)auth_cap; (void)out_auth_len;
    (void)out_sig; (void)sig_cap; (void)out_sig_len;
    return -1;
}

int32_t hv_os_request_live_human(uint64_t causal_id, const char *intent_label) {
    if (!g_hv_win.con_in || !g_hv_win.con_out) {
        return -1;
    }
    char prompt[256];
    int n = snprintf(prompt, sizeof(prompt),
                     "\r\n[HV BROKER] CausalAuth.live_human required (cid=%llu intent=%s). Approve [y/N]: ",
                     (unsigned long long)causal_id, intent_label ? intent_label : "");
    if (n > 0) {
        DWORD wn = 0;
        if (!WriteConsoleA(g_hv_win.con_out, prompt, (DWORD)n, &wn, NULL)) {
            return -1;
        }
    }
    char resp[16];
    DWORD rn = 0;
    if (!ReadConsoleA(g_hv_win.con_in, resp, (DWORD)(sizeof(resp) - 1), &rn, NULL) || rn == 0) {
        return -2;
    }
    if (resp[0] == 'y' || resp[0] == 'Y') {
        return 0;
    }
    return -2;
}

int64_t hv_os_net_dial_send(
    const char *allow_csv,
    const char *host_port,
    const uint8_t *data,
    uint32_t data_len,
    uint8_t *out_resp,
    uint32_t resp_cap
) {
    if (!hv_net_host_allowed(allow_csv, host_port)) return -2;
    int is_udp = (strncmp(host_port, "udp://", 6) == 0);
    int is_tls = (strncmp(host_port, "tls://", 6) == 0);
    int is_tls_insec = (strncmp(host_port, "tls+insecure://", 15) == 0);
    const char *bare = hv_strip_net_scheme(host_port);
    char host[256], port[32];
    if (hv_parse_host_port(bare, host, sizeof(host), port, sizeof(port)) != 0) return -1;
    int allow_private = hv_win_is_explicit_ip_or_localhost(host);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = is_udp ? SOCK_DGRAM : SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        WSACleanup();
        return -1;
    }
    SOCKET s = INVALID_SOCKET;
    int ssrf_blocked = 0;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        if (!allow_private && hv_win_sockaddr_is_private(it->ai_addr)) {
            ssrf_blocked = 1;
            continue;
        }
        s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        DWORD tv = 2000;
        (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        if (connect(s, it->ai_addr, (int)it->ai_addrlen) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) {
        WSACleanup();
        return ssrf_blocked ? -2 : -1;
    }
    if (is_udp) {
        int sn = send(s, (const char *)data, (int)data_len, 0);
        if (sn < 0) { closesocket(s); WSACleanup(); return -1; }
        int rn = (resp_cap > 0) ? recv(s, (char *)out_resp, (int)resp_cap, 0) : 0;
        closesocket(s);
        WSACleanup();
        return (rn > 0) ? (int64_t)rn : 0;
    }
    if (is_tls || is_tls_insec) {
        char ebuf[128];
        void *tc = hl_tls_connect((int64_t)s, host, is_tls_insec ? 1 : 0, ebuf, sizeof(ebuf));
        if (!tc) { closesocket(s); WSACleanup(); return -1; }
        if (data_len > 0 && hl_tls_write(tc, data, (size_t)data_len) < 0) {
            hl_tls_close(tc); WSACleanup(); return -1;
        }
        uint32_t total = 0;
        while (total < resp_cap) {
            int64_t n = hl_tls_read(tc, out_resp + total, (size_t)(resp_cap - total));
            if (n < 0) {
                hl_tls_close(tc);
                WSACleanup();
                return -1;
            }
            if (n == 0) break;
            total += (uint32_t)n;
        }
        hl_tls_close(tc);
        WSACleanup();
        return (int64_t)total;
    }
    uint32_t sent = 0;
    while (sent < data_len) {
        int n = send(s, (const char *)(data + sent), (int)(data_len - sent), 0);
        if (n <= 0) {
            closesocket(s);
            WSACleanup();
            return -1;
        }
        sent += (uint32_t)n;
    }
    (void)shutdown(s, SD_SEND);
    uint32_t total = 0;
    while (total < resp_cap) {
        int n = recv(s, (char *)(out_resp + total), (int)(resp_cap - total), 0);
        if (n < 0) {
            closesocket(s);
            WSACleanup();
            return -1;
        }
        if (n == 0) break;
        total += (uint32_t)n;
    }
    closesocket(s);
    WSACleanup();
    return (int64_t)total;
}

int32_t hv_os_net_dial_begin(const char *allow_csv, const char *host_port) {
    if (!hv_net_host_allowed(allow_csv, host_port)) return -2;
    if (strncmp(host_port, "udp://", 6) == 0) return -1;
    int is_tls = (strncmp(host_port, "tls://", 6) == 0);
    int is_tls_insec = (strncmp(host_port, "tls+insecure://", 15) == 0);
    const char *bare = hv_strip_net_scheme(host_port);
    char host[256], port[32];
    if (hv_parse_host_port(bare, host, sizeof(host), port, sizeof(port)) != 0) return -1;
    int allow_private = hv_win_is_explicit_ip_or_localhost(host);
    int slot = -1;
    for (int i = 0; i < 4; i++) {
        if (!g_win_net_streams[i].used) { slot = i; break; }
    }
    if (slot < 0) return -1;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) { WSACleanup(); return -1; }
    SOCKET s = INVALID_SOCKET;
    int ssrf_blocked = 0;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        if (!allow_private && hv_win_sockaddr_is_private(it->ai_addr)) { ssrf_blocked = 1; continue; }
        s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        DWORD tv = 5000;
        (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        if (connect(s, it->ai_addr, (int)it->ai_addrlen) == 0) break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET) { WSACleanup(); return ssrf_blocked ? -2 : -1; }
    void *tc = NULL;
    if (is_tls || is_tls_insec) {
        char ebuf[128];
        tc = hl_tls_connect((int64_t)s, host, is_tls_insec ? 1 : 0, ebuf, sizeof(ebuf));
        if (!tc) { closesocket(s); WSACleanup(); return -1; }
    }
    g_win_net_streams[slot].used = 1;
    g_win_net_streams[slot].sock = s;
    g_win_net_streams[slot].is_tls = (is_tls || is_tls_insec) ? 1 : 0;
    g_win_net_streams[slot].tls_conn = tc;
    return slot;
}

int32_t hv_os_net_stream_write(int32_t slot, const uint8_t *data, uint32_t len) {
    if (slot < 0 || slot >= 4 || !g_win_net_streams[slot].used) return -1;
    if (len == 0) return 0;
    if (g_win_net_streams[slot].is_tls) {
        return (hl_tls_write(g_win_net_streams[slot].tls_conn, data, (size_t)len) < 0) ? -1 : 0;
    }
    uint32_t sent = 0;
    while (sent < len) {
        int n = send(g_win_net_streams[slot].sock, (const char *)(data + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (uint32_t)n;
    }
    return 0;
}

int32_t hv_os_net_stream_finish_write(int32_t slot) {
    if (slot < 0 || slot >= 4 || !g_win_net_streams[slot].used) return -1;
    if (!g_win_net_streams[slot].is_tls) {
        (void)shutdown(g_win_net_streams[slot].sock, SD_SEND);
    }
    return 0;
}

int64_t hv_os_net_stream_read(int32_t slot, uint8_t *out_buf, uint32_t max_len) {
    if (slot < 0 || slot >= 4 || !g_win_net_streams[slot].used) return -1;
    uint32_t total = 0;
    while (total < max_len) {
        int64_t n = g_win_net_streams[slot].is_tls
            ? hl_tls_read(g_win_net_streams[slot].tls_conn, out_buf + total, (size_t)(max_len - total))
            : (int64_t)recv(g_win_net_streams[slot].sock, (char *)(out_buf + total), (int)(max_len - total), 0);
        if (n < 0) return -1;
        if (n == 0) break;
        total += (uint32_t)n;
    }
    return (int64_t)total;
}

void hv_os_net_stream_close(int32_t slot) {
    if (slot < 0 || slot >= 4 || !g_win_net_streams[slot].used) return;
    if (g_win_net_streams[slot].is_tls && g_win_net_streams[slot].tls_conn) {
        hl_tls_close(g_win_net_streams[slot].tls_conn);
    } else if (g_win_net_streams[slot].sock != INVALID_SOCKET) {
        closesocket(g_win_net_streams[slot].sock);
    }
    g_win_net_streams[slot].used = 0;
    g_win_net_streams[slot].sock = INVALID_SOCKET;
    g_win_net_streams[slot].tls_conn = NULL;
    WSACleanup();
}

int64_t hv_os_net_listen_once(
    const char *allow_csv,
    const char *bind_host_port,
    const uint8_t *reply_data,
    uint32_t reply_len,
    uint8_t *out_req,
    uint32_t req_cap
) {
    if (!hv_net_host_allowed(allow_csv, bind_host_port)) return -2;
    if (strncmp(bind_host_port, "tls://", 6) == 0 ||
        strncmp(bind_host_port, "tls+insecure://", 15) == 0) {
        return -1;
    }
    int is_udp = (strncmp(bind_host_port, "udp://", 6) == 0);
    const char *bare = hv_strip_net_scheme(bind_host_port);
    char host[256], port[32];
    if (hv_parse_host_port(bare, host, sizeof(host), port, sizeof(port)) != 0) return -1;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = is_udp ? SOCK_DGRAM : SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        WSACleanup();
        return -1;
    }
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) { freeaddrinfo(res); WSACleanup(); return -1; }
    BOOL reuse = TRUE;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
    DWORD tv = 5000;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    if (bind(s, res->ai_addr, (int)res->ai_addrlen) != 0) {
        freeaddrinfo(res); closesocket(s); WSACleanup(); return -1;
    }
    freeaddrinfo(res);
    if (is_udp) {
        struct sockaddr_storage peer;
        int peer_len = (int)sizeof(peer);
        int rn = recvfrom(s, (char *)out_req, (int)req_cap, 0, (struct sockaddr *)&peer, &peer_len);
        if (rn >= 0 && reply_len > 0) {
            (void)sendto(s, (const char *)reply_data, (int)reply_len, 0, (struct sockaddr *)&peer, peer_len);
        }
        closesocket(s);
        WSACleanup();
        return (rn >= 0) ? (int64_t)rn : -1;
    }
    if (listen(s, 4) != 0) { closesocket(s); WSACleanup(); return -1; }
    SOCKET c = accept(s, NULL, NULL);
    closesocket(s);
    if (c == INVALID_SOCKET) { WSACleanup(); return -1; }
    DWORD ctv = 2000;
    (void)setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ctv, sizeof(ctv));
    (void)setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ctv, sizeof(ctv));
    int rn = (req_cap > 0) ? recv(c, (char *)out_req, (int)req_cap, 0) : 0;
    if (rn >= 0 && reply_len > 0) {
        uint32_t sent = 0;
        while (sent < reply_len) {
            int wn = send(c, (const char *)(reply_data + sent), (int)(reply_len - sent), 0);
            if (wn <= 0) break;
            sent += (uint32_t)wn;
        }
    }
    closesocket(c);
    WSACleanup();
    return (rn >= 0) ? (int64_t)rn : -1;
}

int64_t hv_os_env_get(const char *name, uint8_t *out_buf, uint32_t max_len) {
    if (!name || name[0] == '\0') return -1;
    DWORD need = GetEnvironmentVariableA(name, NULL, 0);
    if (need == 0) return -1;
    char *tmp = (char *)malloc(need);
    if (!tmp) return -1;
    DWORD got = GetEnvironmentVariableA(name, tmp, need);
    uint32_t copy_n = (got > max_len) ? max_len : (uint32_t)got;
    if (copy_n > 0) memcpy(out_buf, tmp, copy_n);
    free(tmp);
    return (int64_t)copy_n;
}

static int hv_win_append_quoted_arg(char *dst, size_t cap, size_t *pos, const char *arg, size_t alen) {
    if (*pos + 2 >= cap) return -1;
    dst[(*pos)++] = '"';
    size_t i = 0;
    while (i < alen) {
        size_t bs = 0;
        while (i < alen && arg[i] == '\\') { bs++; i++; }
        if (i == alen) {
            if (*pos + bs * 2 + 2 >= cap) return -1;
            for (size_t k = 0; k < bs * 2; k++) dst[(*pos)++] = '\\';
            break;
        } else if (arg[i] == '"') {
            if (*pos + bs * 2 + 3 >= cap) return -1;
            for (size_t k = 0; k < bs * 2 + 1; k++) dst[(*pos)++] = '\\';
            dst[(*pos)++] = '"';
            i++;
        } else {
            if (*pos + bs + 2 >= cap) return -1;
            for (size_t k = 0; k < bs; k++) dst[(*pos)++] = '\\';
            dst[(*pos)++] = arg[i++];
        }
    }
    if (*pos + 2 >= cap) return -1;
    dst[(*pos)++] = '"';
    dst[*pos] = '\0';
    return 0;
}

static char *hv_win_build_scrubbed_env(void) {
    LPCH raw = GetEnvironmentStringsA();
    if (!raw) return NULL;
    size_t need = 2;
    const char *p = raw;
    while (*p != '\0') {
        size_t len = strlen(p);
        if (_strnicmp(p, "HV_", 3) != 0) need += len + 1;
        p += len + 1;
    }
    char *blk = (char *)malloc(need);
    if (!blk) { FreeEnvironmentStringsA(raw); return NULL; }
    size_t off = 0;
    p = raw;
    while (*p != '\0') {
        size_t len = strlen(p);
        if (_strnicmp(p, "HV_", 3) != 0) {
            memcpy(blk + off, p, len + 1);
            off += len + 1;
        }
        p += len + 1;
    }
    blk[off++] = '\0';
    blk[off] = '\0';
    FreeEnvironmentStringsA(raw);
    return blk;
}

static int hv_win_read_env_u64(const char *name, uint64_t default_val, uint64_t *out) {
    char buf[64];
    DWORD n = GetEnvironmentVariableA(name, buf, (DWORD)sizeof(buf));
    if (n == 0) {
        if (GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
            *out = default_val;
            return 0;
        }
        *out = default_val;
        return 0;
    }
    if (n >= sizeof(buf)) return -1;
    return hv_parse_u64_strict(buf, out);
}

static int hv_win_read_spawn_limits(HvSpawnLimits *lim) {
    lim->max_file_bytes = HV_SPAWN_DEFAULT_MAX_FILE_BYTES;
    lim->max_cpu_secs = HV_SPAWN_DEFAULT_MAX_CPU_SECS;
    lim->max_nofile = HV_SPAWN_DEFAULT_MAX_NOFILE;
    if (hv_win_read_env_u64("HV_SPAWN_MAX_MEM_BYTES", HV_SPAWN_DEFAULT_MAX_MEM_BYTES, &lim->max_mem_bytes) != 0) return -1;
    if (hv_win_read_env_u64("HV_SPAWN_MAX_PROCS", HV_SPAWN_DEFAULT_MAX_PROCS, &lim->max_procs) != 0) return -1;
    if (hv_win_read_env_u64("HV_SPAWN_TIMEOUT_MS", HV_SPAWN_DEFAULT_TIMEOUT_MS, &lim->timeout_ms) != 0) return -1;
    return 0;
}

static int32_t hv_win_run_in_job_with_timeout(
    const char *prog,
    char *cmdline,
    char *env_block,
    const HvSpawnLimits *lim
) {
    HANDLE job = CreateJobObjectA(NULL, NULL);
    if (!job) return -1;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (lim->max_mem_bytes > 0) {
        SIZE_T mem_lim = (SIZE_T)lim->max_mem_bytes;
        if ((uint64_t)mem_lim != lim->max_mem_bytes) mem_lim = (SIZE_T)HV_SPAWN_DEFAULT_MAX_MEM_BYTES;
        jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        jeli.JobMemoryLimit = mem_lim;
    }
    if (lim->max_procs > 0) {
        DWORD proc_lim = (lim->max_procs > 0xFFFFFFFFULL) ? 0xFFFFFFFFUL : (DWORD)lim->max_procs;
        jeli.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        jeli.BasicLimitInformation.ActiveProcessLimit = proc_lim;
    }
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(job);
        return -1;
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(prog, cmdline, NULL, NULL, FALSE, CREATE_SUSPENDED, env_block, NULL, &si, &pi);
    if (!ok) {
        CloseHandle(job);
        return -1;
    }
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        return -1;
    }
    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        TerminateJobObject(job, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        return -1;
    }
    DWORD wait_ms = INFINITE;
    if (lim->timeout_ms > 0) {
        wait_ms = (lim->timeout_ms > 0xFFFFFFFEULL) ? 0xFFFFFFFEUL : (DWORD)lim->timeout_ms;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, wait_ms);
    if (wr != WAIT_OBJECT_0) {
        TerminateJobObject(job, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        return -1;
    }
    DWORD code = 1;
    (void)GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(job);
    return (int32_t)code;
}

int32_t hv_os_spawn_exec(const char *prog, const char *arg1) {
    if (!prog || prog[0] == '\0') return -1;
    HvSpawnLimits lim;
    if (hv_win_read_spawn_limits(&lim) != 0) return -1;
    char cmdline[HV_MAX_PATH_LEN * 4];
    size_t cpos = 0;
    if (hv_win_append_quoted_arg(cmdline, sizeof(cmdline), &cpos, prog, strlen(prog)) != 0) return -1;
    if (arg1 && arg1[0] != '\0') {
        if (cpos + 1 >= sizeof(cmdline)) return -1;
        cmdline[cpos++] = ' ';
        if (hv_win_append_quoted_arg(cmdline, sizeof(cmdline), &cpos, arg1, strlen(arg1)) != 0) return -1;
    }
    char *env_block = hv_win_build_scrubbed_env();
    if (!env_block) return -1;
    int32_t rc = hv_win_run_in_job_with_timeout(prog, cmdline, env_block, &lim);
    free(env_block);
    return rc;
}

int32_t hv_os_spawn_exec_packed(const char *prog, const uint8_t *packed, uint32_t packed_len) {
    if (!prog || prog[0] == '\0' || !packed || packed_len < 8) return -1;
    HvSpawnLimits lim;
    if (hv_win_read_spawn_limits(&lim) != 0) return -1;
    size_t off = 0;
    uint32_t argc = hv_unpack_u32_le(packed + off); off += 4;
    if (argc > 64) return -1;
    char cmdline[8192];
    size_t cpos = 0;
    if (hv_win_append_quoted_arg(cmdline, sizeof(cmdline), &cpos, prog, strlen(prog)) != 0) return -1;
    for (uint32_t i = 0; i < argc; i++) {
        if (off + 4 > (size_t)packed_len) return -1;
        uint32_t alen = hv_unpack_u32_le(packed + off); off += 4;
        if (alen > (uint32_t)(packed_len - off)) return -1;
        for (uint32_t k = 0; k < alen; k++) {
            if (packed[off + k] == 0) return -1;
        }
        if (cpos + 1 >= sizeof(cmdline)) return -1;
        cmdline[cpos++] = ' ';
        if (hv_win_append_quoted_arg(cmdline, sizeof(cmdline), &cpos, (const char *)(packed + off), (size_t)alen) != 0) return -1;
        off += alen;
    }
    if (off + 4 > (size_t)packed_len) return -1;
    uint32_t envc = hv_unpack_u32_le(packed + off); off += 4;
    if (envc > 64) return -1;
    char *env_block = NULL;
    if (envc > 0) {
        size_t need = 2;
        size_t scan = off;
        for (uint32_t i = 0; i < envc; i++) {
            if (scan + 4 > (size_t)packed_len) return -1;
            uint32_t elen = hv_unpack_u32_le(packed + scan); scan += 4;
            if (elen > (uint32_t)(packed_len - scan)) return -1;
            for (uint32_t k = 0; k < elen; k++) {
                if (packed[scan + k] == 0) return -1;
            }
            need += elen + 1;
            scan += elen;
        }
        env_block = (char *)malloc(need);
        if (!env_block) return -1;
        size_t epos = 0;
        for (uint32_t i = 0; i < envc; i++) {
            uint32_t elen = hv_unpack_u32_le(packed + off); off += 4;
            if (elen > 0) memcpy(env_block + epos, packed + off, elen);
            epos += elen;
            env_block[epos++] = '\0';
            off += elen;
        }
        env_block[epos++] = '\0';
    } else {
        env_block = hv_win_build_scrubbed_env();
        if (!env_block) return -1;
    }
    int32_t rc = hv_win_run_in_job_with_timeout(prog, cmdline, env_block, &lim);
    if (env_block) free(env_block);
    return rc;
}

int32_t hv_os_random_bytes(uint8_t *out_buf, uint32_t len) {
    if (len == 0) return 0;
    return (BCryptGenRandom(NULL, out_buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) ? 0 : -1;
}

int32_t hv_os_load_broker_key(uint8_t out_seed[32]) {
    char kpath[HV_MAX_PATH_LEN];
    DWORD kn = GetEnvironmentVariableA("HV_BROKER_KEY_FILE", kpath, (DWORD)sizeof(kpath));
    if (kn > 0) {
        if (kn >= sizeof(kpath)) return -1;
        HANDLE h = CreateFileA(kpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return -1;
        uint8_t buf[129];
        size_t total = 0;
        while (total < sizeof(buf)) {
            DWORD got = 0;
            BOOL ok = ReadFile(h, buf + total, (DWORD)(sizeof(buf) - total), &got, NULL);
            if (!ok) {
                CloseHandle(h);
                return -1;
            }
            if (got == 0) break;
            total += (size_t)got;
        }
        CloseHandle(h);
        if (total == 0 || total >= sizeof(buf) || hv_decode_key_bytes(buf, total, out_seed) != 0) {
            return -1;
        }
        return 0;
    }
    return hv_os_random_bytes(out_seed, 32);
}

#else /* POSIX (Linux, FreeBSD, macOS) */

#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <spawn.h>
#include <unistd.h>
extern char **environ;
#endif

#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#if __has_include(<linux/hidraw.h>)
#include <linux/hidraw.h>
#define HV_HAVE_HIDRAW 1
#endif
#if __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#define HV_HAVE_LANDLOCK 1
#endif
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define HV_HAVE_OPENAT2 1
#endif
#elif defined(__FreeBSD__)
#include <netinet/in.h>
#include <sys/capsicum.h>
#elif defined(__APPLE__)
#include <sys/clonefile.h>
extern int sandbox_init(const char *profile, uint64_t flags, char **errorbuf);
extern void sandbox_free_error(char *errorbuf);
#endif

/* Weak references to H runtime TLS helpers (resolved automatically in all HV binaries;
 * safely NULL when hv_os.o is linked standalone into bare C tests). */
__attribute__((weak)) extern void *hl_tls_connect(int64_t tcp_handle, const char *server_name, int32_t insecure_skip_verify, char *err_buf, size_t err_cap);
__attribute__((weak)) extern int64_t hl_tls_read(void *tls_conn, uint8_t *buf, size_t len);
__attribute__((weak)) extern int64_t hl_tls_write(void *tls_conn, const uint8_t *buf, size_t len);
__attribute__((weak)) extern void hl_tls_close(void *tls_conn);

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static void hv_set_nosigpipe(int fd) {
#if defined(__APPLE__) && defined(SO_NOSIGPIPE)
    if (fd >= 0) {
        int one = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#else
    (void)fd;
#endif
}

#define HV_POSIX_IPC_READY 1

typedef struct HvIpcChannel {
    int broker_fd;
    int target_fd;
    int tty_fd;
    int hid_fd;
    int ledger_fd;
    int ledger_sig_fd;
    int target_pid;
    uint8_t *shm_ring;
    size_t shm_size;
} HvIpcChannel;

static HvIpcChannel g_hv_ipc = { -1, -1, -1, -1, -1, -1, -1, NULL, 0 };
static pthread_mutex_t g_hv_target_ipc_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local uint8_t g_hv_dyn_orig = 0;
static _Thread_local uint16_t g_hv_dyn_pc_q8 = 0;
static _Thread_local uint16_t g_hv_dyn_res_q8 = 0;
static int g_hv_host_rx_fd = -1;
static int g_hv_host_tx_fd = -1;
typedef struct HvPosixNetStream {
    int used;
    int fd;
    int is_tls;
    void *tls_conn;
} HvPosixNetStream;
static HvPosixNetStream g_posix_net_streams[4];

void hv_os_ipc_lock(void) { (void)pthread_mutex_lock(&g_hv_target_ipc_mu); }
void hv_os_ipc_unlock(void) { (void)pthread_mutex_unlock(&g_hv_target_ipc_mu); }
void hv_os_dyn_flow_set(uint8_t orig, uint16_t pc_q8, uint16_t res_q8) {
    g_hv_dyn_orig = orig;
    g_hv_dyn_pc_q8 = pc_q8;
    g_hv_dyn_res_q8 = res_q8;
}
void hv_os_dyn_flow_clear(void) {
    g_hv_dyn_orig = 0;
    g_hv_dyn_pc_q8 = 0;
    g_hv_dyn_res_q8 = 0;
}
uint8_t hv_os_dyn_flow_origin(void) { return g_hv_dyn_orig; }
uint16_t hv_os_dyn_flow_pc_q8(void) { return g_hv_dyn_pc_q8; }
uint16_t hv_os_dyn_flow_res_q8(void) { return g_hv_dyn_res_q8; }

static int hv_posix_is_explicit_ip_or_localhost(const char *host) {
    if (!host || host[0] == '\0') return 0;
    if (strcasecmp(host, "localhost") == 0 || strcasecmp(host, "localhost.") == 0) return 1;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &v6) == 1) return 1;
    return 0;
}

static int hv_posix_sockaddr_is_private(const struct sockaddr *sa) {
    if (!sa) return 1;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        return hv_ipv4_is_private_or_special((const uint8_t *)&sin->sin_addr);
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        return hv_ipv6_is_private_or_special((const uint8_t *)&sin6->sin6_addr);
    }
    return 1;
}

int32_t hv_os_check_resolved_ip_allowed(const char *host, const char *resolved_ip) {
    if (!host || !resolved_ip) return -1;
    if (hv_posix_is_explicit_ip_or_localhost(host)) return 1;
    struct in_addr v4;
    if (inet_pton(AF_INET, resolved_ip, &v4) == 1) {
        return hv_ipv4_is_private_or_special((const uint8_t *)&v4) ? 0 : 1;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, resolved_ip, &v6) == 1) {
        return hv_ipv6_is_private_or_special((const uint8_t *)&v6) ? 0 : 1;
    }
    return -1;
}

int32_t hv_os_get_trust_pubkey(uint8_t out_pk[32]) {
    const char *v = getenv("HV_TRUST_PUBKEY");
    if (!v || v[0] == '\0') return 0;
    if (hv_decode_key_bytes((const uint8_t *)v, strlen(v), out_pk) == 0) return 1;
    int fd = open(v, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t buf[128];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n <= 0 || hv_decode_key_bytes(buf, (size_t)n, out_pk) != 0) return -1;
    return 1;
}

static int hv_fd_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int hv_fd_read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void hv_load_host_fds_from_env(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    const char *rx_s = getenv("HV_HOST_RX_FD");
    const char *tx_s = getenv("HV_HOST_TX_FD");
    if (rx_s && tx_s) {
        char *end1 = NULL;
        char *end2 = NULL;
        long rx_v = strtol(rx_s, &end1, 10);
        long tx_v = strtol(tx_s, &end2, 10);
        if (end1 != rx_s && *end1 == '\0' && end2 != tx_s && *end2 == '\0' && rx_v >= 0 && tx_v >= 0) {
            (void)fcntl((int)rx_v, F_SETFD, FD_CLOEXEC);
            (void)fcntl((int)tx_v, F_SETFD, FD_CLOEXEC);
            g_hv_host_rx_fd = (int)rx_v;
            g_hv_host_tx_fd = (int)tx_v;
        }
        unsetenv("HV_HOST_RX_FD");
        unsetenv("HV_HOST_TX_FD");
    }
#endif
}

int32_t hv_os_broker_has_host(void) {
    return (g_hv_host_rx_fd >= 0 && g_hv_host_tx_fd >= 0) ? 1 : 0;
}

int32_t hv_os_broker_host_send(uint32_t msg_type, const uint8_t *data, uint32_t len) {
    if (g_hv_host_tx_fd < 0 || len > HV_HOST_MSG_MAX_BYTES) return -1;
    HvHostMsgHdr hdr;
    hdr.magic = HV_HOST_MSG_MAGIC;
    hdr.msg_type = msg_type;
    hdr.len = len;
    hdr.reserved = 0;
    if (hv_fd_write_all(g_hv_host_tx_fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (len > 0 && hv_fd_write_all(g_hv_host_tx_fd, data, (size_t)len) != 0) return -1;
    return 0;
}

int64_t hv_os_broker_host_recv(uint32_t *out_msg_type, uint8_t *out_buf, uint32_t cap) {
    if (g_hv_host_rx_fd < 0) return -1;
    HvHostMsgHdr hdr;
    if (hv_fd_read_all(g_hv_host_rx_fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (hdr.magic != HV_HOST_MSG_MAGIC || hdr.len > HV_HOST_MSG_MAX_BYTES) return -1;
    if (hdr.len > cap) return -2;
    if (hdr.len > 0 && hv_fd_read_all(g_hv_host_rx_fd, out_buf, (size_t)hdr.len) != 0) return -1;
    if (out_msg_type) *out_msg_type = hdr.msg_type;
    return (int64_t)hdr.len;
}

#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
static pthread_mutex_t g_hv_host_spawn_mu = PTHREAD_MUTEX_INITIALIZER;
#endif

static int32_t hv_os_host_spawn_ex(
    const char *worker_path,
    const char *arg1,
    const char *trust_pubkey_hex,
    HvHostConn *out_conn
) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!worker_path || !out_conn) return -1;
    out_conn->proc_handle = -1;
    out_conn->tx_handle = -1;
    out_conn->rx_handle = -1;
    char trust_env[HV_MAX_PATH_LEN + 32];
    if (trust_pubkey_hex) {
        int tn = snprintf(trust_env, sizeof(trust_env), "HV_TRUST_PUBKEY=%s", trust_pubkey_hex);
        if (tn <= 0 || (size_t)tn >= sizeof(trust_env)) return -1;
    }
    (void)pthread_mutex_lock(&g_hv_host_spawn_mu);
    int h2w[2] = { -1, -1 };
    int w2h[2] = { -1, -1 };
    if (pipe(h2w) != 0) {
        (void)pthread_mutex_unlock(&g_hv_host_spawn_mu);
        return -1;
    }
    if (pipe(w2h) != 0) {
        close(h2w[0]); close(h2w[1]);
        (void)pthread_mutex_unlock(&g_hv_host_spawn_mu);
        return -1;
    }
    (void)fcntl(h2w[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(w2h[0], F_SETFD, FD_CLOEXEC);

    char rx_env[48], tx_env[48];
    snprintf(rx_env, sizeof(rx_env), "HV_HOST_RX_FD=%d", h2w[0]);
    snprintf(tx_env, sizeof(tx_env), "HV_HOST_TX_FD=%d", w2h[1]);

    size_t env_count = 0;
    while (environ && environ[env_count] != NULL) env_count++;
    char **child_env = (char **)malloc((env_count + (trust_pubkey_hex ? 4 : 3)) * sizeof(char *));
    if (!child_env) {
        close(h2w[0]); close(h2w[1]); close(w2h[0]); close(w2h[1]);
        (void)pthread_mutex_unlock(&g_hv_host_spawn_mu);
        return -1;
    }
    size_t out_i = 0;
    for (size_t i = 0; i < env_count; i++) {
        if (strncmp(environ[i], "HV_HOST_RX_FD=", 14) == 0 ||
            strncmp(environ[i], "HV_HOST_TX_FD=", 14) == 0 ||
            (trust_pubkey_hex && strncmp(environ[i], "HV_TRUST_PUBKEY=", 16) == 0)) {
            continue;
        }
        child_env[out_i++] = environ[i];
    }
    child_env[out_i++] = rx_env;
    child_env[out_i++] = tx_env;
    if (trust_pubkey_hex) {
        child_env[out_i++] = trust_env;
    }
    child_env[out_i] = NULL;

    char *argv_exec[3];
    argv_exec[0] = (char *)worker_path;
    argv_exec[1] = (arg1 && arg1[0] != '\0') ? (char *)arg1 : NULL;
    argv_exec[2] = NULL;

    pid_t pid = -1;
    int sp = posix_spawn(&pid, worker_path, NULL, NULL, argv_exec, child_env);
    close(h2w[0]);
    close(w2h[1]);
    (void)pthread_mutex_unlock(&g_hv_host_spawn_mu);
    free(child_env);
    if (sp != 0) {
        close(h2w[1]);
        close(w2h[0]);
        return -1;
    }
    out_conn->proc_handle = (int64_t)pid;
    out_conn->tx_handle = (int64_t)h2w[1];
    out_conn->rx_handle = (int64_t)w2h[0];
    return 0;
#else
    (void)worker_path; (void)arg1; (void)trust_pubkey_hex; (void)out_conn;
    return -1;
#endif
}

int32_t hv_os_host_spawn(const char *worker_path, const char *arg1, HvHostConn *out_conn) {
    return hv_os_host_spawn_ex(worker_path, arg1, NULL, out_conn);
}

int32_t hv_os_host_spawn_verified(
    const char *worker_path,
    const char *arg1,
    const char *expected_pubkey_hex,
    HvHostConn *out_conn
) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    uint8_t pk[32];
    if (!expected_pubkey_hex || hv_decode_key_bytes((const uint8_t *)expected_pubkey_hex, strlen(expected_pubkey_hex), pk) != 0) {
        return -1;
    }
    return hv_os_host_spawn_ex(worker_path, arg1, expected_pubkey_hex, out_conn);
#else
    (void)worker_path; (void)arg1; (void)expected_pubkey_hex; (void)out_conn;
    return -1;
#endif
}

int32_t hv_os_host_send(const HvHostConn *conn, uint32_t msg_type, const uint8_t *data, uint32_t len) {
    if (!conn || conn->tx_handle < 0 || len > HV_HOST_MSG_MAX_BYTES) return -1;
    HvHostMsgHdr hdr;
    hdr.magic = HV_HOST_MSG_MAGIC;
    hdr.msg_type = msg_type;
    hdr.len = len;
    hdr.reserved = 0;
    if (hv_fd_write_all((int)conn->tx_handle, &hdr, sizeof(hdr)) != 0) return -1;
    if (len > 0 && hv_fd_write_all((int)conn->tx_handle, data, (size_t)len) != 0) return -1;
    return 0;
}

int64_t hv_os_host_recv(const HvHostConn *conn, uint32_t *out_msg_type, uint8_t *out_buf, uint32_t cap) {
    if (!conn || conn->rx_handle < 0) return -1;
    HvHostMsgHdr hdr;
    if (hv_fd_read_all((int)conn->rx_handle, &hdr, sizeof(hdr)) != 0) return -1;
    if (hdr.magic != HV_HOST_MSG_MAGIC || hdr.len > HV_HOST_MSG_MAX_BYTES) return -1;
    if (hdr.len > cap) return -2;
    if (hdr.len > 0 && hv_fd_read_all((int)conn->rx_handle, out_buf, (size_t)hdr.len) != 0) return -1;
    if (out_msg_type) *out_msg_type = hdr.msg_type;
    return (int64_t)hdr.len;
}

int32_t hv_os_host_close(HvHostConn *conn) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!conn) return -1;
    if (conn->tx_handle >= 0) { close((int)conn->tx_handle); conn->tx_handle = -1; }
    if (conn->rx_handle >= 0) { close((int)conn->rx_handle); conn->rx_handle = -1; }
    if (conn->proc_handle > 0) {
        int status = 0;
        pid_t pid = (pid_t)conn->proc_handle;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) { conn->proc_handle = -1; return -1; }
        }
        conn->proc_handle = -1;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    }
    return 0;
#else
    (void)conn;
    return -1;
#endif
}

uint64_t hv_os_monotonic_ns(void) {
#if defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
#endif
    return 0;
}

void hv_os_sleep_ms(uint32_t ms) {
    if (ms == 0) return;
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    struct timespec ts;
    ts.tv_sec = ms / 1000U;
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
#endif
}

/* Detect a FIDO2 / CTAP2 HID security key pre-fork and dup to a Broker-exclusive high FD (>= 64). */
static int hv_probe_fido_hid_fd(void) {
#if defined(__linux__) && defined(HV_HAVE_HIDRAW)
    for (int idx = 0; idx < 16; idx++) {
        char dev[32];
        snprintf(dev, sizeof(dev), "/dev/hidraw%d", idx);
        int fd = open(dev, O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) continue;
        int desc_size = 0;
        if (ioctl(fd, HIDIOCGRDESCSIZE, &desc_size) == 0 && desc_size >= 3 && desc_size <= HID_MAX_DESCRIPTOR_SIZE) {
            struct hidraw_report_descriptor rdesc;
            memset(&rdesc, 0, sizeof(rdesc));
            rdesc.size = (uint32_t)desc_size;
            if (ioctl(fd, HIDIOCGRDESC, &rdesc) == 0) {
                /* Look for HID Global Usage Page 0xF1D0 (FIDO Alliance): 0x06, 0xD0, 0xF1 */
                for (uint32_t k = 0; k + 2 < rdesc.size; k++) {
                    if (rdesc.value[k] == 0x06 && rdesc.value[k + 1] == 0xD0 && rdesc.value[k + 2] == 0xF1) {
                        int hi = fcntl(fd, F_DUPFD_CLOEXEC, 64);
                        close(fd);
                        if (hi >= 0) return hi;
                        return -1;
                    }
                }
            }
        }
        close(fd);
    }
#elif defined(__FreeBSD__)
    const char *env_uhid = getenv("HV_FIDO_HID_DEV");
    if (env_uhid && strncmp(env_uhid, "/dev/uhid", 9) == 0) {
        int fd = open(env_uhid, O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) {
            int hi = fcntl(fd, F_DUPFD_CLOEXEC, 64);
            close(fd);
            if (hi >= 0) return hi;
        }
    }
#endif
    return -1;
}

int32_t hv_os_ipc_init(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    int fds[2] = { -1, -1 };
#ifdef __APPLE__
    /* macOS lacks AF_UNIX SOCK_SEQPACKET, and SOCK_DGRAM does not deliver EOF
     * on peer close/crash (causing Broker recv() to block forever). Fixed-size
     * IpcReq/IpcResp messages use hv_send_exact/hv_recv_exact over SOCK_STREAM. */
    int sock_type = SOCK_STREAM;
#else
    int sock_type = SOCK_SEQPACKET;
#endif
    if (socketpair(AF_UNIX, sock_type, 0, fds) != 0) {
        if (sock_type != SOCK_STREAM && socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
            return -1;
        }
        if (sock_type == SOCK_STREAM) {
            return -1;
        }
    }
    (void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    hv_set_nosigpipe(fds[0]);
    hv_set_nosigpipe(fds[1]);
    void *mem = mmap(NULL, HV_SHM_RING_BYTES, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    memset(mem, 0, HV_SHM_RING_BYTES);

    /* Pre-fork Broker-exclusive FIDO2 HID, /dev/tty, and optional HV_LEDGER_OUT descriptors. */
    int hid_high = hv_probe_fido_hid_fd();
    int tty_raw = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    int tty_high = -1;
    if (tty_raw >= 0) {
        tty_high = fcntl(tty_raw, F_DUPFD_CLOEXEC, 64);
        close(tty_raw);
    }
    int ledger_fd = -1;
    int ledger_sig_fd = -1;
    const char *lpath = getenv("HV_LEDGER_OUT");
    const char *ck_env = getenv("HV_LEDGER_CHECKPOINT");
    const char *sig_env = getenv("HV_LEDGER_SIGN");
    if (lpath && lpath[0] != '\0') {
        int lraw = open(lpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (lraw < 0) goto ipc_init_fail;
        const uint8_t hdr[8] = { 'H', 'V', 'L', 'G', 0x04, 0x00, 0x00, 0x00 };
        if (hv_fd_write_all(lraw, hdr, 8) != 0) {
            close(lraw);
            goto ipc_init_fail;
        }
        ledger_fd = fcntl(lraw, F_DUPFD_CLOEXEC, 64);
        close(lraw);
        if (ledger_fd < 0) goto ipc_init_fail;

        char ck_path[HV_MAX_PATH_LEN];
        ck_path[0] = '\0';
        if (ck_env && ck_env[0] != '\0') {
            if (strlen(ck_env) >= sizeof(ck_path)) goto ipc_init_fail;
            strcpy(ck_path, ck_env);
        } else if (sig_env && sig_env[0] == '1') {
            int spn = snprintf(ck_path, sizeof(ck_path), "%s.sig", lpath);
            if (spn <= 0 || (size_t)spn >= sizeof(ck_path)) goto ipc_init_fail;
        }
        if (ck_path[0] != '\0') {
            int sraw = open(ck_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (sraw < 0) goto ipc_init_fail;
            ledger_sig_fd = fcntl(sraw, F_DUPFD_CLOEXEC, 64);
            close(sraw);
            if (ledger_sig_fd < 0) goto ipc_init_fail;
        }
    } else if ((ck_env && ck_env[0] != '\0') || (sig_env && sig_env[0] == '1')) {
        goto ipc_init_fail;
    }

    g_hv_ipc.broker_fd = fds[0];
    g_hv_ipc.target_fd = fds[1];
    g_hv_ipc.tty_fd = tty_high;
    g_hv_ipc.hid_fd = hid_high;
    g_hv_ipc.ledger_fd = ledger_fd;
    g_hv_ipc.ledger_sig_fd = ledger_sig_fd;
    g_hv_ipc.target_pid = -1;
    g_hv_ipc.shm_ring = (uint8_t *)mem;
    g_hv_ipc.shm_size = HV_SHM_RING_BYTES;
    hv_load_host_fds_from_env();
    return 0;

ipc_init_fail:
    if (ledger_sig_fd >= 0) close(ledger_sig_fd);
    if (ledger_fd >= 0) close(ledger_fd);
    if (tty_high >= 0) close(tty_high);
    if (hid_high >= 0) close(hid_high);
    munmap(mem, HV_SHM_RING_BYTES);
    close(fds[0]);
    close(fds[1]);
    return -1;
#else
    return -1;
#endif
}

uint8_t *hv_os_shm_ptr(void) {
    return g_hv_ipc.shm_ring;
}

uint64_t hv_os_shm_size(void) {
    return (uint64_t)g_hv_ipc.shm_size;
}

/* Returns 0 in Target child, >0 (child pid) in Broker parent, <0 on error. */
int32_t hv_os_fork_target(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        /* Target plane: close Broker IPC fd and Broker-exclusive TTY handle. */
        if (g_hv_ipc.broker_fd >= 0) {
            close(g_hv_ipc.broker_fd);
            g_hv_ipc.broker_fd = -1;
        }
        if (g_hv_ipc.tty_fd >= 0) {
            close(g_hv_ipc.tty_fd);
            g_hv_ipc.tty_fd = -1;
        }
        if (g_hv_ipc.hid_fd >= 0) {
            close(g_hv_ipc.hid_fd);
            g_hv_ipc.hid_fd = -1;
        }
        if (g_hv_ipc.ledger_fd >= 0) {
            close(g_hv_ipc.ledger_fd);
            g_hv_ipc.ledger_fd = -1;
        }
        if (g_hv_ipc.ledger_sig_fd >= 0) {
            close(g_hv_ipc.ledger_sig_fd);
            g_hv_ipc.ledger_sig_fd = -1;
        }
        if (g_hv_host_rx_fd >= 0) {
            close(g_hv_host_rx_fd);
            g_hv_host_rx_fd = -1;
        }
        if (g_hv_host_tx_fd >= 0) {
            close(g_hv_host_tx_fd);
            g_hv_host_tx_fd = -1;
        }
        return 0;
    }
    /* Broker plane: close Target end of socketpair. */
    if (g_hv_ipc.target_fd >= 0) {
        close(g_hv_ipc.target_fd);
        g_hv_ipc.target_fd = -1;
    }
    g_hv_ipc.target_pid = (int)pid;
    return (int32_t)pid;
#else
    return -1;
#endif
}

#if defined(__linux__)
static int hv_apply_linux_landlock(void) {
#if defined(__linux__) && defined(HV_HAVE_LANDLOCK) && defined(__NR_landlock_create_ruleset)
    int abi = (int)syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            return 0; /* Kernel without Landlock; seccomp still enforces syscall denial. */
        }
        return -1;
    }

    struct landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        attr.handled_access_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        attr.handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif

    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset_fd < 0) {
        return -1;
    }
    /* Add zero rules -> zero ambient filesystem authority; fail closed on error. */
    int rc = (int)syscall(__NR_landlock_restrict_self, ruleset_fd, 0);
    close(ruleset_fd);
    if (rc != 0) {
        return -1;
    }
#endif
    return 0;
}

#define HV_ALLOW_SYSCALL(nr_const) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr_const), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

static int hv_apply_linux_seccomp(void) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#if defined(__x86_64__)
    const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#else
    const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#endif
    const uint32_t self_tgid = (uint32_t)getpid();
    /* Default-deny capability-grade syscall allowlist (mirroring FreeBSD Capsicum):
     * permits only existing-FD I/O, anonymous memory management, STW GC signals,
     * in-process pthreads (argument-verified clone + self-tgid tgkill), time,
     * CSPRNG, and connected Broker IPC; every other syscall fails with EPERM. */
    struct sock_filter filter[] = {
        /* Verify architecture */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* Load syscall nr */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),

        /* Existing-FD I/O & Broker IPC */
#ifdef __NR_read
        HV_ALLOW_SYSCALL(__NR_read),
#endif
#ifdef __NR_write
        HV_ALLOW_SYSCALL(__NR_write),
#endif
#ifdef __NR_readv
        HV_ALLOW_SYSCALL(__NR_readv),
#endif
#ifdef __NR_writev
        HV_ALLOW_SYSCALL(__NR_writev),
#endif
#ifdef __NR_pread64
        HV_ALLOW_SYSCALL(__NR_pread64),
#endif
#ifdef __NR_pwrite64
        HV_ALLOW_SYSCALL(__NR_pwrite64),
#endif
#ifdef __NR_close
        HV_ALLOW_SYSCALL(__NR_close),
#endif
#ifdef __NR_lseek
        HV_ALLOW_SYSCALL(__NR_lseek),
#endif
#ifdef __NR_fstat
        HV_ALLOW_SYSCALL(__NR_fstat),
#endif
#ifdef __NR_recvfrom
        HV_ALLOW_SYSCALL(__NR_recvfrom),
#endif
#ifdef __NR_sendto
        /* Permit sendto() strictly with dest_addr == NULL (connected Broker IPC fd). */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]) + 4)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_poll
        HV_ALLOW_SYSCALL(__NR_poll),
#endif
#ifdef __NR_ppoll
        HV_ALLOW_SYSCALL(__NR_ppoll),
#endif
#ifdef __NR_select
        HV_ALLOW_SYSCALL(__NR_select),
#endif
#ifdef __NR_pselect6
        HV_ALLOW_SYSCALL(__NR_pselect6),
#endif

        /* Memory allocation & GC heap (strict W^X: reject PROT_EXEC in Target) */
#ifdef __NR_mmap
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mmap, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[2]))),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, PROT_EXEC),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_munmap
        HV_ALLOW_SYSCALL(__NR_munmap),
#endif
#ifdef __NR_mprotect
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[2]))),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, PROT_EXEC),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_mremap
        HV_ALLOW_SYSCALL(__NR_mremap),
#endif
#ifdef __NR_brk
        HV_ALLOW_SYSCALL(__NR_brk),
#endif
#ifdef __NR_madvise
        HV_ALLOW_SYSCALL(__NR_madvise),
#endif

        /* Signals & STW GC safepoints */
#ifdef __NR_rt_sigaction
        HV_ALLOW_SYSCALL(__NR_rt_sigaction),
#endif
#ifdef __NR_rt_sigprocmask
        HV_ALLOW_SYSCALL(__NR_rt_sigprocmask),
#endif
#ifdef __NR_rt_sigreturn
        HV_ALLOW_SYSCALL(__NR_rt_sigreturn),
#endif
#ifdef __NR_rt_sigsuspend
        HV_ALLOW_SYSCALL(__NR_rt_sigsuspend),
#endif
#ifdef __NR_sigaltstack
        HV_ALLOW_SYSCALL(__NR_sigaltstack),
#endif
#ifdef __NR_tgkill
        /* Permit tgkill() strictly within our own thread group (pthread_kill / STW GC). */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]) + 4)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, self_tgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif

        /* In-process pthreads & synchronization */
#ifdef __NR_clone3
        /* Force glibc/musl pthread_create() to fall back to clone() so clone flags are BPF-verified. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_clone
        /* Permit in-process threads (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND) inheriting
         * seccomp + Landlock; deny fork-style clone(), high-word flags, and all namespace/ptrace/vfork flags. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 10),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]) + 4)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND), 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP | CLONE_PTRACE | CLONE_UNTRACED | CLONE_VFORK)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_futex
        HV_ALLOW_SYSCALL(__NR_futex),
#endif
#ifdef __NR_futex_time64
        HV_ALLOW_SYSCALL(__NR_futex_time64),
#endif
#ifdef __NR_set_robust_list
        HV_ALLOW_SYSCALL(__NR_set_robust_list),
#endif
#ifdef __NR_get_robust_list
        HV_ALLOW_SYSCALL(__NR_get_robust_list),
#endif
#ifdef __NR_set_tid_address
        HV_ALLOW_SYSCALL(__NR_set_tid_address),
#endif
#ifdef __NR_rseq
        HV_ALLOW_SYSCALL(__NR_rseq),
#endif
#ifdef __NR_sched_yield
        HV_ALLOW_SYSCALL(__NR_sched_yield),
#endif
#ifdef __NR_sched_getaffinity
        HV_ALLOW_SYSCALL(__NR_sched_getaffinity),
#endif
#ifdef __NR_getpid
        HV_ALLOW_SYSCALL(__NR_getpid),
#endif
#ifdef __NR_gettid
        HV_ALLOW_SYSCALL(__NR_gettid),
#endif
#ifdef __NR_getuid
        HV_ALLOW_SYSCALL(__NR_getuid),
#endif
#ifdef __NR_geteuid
        HV_ALLOW_SYSCALL(__NR_geteuid),
#endif
#ifdef __NR_getgid
        HV_ALLOW_SYSCALL(__NR_getgid),
#endif
#ifdef __NR_getegid
        HV_ALLOW_SYSCALL(__NR_getegid),
#endif
#ifdef __NR_arch_prctl
        HV_ALLOW_SYSCALL(__NR_arch_prctl),
#endif

        /* Time, CSPRNG & clean exit */
#ifdef __NR_clock_gettime
        HV_ALLOW_SYSCALL(__NR_clock_gettime),
#endif
#ifdef __NR_clock_getres
        HV_ALLOW_SYSCALL(__NR_clock_getres),
#endif
#ifdef __NR_clock_nanosleep
        HV_ALLOW_SYSCALL(__NR_clock_nanosleep),
#endif
#ifdef __NR_nanosleep
        HV_ALLOW_SYSCALL(__NR_nanosleep),
#endif
#ifdef __NR_gettimeofday
        HV_ALLOW_SYSCALL(__NR_gettimeofday),
#endif
#ifdef __NR_getrandom
        HV_ALLOW_SYSCALL(__NR_getrandom),
#endif
#ifdef __NR_restart_syscall
        HV_ALLOW_SYSCALL(__NR_restart_syscall),
#endif
#ifdef __NR_exit
        HV_ALLOW_SYSCALL(__NR_exit),
#endif
#ifdef __NR_exit_group
        HV_ALLOW_SYSCALL(__NR_exit_group),
#endif

        /* Default deny: every unlisted syscall returns EPERM */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    };
    struct sock_fprog prog;
    prog.len = (unsigned short)(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        return -1;
    }
#endif
    return 0;
}
#endif /* __linux__ */

int32_t hv_os_lockdown_target(void) {
#if defined(__linux__)
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    if (hv_apply_linux_landlock() != 0) {
        return -1;
    }
    if (hv_apply_linux_seccomp() != 0) {
        return -1;
    }
    return 0;
#elif defined(__FreeBSD__)
    cap_rights_t ipc_rights;
    cap_rights_init(&ipc_rights, CAP_READ, CAP_WRITE, CAP_EVENT, CAP_FSTAT);
    if (g_hv_ipc.target_fd >= 0) {
        if (cap_rights_limit(g_hv_ipc.target_fd, &ipc_rights) != 0) {
            return -1;
        }
    }
    if (cap_enter() != 0) {
        return -1;
    }
    return 0;
#elif defined(__APPLE__)
    char *errbuf = NULL;
    const char *profile = "(version 1)(deny default)(allow process-info-pidinfo (target self))";
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    int rc = sandbox_init(profile, 0, &errbuf);
    if (errbuf != NULL) {
        sandbox_free_error(errbuf);
    }
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
    if (rc != 0) {
        return -1;
    }
    return 0;
#else
    /* Fail closed on platforms without Target kernel lockdown implementation. */
    return -1;
#endif
}

/* Direct probe helpers for testing Target kernel sandbox enforcement. */
int32_t hv_os_probe_ambient_open(const char *path) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    return -errno;
#else
    (void)path;
    return -1;
#endif
}

int32_t hv_os_probe_ambient_socket(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
#if defined(__FreeBSD__) || defined(__APPLE__)
    /* FreeBSD Capsicum and macOS Seatbelt allow creating an unconnected socket FD,
     * while denying connect()/bind() with ECAPMODE/EPERM. */
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(1);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    int saved = errno;
    close(fd);
    return (rc == 0) ? 0 : -saved;
#else
    close(fd);
    return 0;
#endif
#else
    return -1;
#endif
}

int32_t hv_os_probe_ambient_io_uring(void) {
#if defined(__linux__) && defined(__NR_io_uring_setup)
    uint8_t params[128];
    memset(params, 0, sizeof(params));
    long fd = syscall(__NR_io_uring_setup, 1, params);
    if (fd >= 0) {
        close((int)fd);
        return 0;
    }
    return -errno;
#else
    return -EPERM;
#endif
}

int32_t hv_os_probe_ambient_memfd(void) {
#if defined(__linux__) && defined(__NR_memfd_create)
    long fd = syscall(__NR_memfd_create, "hv_probe", 0);
    if (fd >= 0) {
        close((int)fd);
        return 0;
    }
    return -errno;
#else
    return -EPERM;
#endif
}

int32_t hv_os_probe_ambient_fork(void) {
#if defined(__FreeBSD__)
    /* FreeBSD Capsicum allows capability-confined fork() while denying execve() with ECAPMODE. */
    char *argv_exec[2];
    char *envp_exec[1];
    argv_exec[0] = "/usr/bin/true";
    argv_exec[1] = NULL;
    envp_exec[0] = NULL;
    if (execve("/usr/bin/true", argv_exec, envp_exec) == 0) {
        return 0;
    }
    return -errno;
#elif defined(__linux__) || defined(__APPLE__)
    pid_t pid = fork();
    if (pid == 0) {
        _exit(0);
    }
    if (pid > 0) {
        int st = 0;
        (void)waitpid(pid, &st, 0);
        return 0;
    }
    return -errno;
#else
    return -1;
#endif
}

static int32_t hv_send_exact(int fd, const uint8_t *buf, uint32_t len) {
    if (fd < 0) return -1;
    uint32_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, (size_t)(len - sent), MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (uint32_t)n;
    }
    return 0;
}

static int32_t hv_recv_exact(int fd, uint8_t *buf, uint32_t len) {
    if (fd < 0) return -1;
    uint32_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, (size_t)(len - got), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            return (got == 0) ? 1 : -1; /* Peer closed cleanly at message boundary */
        }
        got += (uint32_t)n;
    }
    return 0;
}

int32_t hv_os_target_send(const uint8_t *buf, uint32_t len) {
    return hv_send_exact(g_hv_ipc.target_fd, buf, len);
}

int32_t hv_os_target_recv(uint8_t *buf, uint32_t len) {
    return hv_recv_exact(g_hv_ipc.target_fd, buf, len);
}

int32_t hv_os_broker_recv(uint8_t *buf, uint32_t len) {
    return hv_recv_exact(g_hv_ipc.broker_fd, buf, len);
}

int32_t hv_os_broker_send(const uint8_t *buf, uint32_t len) {
    return hv_send_exact(g_hv_ipc.broker_fd, buf, len);
}

void hv_os_kill_target(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (g_hv_ipc.target_pid > 0) {
        kill((pid_t)g_hv_ipc.target_pid, SIGKILL);
    }
#endif
}

int32_t hv_os_wait_target(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (g_hv_ipc.target_pid <= 0) return 0;
    int status = 0;
    while (waitpid((pid_t)g_hv_ipc.target_pid, &status, 0) < 0) {
        if (errno != EINTR) return 1;
    }
    g_hv_ipc.target_pid = -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
#else
    return 0;
#endif
}

void hv_os_exit(int32_t code) {
    fflush(stdout);
    fflush(stderr);
    _exit(code);
}

/* Validate relative path beneath prefix and strip prefix -> out_rel.
 * When allow_empty is non-zero, full_path matching prefix (with or without trailing '/') yields "". */
static int hv_extract_rel_path_ex(const char *prefix, const char *full_path, char *out_rel, size_t out_cap, int allow_empty) {
    size_t plen = strlen(prefix);
    size_t flen = strlen(full_path);
    if (plen == 0) return -1;
    while (plen > 1 && prefix[plen - 1] == '/') plen--;
    if (flen < plen) return -1;
    if (memcmp(full_path, prefix, plen) != 0) return -1;
    const char *rest = full_path + plen;
    if (*rest == '\0') {
        if (!allow_empty || out_cap < 1) return -1;
        out_rel[0] = '\0';
        return 0;
    }
    if (plen > 1 && *rest != '/') return -1;
    const char *rel = rest;
    while (*rel == '/') rel++;
    if (*rel == '\0') {
        if (!allow_empty || out_cap < 1) return -1;
        out_rel[0] = '\0';
        return 0;
    }
    /* Reject any '.', '..', or Broker-private '.hv_stage.*' segment,
     * and collapse consecutive internal '/' separators while writing out_rel. */
    size_t out_i = 0;
    const char *p = rel;
    while (*p != '\0') {
        if (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) return -1;
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) return -1;
        if (strncmp(p, ".hv_stage.", 10) == 0) return -1;
        if (out_i > 0) {
            if (out_i + 1 >= out_cap) return -1;
            out_rel[out_i++] = '/';
        }
        while (*p != '\0' && *p != '/') {
            if (out_i + 1 >= out_cap) return -1;
            out_rel[out_i++] = *p++;
        }
        while (*p == '/') p++;
    }
    if (out_i == 0) {
        if (!allow_empty || out_cap < 1) return -1;
        out_rel[0] = '\0';
        return 0;
    }
    out_rel[out_i] = '\0';
    return 0;
}

static int hv_extract_rel_path(const char *prefix, const char *full_path, char *out_rel, size_t out_cap) {
    return hv_extract_rel_path_ex(prefix, full_path, out_rel, out_cap, 0);
}

/* Open single directory component strictly beneath cur_fd without following symlinks. */
static int hv_open_dir_component(int cur_fd, const char *seg) {
#if defined(__linux__) && defined(HV_HAVE_OPENAT2) && defined(__NR_openat2)
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;
    int fd = (int)syscall(__NR_openat2, cur_fd, seg, &how, sizeof(how));
    if (fd >= 0 || errno != ENOSYS) return fd;
#endif
#if defined(__FreeBSD__) && defined(O_RESOLVE_BENEATH)
    return openat(cur_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_RESOLVE_BENEATH | O_CLOEXEC);
#else
    return openat(cur_fd, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
#endif
}

/* Walk every intermediate directory component under root_dir_fd with O_NOFOLLOW | O_DIRECTORY.
 * Returns 0 on success (out_parent_fd == root_dir_fd if no subdirs; caller closes out_parent_fd
 * only when out_parent_fd != root_dir_fd), -2 on symlink/escape, -1 on I/O error. */
static int hv_errno_is_path_escape(int e) {
    if (e == EXDEV || e == ELOOP) return 1;
#ifdef EMLINK
    if (e == EMLINK) return 1; /* FreeBSD openat(O_NOFOLLOW) on symlink */
#endif
#ifdef ENOTCAPABLE
    if (e == ENOTCAPABLE) return 1; /* FreeBSD O_RESOLVE_BENEATH escape */
#endif
#ifdef EFTYPE
    if (e == EFTYPE) return 1;
#endif
    return 0;
}

static int hv_resolve_parent_beneath(
    int root_dir_fd,
    const char *rel,
    int *out_parent_fd,
    char *out_leaf,
    size_t leaf_cap
) {
    if (!rel || rel[0] == '\0' || !out_parent_fd || !out_leaf || leaf_cap < 2) return -1;
    int cur = root_dir_fd;
    const char *p = rel;
    for (;;) {
        while (*p == '/') p++;
        const char *slash = strchr(p, '/');
        if (!slash) {
            size_t llen = strlen(p);
            if (llen == 0 || llen + 1 > leaf_cap) {
                if (cur != root_dir_fd) close(cur);
                return -2;
            }
            if ((llen == 1 && p[0] == '.') || (llen == 2 && p[0] == '.' && p[1] == '.')) {
                if (cur != root_dir_fd) close(cur);
                return -2;
            }
            memcpy(out_leaf, p, llen + 1);
            *out_parent_fd = cur;
            return 0;
        }
        size_t slen = (size_t)(slash - p);
        if (slen == 0 || slen >= 256 || (slen == 1 && p[0] == '.') || (slen == 2 && p[0] == '.' && p[1] == '.')) {
            if (cur != root_dir_fd) close(cur);
            return -2;
        }
        char seg[256];
        memcpy(seg, p, slen);
        seg[slen] = '\0';
        int next_fd = hv_open_dir_component(cur, seg);
        if (cur != root_dir_fd) close(cur);
        if (next_fd < 0) {
            if (hv_errno_is_path_escape(errno) || errno == ENOTDIR) return -2;
            return -1;
        }
        cur = next_fd;
        p = slash + 1;
    }
}

static int hv_open_beneath(int dir_fd, const char *rel, int flags, mode_t mode) {
#if defined(__linux__) && defined(HV_HAVE_OPENAT2) && defined(__NR_openat2)
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)flags;
    how.mode = (flags & O_CREAT) ? (uint64_t)mode : 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;
    int fd = (int)syscall(__NR_openat2, dir_fd, rel, &how, sizeof(how));
    if (fd >= 0 || errno != ENOSYS) {
        return fd;
    }
#endif
    /* Walk intermediate parent directories one component at a time with O_NOFOLLOW | O_DIRECTORY
     * so platforms without openat2 (e.g. macOS) cannot be bypassed via intermediate directory symlinks. */
    int pfd = -1;
    char leaf[256];
    int prc = hv_resolve_parent_beneath(dir_fd, rel, &pfd, leaf, sizeof(leaf));
    if (prc != 0) {
        errno = (prc == -2) ? ELOOP : ENOENT;
        return -1;
    }
#if defined(__FreeBSD__) && defined(O_RESOLVE_BENEATH)
    int fd2 = openat(pfd, leaf, flags | O_NOFOLLOW | O_RESOLVE_BENEATH, mode);
#else
    int fd2 = openat(pfd, leaf, flags | O_NOFOLLOW, mode);
#endif
    int saved = errno;
    if (pfd != dir_fd) close(pfd);
    errno = saved;
    return fd2;
}

int32_t hv_os_open_dir_scope(const char *prefix) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    int fd = open(prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return (int32_t)fd;
#else
    (void)prefix;
    return -1;
#endif
}

void hv_os_close_fd(int32_t fd) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (fd >= 0) close(fd);
#else
    (void)fd;
#endif
}

/* Read file under scoped dir_fd into out_buf (up to max_len). Returns bytes read or -1 (path escape: -2). */
int64_t hv_os_read_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint8_t *out_buf, uint32_t max_len) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_extract_rel_path(prefix, full_path, rel, sizeof(rel)) != 0) {
        return -2;
    }
    int fd = hv_open_beneath(dir_fd, rel, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        if (hv_errno_is_path_escape(errno)) return -2;
        return -1;
    }
    size_t total = 0;
    while (total < (size_t)max_len) {
        ssize_t n = read(fd, out_buf + total, (size_t)max_len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
}

/* Extent-preserving CoW delta write: skips unchanged 4 KiB blocks so reflinks / APFS clones /
 * ZFS Block Cloning retain shared extents, truncating only at the end if the file shrank. */
static int hv_write_cow_delta(int sfd, const uint8_t *data, size_t data_len, int cloned, off_t orig_size) {
    if (cloned && orig_size > 0) {
        uint8_t existing[4096];
        size_t off = 0;
        while (off < data_len) {
            size_t chunk = data_len - off;
            if (chunk > sizeof(existing)) chunk = sizeof(existing);
            int same = 0;
            if ((off_t)(off + chunk) <= orig_size) {
                ssize_t rn = pread(sfd, existing, chunk, (off_t)off);
                if (rn == (ssize_t)chunk && memcmp(existing, data + off, chunk) == 0) {
                    same = 1;
                }
            }
            if (!same) {
                size_t written = 0;
                while (written < chunk) {
                    ssize_t wn = pwrite(sfd, data + off + written, chunk - written, (off_t)(off + written));
                    if (wn < 0) {
                        if (errno == EINTR) continue;
                        return -1;
                    }
                    written += (size_t)wn;
                }
            }
            off += chunk;
        }
        if ((off_t)data_len < orig_size) {
            if (ftruncate(sfd, (off_t)data_len) != 0) return -1;
        }
        return 0;
    }
    size_t off = 0;
    while (off < data_len) {
        ssize_t n = write(sfd, data + off, data_len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Write staged shadow file inside resolved parent directory beneath dir_fd; outputs
 * relative target & relative shadow names into out_rel/out_stage. */
int32_t hv_os_stage_write(
    int32_t dir_fd,
    const char *prefix,
    const char *full_path,
    uint64_t causal_id,
    const uint8_t *data,
    uint32_t data_len,
    char *out_rel,
    uint32_t rel_cap,
    char *out_stage,
    uint32_t stage_cap
) {
    if (hv_extract_rel_path(prefix, full_path, out_rel, (size_t)rel_cap) != 0) {
        return -2;
    }
    int pfd = -1;
    char leaf[256];
    int prc = hv_resolve_parent_beneath(dir_fd, out_rel, &pfd, leaf, sizeof(leaf));
    if (prc != 0) {
        return prc;
    }
    /* Reject overwriting a symlink at leaf. */
    struct stat lst;
    if (fstatat(pfd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode)) {
        if (pfd != dir_fd) close(pfd);
        return -2;
    }
    char stage_leaf[128];
    int sln = snprintf(stage_leaf, sizeof(stage_leaf), ".hv_stage.%d.%llu",
                       (int)getpid(), (unsigned long long)causal_id);
    if (sln <= 0 || (size_t)sln >= sizeof(stage_leaf)) {
        if (pfd != dir_fd) close(pfd);
        return -1;
    }
    const char *last_slash = strrchr(out_rel, '/');
    int sn = 0;
    if (last_slash) {
        size_t dlen = (size_t)(last_slash - out_rel);
        sn = snprintf(out_stage, (size_t)stage_cap, "%.*s/%s", (int)dlen, out_rel, stage_leaf);
    } else {
        sn = snprintf(out_stage, (size_t)stage_cap, "%s", stage_leaf);
    }
    if (sn <= 0 || (uint32_t)sn >= stage_cap) {
        if (pfd != dir_fd) close(pfd);
        return -1;
    }
    int sfd = -1;
    int cloned = 0;
    off_t orig_size = 0;
#if defined(__APPLE__)
    /* APFS copy-on-write clone preserving unchanged extents. */
    if (clonefileat(pfd, leaf, pfd, stage_leaf, CLONE_NOFOLLOW) == 0) {
        sfd = hv_open_beneath(pfd, stage_leaf, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (sfd >= 0) {
            struct stat st;
            if (fstat(sfd, &st) == 0 && S_ISREG(st.st_mode)) {
                cloned = 1;
                orig_size = st.st_size;
            }
        } else {
            (void)unlinkat(pfd, stage_leaf, 0);
        }
    }
#endif
    if (sfd < 0) {
        sfd = hv_open_beneath(pfd, stage_leaf, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    }
    if (sfd < 0) {
        if (pfd != dir_fd) close(pfd);
        return -1;
    }
#if defined(__linux__) && defined(FICLONE)
    /* Linux btrfs/xfs CoW reflink preserving unchanged extents. */
    {
        int orig_fd = hv_open_beneath(pfd, leaf, O_RDONLY | O_CLOEXEC, 0);
        if (orig_fd >= 0) {
            struct stat st;
            if (fstat(orig_fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
                if (ioctl(sfd, FICLONE, orig_fd) == 0) {
                    cloned = 1;
                    orig_size = st.st_size;
                }
            }
            close(orig_fd);
        }
    }
#elif defined(__FreeBSD__)
    /* FreeBSD 14+/15 native ZFS Block Cloning via copy_file_range(2). */
    {
        int orig_fd = hv_open_beneath(pfd, leaf, O_RDONLY | O_CLOEXEC, 0);
        if (orig_fd >= 0) {
            struct stat st;
            if (fstat(orig_fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
                off_t in_off = 0, out_off = 0;
                size_t rem = (size_t)st.st_size;
                int cfr_ok = 1;
                while (rem > 0) {
                    ssize_t copied = copy_file_range(orig_fd, &in_off, sfd, &out_off, rem, 0);
                    if (copied <= 0) { cfr_ok = 0; break; }
                    rem -= (size_t)copied;
                }
                if (cfr_ok) {
                    cloned = 1;
                    orig_size = st.st_size;
                } else {
                    if (ftruncate(sfd, 0) != 0) {
                        /* best-effort reset before full fallback write */
                    }
                    (void)lseek(sfd, 0, SEEK_SET);
                }
            }
            close(orig_fd);
        }
    }
#endif
    if (hv_write_cow_delta(sfd, data, (size_t)data_len, cloned, orig_size) != 0) {
        close(sfd);
        (void)unlinkat(pfd, stage_leaf, 0);
        if (pfd != dir_fd) close(pfd);
        return -1;
    }
    (void)fsync(sfd);
    close(sfd);
    if (pfd != dir_fd) close(pfd);
    return 0;
}

int32_t hv_os_promote_staged(int32_t dir_fd, const char *stage_name, const char *target_rel) {
    int spfd = -1, tpfd = -1;
    char sleaf[256], tleaf[256];
    if (hv_resolve_parent_beneath(dir_fd, stage_name, &spfd, sleaf, sizeof(sleaf)) != 0) {
        return -1;
    }
    if (hv_resolve_parent_beneath(dir_fd, target_rel, &tpfd, tleaf, sizeof(tleaf)) != 0) {
        if (spfd != dir_fd) close(spfd);
        return -1;
    }
    int rc = renameat(spfd, sleaf, tpfd, tleaf);
    if (rc == 0) {
        (void)fsync(tpfd);
    }
    if (spfd != dir_fd) close(spfd);
    if (tpfd != dir_fd) close(tpfd);
    return (rc == 0) ? 0 : -1;
}

int32_t hv_os_discard_staged(int32_t dir_fd, const char *stage_name) {
    if (!stage_name || stage_name[0] == '\0') return 0;
    int pfd = -1;
    char leaf[256];
    if (hv_resolve_parent_beneath(dir_fd, stage_name, &pfd, leaf, sizeof(leaf)) != 0) {
        return 0;
    }
    int rc = unlinkat(pfd, leaf, 0);
    int saved = errno;
    if (pfd != dir_fd) close(pfd);
    if (rc != 0 && saved != ENOENT) {
        return -1;
    }
    return 0;
}

int32_t hv_os_delete_rel(int32_t dir_fd, const char *rel) {
    int pfd = -1;
    char leaf[256];
    int prc = hv_resolve_parent_beneath(dir_fd, rel, &pfd, leaf, sizeof(leaf));
    if (prc != 0) return prc;
    struct stat st;
    if (fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode)) {
        if (pfd != dir_fd) close(pfd);
        return -2;
    }
    int rc = unlinkat(pfd, leaf, 0);
    if (rc == 0) {
        (void)fsync(pfd);
    }
    if (pfd != dir_fd) close(pfd);
    return (rc == 0) ? 0 : -1;
}

int32_t hv_os_delete_scoped(int32_t dir_fd, const char *prefix, const char *full_path) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_extract_rel_path(prefix, full_path, rel, sizeof(rel)) != 0) {
        return -2;
    }
    return hv_os_delete_rel(dir_fd, rel);
}

int64_t hv_os_read_raw_at(int32_t dir_fd, const char *rel, uint8_t *out_buf, uint32_t max_len) {
    if (!rel || rel[0] == '\0') return -1;
    int fd = hv_open_beneath(dir_fd, rel, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        if (hv_errno_is_path_escape(errno)) return -2;
        return -1;
    }
    size_t total = 0;
    while (total < (size_t)max_len) {
        ssize_t n = read(fd, out_buf + total, (size_t)max_len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
}

/* Validate path containment and target file existence without modifying disk (used by staged Fs.delete). */
int32_t hv_os_validate_scoped_path(int32_t dir_fd, const char *prefix, const char *full_path, char *out_rel, uint32_t rel_cap) {
    if (hv_extract_rel_path(prefix, full_path, out_rel, (size_t)rel_cap) != 0) {
        return -2;
    }
    int pfd = -1;
    char leaf[256];
    int prc = hv_resolve_parent_beneath(dir_fd, out_rel, &pfd, leaf, sizeof(leaf));
    if (prc != 0) return prc;
    struct stat st;
    int sr = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
    if (pfd != dir_fd) close(pfd);
    if (sr != 0) return -1;
    if (S_ISLNK(st.st_mode)) return -2;
    if (S_ISDIR(st.st_mode)) return -1;
    return 0;
}

int32_t hv_os_stat_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint8_t *out_stat24) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_extract_rel_path_ex(prefix, full_path, rel, sizeof(rel), 1) != 0) {
        return -2;
    }
    struct stat st;
    if (rel[0] == '\0') {
        if (fstat(dir_fd, &st) != 0) return -1;
    } else {
        int pfd = -1;
        char leaf[256];
        int prc = hv_resolve_parent_beneath(dir_fd, rel, &pfd, leaf, sizeof(leaf));
        if (prc != 0) return prc;
        int sr = fstatat(pfd, leaf, &st, AT_SYMLINK_NOFOLLOW);
        if (pfd != dir_fd) close(pfd);
        if (sr != 0) return -1;
        if (S_ISLNK(st.st_mode)) return -2;
    }
    uint64_t sz = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
    int64_t mtime = (int64_t)st.st_mtime;
    uint32_t mode = (uint32_t)st.st_mode;
    uint8_t is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    uint8_t is_file = S_ISREG(st.st_mode) ? 1 : 0;
    memset(out_stat24, 0, 24);
    memcpy(out_stat24 + 0, &sz, 8);
    memcpy(out_stat24 + 8, &mtime, 8);
    memcpy(out_stat24 + 16, &mode, 4);
    out_stat24[20] = is_dir;
    out_stat24[21] = is_file;
    return 0;
}

int64_t hv_os_list_dir_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint8_t *out_buf, uint32_t max_len) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_extract_rel_path_ex(prefix, full_path, rel, sizeof(rel), 1) != 0) {
        return -2;
    }
    int dfd = -1;
    if (rel[0] == '\0') {
        dfd = dup(dir_fd);
        if (dfd >= 0) {
            (void)fcntl(dfd, F_SETFD, FD_CLOEXEC);
            (void)lseek(dfd, 0, SEEK_SET);
        }
    } else {
        dfd = hv_open_beneath(dir_fd, rel, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    }
    if (dfd < 0) {
        if (hv_errno_is_path_escape(errno) || errno == ENOTDIR) return -2;
        return -1;
    }
    DIR *dp = fdopendir(dfd);
    if (!dp) {
        close(dfd);
        return -1;
    }
    rewinddir(dp);
    uint32_t off = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strncmp(de->d_name, ".hv_stage.", 10) == 0) continue;
        size_t nlen = strlen(de->d_name);
        if (off + nlen + 1 > max_len) break;
        memcpy(out_buf + off, de->d_name, nlen);
        off += (uint32_t)nlen;
        out_buf[off++] = '\n';
    }
    closedir(dp);
    return (int64_t)off;
}

int32_t hv_os_ledger_write(const uint8_t *entries_ptr, uint32_t byte_len) {
    if (g_hv_ipc.ledger_fd < 0 || !entries_ptr || byte_len == 0) return 0;
    return hv_fd_write_all(g_hv_ipc.ledger_fd, entries_ptr, (size_t)byte_len);
}

int32_t hv_os_ledger_has_sig(void) {
    return (g_hv_ipc.ledger_sig_fd >= 0) ? 1 : 0;
}

int32_t hv_os_ledger_sig_write(const uint8_t *buf, uint32_t byte_len) {
    if (g_hv_ipc.ledger_sig_fd < 0 || !buf || byte_len == 0) return -1;
    int rc = hv_fd_write_all(g_hv_ipc.ledger_sig_fd, buf, (size_t)byte_len);
    (void)fsync(g_hv_ipc.ledger_sig_fd);
    return rc;
}

int32_t hv_os_open_read_scoped(int32_t dir_fd, const char *prefix, const char *full_path, uint64_t *out_size) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_extract_rel_path(prefix, full_path, rel, sizeof(rel)) != 0) return -2;
    int fd = hv_open_beneath(dir_fd, rel, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        if (hv_errno_is_path_escape(errno)) return -2;
        return -1;
    }
    struct stat st;
    if (out_size) {
        *out_size = (fstat(fd, &st) == 0 && st.st_size > 0) ? (uint64_t)st.st_size : 0;
    }
    return (int32_t)fd;
}

int32_t hv_os_open_read_raw_at(int32_t dir_fd, const char *rel, uint64_t *out_size) {
    if (!rel || rel[0] == '\0') return -1;
    int fd = hv_open_beneath(dir_fd, rel, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        if (hv_errno_is_path_escape(errno)) return -2;
        return -1;
    }
    struct stat st;
    if (out_size) {
        *out_size = (fstat(fd, &st) == 0 && st.st_size > 0) ? (uint64_t)st.st_size : 0;
    }
    return (int32_t)fd;
}

int64_t hv_os_read_fd_chunk(int32_t sfd, uint8_t *out_buf, uint32_t max_len) {
    if (sfd < 0) return -1;
    size_t total = 0;
    while (total < (size_t)max_len) {
        ssize_t n = read(sfd, out_buf + total, (size_t)max_len - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    return (int64_t)total;
}

void hv_os_close_stream_fd(int32_t sfd) {
    if (sfd >= 0) close(sfd);
}

int32_t hv_os_stage_begin(
    int32_t dir_fd,
    const char *prefix,
    const char *full_path,
    uint64_t causal_id,
    char *out_rel,
    uint32_t rel_cap,
    char *out_stage,
    uint32_t stage_cap
) {
    if (hv_extract_rel_path(prefix, full_path, out_rel, (size_t)rel_cap) != 0) return -2;
    int pfd = -1;
    char leaf[256];
    int prc = hv_resolve_parent_beneath(dir_fd, out_rel, &pfd, leaf, sizeof(leaf));
    if (prc != 0) return prc;
    struct stat lst;
    if (fstatat(pfd, leaf, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode)) {
        if (pfd != dir_fd) close(pfd);
        return -2;
    }
    char stage_leaf[128];
    int sln = snprintf(stage_leaf, sizeof(stage_leaf), ".hv_stage.%d.%llu",
                       (int)getpid(), (unsigned long long)causal_id);
    if (sln <= 0 || (size_t)sln >= sizeof(stage_leaf)) {
        if (pfd != dir_fd) close(pfd);
        return -1;
    }
    const char *last_slash = strrchr(out_rel, '/');
    int sn = 0;
    if (last_slash) {
        size_t dlen = (size_t)(last_slash - out_rel);
        sn = snprintf(out_stage, (size_t)stage_cap, "%.*s/%s", (int)dlen, out_rel, stage_leaf);
    } else {
        sn = snprintf(out_stage, (size_t)stage_cap, "%s", stage_leaf);
    }
    if (sn <= 0 || (uint32_t)sn >= stage_cap) {
        if (pfd != dir_fd) close(pfd);
        return -1;
    }
    int sfd = hv_open_beneath(pfd, stage_leaf, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (pfd != dir_fd) close(pfd);
    return (sfd >= 0) ? (int32_t)sfd : -1;
}

int32_t hv_os_stage_write_chunk(int32_t sfd, const uint8_t *data, uint32_t len) {
    if (sfd < 0) return -1;
    if (len == 0) return 0;
    return hv_fd_write_all(sfd, data, (size_t)len);
}

int32_t hv_os_stage_finish(int32_t sfd) {
    if (sfd < 0) return -1;
    (void)fsync(sfd);
    close(sfd);
    return 0;
}

void hv_os_stage_abort(int32_t dir_fd, int32_t sfd, const char *stage_name) {
    if (sfd >= 0) close(sfd);
    (void)hv_os_discard_staged(dir_fd, stage_name);
}

/* Minimal CTAPHID user-presence exchange over a Broker-exclusive FIDO2 HID descriptor.
 * Sends CTAPHID_INIT -> CTAPHID_WINK -> CTAPHID_MSG (U2F INS_REGISTER challenge bound to causal_id)
 * and polls up to 15 seconds for physical hardware touch (SW 0x9000). */
static int hv_ctaphid_read_pkt(int fd, uint8_t pkt[64], int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return -1;
    ssize_t rn = read(fd, pkt, 64);
    return (rn == 64) ? 0 : -1;
}

static int hv_ctaphid_write_pkt(int fd, const uint8_t pkt[64]) {
    uint8_t report[65];
    report[0] = 0x00; /* Default HID report ID */
    memcpy(report + 1, pkt, 64);
    ssize_t wn = write(fd, report, 65);
    return (wn == 65) ? 0 : -1;
}

static int hv_fido_hid_request_presence(int fd, uint64_t causal_id) {
    uint8_t pkt[64], resp[64];
    memset(pkt, 0, sizeof(pkt));
    /* Broadcast CID 0xFFFFFFFF, CTAPHID_INIT (0x86), len=8 */
    pkt[0] = 0xFF; pkt[1] = 0xFF; pkt[2] = 0xFF; pkt[3] = 0xFF;
    pkt[4] = 0x86; pkt[5] = 0x00; pkt[6] = 0x08;
    for (int i = 0; i < 8; i++) pkt[7 + i] = (uint8_t)((causal_id >> (i * 8)) ^ (uint64_t)(0xA5 + i * 17));
    if (hv_ctaphid_write_pkt(fd, pkt) != 0) return -1;
    uint8_t cid[4] = { 0, 0, 0, 0 };
    int got_cid = 0;
    for (int tries = 0; tries < 8; tries++) {
        if (hv_ctaphid_read_pkt(fd, resp, 500) != 0) break;
        if (resp[4] == 0x86 && memcmp(resp + 7, pkt + 7, 8) == 0) {
            memcpy(cid, resp + 15, 4);
            got_cid = 1;
            break;
        }
    }
    if (!got_cid) return -1;

    /* CTAPHID_WINK (0x88) to blink hardware LED */
    memset(pkt, 0, sizeof(pkt));
    memcpy(pkt, cid, 4);
    pkt[4] = 0x88;
    (void)hv_ctaphid_write_pkt(fd, pkt);
    (void)hv_ctaphid_read_pkt(fd, resp, 250);

    /* CTAPHID_MSG (0x83) carrying U2F INS_REGISTER (0x01) with 64-byte challenge/app payload:
     * 7-byte header + 64-byte APDU (CLA=0, INS=1, P1=0, P2=0, Lc=0,0,64 + 64B data + Le=0,0) = 73 bytes (2 packets). */
    uint8_t apdu[73];
    memset(apdu, 0, sizeof(apdu));
    apdu[1] = 0x01; /* U2F_REGISTER */
    apdu[6] = 64;   /* Lc = 64 */
    for (int i = 0; i < 8; i++) apdu[7 + i] = (uint8_t)(causal_id >> (i * 8));
    memcpy(apdu + 39, "hv-live-human-presence-v1", 25);

    for (int attempt = 0; attempt < 60; attempt++) {
        /* Init packet (57 payload bytes) */
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, cid, 4);
        pkt[4] = 0x83;
        pkt[5] = 0x00;
        pkt[6] = 73;
        memcpy(pkt + 7, apdu, 57);
        if (hv_ctaphid_write_pkt(fd, pkt) != 0) return -1;
        /* Continuation packet seq=0 (16 remaining bytes) */
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, cid, 4);
        pkt[4] = 0x00;
        memcpy(pkt + 5, apdu + 57, 16);
        if (hv_ctaphid_write_pkt(fd, pkt) != 0) return -1;

        if (hv_ctaphid_read_pkt(fd, resp, 500) == 0 && memcmp(resp, cid, 4) == 0) {
            if (resp[4] == 0x83) {
                uint16_t rlen = (uint16_t)(((uint16_t)resp[5] << 8) | resp[6]);
                if (rlen == 2 && resp[7] == 0x69 && resp[8] == 0x85) {
                    /* SW_CONDITIONS_NOT_SATISFIED: waiting for physical user touch */
                    hv_os_sleep_ms(250);
                    continue;
                }
                if (rlen > 2 && resp[7] == 0x05) {
                    /* U2F register response starts with 0x05 (touch verified!) */
                    return 0;
                }
            }
        }
        hv_os_sleep_ms(250);
    }
    return -2;
}

static int hv_ctaphid_send_msg(int fd, const uint8_t cid[4], uint8_t cmd, const uint8_t *payload, size_t plen) {
    uint8_t pkt[64];
    memset(pkt, 0, sizeof(pkt));
    memcpy(pkt, cid, 4);
    pkt[4] = cmd;
    pkt[5] = (uint8_t)((plen >> 8) & 0xFF);
    pkt[6] = (uint8_t)(plen & 0xFF);
    size_t first = (plen > 57) ? 57 : plen;
    if (first > 0) memcpy(pkt + 7, payload, first);
    if (hv_ctaphid_write_pkt(fd, pkt) != 0) return -1;
    size_t off = first;
    uint8_t seq = 0;
    while (off < plen) {
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, cid, 4);
        pkt[4] = seq++;
        size_t chunk = plen - off;
        if (chunk > 59) chunk = 59;
        memcpy(pkt + 5, payload + off, chunk);
        if (hv_ctaphid_write_pkt(fd, pkt) != 0) return -1;
        off += chunk;
    }
    return 0;
}

static int hv_ctaphid_recv_msg(int fd, const uint8_t cid[4], uint8_t expect_cmd, uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t resp[64];
    for (int tries = 0; tries < 60; tries++) {
        if (hv_ctaphid_read_pkt(fd, resp, 500) != 0) continue;
        if (memcmp(resp, cid, 4) != 0) continue;
        if (resp[4] == 0xBB) {
            /* CTAPHID_KEEPALIVE (e.g. UPNEEDED): keep polling for user touch */
            continue;
        }
        if (resp[4] != expect_cmd) {
            return -1;
        }
        size_t total = ((size_t)resp[5] << 8) | (size_t)resp[6];
        if (total > out_cap) return -1;
        size_t copied = (total > 57) ? 57 : total;
        if (copied > 0) memcpy(out_buf, resp + 7, copied);
        uint8_t expect_seq = 0;
        while (copied < total) {
            if (hv_ctaphid_read_pkt(fd, resp, 500) != 0) return -1;
            if (memcmp(resp, cid, 4) != 0 || resp[4] != expect_seq) return -1;
            expect_seq++;
            size_t chunk = total - copied;
            if (chunk > 59) chunk = 59;
            memcpy(out_buf + copied, resp + 5, chunk);
            copied += chunk;
        }
        *out_len = total;
        return 0;
    }
    return -2;
}

int32_t hv_os_load_fido_cred(
    char *out_rp_id,
    uint32_t rp_cap,
    uint8_t *out_cred_id,
    uint32_t cred_cap,
    uint32_t *out_cred_len,
    uint8_t out_ed25519_pk[32]
) {
    const char *cpath = getenv("HV_FIDO_CRED_FILE");
    if (cpath && cpath[0] != '\0') {
        int fd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        char buf[2048];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) return -1;
        buf[n] = '\0';
        return hv_parse_fido_cred_text(buf, (size_t)n, out_rp_id, rp_cap, out_cred_id, cred_cap, out_cred_len, out_ed25519_pk) == 1 ? 1 : -1;
    }
    const char *pk_env = getenv("HV_FIDO_PUBKEY");
    const char *cred_env = getenv("HV_FIDO_CRED_ID");
    if ((pk_env && pk_env[0] != '\0') || (cred_env && cred_env[0] != '\0')) {
        if (!pk_env || pk_env[0] == '\0' || !cred_env || cred_env[0] == '\0') return -1;
        uint32_t pk_len = 0;
        if (hv_decode_hex_buf(pk_env, strlen(pk_env), out_ed25519_pk, 32, &pk_len) != 0 || pk_len != 32) return -1;
        if (hv_decode_hex_buf(cred_env, strlen(cred_env), out_cred_id, (size_t)cred_cap, out_cred_len) != 0 || *out_cred_len == 0) return -1;
        const char *rp_env = getenv("HV_FIDO_RP_ID");
        if (rp_env && rp_env[0] != '\0') {
            size_t rplen = strlen(rp_env);
            if (rplen >= (size_t)rp_cap) return -1;
            memcpy(out_rp_id, rp_env, rplen + 1);
        } else if (rp_cap > 8) {
            memcpy(out_rp_id, "hv.local", 9);
        } else {
            return -1;
        }
        return 1;
    }
    return 0;
}

int32_t hv_os_ctap2_roundtrip_on_fd(
    int32_t fd,
    const uint8_t client_hash32[32],
    const char *rp_id,
    const uint8_t *cred_id,
    uint32_t cred_len,
    uint8_t *out_auth_data,
    uint32_t auth_cap,
    uint32_t *out_auth_len,
    uint8_t *out_sig,
    uint32_t sig_cap,
    uint32_t *out_sig_len
) {
    if (fd < 0 || !client_hash32 || !rp_id || !cred_id || cred_len == 0) return -1;
    uint8_t pkt[64], resp[64];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0xFF; pkt[1] = 0xFF; pkt[2] = 0xFF; pkt[3] = 0xFF;
    pkt[4] = 0x86; pkt[5] = 0x00; pkt[6] = 0x08;
    memcpy(pkt + 7, client_hash32, 8);
    if (hv_ctaphid_write_pkt(fd, pkt) != 0) return -1;
    uint8_t cid[4] = { 0, 0, 0, 0 };
    int got_cid = 0;
    for (int tries = 0; tries < 8; tries++) {
        if (hv_ctaphid_read_pkt(fd, resp, 500) != 0) break;
        if (resp[4] == 0x86 && memcmp(resp + 7, pkt + 7, 8) == 0) {
            memcpy(cid, resp + 15, 4);
            got_cid = 1;
            break;
        }
    }
    if (!got_cid) return -1;

    uint8_t cbor_req[512];
    size_t req_len = 0;
    if (hv_ctap2_encode_get_assertion(client_hash32, rp_id, cred_id, cred_len, cbor_req, sizeof(cbor_req), &req_len) != 0) {
        return -1;
    }
    if (hv_ctaphid_send_msg(fd, cid, 0x90, cbor_req, req_len) != 0) return -1;
    uint8_t cbor_resp[1024];
    size_t resp_len = 0;
    int rrc = hv_ctaphid_recv_msg(fd, cid, 0x90, cbor_resp, sizeof(cbor_resp), &resp_len);
    if (rrc != 0) return rrc;
    return hv_ctap2_parse_get_assertion_resp(
        cbor_resp, resp_len, out_auth_data, auth_cap, out_auth_len, out_sig, sig_cap, out_sig_len
    );
}

int32_t hv_os_fido_ctap2_assert(
    const uint8_t client_hash32[32],
    const char *rp_id,
    const uint8_t *cred_id,
    uint32_t cred_len,
    uint8_t *out_auth_data,
    uint32_t auth_cap,
    uint32_t *out_auth_len,
    uint8_t *out_sig,
    uint32_t sig_cap,
    uint32_t *out_sig_len
) {
    if (g_hv_ipc.hid_fd < 0) return -1;
    return hv_os_ctap2_roundtrip_on_fd(
        g_hv_ipc.hid_fd, client_hash32, rp_id, cred_id, cred_len,
        out_auth_data, auth_cap, out_auth_len, out_sig, sig_cap, out_sig_len
    );
}

/* Out-of-band Broker-exclusive human presence check.
 * Prefers Broker-owned FIDO2/CTAP2 HID token, falls back to pre-fork /dev/tty,
 * and fails closed (-1 = auth_unavailable) when headless. */
int32_t hv_os_request_live_human(uint64_t causal_id, const char *intent_label) {
    if (g_hv_ipc.hid_fd >= 0) {
        if (g_hv_ipc.tty_fd >= 0) {
            char note[256];
            int nn = snprintf(note, sizeof(note),
                              "\n[HV BROKER] Touch FIDO2 security key for CausalAuth.live_human (cid=%llu intent=%s)...\n",
                              (unsigned long long)causal_id, intent_label ? intent_label : "");
            if (nn > 0) {
                ssize_t wr = write(g_hv_ipc.tty_fd, note, (size_t)nn);
                (void)wr;
            }
        }
        int frc = hv_fido_hid_request_presence(g_hv_ipc.hid_fd, causal_id);
        if (frc == 0 || frc == -2) {
            return frc;
        }
    }
    if (g_hv_ipc.tty_fd < 0) {
        return -1;
    }
    char prompt[256];
    int n = snprintf(prompt, sizeof(prompt),
                     "\n[HV BROKER] CausalAuth.live_human required (cid=%llu intent=%s). Approve [y/N]: ",
                     (unsigned long long)causal_id, intent_label ? intent_label : "");
    if (n > 0) {
        ssize_t wn = write(g_hv_ipc.tty_fd, prompt, (size_t)n);
        if (wn <= 0) {
            return -1;
        }
    }
    char resp[16];
    ssize_t r = 0;
    do {
        r = read(g_hv_ipc.tty_fd, resp, sizeof(resp) - 1);
    } while (r < 0 && errno == EINTR);
    if (r <= 0) {
        return -2;
    }
    if (resp[0] == 'y' || resp[0] == 'Y') {
        return 0;
    }
    return -2;
}

#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
#include <netdb.h>
#include <sys/time.h>
#endif

/* Broker-scoped TCP / UDP / TLS dial + send + recv bounded by net_allow allowlist.
 * Supports "host:port", "tcp://host:port", "udp://host:port", "tls://host:port", "tls+insecure://host:port".
 * Returns bytes received (>= 0), -2 if target not in net_allow, -1 on I/O error. */
int64_t hv_os_net_dial_send(
    const char *allow_csv,
    const char *host_port,
    const uint8_t *data,
    uint32_t data_len,
    uint8_t *out_resp,
    uint32_t resp_cap
) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!hv_net_host_allowed(allow_csv, host_port)) {
        return -2;
    }
    int is_udp = (strncmp(host_port, "udp://", 6) == 0);
    int is_tls = (strncmp(host_port, "tls://", 6) == 0);
    int is_tls_insec = (strncmp(host_port, "tls+insecure://", 15) == 0);
    const char *bare = hv_strip_net_scheme(host_port);
    char host[256];
    char port[32];
    if (hv_parse_host_port(bare, host, sizeof(host), port, sizeof(port)) != 0) {
        return -1;
    }
    int allow_private = hv_posix_is_explicit_ip_or_localhost(host);

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = is_udp ? SOCK_DGRAM : SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }
    int fd = -1;
    int ssrf_blocked = 0;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        if (!allow_private && hv_posix_sockaddr_is_private(it->ai_addr)) {
            ssrf_blocked = 1;
            continue;
        }
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        hv_set_nosigpipe(fd);
        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        return ssrf_blocked ? -2 : -1;
    }
    if (is_udp) {
        ssize_t sn;
        do {
            sn = send(fd, data, (size_t)data_len, MSG_NOSIGNAL);
        } while (sn < 0 && errno == EINTR);
        if (sn < 0) {
            close(fd);
            return -1;
        }
        ssize_t rn = 0;
        if (resp_cap > 0) {
            do {
                rn = recv(fd, out_resp, (size_t)resp_cap, 0);
            } while (rn < 0 && errno == EINTR);
        }
        close(fd);
        return (rn > 0) ? (int64_t)rn : 0;
    }
    if (is_tls || is_tls_insec) {
        if (!hl_tls_connect || !hl_tls_write || !hl_tls_read || !hl_tls_close) {
            close(fd);
            return -1;
        }
        char ebuf[128];
        void *tc = hl_tls_connect((int64_t)fd, host, is_tls_insec ? 1 : 0, ebuf, sizeof(ebuf));
        if (!tc) {
            close(fd);
            return -1;
        }
        if (data_len > 0 && hl_tls_write(tc, data, (size_t)data_len) < 0) {
            hl_tls_close(tc);
            return -1;
        }
        size_t total = 0;
        while (total < (size_t)resp_cap) {
            int64_t n = hl_tls_read(tc, out_resp + total, (size_t)resp_cap - total);
            if (n < 0) {
                hl_tls_close(tc);
                return -1;
            }
            if (n == 0) break;
            total += (size_t)n;
        }
        hl_tls_close(tc);
        return (int64_t)total;
    }
    size_t sent = 0;
    while (sent < (size_t)data_len) {
        ssize_t n = send(fd, data + sent, (size_t)data_len - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }
    (void)shutdown(fd, SHUT_WR);
    size_t total = 0;
    while (total < (size_t)resp_cap) {
        ssize_t n = recv(fd, out_resp + total, (size_t)resp_cap - total, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
#else
    (void)allow_csv; (void)host_port; (void)data; (void)data_len; (void)out_resp; (void)resp_cap;
    return -1;
#endif
}

int32_t hv_os_net_dial_begin(const char *allow_csv, const char *host_port) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!hv_net_host_allowed(allow_csv, host_port)) return -2;
    if (strncmp(host_port, "udp://", 6) == 0) return -1;
    int is_tls = (strncmp(host_port, "tls://", 6) == 0);
    int is_tls_insec = (strncmp(host_port, "tls+insecure://", 15) == 0);
    const char *bare = hv_strip_net_scheme(host_port);
    char host[256], port[32];
    if (hv_parse_host_port(bare, host, sizeof(host), port, sizeof(port)) != 0) return -1;
    int allow_private = hv_posix_is_explicit_ip_or_localhost(host);
    int slot = -1;
    for (int i = 0; i < 4; i++) {
        if (!g_posix_net_streams[i].used) { slot = i; break; }
    }
    if (slot < 0) return -1;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    int ssrf_blocked = 0;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        if (!allow_private && hv_posix_sockaddr_is_private(it->ai_addr)) {
            ssrf_blocked = 1;
            continue;
        }
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        hv_set_nosigpipe(fd);
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return ssrf_blocked ? -2 : -1;
    void *tc = NULL;
    if (is_tls || is_tls_insec) {
        if (!hl_tls_connect || !hl_tls_write || !hl_tls_read || !hl_tls_close) {
            close(fd);
            return -1;
        }
        char ebuf[128];
        tc = hl_tls_connect((int64_t)fd, host, is_tls_insec ? 1 : 0, ebuf, sizeof(ebuf));
        if (!tc) { close(fd); return -1; }
    }
    g_posix_net_streams[slot].used = 1;
    g_posix_net_streams[slot].fd = fd;
    g_posix_net_streams[slot].is_tls = (is_tls || is_tls_insec) ? 1 : 0;
    g_posix_net_streams[slot].tls_conn = tc;
    return slot;
#else
    (void)allow_csv; (void)host_port;
    return -1;
#endif
}

int32_t hv_os_net_stream_write(int32_t slot, const uint8_t *data, uint32_t len) {
    if (slot < 0 || slot >= 4 || !g_posix_net_streams[slot].used) return -1;
    if (len == 0) return 0;
    if (g_posix_net_streams[slot].is_tls) {
        return (hl_tls_write(g_posix_net_streams[slot].tls_conn, data, (size_t)len) < 0) ? -1 : 0;
    }
    size_t sent = 0;
    while (sent < (size_t)len) {
        ssize_t n = send(g_posix_net_streams[slot].fd, data + sent, (size_t)len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

int32_t hv_os_net_stream_finish_write(int32_t slot) {
    if (slot < 0 || slot >= 4 || !g_posix_net_streams[slot].used) return -1;
    if (!g_posix_net_streams[slot].is_tls) {
        (void)shutdown(g_posix_net_streams[slot].fd, SHUT_WR);
    }
    return 0;
}

int64_t hv_os_net_stream_read(int32_t slot, uint8_t *out_buf, uint32_t max_len) {
    if (slot < 0 || slot >= 4 || !g_posix_net_streams[slot].used) return -1;
    size_t total = 0;
    while (total < (size_t)max_len) {
        int64_t n = g_posix_net_streams[slot].is_tls
            ? hl_tls_read(g_posix_net_streams[slot].tls_conn, out_buf + total, (size_t)max_len - total)
            : (int64_t)recv(g_posix_net_streams[slot].fd, out_buf + total, (size_t)max_len - total, 0);
        if (n < 0 && !g_posix_net_streams[slot].is_tls && errno == EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) break;
        total += (size_t)n;
    }
    return (int64_t)total;
}

void hv_os_net_stream_close(int32_t slot) {
    if (slot < 0 || slot >= 4 || !g_posix_net_streams[slot].used) return;
    if (g_posix_net_streams[slot].is_tls && g_posix_net_streams[slot].tls_conn) {
        hl_tls_close(g_posix_net_streams[slot].tls_conn);
    } else if (g_posix_net_streams[slot].fd >= 0) {
        close(g_posix_net_streams[slot].fd);
    }
    g_posix_net_streams[slot].used = 0;
    g_posix_net_streams[slot].fd = -1;
    g_posix_net_streams[slot].tls_conn = NULL;
}

/* Broker-scoped TCP or UDP listener (Cap.net_listen) gated by net_allow.
 * Accepts one client request (up to 5s timeout), sends optional reply_data, and returns bytes received. */
int64_t hv_os_net_listen_once(
    const char *allow_csv,
    const char *bind_host_port,
    const uint8_t *reply_data,
    uint32_t reply_len,
    uint8_t *out_req,
    uint32_t req_cap
) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!hv_net_host_allowed(allow_csv, bind_host_port)) {
        return -2;
    }
    if (strncmp(bind_host_port, "tls://", 6) == 0 ||
        strncmp(bind_host_port, "tls+insecure://", 15) == 0) {
        return -1;
    }
    int is_udp = (strncmp(bind_host_port, "udp://", 6) == 0);
    const char *bare = hv_strip_net_scheme(bind_host_port);
    char host[256];
    char port[32];
    if (hv_parse_host_port(bare, host, sizeof(host), port, sizeof(port)) != 0) {
        return -1;
    }

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = is_udp ? SOCK_DGRAM : SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    hv_set_nosigpipe(fd);
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (bind(fd, res->ai_addr, res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        close(fd);
        return -1;
    }
    freeaddrinfo(res);
    if (is_udp) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t rn = 0;
        do {
            rn = recvfrom(fd, out_req, (size_t)req_cap, 0, (struct sockaddr *)&peer, &peer_len);
        } while (rn < 0 && errno == EINTR);
        if (rn >= 0 && reply_len > 0) {
            (void)sendto(fd, reply_data, (size_t)reply_len, MSG_NOSIGNAL, (struct sockaddr *)&peer, peer_len);
        }
        close(fd);
        return (rn >= 0) ? (int64_t)rn : -1;
    }
    if (listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    int cfd = -1;
    do {
        cfd = accept(fd, NULL, NULL);
    } while (cfd < 0 && errno == EINTR);
    close(fd);
    if (cfd < 0) {
        return -1;
    }
    hv_set_nosigpipe(cfd);
    struct timeval ctv;
    ctv.tv_sec = 2;
    ctv.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &ctv, sizeof(ctv));
    ssize_t rn = 0;
    if (req_cap > 0) {
        do {
            rn = recv(cfd, out_req, (size_t)req_cap, 0);
        } while (rn < 0 && errno == EINTR);
    }
    if (rn >= 0 && reply_len > 0) {
        size_t sent = 0;
        while (sent < (size_t)reply_len) {
            ssize_t wn = send(cfd, reply_data + sent, (size_t)reply_len - sent, MSG_NOSIGNAL);
            if (wn < 0 && errno == EINTR) continue;
            if (wn <= 0) break;
            sent += (size_t)wn;
        }
    }
    close(cfd);
    return (rn >= 0) ? (int64_t)rn : -1;
#else
    (void)allow_csv; (void)bind_host_port; (void)reply_data; (void)reply_len; (void)out_req; (void)req_cap;
    return -1;
#endif
}

int64_t hv_os_env_get(const char *name, uint8_t *out_buf, uint32_t max_len) {
    if (!name || name[0] == '\0') return -1;
    const char *v = getenv(name);
    if (!v) return -1;
    size_t len = strlen(v);
    if (len > (size_t)max_len) len = (size_t)max_len;
    if (len > 0) memcpy(out_buf, v, len);
    return (int64_t)len;
}

#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
static int hv_posix_read_env_u64(const char *name, uint64_t default_val, uint64_t *out) {
    const char *v = getenv(name);
    if (!v || v[0] == '\0') {
        *out = default_val;
        return 0;
    }
    return hv_parse_u64_strict(v, out);
}

static int hv_posix_read_spawn_limits(HvSpawnLimits *lim) {
    lim->max_procs = 0;
    if (hv_posix_read_env_u64("HV_SPAWN_MAX_FILE_BYTES", HV_SPAWN_DEFAULT_MAX_FILE_BYTES, &lim->max_file_bytes) != 0) return -1;
    if (hv_posix_read_env_u64("HV_SPAWN_MAX_MEM_BYTES", HV_SPAWN_DEFAULT_MAX_MEM_BYTES, &lim->max_mem_bytes) != 0) return -1;
    if (hv_posix_read_env_u64("HV_SPAWN_MAX_CPU_SECS", HV_SPAWN_DEFAULT_MAX_CPU_SECS, &lim->max_cpu_secs) != 0) return -1;
    if (hv_posix_read_env_u64("HV_SPAWN_MAX_NOFILE", HV_SPAWN_DEFAULT_MAX_NOFILE, &lim->max_nofile) != 0) return -1;
    if (hv_posix_read_env_u64("HV_SPAWN_TIMEOUT_MS", HV_SPAWN_DEFAULT_TIMEOUT_MS, &lim->timeout_ms) != 0) return -1;
    return 0;
}

static int hv_posix_apply_rlimit_cap(int resource, uint64_t cap) {
    struct rlimit cur;
    if (getrlimit(resource, &cur) != 0) return -1;
    rlim_t target = (rlim_t)cap;
    if ((uint64_t)target != cap) target = cur.rlim_max;
    if (cur.rlim_max != RLIM_INFINITY && target > cur.rlim_max) target = cur.rlim_max;
    if (cur.rlim_cur != RLIM_INFINITY && target > cur.rlim_cur) target = cur.rlim_cur;
    struct rlimit next;
    next.rlim_cur = target;
    next.rlim_max = target;
    return setrlimit(resource, &next);
}

static void hv_posix_close_broker_fds(void) {
    if (g_hv_ipc.broker_fd >= 0) close(g_hv_ipc.broker_fd);
    if (g_hv_ipc.target_fd >= 0) close(g_hv_ipc.target_fd);
    if (g_hv_ipc.tty_fd >= 0) close(g_hv_ipc.tty_fd);
    if (g_hv_ipc.hid_fd >= 0) close(g_hv_ipc.hid_fd);
    if (g_hv_ipc.ledger_fd >= 0) close(g_hv_ipc.ledger_fd);
    if (g_hv_ipc.ledger_sig_fd >= 0) close(g_hv_ipc.ledger_sig_fd);
    if (g_hv_host_rx_fd >= 0) close(g_hv_host_rx_fd);
    if (g_hv_host_tx_fd >= 0) close(g_hv_host_tx_fd);
}

static int hv_posix_apply_spawn_limits(const HvSpawnLimits *lim) {
    /* Isolate child in its own process group so timeout kills grandchildren cleanly. */
    (void)setpgid(0, 0);
#if defined(__linux__)
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
#endif
    /* Always forbid core dumps from untrusted child processes. */
    if (hv_posix_apply_rlimit_cap(RLIMIT_CORE, 0) != 0) return -1;
    if (lim->max_file_bytes > 0) {
        if (hv_posix_apply_rlimit_cap(RLIMIT_FSIZE, lim->max_file_bytes) != 0) return -1;
    }
#if !defined(__APPLE__) && defined(RLIMIT_AS)
    if (lim->max_mem_bytes > 0) {
        if (hv_posix_apply_rlimit_cap(RLIMIT_AS, lim->max_mem_bytes) != 0) return -1;
    }
#endif
    if (lim->max_cpu_secs > 0) {
        if (hv_posix_apply_rlimit_cap(RLIMIT_CPU, lim->max_cpu_secs) != 0) return -1;
    }
    if (lim->max_nofile > 0) {
        if (hv_posix_apply_rlimit_cap(RLIMIT_NOFILE, lim->max_nofile) != 0) return -1;
    }
    return 0;
}

static int32_t hv_posix_wait_child_with_timeout(pid_t pid, uint64_t timeout_ms) {
    if (timeout_ms == 0) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) return -1;
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
    uint64_t start_ns = hv_os_monotonic_ns();
    uint64_t limit_ns = (timeout_ms > (UINT64_MAX / 1000000ULL)) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    uint32_t sleep_ms = 1;
    int killed = 0;
    for (;;) {
        int status = 0;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (killed) return -1;
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        uint64_t now_ns = hv_os_monotonic_ns();
        if (!killed && now_ns >= start_ns && (now_ns - start_ns) >= limit_ns) {
            killed = 1;
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            sleep_ms = 1;
        }
        hv_os_sleep_ms(sleep_ms);
        if (sleep_ms < 10) sleep_ms += 2;
    }
}
#endif

/* Direct fork + execve inside Broker (never invokes /bin/sh, scrubs HV_* env vars,
 * closes Broker FDs, enforces NO_NEW_PRIVS, rlimits, and process-group timeout). */
int32_t hv_os_spawn_exec(const char *prog, const char *arg1) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!prog || prog[0] != '/') return -1;
    HvSpawnLimits lim;
    if (hv_posix_read_spawn_limits(&lim) != 0) return -1;
    size_t ec = 0;
    while (environ && environ[ec] != NULL) ec++;
    char **scrubbed_env = (char **)malloc((ec + 1) * sizeof(char *));
    if (!scrubbed_env) return -1;
    size_t out_e = 0;
    for (size_t k = 0; k < ec; k++) {
        if (strncmp(environ[k], "HV_", 3) == 0) continue;
        scrubbed_env[out_e++] = environ[k];
    }
    scrubbed_env[out_e] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        free(scrubbed_env);
        return -1;
    }
    if (pid == 0) {
        hv_posix_close_broker_fds();
        if (hv_posix_apply_spawn_limits(&lim) != 0) _exit(126);
        char *argv_exec[3];
        argv_exec[0] = (char *)prog;
        argv_exec[1] = (arg1 && arg1[0] != '\0') ? (char *)arg1 : NULL;
        argv_exec[2] = NULL;
        execve(prog, argv_exec, scrubbed_env);
        _exit(127);
    }
    free(scrubbed_env);
    return hv_posix_wait_child_with_timeout(pid, lim.timeout_ms);
#else
    (void)prog; (void)arg1;
    return -1;
#endif
}

/* Direct fork + execve inside Broker with packed multi-arg argv, scrubbed/explicit envp,
 * NO_NEW_PRIVS, rlimits, and process-group wall-clock timeout. */
int32_t hv_os_spawn_exec_packed(const char *prog, const uint8_t *packed, uint32_t packed_len) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!prog || prog[0] != '/' || !packed || packed_len < 8) return -1;
    HvSpawnLimits lim;
    if (hv_posix_read_spawn_limits(&lim) != 0) return -1;
    size_t off = 0;
    uint32_t argc = hv_unpack_u32_le(packed + off); off += 4;
    if (argc > 64) return -1;
    char *argv_bufs[66];
    char *env_bufs[66];
    memset(argv_bufs, 0, sizeof(argv_bufs));
    memset(env_bufs, 0, sizeof(env_bufs));
    argv_bufs[0] = (char *)prog;
    uint32_t ai = 0;
    for (ai = 0; ai < argc; ai++) {
        if (off + 4 > (size_t)packed_len) goto fail;
        uint32_t alen = hv_unpack_u32_le(packed + off); off += 4;
        if (alen > (uint32_t)(packed_len - off)) goto fail;
        for (uint32_t k = 0; k < alen; k++) {
            if (packed[off + k] == 0) goto fail;
        }
        char *s = (char *)malloc((size_t)alen + 1);
        if (!s) goto fail;
        if (alen > 0) memcpy(s, packed + off, alen);
        s[alen] = '\0';
        argv_bufs[ai + 1] = s;
        off += alen;
    }
    argv_bufs[argc + 1] = NULL;

    if (off + 4 > (size_t)packed_len) goto fail;
    uint32_t envc = hv_unpack_u32_le(packed + off); off += 4;
    if (envc > 64) goto fail;
    uint32_t ei = 0;
    for (ei = 0; ei < envc; ei++) {
        if (off + 4 > (size_t)packed_len) goto fail;
        uint32_t elen = hv_unpack_u32_le(packed + off); off += 4;
        if (elen > (uint32_t)(packed_len - off)) goto fail;
        for (uint32_t k = 0; k < elen; k++) {
            if (packed[off + k] == 0) goto fail;
        }
        char *s = (char *)malloc((size_t)elen + 1);
        if (!s) goto fail;
        if (elen > 0) memcpy(s, packed + off, elen);
        s[elen] = '\0';
        env_bufs[ei] = s;
        off += elen;
    }
    env_bufs[envc] = NULL;

    /* Build scrubbed fallback env (strips HV_* Broker secrets) when envc == 0. */
    char **child_env = env_bufs;
    char **scrubbed_env = NULL;
    if (envc == 0) {
        size_t ec = 0;
        while (environ && environ[ec] != NULL) ec++;
        scrubbed_env = (char **)malloc((ec + 1) * sizeof(char *));
        if (!scrubbed_env) goto fail;
        size_t out_e = 0;
        for (size_t k = 0; k < ec; k++) {
            if (strncmp(environ[k], "HV_", 3) == 0) continue;
            scrubbed_env[out_e++] = environ[k];
        }
        scrubbed_env[out_e] = NULL;
        child_env = scrubbed_env;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (scrubbed_env) free(scrubbed_env);
        goto fail;
    }
    if (pid == 0) {
        hv_posix_close_broker_fds();
        if (hv_posix_apply_spawn_limits(&lim) != 0) _exit(126);
        execve(prog, argv_bufs, child_env);
        _exit(127);
    }
    if (scrubbed_env) free(scrubbed_env);
    for (uint32_t k = 0; k < argc; k++) free(argv_bufs[k + 1]);
    for (uint32_t k = 0; k < envc; k++) free(env_bufs[k]);
    return hv_posix_wait_child_with_timeout(pid, lim.timeout_ms);

fail:
    for (uint32_t k = 0; k < argc; k++) { if (argv_bufs[k + 1]) free(argv_bufs[k + 1]); }
    for (uint32_t k = 0; k < 64; k++) { if (env_bufs[k]) free(env_bufs[k]); }
    return -1;
#else
    (void)prog; (void)packed; (void)packed_len;
    return -1;
#endif
}

int32_t hv_os_random_bytes(uint8_t *out_buf, uint32_t len) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < (size_t)len) {
        ssize_t n = read(fd, out_buf + got, (size_t)len - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
#else
    (void)out_buf; (void)len;
    return -1;
#endif
}

int32_t hv_os_load_broker_key(uint8_t out_seed[32]) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    const char *kpath = getenv("HV_BROKER_KEY_FILE");
    if (kpath && kpath[0] != '\0') {
        int fd = open(kpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        uint8_t buf[129];
        size_t total = 0;
        while (total < sizeof(buf)) {
            ssize_t n = read(fd, buf + total, sizeof(buf) - total);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) {
                close(fd);
                return -1;
            }
            if (n == 0) break;
            total += (size_t)n;
        }
        close(fd);
        if (total == 0 || total >= sizeof(buf) || hv_decode_key_bytes(buf, total, out_seed) != 0) {
            return -1;
        }
        return 0;
    }
#endif
    return hv_os_random_bytes(out_seed, 32);
}

#endif /* _WIN32 */


