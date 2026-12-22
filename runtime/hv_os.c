/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 buntatoes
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

/* Check whether exact target "host:port" appears in comma-separated allow_csv. */
static int hv_net_host_allowed(const char *allow_csv, const char *host_port) {
    if (!allow_csv || !host_port || host_port[0] == '\0') return 0;
    size_t tlen = strlen(host_port);
    const char *p = allow_csv;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t slen = comma ? (size_t)(comma - p) : strlen(p);
        if (slen == tlen && memcmp(p, host_port, tlen) == 0) {
            return 1;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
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
    uint8_t *shm_ring;
    size_t shm_size;
} HvWinIpc;

static HvWinIpc g_hv_win = { 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0 };
static HANDLE g_hv_win_host_rx = NULL;
static HANDLE g_hv_win_host_tx = NULL;
static char g_win_scopes[HV_WIN_MAX_SCOPES][HV_MAX_PATH_LEN];
static int g_win_scope_used[HV_WIN_MAX_SCOPES];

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

int32_t hv_os_host_spawn(const char *worker_path, const char *arg1, HvHostConn *out_conn) {
    if (!worker_path || !out_conn) return -1;
    out_conn->proc_handle = -1;
    out_conn->tx_handle = -1;
    out_conn->rx_handle = -1;
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    HANDLE h2w_r = NULL, h2w_w = NULL, w2h_r = NULL, w2h_w = NULL;
    if (!CreatePipe(&h2w_r, &h2w_w, &sa, 0)) return -1;
    if (!CreatePipe(&w2h_r, &w2h_w, &sa, 0)) {
        CloseHandle(h2w_r); CloseHandle(h2w_w);
        return -1;
    }
    SetHandleInformation(h2w_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(w2h_r, HANDLE_FLAG_INHERIT, 0);
    char env_val[128];
    snprintf(env_val, sizeof(env_val), "%llu,%llu",
             (unsigned long long)(uintptr_t)h2w_r,
             (unsigned long long)(uintptr_t)w2h_w);
    char prev_val[128];
    DWORD prev_n = GetEnvironmentVariableA("HV_HOST_IPC", prev_val, (DWORD)sizeof(prev_val));
    SetEnvironmentVariableA("HV_HOST_IPC", env_val);
    char cmdline[2048];
    if (arg1 && arg1[0] != '\0') {
        snprintf(cmdline, sizeof(cmdline), "\"%s\" \"%s\"", worker_path, arg1);
    } else {
        snprintf(cmdline, sizeof(cmdline), "\"%s\"", worker_path);
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(worker_path, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    if (prev_n > 0 && prev_n < sizeof(prev_val)) {
        SetEnvironmentVariableA("HV_HOST_IPC", prev_val);
    } else {
        SetEnvironmentVariableA("HV_HOST_IPC", NULL);
    }
    CloseHandle(h2w_r);
    CloseHandle(w2h_w);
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
    if (!spawned) {
        spawned = CreateProcessA(exe_path, GetCommandLineA(),
                                 NULL, NULL, TRUE, CREATE_SUSPENDED,
                                 NULL, NULL, &si, &pi);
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

static int hv_win_extract_rel(const char *prefix, const char *full_path, char *out_rel, size_t out_cap) {
    size_t plen = strlen(prefix);
    size_t flen = strlen(full_path);
    if (plen == 0 || flen <= plen) return -1;
    for (size_t i = 0; i < plen; i++) {
        char a = (prefix[i] == '/') ? '\\' : prefix[i];
        char b = (full_path[i] == '/') ? '\\' : full_path[i];
        if (a != b) return -1;
    }
    const char *rel = full_path + plen;
    while (*rel == '/' || *rel == '\\') rel++;
    if (*rel == '\0') return -1;
    size_t out_i = 0;
    const char *p = rel;
    while (*p != '\0') {
        if (*p == ':') return -1; /* Block drive letters and NTFS ADS */
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\\' || p[2] == '\0')) {
            return -1;
        }
        while (*p != '\0' && *p != '/' && *p != '\\') {
            if (*p == ':') return -1;
            if (out_i + 2 >= out_cap) return -1;
            out_rel[out_i++] = *p++;
        }
        if (*p == '/' || *p == '\\') {
            if (out_i + 2 >= out_cap) return -1;
            out_rel[out_i++] = '\\';
            while (*p == '/' || *p == '\\') p++;
        }
    }
    out_rel[out_i] = '\0';
    return (out_i > 0) ? 0 : -1;
}

static int hv_win_build_scoped_path(int32_t dir_fd, const char *rel, char *out_full, size_t out_cap) {
    if (dir_fd < 1 || dir_fd > HV_WIN_MAX_SCOPES) return -1;
    int idx = dir_fd - 1;
    if (!g_win_scope_used[idx]) return -1;
    int n = snprintf(out_full, out_cap, "%s\\%s", g_win_scopes[idx], rel);
    if (n <= 0 || (size_t)n >= out_cap) return -1;
    DWORD attr = GetFileAttributesA(out_full);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return -2;
    }
    return 0;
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
    if (hv_win_build_scoped_path(dir_fd, target_rel, target_full, sizeof(target_full)) != 0) return -1;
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

int32_t hv_os_request_live_human(uint64_t causal_id, const char *intent_label) {
    (void)causal_id;
    (void)intent_label;
    /* Fail closed until Broker-owned CONIN$/Windows Hello out-of-band handle is attached. */
    return -1;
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
    const char *colon = strrchr(host_port, ':');
    if (!colon || colon == host_port || colon[1] == '\0') return -1;
    char host[256], port[32];
    size_t hlen = (size_t)(colon - host_port);
    size_t plen = strlen(colon + 1);
    if (hlen >= sizeof(host) || plen >= sizeof(port)) return -1;
    memcpy(host, host_port, hlen);
    host[hlen] = '\0';
    memcpy(port, colon + 1, plen + 1);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        WSACleanup();
        return -1;
    }
    SOCKET s = INVALID_SOCKET;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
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
        return -1;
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
        if (n <= 0) break;
        total += (uint32_t)n;
    }
    closesocket(s);
    WSACleanup();
    return (int64_t)total;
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

int32_t hv_os_spawn_exec(const char *prog, const char *arg1) {
    if (!prog || prog[0] == '\0') return -1;
    char cmdline[HV_MAX_PATH_LEN * 2];
    if (arg1 && arg1[0] != '\0') {
        snprintf(cmdline, sizeof(cmdline), "\"%s\" \"%s\"", prog, arg1);
    } else {
        snprintf(cmdline, sizeof(cmdline), "\"%s\"", prog);
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(prog, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    (void)GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int32_t)code;
}

int32_t hv_os_random_bytes(uint8_t *out_buf, uint32_t len) {
    if (len == 0) return 0;
    return (BCryptGenRandom(NULL, out_buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) ? 0 : -1;
}

#else /* POSIX (Linux, FreeBSD, macOS) */

#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
#include <sys/ioctl.h>
#include <sys/mman.h>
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
    int target_pid;
    uint8_t *shm_ring;
    size_t shm_size;
} HvIpcChannel;

static HvIpcChannel g_hv_ipc = { -1, -1, -1, -1, NULL, 0 };
static int g_hv_host_rx_fd = -1;
static int g_hv_host_tx_fd = -1;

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

int32_t hv_os_host_spawn(const char *worker_path, const char *arg1, HvHostConn *out_conn) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!worker_path || !out_conn) return -1;
    out_conn->proc_handle = -1;
    out_conn->tx_handle = -1;
    out_conn->rx_handle = -1;
    int h2w[2] = { -1, -1 };
    int w2h[2] = { -1, -1 };
    if (pipe(h2w) != 0) return -1;
    if (pipe(w2h) != 0) {
        close(h2w[0]); close(h2w[1]);
        return -1;
    }
    (void)fcntl(h2w[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(w2h[0], F_SETFD, FD_CLOEXEC);

    char rx_env[48], tx_env[48];
    snprintf(rx_env, sizeof(rx_env), "HV_HOST_RX_FD=%d", h2w[0]);
    snprintf(tx_env, sizeof(tx_env), "HV_HOST_TX_FD=%d", w2h[1]);

    size_t env_count = 0;
    while (environ && environ[env_count] != NULL) env_count++;
    char **child_env = (char **)malloc((env_count + 3) * sizeof(char *));
    if (!child_env) {
        close(h2w[0]); close(h2w[1]); close(w2h[0]); close(w2h[1]);
        return -1;
    }
    size_t out_i = 0;
    for (size_t i = 0; i < env_count; i++) {
        if (strncmp(environ[i], "HV_HOST_RX_FD=", 14) == 0 ||
            strncmp(environ[i], "HV_HOST_TX_FD=", 14) == 0) {
            continue;
        }
        child_env[out_i++] = environ[i];
    }
    child_env[out_i++] = rx_env;
    child_env[out_i++] = tx_env;
    child_env[out_i] = NULL;

    char *argv_exec[3];
    argv_exec[0] = (char *)worker_path;
    argv_exec[1] = (arg1 && arg1[0] != '\0') ? (char *)arg1 : NULL;
    argv_exec[2] = NULL;

    pid_t pid = -1;
    int sp = posix_spawn(&pid, worker_path, NULL, NULL, argv_exec, child_env);
    free(child_env);
    close(h2w[0]);
    close(w2h[1]);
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
    (void)worker_path; (void)arg1; (void)out_conn;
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

int32_t hv_os_ipc_init(void) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    int fds[2] = { -1, -1 };
    int sock_type = SOCK_SEQPACKET;
#ifdef __APPLE__
    sock_type = SOCK_DGRAM;
#endif
    if (socketpair(AF_UNIX, sock_type, 0, fds) != 0) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
            return -1;
        }
    }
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

    /* Pre-fork Broker-exclusive /dev/tty descriptor (high FD >= 64). */
    int tty_raw = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    int tty_high = -1;
    if (tty_raw >= 0) {
        tty_high = fcntl(tty_raw, F_DUPFD_CLOEXEC, 64);
        close(tty_raw);
    }

    g_hv_ipc.broker_fd = fds[0];
    g_hv_ipc.target_fd = fds[1];
    g_hv_ipc.tty_fd = tty_high;
    g_hv_ipc.target_pid = -1;
    g_hv_ipc.shm_ring = (uint8_t *)mem;
    g_hv_ipc.shm_size = HV_SHM_RING_BYTES;
    hv_load_host_fds_from_env();
    return 0;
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

#define HV_DENY_SYSCALL(nr_const) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr_const), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

static int hv_apply_linux_seccomp(void) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#if defined(__x86_64__)
    const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#else
    const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#endif
    /* Deny ambient filesystem, network, io_uring, process-spawn, namespace,
     * cross-process memory, kernel-module, and ptrace syscalls with EPERM. */
    struct sock_filter filter[] = {
        /* Load architecture */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* Load syscall nr */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        /* Ambient filesystem open / create / mutate / mount */
#ifdef __NR_open
        HV_DENY_SYSCALL(__NR_open),
#endif
#ifdef __NR_openat
        HV_DENY_SYSCALL(__NR_openat),
#endif
#ifdef __NR_openat2
        HV_DENY_SYSCALL(__NR_openat2),
#endif
#ifdef __NR_creat
        HV_DENY_SYSCALL(__NR_creat),
#endif
#ifdef __NR_unlink
        HV_DENY_SYSCALL(__NR_unlink),
#endif
#ifdef __NR_unlinkat
        HV_DENY_SYSCALL(__NR_unlinkat),
#endif
#ifdef __NR_rename
        HV_DENY_SYSCALL(__NR_rename),
#endif
#ifdef __NR_renameat
        HV_DENY_SYSCALL(__NR_renameat),
#endif
#ifdef __NR_renameat2
        HV_DENY_SYSCALL(__NR_renameat2),
#endif
#ifdef __NR_link
        HV_DENY_SYSCALL(__NR_link),
#endif
#ifdef __NR_linkat
        HV_DENY_SYSCALL(__NR_linkat),
#endif
#ifdef __NR_symlink
        HV_DENY_SYSCALL(__NR_symlink),
#endif
#ifdef __NR_symlinkat
        HV_DENY_SYSCALL(__NR_symlinkat),
#endif
#ifdef __NR_mkdir
        HV_DENY_SYSCALL(__NR_mkdir),
#endif
#ifdef __NR_mkdirat
        HV_DENY_SYSCALL(__NR_mkdirat),
#endif
#ifdef __NR_rmdir
        HV_DENY_SYSCALL(__NR_rmdir),
#endif
#ifdef __NR_chmod
        HV_DENY_SYSCALL(__NR_chmod),
#endif
#ifdef __NR_fchmod
        HV_DENY_SYSCALL(__NR_fchmod),
#endif
#ifdef __NR_fchmodat
        HV_DENY_SYSCALL(__NR_fchmodat),
#endif
#ifdef __NR_fchmodat2
        HV_DENY_SYSCALL(__NR_fchmodat2),
#endif
#ifdef __NR_chown
        HV_DENY_SYSCALL(__NR_chown),
#endif
#ifdef __NR_fchown
        HV_DENY_SYSCALL(__NR_fchown),
#endif
#ifdef __NR_lchown
        HV_DENY_SYSCALL(__NR_lchown),
#endif
#ifdef __NR_fchownat
        HV_DENY_SYSCALL(__NR_fchownat),
#endif
#ifdef __NR_truncate
        HV_DENY_SYSCALL(__NR_truncate),
#endif
#ifdef __NR_mknod
        HV_DENY_SYSCALL(__NR_mknod),
#endif
#ifdef __NR_mknodat
        HV_DENY_SYSCALL(__NR_mknodat),
#endif
#ifdef __NR_mount
        HV_DENY_SYSCALL(__NR_mount),
#endif
#ifdef __NR_umount2
        HV_DENY_SYSCALL(__NR_umount2),
#endif
#ifdef __NR_pivot_root
        HV_DENY_SYSCALL(__NR_pivot_root),
#endif
#ifdef __NR_chroot
        HV_DENY_SYSCALL(__NR_chroot),
#endif
#ifdef __NR_chdir
        HV_DENY_SYSCALL(__NR_chdir),
#endif
#ifdef __NR_fchdir
        HV_DENY_SYSCALL(__NR_fchdir),
#endif
#ifdef __NR_open_by_handle_at
        HV_DENY_SYSCALL(__NR_open_by_handle_at),
#endif
#ifdef __NR_name_to_handle_at
        HV_DENY_SYSCALL(__NR_name_to_handle_at),
#endif
#ifdef __NR_memfd_create
        HV_DENY_SYSCALL(__NR_memfd_create),
#endif
#ifdef __NR_memfd_secret
        HV_DENY_SYSCALL(__NR_memfd_secret),
#endif
        /* Ambient network creation & connection */
#ifdef __NR_socket
        HV_DENY_SYSCALL(__NR_socket),
#endif
#ifdef __NR_socketpair
        HV_DENY_SYSCALL(__NR_socketpair),
#endif
#ifdef __NR_connect
        HV_DENY_SYSCALL(__NR_connect),
#endif
#ifdef __NR_bind
        HV_DENY_SYSCALL(__NR_bind),
#endif
#ifdef __NR_listen
        HV_DENY_SYSCALL(__NR_listen),
#endif
#ifdef __NR_accept
        HV_DENY_SYSCALL(__NR_accept),
#endif
#ifdef __NR_accept4
        HV_DENY_SYSCALL(__NR_accept4),
#endif
#ifdef __NR_setsockopt
        HV_DENY_SYSCALL(__NR_setsockopt),
#endif
#ifdef __NR_sendmsg
        HV_DENY_SYSCALL(__NR_sendmsg),
#endif
#ifdef __NR_sendmmsg
        HV_DENY_SYSCALL(__NR_sendmmsg),
#endif
        /* Async I/O & kernel escape primitives */
#ifdef __NR_io_uring_setup
        HV_DENY_SYSCALL(__NR_io_uring_setup),
#endif
#ifdef __NR_io_uring_enter
        HV_DENY_SYSCALL(__NR_io_uring_enter),
#endif
#ifdef __NR_io_uring_register
        HV_DENY_SYSCALL(__NR_io_uring_register),
#endif
#ifdef __NR_bpf
        HV_DENY_SYSCALL(__NR_bpf),
#endif
#ifdef __NR_userfaultfd
        HV_DENY_SYSCALL(__NR_userfaultfd),
#endif
#ifdef __NR_perf_event_open
        HV_DENY_SYSCALL(__NR_perf_event_open),
#endif
#ifdef __NR_kexec_load
        HV_DENY_SYSCALL(__NR_kexec_load),
#endif
#ifdef __NR_kexec_file_load
        HV_DENY_SYSCALL(__NR_kexec_file_load),
#endif
#ifdef __NR_init_module
        HV_DENY_SYSCALL(__NR_init_module),
#endif
#ifdef __NR_finit_module
        HV_DENY_SYSCALL(__NR_finit_module),
#endif
#ifdef __NR_delete_module
        HV_DENY_SYSCALL(__NR_delete_module),
#endif
#ifdef __NR_add_key
        HV_DENY_SYSCALL(__NR_add_key),
#endif
#ifdef __NR_request_key
        HV_DENY_SYSCALL(__NR_request_key),
#endif
#ifdef __NR_keyctl
        HV_DENY_SYSCALL(__NR_keyctl),
#endif
        /* Process spawn, namespace, cross-process memory, signals, ptrace */
#ifdef __NR_execve
        HV_DENY_SYSCALL(__NR_execve),
#endif
#ifdef __NR_execveat
        HV_DENY_SYSCALL(__NR_execveat),
#endif
#ifdef __NR_fork
        HV_DENY_SYSCALL(__NR_fork),
#endif
#ifdef __NR_vfork
        HV_DENY_SYSCALL(__NR_vfork),
#endif
#ifdef __NR_clone3
        /* Force glibc/musl pthread_create() to fall back to clone() so clone flags are BPF-verified. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_clone
        /* Permit in-process threads (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND) that inherit
         * Target seccomp + Landlock; deny fork-style clone() and all namespace/ptrace flags. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 8),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND), 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[0]))),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP | CLONE_PTRACE | CLONE_UNTRACED | CLONE_VFORK)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_ptrace
        HV_DENY_SYSCALL(__NR_ptrace),
#endif
#ifdef __NR_process_vm_readv
        HV_DENY_SYSCALL(__NR_process_vm_readv),
#endif
#ifdef __NR_process_vm_writev
        HV_DENY_SYSCALL(__NR_process_vm_writev),
#endif
#ifdef __NR_unshare
        HV_DENY_SYSCALL(__NR_unshare),
#endif
#ifdef __NR_setns
        HV_DENY_SYSCALL(__NR_setns),
#endif
#ifdef __NR_pidfd_open
        HV_DENY_SYSCALL(__NR_pidfd_open),
#endif
#ifdef __NR_pidfd_getfd
        HV_DENY_SYSCALL(__NR_pidfd_getfd),
#endif
#ifdef __NR_pidfd_send_signal
        HV_DENY_SYSCALL(__NR_pidfd_send_signal),
#endif
#ifdef __NR_kill
        HV_DENY_SYSCALL(__NR_kill),
#endif
#ifdef __NR_prctl
        HV_DENY_SYSCALL(__NR_prctl),
#endif
#ifdef __NR_seccomp
        HV_DENY_SYSCALL(__NR_seccomp),
#endif
#ifdef __NR_sendto
        /* Permit sendto() only with dest_addr == NULL (connected Broker IPC fd). */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendto, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, args[4]) + 4)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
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
    const char *profile = "(version 1)(deny default)(allow process-info-pidinfo)(allow mach-lookup)";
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
#if defined(__FreeBSD__)
    /* FreeBSD Capsicum allows creating an unconnected socket FD, but denies connect()/bind() with ECAPMODE. */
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
    ssize_t n = send(fd, buf, (size_t)len, MSG_NOSIGNAL);
    if (n == (ssize_t)len) return 0;
    return -1;
}

static int32_t hv_recv_exact(int fd, uint8_t *buf, uint32_t len) {
    if (fd < 0) return -1;
    ssize_t n = recv(fd, buf, (size_t)len, 0);
    if (n == (ssize_t)len) return 0;
    if (n == 0) return 1; /* Peer closed cleanly */
    return -1;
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

/* Validate relative path beneath prefix and strip prefix -> out_rel. */
static int hv_extract_rel_path(const char *prefix, const char *full_path, char *out_rel, size_t out_cap) {
    size_t plen = strlen(prefix);
    size_t flen = strlen(full_path);
    if (plen == 0 || flen <= plen) return -1;
    if (memcmp(full_path, prefix, plen) != 0) return -1;
    const char *rel = full_path + plen;
    while (*rel == '/') rel++;
    if (*rel == '\0') return -1;
    /* Reject any '..' traversal segment or embedded NUL. */
    const char *p = rel;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) {
            return -1;
        }
        while (*p != '\0' && *p != '/') p++;
        while (*p == '/') p++;
    }
    size_t rlen = strlen(rel);
    if (rlen + 1 > out_cap) return -1;
    memcpy(out_rel, rel, rlen + 1);
    return 0;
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
#if defined(__FreeBSD__) && defined(O_RESOLVE_BENEATH)
    return openat(dir_fd, rel, flags | O_NOFOLLOW | O_RESOLVE_BENEATH, mode);
#else
    return openat(dir_fd, rel, flags | O_NOFOLLOW, mode);
#endif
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
        if (errno == EXDEV || errno == ELOOP) return -2;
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

/* Write staged shadow file inside dir_fd; outputs relative target & shadow names into out_rel/out_stage. */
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
    int sn = snprintf(out_stage, (size_t)stage_cap, ".hv_stage.%d.%llu",
                      (int)getpid(), (unsigned long long)causal_id);
    if (sn <= 0 || (uint32_t)sn >= stage_cap) {
        return -1;
    }
    int sfd = -1;
#if defined(__APPLE__)
    /* Attempt APFS copy-on-write clone before overwriting, ignoring errors on non-APFS. */
    if (clonefileat(dir_fd, out_rel, dir_fd, out_stage, CLONE_NOFOLLOW) == 0) {
        sfd = hv_open_beneath(dir_fd, out_stage, O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (sfd >= 0) {
            if (ftruncate(sfd, 0) != 0) {
                close(sfd);
                (void)unlinkat(dir_fd, out_stage, 0);
                return -1;
            }
            (void)lseek(sfd, 0, SEEK_SET);
        } else {
            (void)unlinkat(dir_fd, out_stage, 0);
        }
    }
#endif
    if (sfd < 0) {
        sfd = hv_open_beneath(dir_fd, out_stage, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    }
    if (sfd < 0) {
        return -1;
    }
#if defined(__linux__) && defined(FICLONE)
    /* Attempt CoW reflink from existing file before overwriting, ignoring EOPNOTSUPP. */
    int orig_fd = hv_open_beneath(dir_fd, out_rel, O_RDONLY | O_CLOEXEC, 0);
    if (orig_fd >= 0) {
        (void)ioctl(sfd, FICLONE, orig_fd);
        if (ftruncate(sfd, 0) != 0) {
            close(orig_fd);
            close(sfd);
            (void)unlinkat(dir_fd, out_stage, 0);
            return -1;
        }
        (void)lseek(sfd, 0, SEEK_SET);
        close(orig_fd);
    }
#endif
    size_t off = 0;
    while (off < (size_t)data_len) {
        ssize_t n = write(sfd, data + off, (size_t)data_len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(sfd);
            (void)unlinkat(dir_fd, out_stage, 0);
            return -1;
        }
        off += (size_t)n;
    }
    (void)fsync(sfd);
    close(sfd);
    return 0;
}

int32_t hv_os_promote_staged(int32_t dir_fd, const char *stage_name, const char *target_rel) {
    if (renameat(dir_fd, stage_name, dir_fd, target_rel) != 0) {
        return -1;
    }
    (void)fsync(dir_fd);
    return 0;
}

int32_t hv_os_discard_staged(int32_t dir_fd, const char *stage_name) {
    if (stage_name[0] == '\0') return 0;
    if (unlinkat(dir_fd, stage_name, 0) != 0 && errno != ENOENT) {
        return -1;
    }
    return 0;
}

int32_t hv_os_delete_scoped(int32_t dir_fd, const char *prefix, const char *full_path) {
    char rel[HV_MAX_PATH_LEN];
    if (hv_extract_rel_path(prefix, full_path, rel, sizeof(rel)) != 0) {
        return -2;
    }
    if (unlinkat(dir_fd, rel, 0) != 0) {
        return -1;
    }
    (void)fsync(dir_fd);
    return 0;
}

/* Out-of-band Broker-exclusive human presence check.
 * Fails closed (-1 = auth_unavailable) when no Broker-owned /dev/tty or HID device exists. */
int32_t hv_os_request_live_human(uint64_t causal_id, const char *intent_label) {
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
    ssize_t r = read(g_hv_ipc.tty_fd, resp, sizeof(resp) - 1);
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

/* Broker-scoped TCP dial + send + recv bounded by net_allow allowlist.
 * Returns bytes received (>= 0), -2 if host:port not in net_allow, -1 on I/O error. */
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
    const char *colon = strrchr(host_port, ':');
    if (!colon || colon == host_port || colon[1] == '\0') {
        return -1;
    }
    char host[256];
    char port[32];
    size_t hlen = (size_t)(colon - host_port);
    size_t plen = strlen(colon + 1);
    if (hlen >= sizeof(host) || plen >= sizeof(port)) {
        return -1;
    }
    memcpy(host, host_port, hlen);
    host[hlen] = '\0';
    memcpy(port, colon + 1, plen + 1);

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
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
        return -1;
    }
    size_t sent = 0;
    while (sent < (size_t)data_len) {
        ssize_t n = send(fd, data + sent, (size_t)data_len - sent, MSG_NOSIGNAL);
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
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
    return (int64_t)total;
#else
    (void)allow_csv; (void)host_port; (void)data; (void)data_len; (void)out_resp; (void)resp_cap;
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

/* Direct fork + execv inside Broker (never invokes /bin/sh). */
int32_t hv_os_spawn_exec(const char *prog, const char *arg1) {
#if defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)
    if (!prog || prog[0] != '/') return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char *argv_exec[3];
        argv_exec[0] = (char *)prog;
        argv_exec[1] = (arg1 && arg1[0] != '\0') ? (char *)arg1 : NULL;
        argv_exec[2] = NULL;
        execv(prog, argv_exec);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
#else
    (void)prog; (void)arg1;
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

#endif /* _WIN32 */


