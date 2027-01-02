/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 The H Project Contributors
 *
 * Host-Broker embeddable worker IPC API for multi-threaded and GPU hosts.
 * Spawns standalone HV worker binaries via posix_spawn (Unix) or CreateProcessA
 * (Windows) without calling fork() inside the host process.
 */
#ifndef HV_HOST_H
#define HV_HOST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HV_HOST_MSG_MAGIC 0x4856484DU
#define HV_HOST_MSG_MAX_BYTES 65536U

typedef struct HvHostMsgHdr {
    uint32_t magic;
    uint32_t msg_type;
    uint32_t len;
    uint32_t reserved;
} HvHostMsgHdr;

typedef struct HvHostConn {
    int64_t proc_handle; /* pid_t on Unix, HANDLE cast to int64_t on Windows */
    int64_t tx_handle;   /* Host -> Worker Broker write fd/HANDLE */
    int64_t rx_handle;   /* Worker Broker -> Host read fd/HANDLE */
} HvHostConn;

/* Spawn an HV worker binary and establish framed Broker IPC. Returns 0 on success. */
int32_t hv_os_host_spawn(const char *worker_path, const char *arg1, HvHostConn *out_conn);

/* Spawn an HV worker binary with pinned Ed25519 signer trust enforcement (HV_TRUST_PUBKEY).
 * expected_pubkey_hex must be a 64-character hex Ed25519 public key. Returns 0 on success. */
int32_t hv_os_host_spawn_verified(
    const char *worker_path,
    const char *arg1,
    const char *expected_pubkey_hex,
    HvHostConn *out_conn
);

/* Send a framed binary message (len <= HV_HOST_MSG_MAX_BYTES) to the worker Broker. */
int32_t hv_os_host_send(const HvHostConn *conn, uint32_t msg_type, const uint8_t *data, uint32_t len);

/* Receive a framed binary message from the worker Broker.
 * Returns payload length (>= 0) on success, -1 on EOF/error, -2 if payload > cap. */
int64_t hv_os_host_recv(const HvHostConn *conn, uint32_t *out_msg_type, uint8_t *out_buf, uint32_t cap);

/* Close host IPC handles, wait for the worker to exit, and return its exit code. */
int32_t hv_os_host_close(HvHostConn *conn);

#ifdef __cplusplus
}
#endif

#endif /* HV_HOST_H */
