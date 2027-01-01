# Host-Worker Mode

Calling `fork()` inside a multi-threaded or GPU host process (such as a game engine or GUI app) is unsafe because only the calling thread survives while GPU drivers, locks, and background threads are left in an inconsistent state.

Host-worker mode solves this by spawning a standalone HV worker executable cleanly with `posix_spawn` (Unix) or `CreateProcessA` (Windows), or by linking an isolated worker library built with `--worker-entry <prefix>`.

## How It Works

1. The plain-H (or C) host spawns the HV worker executable via `std/hv_host.hln` or `runtime/hv_host.h`.
2. Two anonymous pipes are created and passed only to the worker's Broker process (`HV_HOST_RX_FD` / `HV_HOST_TX_FD` on Unix with `FD_CLOEXEC`; `HV_HOST_IPC` on Windows with non-inheritable Broker handles).
3. When the worker executes `_hv_entry`, it verifies HVBC, reads the host pipe handles into Broker globals, clears the environment variables, and forks its locked-down Target child.
4. During `fork()`, the Target immediately closes the host pipe descriptors. Only the Broker can talk to the host.
5. Target code exchanges binary frames with the host through `hv.host_send` and `hv.host_recv`. Each relay through the Broker is recorded in the Causal Ledger.

## Framed Wire Format (`HvHostMsgHdr`)

Messages between the host and the worker Broker use a 16-byte header defined in `runtime/hv_host.h`:

```c
#define HV_HOST_MSG_MAGIC     0x4856484DU
#define HV_HOST_MSG_MAX_BYTES 65536U

typedef struct HvHostMsgHdr {
    uint32_t magic;
    uint32_t msg_type;
    uint32_t len;
    uint32_t reserved;
} HvHostMsgHdr;
```

Payloads are raw byte slices up to `65536` bytes per frame, preserving embedded NUL bytes.

## C Host API (`runtime/hv_host.h`)

```c
typedef struct HvHostConn {
    int64_t proc_handle; /* pid_t on Unix, HANDLE on Windows */
    int64_t tx_handle;   /* Host -> Worker Broker */
    int64_t rx_handle;   /* Worker Broker -> Host */
} HvHostConn;

int32_t hv_os_host_spawn(const char *worker_path, const char *arg1, HvHostConn *out_conn);
int32_t hv_os_host_spawn_verified(const char *worker_path, const char *arg1, const char *trust_pubkey_hex, HvHostConn *out_conn);
int32_t hv_os_host_send(const HvHostConn *conn, uint32_t msg_type, const uint8_t *data, uint32_t len);
int64_t hv_os_host_recv(const HvHostConn *conn, uint32_t *out_msg_type, uint8_t *out_buf, uint32_t cap);
int32_t hv_os_host_close(HvHostConn *conn);
```

`hv_os_host_spawn_verified` (and `hv_host.spawn_verified` in `std/hv_host.hln`) passes `HV_TRUST_PUBKEY` strictly in the spawned worker's environment block without mutating process-global environment variables. `hv_os_host_recv` returns the payload length (`>= 0`) on success, `-1` on EOF or error, and `-2` if the frame exceeds `cap`. `hv_os_host_close` closes both pipes, waits for the worker to exit, and returns its exit code.

## Plain-H Host API (`std/hv_host.hln`)

Import `std/hv_host` and link `hv_os.o` into your plain-H host:

```ruby
import "std/hv_host" as host

def main() -> I32
  wr = host.spawn("./worker", "")
  match wr
  when .err(msg)
    puts("spawn failed: #{msg}")
    return 1
  when .ok(w_init)
    w = w_init
    req = Array[U8].new()
    req.push(0x41)
    req.push(0x00)
    req.push(0x42)
    _ = w.send(77, req.as_slice)
    rr = w.recv()
    match rr
    when .ok(frame)
      puts("reply type=#{frame.msg_type} len=#{frame.data.len}")
    when .err(err_msg)
      puts("recv failed: #{err_msg}")
    end
    return w.close()
  end
end
```

## Target-Side Worker API (`std/hv.hln`)

Inside the isolated HV worker, Target code calls:

- `hv.host_send(msg_type: U32, data: Slice[U8]) -> Result[Unit, HvErr]`
- `hv.host_recv(out_msg_type: Ptr[U32]) -> Result[Array[U8], HvErr]`

Both route over the Target-to-Broker IPC channel (`IpcOp.host_send` / `IpcOp.host_recv`). If the worker was not spawned by a host (`hv_os_broker_has_host() != 1`), the Broker logs a denied entry in the Ledger and returns `HvErr.io_error`.

## Building Worker Libraries (`--worker-entry <prefix>`)

When you need to package a worker as a shared or static library without exporting `main()`, pass `--worker-entry <prefix>` to `hvc build`:

```sh
hvc build --attest --worker-entry mod_a worker.hlv -o libmod_a.so
hvc build --attest --worker-entry mod_b worker.hlv -o libmod_b.a
```

- Output ending in `.a` or `.lib` invokes `hlc --static-lib`. Any other extension invokes `hlc --shared`.
- No `main` symbol is exported.
- The entry function is exported as `<prefix>_run() -> I32`, which runs `hv_rt_boot_and_run_with_note` from the precompiled `libhv_runtime.a` (`--symbol-prefix _hvrt_`, isolating internal `std/binary` and `hv_types` symbols from host or peer worker libraries) with the worker's namespaced HVBC symbols.
- Embedded policy section accessors are exported as `<prefix>_hv_bc_ptr`, `<prefix>_hv_bc_len`, `<prefix>_hv_note_ptr`, and `<prefix>_hv_note_len` so multiple worker libraries can be linked into one binary without symbol collisions.

For a real-world reference speaking the 16-byte `HVHM` binary IPC protocol from a plain-H host with native GUI/TUI dashboards, see `hl_prism` (`src/hv_host.hln` + `src/prism_worker.hlv`) in [`hlangdev/hllibs`](https://github.com/hlangdev/hllibs).
