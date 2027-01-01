# Dual-Plane and Sandbox

Every HV binary links a privileged entry point (`_hv_entry`, exported as `hv_rt_boot_and_run_with_note` from the precompiled `@[nogc]` archive `libhv_runtime.a` / `hv_runtime.lib`, built from `runtime/hv_broker.hln` with `--symbol-prefix _hvrt_`) alongside the compiled user program (which imports lightweight `runtime/hv_ipc` via `std/hv.hln`) and its embedded `.rodata.hv_bc` policy image and `.note.hv` lineage record.

## The 4-Step `_hv_entry` Boot Sequence

Before user `main()` runs, `_hv_entry` executes four steps in order:

1. **Bytecode and lineage verification:** The embedded `@[nogc]` verifier checks `.rodata.hv_bc` in a single pass (including BLAKE3 over header `[0..24)` + payload `[32..total_len)`) and validates the embedded 192-byte `.note.hv` manifest (magic, version, `hvbc_blake3`, optional `HV_TRUST_PUBKEY` signer pin, and RFC 8032 Ed25519 signature when attested). If validation fails, the process exits immediately with code `126`.
2. **Broker arena, IPC, and audit setup:** The runtime allocates an anonymous shared-memory payload buffer (`128 KiB`) and a descriptor/IPC channel (`AF_UNIX` `SOCK_SEQPACKET` with `FD_CLOEXEC` on Linux/FreeBSD, `SOCK_STREAM` on macOS for reliable EOF on Target exit/crash, or anonymous pipes + file mapping on Windows). If `HV_LEDGER_OUT=<path>` is set, the Broker opens a Broker-only audit file, writes the 8-byte `HVLG\x04\x00\x00\x00` header (flushing exact 64-byte `LedgerEntry` records whenever the 256-entry ring buffer fills and on Broker exit), and optionally opens an Ed25519-signed `"HVCP"` checkpoint sidecar (`HV_LEDGER_SIGN=1` / `HV_LEDGER_CHECKPOINT`); open/write failures fail closed with exit `126`. On POSIX, it also probes pre-fork FIDO HID (`hidraw`/`uhid`) and `/dev/tty` handles and duplicates them to high Broker-only descriptors (`>= 64`); on Windows it opens non-inheritable `CONIN$`/`CONOUT$` handles. If spawned by a host process, it loads the host pipe handles from the environment.
3. **Plane fork:** The process splits into the Broker parent and the Target child (`fork()` on POSIX; `CreateProcessA`/`CreateProcessAsUserA` with Job Object and fail-closed Restricted Token on Windows). The Target closes the Broker IPC socket, the Broker-exclusive FIDO HID, `/dev/tty`, and `HV_LEDGER_OUT` descriptors, and any host pipe descriptors. The Broker closes the Target IPC end (`Process.spawn` also closes Broker descriptors explicitly in `hv_os_spawn_exec` alongside `FD_CLOEXEC`).
4. **Target kernel lockdown:** Inside the Target, the runtime calls `hl_gc_init()` first so H's garbage collector records stack bounds before `/proc/self/maps` becomes unreachable under Linux `seccomp-bpf`. It then applies the OS kernel sandbox and jumps to user `main()`.

When user `main()` returns, the Target sends `IpcOp.shutdown` so the Broker discards any uncommitted staged files, flushes any pending `HV_LEDGER_OUT` entries, and waits for the Target's exit code. If the Target crashes or disconnects unexpectedly, the Broker rolls back all uncommitted staged descriptors before exiting.

## Platform Isolation Matrix

| Platform | Target sandbox | Path scope enforcement | `EffectMode.staged` backing | Out-of-band `live_human` |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | Default-deny `seccomp-bpf` syscall allowlist (`SECCOMP_RET_ERRNO(EPERM)` default) + Landlock LSM (ABI v1 to v3+) with `PR_SET_NO_NEW_PRIVS` | `openat2` (`RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`) + component-by-component `O_NOFOLLOW \| O_DIRECTORY` parent-FD walk (`hv_resolve_parent_beneath`) | Extent-preserving `FICLONE` reflink (`btrfs`/`xfs`), or sibling shadow file + `renameat` + `fsync` | Pre-fork Broker FIDO U2F `hidraw` / `/dev/tty` (fails closed when headless) |
| **FreeBSD** (`x86_64`) | Capsicum (`cap_enter`, `cap_rights_limit` on IPC fd) | `openat` (`O_NOFOLLOW \| O_RESOLVE_BENEATH`) + component-by-component `O_NOFOLLOW \| O_DIRECTORY` walk | Extent-preserving `copy_file_range()` (native ZFS Block Cloning), or sibling shadow file + `renameat` + `fsync` | Pre-fork Broker FIDO U2F `uhid` (`HV_FIDO_HID_DEV`) / `/dev/tty` (fails closed when headless) |
| **macOS** (`arm64`) | Seatbelt `(target self)` deny-default profile (no blanket `mach-lookup`) | Broker-held directory fd + component-by-component `O_NOFOLLOW \| O_DIRECTORY` parent-FD walk | Extent-preserving APFS `clonefileat` + `renameat` + `fsync` (sibling shadow fallback) | Pre-fork Broker `/dev/tty` (fails closed when headless) |
| **Windows** (`x86_64`) | Fail-closed `CreateRestrictedToken` (`DISABLE_MAX_PRIVILEGE`) + Job Object (`ActiveProcessLimit=1`, `UILIMIT_ALL`) + `ProcessStrictHandleCheckPolicy` + `DisallowWin32kSystemCalls` | Canonicalized directory scope, blocks `..`, drive letters, NTFS ADS, and intermediate/leaf reparse points | Sibling shadow file + `MoveFileExA(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)` | Pre-fork non-inheritable Broker `CONIN$`/`CONOUT$` (fails closed when headless) |

On Linux, `hv_apply_linux_seccomp()` installs a **default-deny syscall allowlist** (`SECCOMP_RET_ERRNO(EPERM)` for every syscall not explicitly permitted, mirroring FreeBSD Capsicum semantics). Ambient filesystem opens (`open`/`openat`/`openat2`), socket creation and connection (`socket`/`connect`/`bind`/`listen`/`accept`), `io_uring_*`, `memfd_create`, `execve`/`execveat`, `fork`/`vfork`, `unshare`/`setns`, `mount`/`chroot`, `bpf`, `userfaultfd`, `keyctl`, `ptrace`, `process_vm_*`, `kill`/`tkill`, `pidfd_*`, `set*uid`/`set*gid`, `personality`, `prctl`, and `seccomp` are all rejected by default, and `sendto` is permitted only on connected sockets (`dest_addr == NULL`). Strict `W^X` is enforced by rejecting `PROT_EXEC` on both `mmap` and `mprotect`. `tgkill` is permitted only when targeting the Target's own thread group (`self_tgid` with zero upper 32 bits, required by `pthread_kill` and multi-threaded GC), blocking cross-process signals.

Every IPC request path and payload is copied out of shared memory into Broker-private `@[nogc]` memory once before path checks, embedded-NUL (`0x00`) path/host/arg rejection, `net_allow` checks, windowed Shannon entropy inspection, writes, or Causal Ledger hashing, preventing multi-threaded Target TOCTOU races and C-string truncation mismatches.

To let multi-threaded workloads run inside the locked-down Target without opening process creation, Linux returns `ENOSYS` for `clone3` (so libc falls back to `clone`) and BPF-verifies `clone` flags (including zero upper 32 bits):

- Allowed: threads with `CLONE_VM | CLONE_THREAD | CLONE_SIGHAND` and zero namespace, ptrace, or vfork flags. Spawned threads inherit the Target's `seccomp-bpf` filter and Landlock ruleset.
- Denied (`EPERM`): fork-style `clone()`, `CLONE_VFORK`, `CLONE_PTRACE`, `CLONE_UNTRACED`, and all `CLONE_NEW*` namespace flags.

If kernel lockdown fails on any platform (including Windows `CreateRestrictedToken` errors), `_hv_entry` aborts with exit code `126` before running user code.

## Filesystem Metadata and Binary-Safe Capability Helpers

The Broker IPC layer carries raw byte counts alongside the shared-memory payload buffer. In addition to `String`-based helpers (`Fs.read`, `Fs.write`, `Fs.delete`, `Net.send`, `Net.dial`, `Net.listen`), `std/hv.hln` provides structured filesystem queries and binary-safe helpers that preserve embedded NUL (`0x00`) bytes:

- `Fs.stat(ctx, path)` returns `Result[FsStatInfo, HvErr]` (24-byte `@[repr(C)]` metadata struct under `Cap.fs_read`).
- `Fs.list_dir(ctx, path)` returns `Result[Array[String], HvErr]` (scoped directory entries under `Cap.fs_read`).
- `Fs.read_bytes(ctx, path)` returns `Result[Array[U8], HvErr]`.
- `Fs.write_bytes(ctx, path, data: Slice[U8])` returns `Result[Unit, HvErr]`.
- `Net.send_bytes(ctx, host_port, payload: Slice[U8])` returns `Result[Array[U8], HvErr]`.
- `Net.listen_bytes(ctx, bind_host_port, reply: Slice[U8])` returns `Result[Array[U8], HvErr]`.

Use these whenever reading or sending compressed archives, images, wire frames, or arbitrary binary blobs.

## Explicit Limits

HV depends on the host OS kernel for memory separation and syscall filtering. A kernel privilege escalation exploit or a local `root`/Administrator attacker with `ptrace` or memory access to the Broker can bypass enforcement. A compromised Target can still burn CPU or hang its own thread; HV protects external integrity and containment rather than Target liveness.
