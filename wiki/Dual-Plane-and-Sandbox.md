# Dual-Plane and Sandbox

Every HV binary links a privileged entry point (`_hv_entry`, implemented by `hv_boot_and_run` in `runtime/hv_broker.hln`) alongside the compiled user program and its embedded `.rodata.hv_bc` policy image and `.note.hv` lineage record.

## The 4-Step `_hv_entry` Boot Sequence

Before user `main()` runs, `_hv_entry` executes four steps in order:

1. **Bytecode and lineage verification:** The embedded `@[nogc]` verifier checks `.rodata.hv_bc` in a single pass and validates the embedded 192-byte `.note.hv` manifest (magic, version, `hvbc_blake3`, and RFC 8032 Ed25519 signature when attested). If validation fails, the process exits immediately with code `126`.
2. **Broker arena and IPC setup:** The runtime allocates an anonymous shared-memory payload buffer (`128 KiB`) and a descriptor/IPC channel (`AF_UNIX` `SOCK_SEQPACKET` on Linux/FreeBSD, `SOCK_DGRAM` fallback on macOS, or anonymous pipes + file mapping on Windows). On POSIX, it also probes pre-fork FIDO2 HID (`hidraw`/`uhid`) and `/dev/tty` handles and duplicates them to high Broker-only descriptors (`>= 64`); on Windows it opens non-inheritable `CONIN$`/`CONOUT$` handles. If spawned by a host process, it loads the host pipe handles from the environment.
3. **Plane fork:** The process splits into the Broker parent and the Target child (`fork()` on POSIX; `CreateProcessA`/`CreateProcessAsUserA` with Job Object and Restricted Token on Windows). The Target closes the Broker IPC socket, the Broker-exclusive FIDO2 HID and `/dev/tty` descriptors, and any host pipe descriptors. The Broker closes the Target IPC end.
4. **Target kernel lockdown:** Inside the Target, the runtime calls `hl_gc_init()` first so H's garbage collector records stack bounds before `/proc/self/maps` becomes unreachable under Linux `seccomp-bpf`. It then applies the OS kernel sandbox and jumps to user `main()`.

When user `main()` returns, the Target sends `IpcOp.shutdown` so the Broker discards any uncommitted staged files and waits for the Target's exit code. If the Target crashes or disconnects unexpectedly, the Broker rolls back all uncommitted staged descriptors before exiting.

## Platform Isolation Matrix

| Platform | Target sandbox | Path scope enforcement | `EffectMode.staged` backing | Out-of-band `live_human` |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | `seccomp-bpf` + Landlock LSM (ABI v1 to v3+) with `PR_SET_NO_NEW_PRIVS` | `openat2` (`RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`) | Extent-preserving `FICLONE` reflink (`btrfs`/`xfs`), or sibling shadow file + `renameat` + `fsync` | Pre-fork Broker FIDO2 `hidraw` / `/dev/tty` (fails closed when headless) |
| **FreeBSD** (`x86_64`) | Capsicum (`cap_enter`, `cap_rights_limit` on IPC fd) | `openat` (`O_NOFOLLOW \| O_RESOLVE_BENEATH`) | Extent-preserving `copy_file_range()` (native ZFS Block Cloning), or sibling shadow file + `renameat` + `fsync` | Pre-fork Broker FIDO2 `uhid` / `/dev/tty` (fails closed when headless) |
| **macOS** (`arm64`) | Seatbelt (`sandbox_init` deny-default profile) | Broker-held directory fd + `openat` (`O_NOFOLLOW`) | Extent-preserving APFS `clonefileat` + `renameat` + `fsync` (sibling shadow fallback) | Pre-fork Broker `/dev/tty` (fails closed when headless) |
| **Windows** (`x86_64`) | Restricted Token (`DISABLE_MAX_PRIVILEGE`) + Job Object (`ActiveProcessLimit=1`, `UILIMIT_ALL`) + `ProcessStrictHandleCheckPolicy` + `DisallowWin32kSystemCalls` | Canonicalized directory scope, blocks `..`, drive letters, NTFS ADS, and reparse points | Sibling shadow file + `MoveFileExA(MOVEFILE_REPLACE_EXISTING \| MOVEFILE_WRITE_THROUGH)` | Pre-fork non-inheritable Broker `CONIN$`/`CONOUT$` (fails closed when headless) |

On Linux, `hv_apply_linux_seccomp()` denies ambient `open`/`openat`/`openat2`, `socket`/`connect`/`bind`/`listen`/`accept`, `io_uring_*`, `memfd_create`/`memfd_secret`, `execve`/`execveat`, `fork`/`vfork`, `unshare`/`setns`, `mount`/`chroot` (plus `open_tree`/`move_mount`/`fsopen`/`fsconfig`/`fsmount`/`fspick`/`mount_setattr`), `bpf`, `userfaultfd`, `keyctl`, `ptrace`, `process_vm_*`, `kill`/`tkill`, `pidfd_*`, `setuid`/`setgid`/`personality`, `prctl`, `seccomp`, and unconnected `sendto` calls (`dest_addr != NULL`). `tgkill` is permitted only when targeting the Target's own thread group (required by `pthread_kill` and multi-threaded GC), blocking cross-process signals.

Every IPC request path and payload is copied out of shared memory into Broker-private `@[nogc]` memory once before path checks, `net_allow` checks, Shannon entropy inspection, writes, or Causal Ledger hashing, preventing multi-threaded Target TOCTOU races on shared memory.

To let multi-threaded workloads run inside the locked-down Target without opening process creation, Linux returns `ENOSYS` for `clone3` (so libc falls back to `clone`) and BPF-verifies `clone` flags:

- Allowed: threads with `CLONE_VM | CLONE_THREAD | CLONE_SIGHAND` and zero namespace, ptrace, or vfork flags. Spawned threads inherit the Target's `seccomp-bpf` filter and Landlock ruleset.
- Denied (`EPERM`): fork-style `clone()`, `CLONE_VFORK`, `CLONE_PTRACE`, `CLONE_UNTRACED`, and all `CLONE_NEW*` namespace flags.

If kernel lockdown fails on any platform, `hv_boot_and_run` aborts with exit code `126` before running user code.

## Binary-Safe `Slice[U8]` Capability Helpers

The Broker IPC layer carries raw byte counts alongside the shared-memory payload buffer. In addition to `String`-based helpers (`Fs.read`, `Fs.write`, `Net.send`), `std/hv.hln` provides binary-safe helpers that preserve embedded NUL (`0x00`) bytes:

- `Fs.read_bytes(ctx, path)` returns `Result[Array[U8], HvErr]`.
- `Fs.write_bytes(ctx, path, data: Slice[U8])` returns `Result[Unit, HvErr]`.
- `Net.send_bytes(ctx, host_port, payload: Slice[U8])` returns `Result[Array[U8], HvErr]`.
- `Net.listen_bytes(ctx, bind_host_port, reply: Slice[U8])` returns `Result[Array[U8], HvErr]`.

Use these whenever reading or sending compressed archives, images, wire frames, or arbitrary binary blobs.

## Explicit Limits

HV depends on the host OS kernel for memory separation and syscall filtering. A kernel privilege escalation exploit or a local `root`/Administrator attacker with `ptrace` or memory access to the Broker can bypass enforcement. A compromised Target can still burn CPU or hang its own thread; HV protects external integrity and containment rather than Target liveness.
