# Changelog

All notable changes to HV ("H Vigil") (`hv-lang`) are documented in this file.

## [0.0.2] - 2026-12-21

### Added
- Embeddable host-Broker worker mode for multi-threaded and GPU hosts (such as plain-H game engines): pure-C header `runtime/hv_host.h` and pure-H host module `std/hv_host.hln` using `posix_spawn` (Unix) / `CreateProcessA` (Windows) with framed binary IPC (`HvHostMsgHdr`, up to 64 KiB/frame), Broker-only pipe isolation (`IpcOp.host_send` / `IpcOp.host_recv`, closed in Target on fork), Causal Ledger logging, Target helpers `hv.host_send` / `hv.host_recv`, and `hvc build --worker-entry <prefix>` for namespaced shared/static worker libraries without `main()`.
- Pass-through compiler flags in `hvc`: `-O0`/`-O1`/`-O2`/`-O3` (default `-O2`), repeatable `-I <dir>`, `-L <dir>`, `-l <lib>`, and extra `.o`/`.a`/`.obj`/`.lib` object inputs (`compiler/main.hln`, `compiler/emit.hln`).
- Strict attestation verification flag `hvc inspect-bc <binary> --verify-note` returning exit `126` if `.note.hv` is missing or invalid (`compiler/main.hln`, `compiler/hvbc_gen.hln`).
- Binary-safe `Slice[U8]` capability helpers preserving embedded NUL bytes: `Fs.read_bytes`, `Fs.write_bytes`, and `Net.send_bytes` (`std/hv.hln`, `compiler/parser.hln`, `compiler/emit.hln`).
- Permanent 7-test Linux adversarial security suite in `tests/adversarial_sandbox.sh` wired into `make test`.
- HVBC verifier bounds/overflow/opcode/jump/action regression tests (`tests/hvbc_test.hln`) and E2E tests for `Event.ipc_burst` cadence throttling, transitive `.hln` FFI guards with `-I`/`-O3`/`--verify-note`, and binary-safe `Slice[U8]` round-trips (`tests/e2e_dual_plane.sh`).
- Added `BENCHMARKS.md` with full 20-benchmark (`hbench` `01_sieve`–`20_mt_binary_trees`) comparison results for HV against C, H, and V plus isolated dual-plane boot overhead measurements.

### Fixed
- Reject non-empty ELF64 static constructor sections (`.init_array`, `.preinit_array`, `.ctors`, `SHT_INIT_ARRAY`, `SHT_PREINIT_ARRAY`) in linked `.o` objects and `.a` archives under `--policy=strict` (`compiler/hvbc_gen.hln`, `compiler/emit.hln`).
- Verify `.note.hv` version and BLAKE3 attestation commitment (`--attest`) in `hvc inspect-bc --verify-note` (`compiler/hvbc_gen.hln`), exiting `126` on tamper.
- Negative spec regression coverage for `@[ambient_caps]` strict vs audit policy, untrusted `for` loops, finite `match`/`if` branch budgets, default `0` residual bits on `EffectMode.immediate`, implicit provenance widening, standalone `hv.host_send`/`hv.host_recv` fail-closed behavior, tampered `.note.hv` rejection, and `.init_array` rejection (`tests/flow_test.hln`, `tests/e2e_dual_plane.sh`).
- Include `runtime/*.h` (`runtime/hv_host.h`) in Unix (`scripts/package-unix.sh`) and Windows (`.github/workflows/release.yml`) release archives.
- Parse bare unquoted H imports (`import codec`, `import foo as f`) in `compiler/flow.hln` (`extract_import_path`) so transitive unannotated `extern "C"` declarations inside imported `.hln` libraries (such as `hl_zip`) cannot bypass `--policy=strict`.
- Overflow-safe table-size bounds checks in `runtime/hv_verifier.hln` (`compute_layout`) preventing `Usize` wrap-around on malformed `ro_str_size` / table counts.
- Recursive (cycle-safe) transitive `.hln` import FFI scanning across `.`, entry directory, and `-I` include paths in `compiler/flow.hln`.
- Pre-initialize H GC stack bounds (`hl_gc_init()`) in the Target child immediately after `fork()` and before `hv_os_lockdown_target()` in `runtime/hv_broker.hln`, preventing glibc `pthread_getattr_np()` from failing on `/proc/self/maps` under Linux `seccomp-bpf` during heavy GC workloads.
- Permit strictly in-process `clone(CLONE_VM | CLONE_THREAD | CLONE_SIGHAND)` worker threads (with zero namespace/ptrace/vfork flags, inheriting Target `seccomp-bpf` + Landlock) on Linux by returning `ENOSYS` for `clone3` and BPF-verifying `clone` flags in `runtime/hv_os.c`, while keeping `fork()`, `vfork()`, and namespace escapes denied.
- Added E2E 8 regression test in `tests/e2e_dual_plane.sh` exercising repeated GC tree allocations inside the locked-down Target sandbox.

## [0.0.1] - 2026-12-21

### Added
- Self-hosted `hvc` compiler (`compiler/`), `@[nogc]` HVBC verifier/VM (`runtime/hv_verifier.hln`, `runtime/hv_vm.hln`), BLAKE3 (`runtime/hv_blake3.hln`), Dual-Plane Broker/Target runtime (`runtime/hv_broker.hln`, `runtime/hv_os.c`), and capability stdlib (`std/hv.hln`).
- Quantitative provenance analysis (`pc_bits` and `@[opaque]` `res_bits`), Deterministic Capability Automata (`DCA`), 64-byte Causal Ledger, CoW staged commits with Shannon entropy-delta inspection, and Broker-exclusive `/dev/tty` `CausalAuth.live_human` channel.
- Language specification (`SPEC.md` Draft v0.0.1), reference examples (`examples/service_guard.hlv`, `examples/staged_demo.hlv`), unit suites, and live dual-plane E2E test suite (`tests/e2e_dual_plane.sh`).
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) covering Linux `x86_64`, macOS `arm64`, and Windows `x86_64`, plus 5-target release packaging workflow (`.github/workflows/release.yml` for Linux `x86_64`/`aarch64`, macOS `arm64`, FreeBSD `x86_64`, and Windows `x86_64`).
- Prebuilt release installers (`scripts/install.sh` for Unix and `scripts/install.ps1` for Windows PowerShell) with `SHA256SUMS.txt` verification and Unix packager (`scripts/package-unix.sh`).
- Windows `x86_64` dual-plane Broker/Target runtime in `runtime/hv_os.c` (Job Object `ActiveProcessLimit=1` + `UILIMIT_ALL`, Restricted Token, `SetProcessMitigationPolicy` Win32k lockdown, anonymous pipes + shared memory, reparse-point-safe scoped filesystem, `MoveFileExA` staged commits, Winsock2 `Net.send`, `BCryptGenRandom`) and MSVC section/compiler support in `compiler/emit.hln`.
- Mach-O / generic binary fallback in `hvc inspect-bc` (`compiler/hvbc_gen.hln`) alongside ELF64 section inspection.
- APFS `clonefileat` copy-on-write staging support and `SO_NOSIGPIPE` socket handling on macOS in `runtime/hv_os.c`.
- Additional Target kernel sandbox enforcement probes (`io_uring_setup`, `memfd_create`, `fork`) and standalone installed `hvc` E2E verification.
- Repository OpenGraph social preview image (`assets/og-preview.png`).

### Changed
- Hardened Linux `seccomp-bpf` Target lockdown in `runtime/hv_os.c` to deny ambient `io_uring_*`, `memfd_create`, `clone`/`clone3`/`fork`/`vfork`, `process_vm_*`, `unshare`/`setns`, `mount`/`chroot`, `bpf`, `userfaultfd`, `keyctl`, `kill`, `pidfd_*`, `prctl`, `seccomp`, filesystem metadata/link syscalls, and unconnected `sendto` calls (`dest_addr != NULL`).
- Hardened Linux Landlock (`abi >= 1`..`3`), FreeBSD Capsicum, and unsupported-platform checks in `runtime/hv_os.c` to fail closed on enforcement errors.
- Replaced shell-interpolated `cc` and `hlc` invocations in `compiler/emit.hln` with direct `std/process.run_argv` execution and automatic runtime/std root resolution relative to `hvc`'s executable path (`$(PREFIX)/share/hv-lang`).
- Updated `README.md`, `h.toml`, and `Makefile` references from `hlvigil` to `hv-lang` and aligned README platform support descriptions with implemented backends.
