# Changelog

All notable changes to HV ("H Vigil") (`hv-lang`) are documented in this file.

## [Unreleased]

## [0.1.1] - 2026-12-26

### Added
- **Pinned signer verification & host-worker attestation:** `_hv_entry` enforces optional `HV_TRUST_PUBKEY` (64-hex Ed25519 public key), exiting with code `126` on mismatch, malformed key, or unattested binary; added `hv_host.spawn_verified` (`std/hv_host.hln`) and `hv_os_host_spawn_verified` (`runtime/hv_host.h`, `runtime/hv_os.c`).
- **CTAP2 CBOR `GetAssertion` + Ed25519 verification:** Added CTAPHID (`0x90`, keepalive `0xBB`, continuation packets) and CBOR `authenticatorGetAssertion` (`0x02`) wire framing in `runtime/hv_os.c`, paired with `UP` flag (`0x01`) and Ed25519 signature verification over `authData || clientDataHash` in `runtime/hv_broker.hln` (`HV_FIDO_PUBKEY`, `HV_FIDO_CRED_ID`, `HV_FIDO_RP_ID`, falling back to U2F touch presence when unconfigured; tested via live `socketpair` CTAPHID+CBOR mock and Ed25519 unit vectors without physical USB hardware in CI).
- **Transparent chunked streaming IPC beyond `128 KiB`:** Added `stream_read_next`, `stream_write_next`, `stream_net_write`, and `stream_net_read` in `runtime/hv_ipc.hln`, `runtime/hv_os.c`, `runtime/hv_broker.hln`, and `std/hv.hln` for `Fs.read*`, `Fs.write*` (with 256-byte cross-chunk overlap windowed entropy inspection), and `Net.send*`.
- **Multi-argument process spawning:** Added `Process.spawn_argv` and `Process.spawn_argv_env` (`compiler/parser.hln`, `compiler/emit.hln`, `std/hv.hln`, `runtime/hv_broker.hln`, `runtime/hv_os.c`) with Broker-side `HV_*` environment scrubbing before child `exec`.
- **Multi-file `.hlv` module imports:** Added recursive `.hlv` import resolution and lowering in `compiler/flow.hln` and `compiler/emit.hln`, preserving cross-module `T~Origin`, `@[sanitizer]`, `@[sensitive]`, `@[auth]`, `@[max_branch_bits]`, `@[max_residual_bits]`, `@[opaque]`, globally rebased `intent_id`s, `.note.hv` source Merkle inclusion, and both `--backend=llvm` and `--backend=c11`.
- **Signed ledger checkpoints & `hvc inspect-ledger`:** Added `HV_LEDGER_SIGN=1` / `HV_LEDGER_CHECKPOINT=<path>` 160-byte Ed25519-signed `"HVCP"` checkpoint sidecar (`<ledger>.sig`) over the running BLAKE3 entry chain while preserving the `8B + N*64B` `.hvlg` layout, plus `hvc inspect-ledger [--json] [--verify] [--sig <file>] [--pubkey <hex>]` (`compiler/hvbc_gen.hln`, `compiler/main.hln`).
- **`hvc run` and `hvc test` subcommands:** Added build-and-run (`hvc run`) and dual-plane test discovery/execution (`hvc test <file.hlv|dir>`) in `compiler/emit.hln` and `compiler/main.hln`.
- **Direct `.hlv` -> `HVGM` guest compiler:** Added `compiler/guest_emit.hln` plus `hvc build-guest` and `hvc inspect-guest` (`compiler/main.hln`) compiling a safe pure/integer `.hlv` subset (multi-function recursion via linear-memory stack `r31`, control flow, arithmetic/bitwise/logic, linear memory ops, `const_copy`, `taint_widen`, `get_origin`, `host_*` calls, `@[max_branch_bits]`, `@[max_residual_bits]`) directly to verified `HVGM` v1 bytecode.
- **TCB fuzzing & cross-platform adversarial CI suites:** Added deterministic TCB fuzzing (`tests/fuzz_tcb_test.hln` covering `verify_hvbc`, `verify_note_hv`, `verify_hvgm`, SSRF IP guard, CTAP2 Ed25519, and `build-guest`), extended `tests/e2e_dual_plane.sh` with E2E 26–34, added `tests/adversarial_macos.sh` (Seatbelt `(target self)`) and `tests/e2e_windows.ps1` (Job Object `ActiveProcessLimit=1`, NTFS junction/ADS/drive-letter blocks, streaming I/O, signed ledger, guest VM), extended `tests/adversarial_sandbox.sh` for FreeBSD Capsicum and macOS dispatch, and wired all suites into `.github/workflows/ci.yml` and `.github/workflows/release.yml`.

### Fixed
- **Target multi-threaded IPC & provenance safety:** Added a Target-side IPC mutex (`pthread_mutex_t` / `SRWLOCK`) around shared-memory IPC round-trips and moved dynamic provenance widening (`hv_set_dynamic_flow` / `hv_clear_dynamic_flow`) into thread-local storage (`_Thread_local` / `__declspec(thread)`) (`runtime/hv_os.c`, `runtime/hv_ipc.hln`, `std/hv.hln`).
- **DNS-rebinding / SSRF IP guard:** Filtered post-resolution IPs on domain-name `net_allow` targets in `runtime/hv_os.c`, rejecting loopback, RFC 1918, CGNAT, link-local / cloud IMDS, multicast/reserved, IPv6 ULA/link-local, and IPv4-mapped private addresses while continuing to allow explicit IP literals and `localhost`.
- **`.note.hv` attestation downgrade validation:** Hardened `verify_note_hv` (`runtime/hv_verifier.hln`) to validate flag bounds, reserved bytes, and reject non-zero `ed25519_pubkey` or `ed25519_sig` bytes when `attested == 0` (caught by `tests/fuzz_tcb_test.hln`).

## [0.1.0] - 2026-12-25

### Added
- Hybrid in-Target `@[nogc]` HV Guest Security VM (`runtime/hv_guest_vm.hln`, `HVGM` v1): fixed 32-byte `HvgmHeader`, single-pass BLAKE3 + structural bytecode verifier, 32 tagged 64-bit registers, bounded linear memory with lossless 64-bit dynamic provenance shadow tags (`Origin` + Q8.8 `pc_bits` + Q8.8 `res_bits`), address-taint lookup-table anti-laundering, dynamic implicit-flow `pc_bits` charging, monotonic `taint_widen`, instruction fuel metering, bounded 64-frame call stack, yield/resume capability traps, fast isolate reset, and memory/register snapshot rollback.
- Ergonomic Target-side sandbox library and readable `.hvsm` guest assembler in `std/hv_sandbox.hln` (`HvgmBuilder`, `assemble_hvsm`, `SandboxIsolate`) with zero `extern "C"` declarations (passes `hvc --policy=strict` on both `--backend=llvm` and `--backend=c11`).
- Runnable hybrid sandbox example (`examples/hv_sandbox.hlv`) combining HV's OS Broker/Target sandbox (`meta SandboxWarden`, staged CoW writes, `HV_LEDGER_OUT`) with `SandboxIsolate`, plus unit (`tests/guest_vm_test.hln`) and 10-scenario hybrid red-team (`tests/hybrid_sandbox_test.sh`) test suites wired into `make test`.
- Documentation updates: added [wiki/Hybrid-Guest-VM.md](wiki/Hybrid-Guest-VM.md), linked the wiki at the top of `README.md`, documented H `std/` interoperability in `README.md` and `wiki/HV-vs-H.md`, and updated `wiki/` pages for `0.1.0`.

### Changed
- Upgraded CI and release workflow H toolchains from `0.5.1` to `0.5.3` across Linux, macOS, FreeBSD, and Windows (enabling full `--backend=c11` coverage in CI), added `tests/guest_vm_test.hln` to macOS/FreeBSD/Windows jobs, and gated `--backend=c11` in `tests/hybrid_sandbox_test.sh` on a C11 payload-enum capability probe for backward compatibility with older `hlc` installations.

### Fixed
- Enforced Linux Target `W^X` in `seccomp-bpf` by denying `PROT_EXEC` on `mmap` and `mprotect`, and validated zero upper 32 bits of `args[0]` on `tgkill` and `clone` (`runtime/hv_os.c`, `tests/adversarial_sandbox.sh`).
- Closed Broker Shannon entropy padding-dilution bypass on staged `Fs.write` by evaluating maximum overlapping 256-byte windowed entropy (`max_windowed_entropy_q8`) alongside whole-buffer entropy (`runtime/hv_broker.hln`, `tests/hvbc_test.hln`).
- Rejected embedded NUL bytes (`0x00`) in Broker request paths/host targets (`fs_*`, `env_get`, `net_*`, and `process_spawn` args) and in Guest VM `host_call` path operands, preventing C-string truncation/ledger mismatch (`runtime/hv_broker.hln`, `runtime/hv_guest_vm.hln`).
- Hardened Guest VM dynamic provenance and verifier checks: tracked `cur_pc_origin` alongside `cur_pc_q8` to prevent implicit-flow origin downgrades on literal loads inside untrusted branches, added default `VmPolicy.max_path_origin = Origin.delegated` to block prompt-injected `ai_output` paths, required exact `total_len == img.len` in `verify_hvgm` to reject trailing unhashed bytes, and added monotonic Target-side dynamic provenance widening (`hv_set_dynamic_flow` / `hv_clear_dynamic_flow`) in `std/hv.hln` so Broker Causal Ledger records preserve Guest VM provenance (`runtime/hv_guest_vm.hln`, `std/hv.hln`, `examples/hv_sandbox.hlv`, `tests/guest_vm_test.hln`).
- Advanced Broker DCA state and `op_count` uniformly on authorized `IpcOp.env_get`, `IpcOp.crypto_seal`, and `IpcOp.process_spawn` transitions before returning error status (`runtime/hv_broker.hln`).

## [0.0.4] - 2026-12-24

### Added
- Precompiled `@[nogc]` runtime static archive (`libhv_runtime.a` on Unix, `hv_runtime.lib` on Windows) built with `--symbol-prefix _hvrt_` and linked automatically by `hvc build` on `--backend=llvm` (falling back to source compilation for `--backend=c11` or when the archive is absent), avoiding recompilation of the Broker, HVBC verifier/VM, BLAKE3, and Ed25519/AEAD on every build.
- Optional Broker-only causal ledger audit streaming via `HV_LEDGER_OUT=<path>` (`HVLG\x04\x00\x00\x00` header followed by exact 64-byte `LedgerEntry` records), flushing on ring buffer fill (256 entries) and Broker exit so long-running intents never silently drop records.
- Broker-scoped `Fs.stat` (returning 24-byte `@[repr(C)] FsStatInfo`) and `Fs.list_dir` (returning `Array[String]`) under `Cap.fs_read` (`runtime/hv_types.hln`, `runtime/hv_ipc.hln`, `runtime/hv_os.c`, `runtime/hv_broker.hln`, `std/hv.hln`, `compiler/`).
- Machine-readable diagnostics and provenance flow reporting via `hvc check --format=json` (`compiler/main.hln`, `compiler/flow.hln`).
- Mach-O 64-bit (`__mod_init_func`, `__mod_term_func`) and COFF (`.CRT$XC*`) static-constructor scanners under `--policy=strict` alongside ELF64 `.init_array` checks, plus non-ELF tampered `.note.hv` fallback detection in `hvc inspect-bc` (`compiler/hvbc_gen.hln`).
- Expanded unit, dual-plane E2E (`E2E 21`–`E2E 25`), and Linux adversarial security (`[8/10]`–`[10/10]`) test coverage across `tests/hvbc_test.hln`, `tests/flow_test.hln`, `tests/e2e_dual_plane.sh`, and `tests/adversarial_sandbox.sh`.

### Changed
- Replaced the Linux Target `seccomp-bpf` denylist with a default-deny syscall allowlist (mirroring FreeBSD Capsicum semantics while preserving in-process `clone(CLONE_VM|CLONE_THREAD|CLONE_SIGHAND)`, self-thread-group `tgkill`, and connected-socket `sendto` for H's STW GC and IPC), tightened macOS Seatbelt `(target self)` rules without blanket `mach-lookup`, and switched Windows `CreateRestrictedToken` to fail closed on error (`runtime/hv_os.c`).
- Replaced the HV logo (`logo.png`) and social preview card (`assets/og-preview.png`) with the transparent blue geometric `HV` monogram and matching cobalt-navy palette.

### Fixed
- Eliminated the Target confused-deputy trust boundary on provenance metadata by packing compiler-verified `Origin` floors, `pc_bits`/`res_bits` floors, budget-exceeded bits, and `live_human` requirements into `DcaEdge.flags` and enforcing them authoritatively in the Broker (`runtime/hv_types.hln`, `compiler/flow.hln`, `runtime/hv_broker.hln`).
- Implemented deferred staged `Fs.delete`, read-your-own-writes inside `EffectMode.staged` (`Fs.read` sees staged writes and errors on staged deletes before commit), expanded staged slots from 16 to 32 per intent (`448 KiB` static Broker arena), and ensured DCA state advances uniformly on `path_escape`/`io_error` across all `fs_*` handlers (`runtime/hv_broker.hln`, `runtime/hv_os.c`).
- Hardened POSIX path traversal across Linux, FreeBSD, and macOS with component-by-component `O_NOFOLLOW | O_DIRECTORY` parent-FD walks (`hv_resolve_parent_beneath`) and added intermediate reparse-point checks on Windows (`runtime/hv_os.c`), plus set `FD_CLOEXEC` on Broker IPC descriptors and explicit FD closing in `hv_os_spawn_exec` so `Process.spawn` children cannot inherit the Broker socket.
- Fixed provenance soundness and HV syntax coverage in `compiler/lexer.hln`, `compiler/parser.hln`, `compiler/flow.hln`, and `compiler/emit.hln`: branch-cloned environment lattice joins across `if`/`unless`/`match`, `x = match ...` arm tail provenance propagation, 4-pass loop fixed-point taint stabilization with loop-back DCA edges, `"#{...}"` string interpolation taint/call tracking, compound assignments (`+=`, etc.), `unless`, `with_arena`, hex/binary/octal/char literals, per-argument and typed-local implicit narrowing rejection, nested capability call lowering, and `commit_intent(ctx)` assignment lowering.
- Hardened the `meta` policy compiler in `compiler/parser.hln` and `compiler/flow.hln` to reject unknown event fields and duplicate handlers, support `elsif`, parentheses, unary `not`/`!`, and `+`/`-`/`*` arithmetic, and prevent scratch register clobbering across nested expressions.

## [0.0.3] - 2026-12-22

### Added
- Self-contained `@[nogc]` RFC 8032 Ed25519 (with FIPS 180-4 SHA-512) and RFC 8439 ChaCha20-Poly1305 AEAD module (`runtime/hv_crypto.hln`).
- Expanded `.note.hv` (`NoteHv`) to 192 bytes exact (`ed25519_pubkey[32]`, `ed25519_sig[64]`, `reserved_tail[16]`), with real Ed25519 attestation signing over header bytes `[0..80)`, `hvc keygen [-o <file>]`, `--attest-key <file>` / `HV_ATTEST_KEY`, and `hvc inspect-bc --verify-note [--pubkey <hex>]` plus boot-time `.note.hv` verification in `_hv_entry` (`verify_note_hv`). Note: `--attest` without `--attest-key` / `HV_ATTEST_KEY` derives a deterministic fallback key from image hashes (self-consistency only), and `_hv_entry` verifies against the embedded `.note.hv` public key rather than an external root of trust; signer authentication requires `--attest-key` and external verification with `--pubkey <hex>`.
- Multi-file BLAKE3 source Merkle root over the entry `.hlv` and sorted transitively imported `.hln` files (`compute_source_merkle`).
- Broker-held Ed25519 and AEAD capability APIs (`Crypto.sign` returning 64-byte Ed25519 signatures, `Crypto.public_key`, `Crypto.seal`, `Crypto.unseal`) with persistent key loading via `HV_BROKER_KEY_FILE` (CSPRNG fallback when unset).
- `Net.send` / `Net.dial` transport support for `udp://`, `tls://` (strict OS CA + hostname verification via H runtime TLS), and explicit `tls+insecure://`, plus `Cap.net_listen` (`Net.listen`, `Net.listen_bytes`) for Broker-scoped TCP and UDP listeners gated by `net_allow`.
- Hardware FIDO U2F HID presence support for `CausalAuth.live_human` (pre-fork Broker-only Linux `/dev/hidraw*` `0xF1D0` and FreeBSD `HV_FIDO_HID_DEV=/dev/uhid*` descriptors closed in Target on `fork()`, CTAPHID `INIT`/`WINK`/`MSG` U2F `INS_REGISTER` touch-presence check, `/dev/tty` fallback, and Windows pre-fork non-inheritable `CONIN$`/`CONOUT$` handles; headless fail-closed preserved). Note: checks physical U2F touch presence (`0x05` reply) only rather than full CTAP2 CBOR `GetAssertion` credential/signature verification, is untested against a physical security key in CI (only headless fail-closed is tested automatically), and Windows uses console handles rather than Windows Hello/WebAuthn.
- Extent-preserving 4 KiB CoW delta staging across Linux (`FICLONE`), FreeBSD (`copy_file_range()` ZFS Block Cloning), and macOS (`clonefileat`) without discarding cloned extents prior to write, falling back to regular sibling shadow files on non-CoW filesystems and `MoveFileExA` on Windows.
- Recursive nested-call provenance tracking in `compiler/parser.hln` and `compiler/flow.hln` (nested `@[opaque]` calls, nested ambient capability calls, and nested `@[sanitizer]` calls).
- Compile-time `@[sensitive(Cap, ...)]` and `@[auth(CausalAuth)]` enforcement, branch-aware DCA edge emission across `if`/`else`/`match`, automatic clean-exit staged commit (`Event.pre_commit`), and sanitizer ledger notes (`hv_sanitizer_note`).
- End-to-end `--backend=c11` verification (`E2E 17`) alongside new tests for Ed25519 attestation, Broker AEAD, UDP/TLS/`Net.listen`, and extent-preserving CoW (`E2E 15`–`E2E 20`).

### Changed
- Replaced the HV emblem (`logo.png`) and social preview card (`assets/og-preview.png`) with the faceted emerald sentinel crest design.

### Fixed
- Eliminated shared-memory TOCTOU windows in `runtime/hv_broker.hln` by snapshotting request paths and payloads into Broker-private `@[nogc]` buffers once before validation, entropy analysis, writes, and ledger hashing.
- Enforced `Event.branch_budget_exceeded`, `Event.residual_exceeded`, `CausalAuth.live_human`, and `Action.degrade(cap)` uniformly across all Broker capabilities (`fs_*`, `net_*`, `env_get`, `crypto_*`, `process_spawn`), recording denied ops with `CommitStatus.denied`.
- Hardened Linux `seccomp-bpf` in `runtime/hv_os.c` to deny `tkill`, `mount_setattr`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `personality`, and `set*uid`/`set*gid`, while restricting `tgkill` strictly to the Target's own thread group (`self_tgid`) for STW GC compatibility.
- Fixed `crypto_sign_call_ex` shared-memory payload offset (`shm[1..]`) so signed bytes match the exact input string.
- Advanced DCA state on authorized capability transitions that return data/IO errors so error-handling paths inside `with_intent` remain valid.
- Fixed GCC `-D_FORTIFY_SOURCE=2` `-Werror=unused-result` warnings in `runtime/hv_os.c`, linked `build\lib\hv_os.obj` into `hvc.exe` in Windows CI/release workflows, and gated E2E 17 (`--backend=c11`) on a compiler C11 payload-enum probe so `hlc 0.5.1` CI runners stay green until the next H release.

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
