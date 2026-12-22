# Changelog

All notable changes to HV ("H Vigil") (`hv-lang`) are documented in this file.

## [0.0.1] - 2026-12-21

### Added
- Self-hosted `hvc` compiler (`compiler/`), `@[nogc]` HVBC verifier/VM (`runtime/hv_verifier.hln`, `runtime/hv_vm.hln`), BLAKE3 (`runtime/hv_blake3.hln`), Dual-Plane Broker/Target runtime (`runtime/hv_broker.hln`, `runtime/hv_os.c`), and capability stdlib (`std/hv.hln`).
- Quantitative provenance analysis (`pc_bits` and `@[opaque]` `res_bits`), Deterministic Capability Automata (`DCA`), 64-byte Causal Ledger, CoW staged commits with Shannon entropy-delta inspection, and Broker-exclusive `/dev/tty` `CausalAuth.live_human` channel.
- Language specification (`SPEC.md` Draft v0.4.1), reference examples (`examples/service_guard.hlv`, `examples/staged_demo.hlv`), unit suites, and live dual-plane E2E test suite (`tests/e2e_dual_plane.sh`).
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) covering Linux `x86_64` and macOS `arm64`.
- Mach-O / generic binary fallback in `hvc inspect-bc` (`compiler/hvbc_gen.hln`) alongside ELF64 section inspection.
- APFS `clonefileat` copy-on-write staging support and `SO_NOSIGPIPE` socket handling on macOS in `runtime/hv_os.c`.
- Additional Target kernel sandbox enforcement probes (`io_uring_setup`, `memfd_create`, `fork`) and standalone installed `hvc` E2E verification.
- Repository OpenGraph social preview image (`assets/og-preview.png`).

### Changed
- Hardened Linux `seccomp-bpf` Target lockdown in `runtime/hv_os.c` to deny ambient `io_uring_*`, `memfd_create`, `clone`/`clone3`/`fork`/`vfork`, `process_vm_*`, `unshare`/`setns`, `mount`/`chroot`, `bpf`, `userfaultfd`, `keyctl`, `kill`, `pidfd_*`, `prctl`, `seccomp`, filesystem metadata/link syscalls, and unconnected `sendto` calls (`dest_addr != NULL`).
- Hardened Linux Landlock (`abi >= 1`..`3`), FreeBSD Capsicum, and unsupported-platform checks in `runtime/hv_os.c` to fail closed on enforcement errors.
- Replaced shell-interpolated `cc` and `hlc` invocations in `compiler/emit.hln` with direct `std/process.run_argv` execution and automatic runtime/std root resolution relative to `hvc`'s executable path (`$(PREFIX)/share/hv-lang`).
- Updated `README.md`, `h.toml`, and `Makefile` references from `hlvigil` to `hv-lang` and aligned README platform support descriptions with implemented backends.
