# HV ("H Vigil") Wiki

HV (`.hlv`) is a security-hardened userspace dialect of the **H** programming language. It keeps H's syntax, compile-time `nil` safety, native LLVM and C11 codegen (`--backend=llvm|c11`), and `@[nogc]` memory model, then wraps application code in a kernel-partitioned Broker and Target runtime.

The compiler binary is `hvc`. It is self-hosted in H (`.hln`) and builds on the H toolchain (`hlc`). The current specification is Draft `v0.1.2` and the compiler version is `0.1.3`.

## Documentation Map

| Page | What it covers |
| :--- | :--- |
| [Getting Started](Getting-Started.md) | Installing `hvc`, building `libhv_runtime.a` and `hvc` from source, all CLI subcommands (`build`, `run`, `test`, `check`, `inspect-bc`, `inspect-ledger`, `build-guest`, `inspect-guest`, `keygen`), and env vars |
| [HV vs H](HV-vs-H.md) | Differences between `.hln` and `.hlv` and when to use each |
| [Dual-Plane and Sandbox](Dual-Plane-and-Sandbox.md) | `_hv_entry` boot steps, default-deny Linux `seccomp-bpf` allowlist + W^X, OS isolation matrix, `HV_SPAWN_*` child limits, `Fs.stat`/`Fs.list_dir`, and binary-safe I/O helpers |
| [Hybrid Guest VM](Hybrid-Guest-VM.md) | Optional in-Target `@[nogc]` `HVGM` Guest Security VM, direct `.hlv` -> `HVGM` compilation (`hvc build-guest`), `std/hv_sandbox`, `.hvsm` assembler, dynamic provenance shadow tags, fuel limits, and snapshot rollback |
| [Provenance and Intents](Provenance-and-Intents.md) | `Origin` lattice, `pc_bits`, `res_bits`, `with_intent`, Broker-authoritative `DcaEdge.flags`, 32-slot staged CoW + read-your-own-writes, `HV_LEDGER_OUT`, and transitive FFI checks |
| [HVBC and Policy Engine](HVBC-and-Policy-Engine.md) | `meta` blocks, loop-free bytecode, `@[nogc]` verifier rules, exact ABI layouts, cadence telemetry, and `CausalAuth` |
| [Host-Worker Mode](Host-Worker-Mode.md) | Spawning isolated HV workers from plain-H multi-threaded or GPU hosts and building `--worker-entry` libraries |
| [Using hllibs](Using-hllibs.md) | Importing `hllibs` packages (45 total) with `-I`, pure-H vs ambient I/O vs `extern "C"`, and `--allow-trusted-ffi` |
| [Benchmarks](Benchmarks.md) | Synthetic 20-benchmark `0.0.4` 14-language run (`0.996x` vs C, `89.6 ms` compile) and `0.0.1` dual-plane boot latency |

## Project Links

- [Language Specification (`SPEC.md`)](https://github.com/hlangdev/hv-lang/blob/main/SPEC.md)
- [Benchmarks (`BENCHMARKS.md`)](https://github.com/hlangdev/hv-lang/blob/main/BENCHMARKS.md)
- [Changelog (`CHANGELOG.md`)](https://github.com/hlangdev/hv-lang/blob/main/CHANGELOG.md)
- [Reference Examples (`examples/`)](https://github.com/hlangdev/hv-lang/tree/main/examples)
- [HV Overview (`h-lang.dev/hv/`)](https://h-lang.dev/hv/)
- [Browser Playground (`h-lang.dev/playground/?lang=hv`)](https://h-lang.dev/playground/?lang=hv)
- [H Repository](https://github.com/hlangdev/h-lang)
