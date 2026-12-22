# Benchmarks

These are synthetic microbenchmarks from [`hlangdev/hbench`](https://github.com/hlangdev/hbench), not full applications. Full per-benchmark tables and parity checksums live in [`BENCHMARKS.md`](https://github.com/hlangdev/hv-lang/blob/main/BENCHMARKS.md).

## Test Setup

- **Platform:** Linux `7.3.4+deb13-amd64` `x86_64`
- **Hardware:** `AMD Ryzen 9 7950X 16-Core Processor` (16 cores / 32 threads)
- **Suite:** All 20 cold-start benchmarks (`01_sieve` through `15_regex_nfa` single-threaded, `16_mt_mandelbrot` through `20_mt_binary_trees` 16-worker parallel)
- **Sampling:** `warmup = 1`, `runs = 5` (wall-clock process execution time including startup and teardown)
- **Parity:** `20/20` exact checksum parity across C, H, HV, and V

| Language | Compiler & Flags | Version |
| :--- | :--- | :--- |
| **C** | `gcc -O3 -std=c11 -pthread -lm` | `gcc (Debian 14.2.0-19) 14.2.0` |
| **H** | `hlc -O3` (LLVM backend) | `hlc 0.5.1` |
| **HV** | `hvc build <file.hlv> -o <out>` (strict policy, LLVM `-O2`, dual-plane) | `hvc 0.0.1` (`7cdc3ce`, post-`v0.0.1` `main`) |
| **V** | `v -prod` | `V 0.5.3 c5e0272` |

> **Flag caveat:** `hvc build` ran at its default `-O2`, while C and H ran at `-O3`. Both `gcc` and `hlc` targeted baseline `x86_64` without `-march=native`.

The `7cdc3ce` build includes pre-lockdown `hl_gc_init()` and Linux `seccomp-bpf` support for in-process `CLONE_THREAD` worker threads (keeping `fork`, `vfork`, and namespaces denied). Every timed HV sample runs the full `_hv_entry` boot path: HVBC BLAKE3 verification, IPC and shared-memory setup, `fork()`, and `seccomp-bpf` + Landlock lockdown.

## Overall Geometric Mean vs C (`1.000x`, Lower Is Faster)

| Rank | Language | All 20 Geomean | ST (`01`–`15`) | MT (`16`–`20`) | Fastest in Row | Median Compile | Median Size |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | H (`hlc -O3`) | `0.990x` | `0.947x` | `1.128x` | 4 | `56.2 ms` | `145.4 KiB` |
| 2 | **HV (`hvc`, LLVM `-O2`)** | **`0.998x`** | **`0.955x`** | **`1.141x`** | **5** | **`516.3 ms`** | **`192.9 KiB`** |
| 3 | C (`gcc -O3`) | `1.000x` | `1.000x` | `1.000x` | 9 | `58.4 ms` | `15.9 KiB` |
| 4 | V (`v -prod`) | `1.329x` | `1.241x` | `1.634x` | 2 | `147.5 ms` | `792.8 KiB` |

Across all 20 benchmarks, HV averages **`1.009x` of standalone H** (`1.008x` single-threaded, `1.012x` on 16-worker multi-threaded runs). HV's longer compile time (`516.3 ms` median) comes from compiling the embedded `.rodata.hv_bc`/`.note.hv` C section object and lowering the runtime alongside the benchmark.

## Isolated Dual-Plane Boot Cost (`empty_main`)

To measure fixed startup overhead without compute work, an empty `main() -> I32` binary returning `0` was timed on the same machine (`warmup = 5`, `runs = 50`, wall-clock medians):

| Language | Median Startup | Notes |
| :--- | ---: | :--- |
| **V** (`v -prod`) | `0.437 ms` | Single process |
| **C** (`gcc -O3`) | `0.452 ms` | Single process |
| **H** (`hlc -O3`) | `0.538 ms` | Single process |
| **HV** (`hvc`, strict) | **`0.999 ms`** | Full `_hv_entry` verification, IPC, `fork()`, `seccomp-bpf`, and Landlock |

Net dual-plane boot cost over standalone **H** is **`~0.46 ms`** per process invocation. On longer compute workloads, steady-state execution stays near parity with H.
