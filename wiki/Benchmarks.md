# Benchmarks

These are synthetic microbenchmarks from [`hlangdev/hbench`](https://github.com/hlangdev/hbench), not full applications. Full per-benchmark tables and parity checksums live in [`BENCHMARKS.md`](https://github.com/hlangdev/hv-lang/blob/main/BENCHMARKS.md) and [`h-lang/BENCHMARKS.md`](https://github.com/hlangdev/h-lang/blob/main/BENCHMARKS.md).

## `0.0.4` 14-Language Interleaved Suite (`hvc 0.0.4`, Precompiled `libhv_runtime.a`)

- **Platform:** Linux `7.3.4+deb13-amd64` `x86_64`, `AMD Ryzen 9 7950X 16-Core Processor`
- **Suite:** All 20 synthetic `hbench` workloads (`01_sieve`–`15_regex_nfa` single-threaded, `16_mt_mandelbrot`–`20_mt_binary_trees` 16-worker parallel)
- **Sampling:** `hlbench all --langs c,cpp,zig,rs,d,v,go,cs,h,hv,blood,aln,metl,swt --interleave --warmup 1 --runs 5 --compile-time --binary-size` (`1` warmup + `5` round-robin interleaved timed runs per language per benchmark; wall-clock process execution time)
- **Parity:** `20/20` exact checksum parity across all 14 languages (`1,400` timed samples)
- **HV build:** `hvc 0.0.4` (`hvc build`, `--policy=strict`, `--backend=llvm` linking precompiled `@[nogc]` `libhv_runtime.a`, default `-O2`), running the full `_hv_entry` boot path and Linux default-deny `seccomp-bpf` allowlist + Landlock LSM on every timed invocation.

Selected rows from the 14-language run (`gcc -O3` = `1.000x`, lower is faster; full 14-language table in [`h-lang/BENCHMARKS.md`](https://github.com/hlangdev/h-lang/blob/main/BENCHMARKS.md)):

| Rank | Language | All 20 vs C | ST (`01`–`15`) | MT (`16`–`20`) | Median Compile | Median Size |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| 1 | Zig (`0.17.1`, `-O ReleaseFast`) | `0.988x` | `1.025x` | `0.884x` | `8226.6 ms` | `3972.9 KiB` |
| 2 | **HV** (`hvc 0.0.4`, strict, LLVM `-O2`) | **`0.996x`** | **`0.960x`** | **`1.113x`** | **`89.6 ms`** | **`247.4 KiB`** |
| 3 | C (`gcc 14.2.0 -O3`) | `1.000x` | `1.000x` | `1.000x` | `59.4 ms` | `15.9 KiB` |
| 4 | H (`hlc 0.5.3 -O3 --no-gc`) | `1.003x` | `1.006x` | `0.996x` | `96.5 ms` | `26.4 KiB` |
| 5 | Rust (`rustc 1.100.1 -C opt-level=3`) | `1.044x` | `1.032x` | `1.080x` | `89.6 ms` | `4391.4 KiB` |
| 6 | C++ (`g++ 14.2.0 -O3`) | `1.059x` | `1.064x` | `1.043x` | `205.9 ms` | `16.9 KiB` |
| 9 | V (`v 0.5.3 -prod`) | `1.316x` | `1.248x` | `1.546x` | `213.7 ms` | `792.8 KiB` |
| 10 | Go (`go 1.27.5`) | `1.484x` | `1.430x` | `1.658x` | `136.3 ms` | `2310.6 KiB` |

Precompiling `libhv_runtime.a` in `v0.0.4` lowered median `hvc build` compile time from `516.3 ms` (`0.0.1`) to **`89.6 ms`** while keeping runtime throughput at **`0.996x` vs C** under the stricter Linux default-deny `seccomp-bpf` allowlist. Note that in `08_binary_trees` and `20_mt_binary_trees`, HV uses H's BIBOP/TLAB GC inside the sandbox (`82.77 ms` / `85.38 ms`), whereas C uses `malloc`/`free` and H `--no-gc` uses `Heap.alloc`/`Heap.free`.

---

## `0.0.1` 4-Language Baseline (`BENCHMARKS.md`)

- **Platform:** Linux `7.3.4+deb13-amd64` `x86_64`, `AMD Ryzen 9 7950X 16-Core Processor` (16 cores / 32 threads)
- **Suite & Sampling:** All 20 cold-start benchmarks, `warmup = 1`, `runs = 5`, `20/20` exact parity across C, H, HV, and V

| Language | Compiler & Flags | Version |
| :--- | :--- | :--- |
| **C** | `gcc -O3 -std=c11 -pthread -lm` | `gcc (Debian 14.2.0-19) 14.2.0` |
| **H** | `hlc -O3` (LLVM backend) | `hlc 0.5.1` |
| **HV** | `hvc build <file.hlv> -o <out>` (strict policy, LLVM `-O2`, dual-plane) | `hvc 0.0.1` (`7cdc3ce`, post-`v0.0.1` `main`) |
| **V** | `v -prod` | `V 0.5.3 c5e0272` |

> **Flag caveat:** `hvc build` ran at its default `-O2`, while C and H ran at `-O3`. Both `gcc` and `hlc` targeted baseline `x86_64` without `-march=native`.

| Rank | Language | All 20 Geomean | ST (`01`–`15`) | MT (`16`–`20`) | Fastest in Row | Median Compile | Median Size |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | H (`hlc -O3`) | `0.990x` | `0.947x` | `1.128x` | 4 | `56.2 ms` | `145.4 KiB` |
| 2 | **HV** (`hvc`, LLVM `-O2`) | **`0.998x`** | **`0.955x`** | **`1.141x`** | **5** | **`516.3 ms`** | **`192.9 KiB`** |
| 3 | C (`gcc -O3`) | `1.000x` | `1.000x` | `1.000x` | 9 | `58.4 ms` | `15.9 KiB` |
| 4 | V (`v -prod`) | `1.329x` | `1.241x` | `1.634x` | 2 | `147.5 ms` | `792.8 KiB` |

Across all 20 `0.0.1` baseline benchmarks, HV averaged `1.009x` of standalone H (`1.008x` single-threaded, `1.012x` on 16-worker multi-threaded runs).

## Isolated Dual-Plane Boot Cost (`empty_main`, `0.0.1` Baseline)

To measure fixed startup overhead without compute work, an empty `main() -> I32` binary returning `0` was timed on the same machine (`warmup = 5`, `runs = 50`, wall-clock medians):

| Language | Median Startup | Notes |
| :--- | ---: | :--- |
| **V** (`v -prod`) | `0.437 ms` | Single process |
| **C** (`gcc -O3`) | `0.452 ms` | Single process |
| **H** (`hlc -O3`) | `0.538 ms` | Single process |
| **HV** (`hvc`, strict) | **`0.999 ms`** | Full `_hv_entry` verification, IPC, `fork()`, `seccomp-bpf`, and Landlock |

Net dual-plane boot cost over standalone **H** is `~0.46 ms` per process invocation. On longer compute workloads, steady-state execution stays near parity with H.
