# HV ("H Vigil") Synthetic Benchmarks (`0.0.1`)

> **Disclaimer:** These are **synthetic microbenchmarks**, not real-world applications. They are published only to show where **HV** (`hvc`) sits on compute, parsing, compression, hashing, multi-threaded execution, heap allocation, and dual-plane startup latency compared to **C**, **H**, and **V**. Numbers come from one Linux `x86_64` machine and one toolchain snapshot; results will differ across CPUs, OSes, compiler versions, flags, and real application workloads.

The full cross-language source code and harness live in [`hlangdev/hbench`](https://github.com/hlangdev/hbench).

---

## Full 20-Benchmark Suite (`C`, `H`, `HV`, `V`)

### Methodology & Caveats

- **Suite:** All 20 synthetic benchmarks in `hbench` across **C**, **H**, **HV**, and **V**:
  - `01_sieve` through `15_regex_nfa` (single-threaded)
  - `16_mt_mandelbrot` through `20_mt_binary_trees` (16-worker parallel workloads)
- **Parity check:** Every binary prints a deterministic `RESULT=...` checksum. All 4 languages matched exactly across all 20 benchmarks (`20/20` exact parity, verified before timing and on every sample).
- **Sampling:** `python3 scripts/run.py --langs c,h,hv,v --mode cold --warmup 1 --runs 5` (`1` warmup + `5` timed runs per language per benchmark; wall-clock process execution time including full startup and teardown).
- **What runs inside every HV benchmark invocation:** Every HV binary runs the full dual-plane `_hv_entry` boot path on every timed sample — `@[nogc]` linear-time HVBC bytecode verification, Broker static arena + `AF_UNIX SOCK_SEQPACKET` + anonymous shared-memory SPSC ring setup, `fork()`, and Linux kernel Target lockdown (`seccomp-bpf` + Landlock LSM) before executing the benchmark workload in the Target child.
- **Limits and implementation differences:**
  - **HV build:** `hvc 0.0.1` built from `hv-lang` commit `7cdc3ce` (post-`v0.0.1` `main`, which adds Target `hl_gc_init()` pre-initialization before lockdown and in-process `CLONE_THREAD` Linux `seccomp-bpf` support for multithreaded workloads while keeping `fork`/`vfork`/namespaces denied).
  - **Optimization flags:** `hvc build` currently lowers `.hlv` to `.hln` and invokes `hlc --backend llvm -O2` (strict policy), whereas standalone **H** (`hlc 0.5.1`) runs with `-O3` and **C** (`gcc 14.2.0`) runs with `-O3 -std=c11 -pthread -lm`. Both `gcc` and `hlc` target baseline `x86_64` without `-march=native`.
  - **Bounds checking & pointer style:** Both H and HV compute workloads (`01`–`07`, `09`–`19`) use `@[nogc]` and raw `Ptr[T]` indexing (matching C); `08_binary_trees` and `20_mt_binary_trees` use the H BIBOP mark-and-sweep GC (`runtime/hl_gc.hln`) inside the locked-down Target sandbox, whereas C uses glibc `malloc`/`free` and V uses its default GC (`v -prod`).
  - **Compile time:** HV's `516 ms` median compile time reflects compiling the embedded `.rodata.hv_bc`/`.note.hv` C section object and lowering + compiling the Broker/Target runtime modules together with the benchmark via `hlc --backend llvm -O2`.
  - **Platform & Hardware:** Linux `7.3.4+deb13-amd64` `x86_64`, `AMD Ryzen 9 7950X 16-Core Processor` (16 cores / 32 threads).

### Toolchain Versions

| Language | Compiler & Flags | Version |
| :--- | :--- | :--- |
| **C** | `gcc -O3 -std=c11 -pthread -lm` | `gcc (Debian 14.2.0-19) 14.2.0` |
| **H** | `hlc -O3` (LLVM backend) | `hlc 0.5.1` |
| **HV** | `hvc build <file.hlv> -o <out>` (strict policy, LLVM `-O2`, dual-plane) | `hvc 0.0.1` (`7cdc3ce`) |
| **V** | `v -prod` | `V 0.5.3 c5e0272` |

### Overall Geometric Mean vs C (`gcc -O3` = `1.000x`, Lower Is Faster)

| Rank | Language | All 20 Geomean | ST (`01`–`15`) | MT (`16`–`20`) | Fastest in Row | Median Compile | Median Size |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | H (`hlc -O3`) | `0.990x` | `0.947x` | `1.128x` | 4 | `56.2 ms` | `145.4 KiB` |
| 2 | **HV (`hvc`, LLVM `-O2`)** | **`0.998x`** | **`0.955x`** | **`1.141x`** | **5** | **`516.3 ms`** | **`192.9 KiB`** |
| 3 | C (`gcc -O3`) | `1.000x` | `1.000x` | `1.000x` | 9 | `58.4 ms` | `15.9 KiB` |
| 4 | V (`v -prod`) | `1.329x` | `1.241x` | `1.634x` | 2 | `147.5 ms` | `792.8 KiB` |

Across all 20 cold-start benchmarks, **HV** averages **`1.009x` of standalone H** (`1.008x` on single-threaded `01`–`15`, `1.012x` on 16-worker multi-threaded `16`–`20`) while enforcing dual-plane isolation (`seccomp-bpf` + Landlock) on every run.

### 4-Language Cold-Start Results (5-Sample Medians, Lower Is Faster)

| Benchmark | C (`gcc -O3`) | H (`hlc -O3`) | **HV (`hvc`)** | V (`v -prod`) | HV / C | HV / H |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `01_sieve` | 84.29 ms | 70.58 ms | **68.64 ms** | 84.03 ms | `0.81x` | `0.97x` |
| `02_nbody` | 762.65 ms | 752.70 ms | **752.14 ms** | 3233.94 ms | `0.99x` | `1.00x` |
| `03_matmul` | 18.38 ms | 19.10 ms | **19.54 ms** | 18.71 ms | `1.06x` | `1.02x` |
| `04_mandelbrot` | 770.02 ms | 823.46 ms | **824.39 ms** | 775.61 ms | `1.07x` | `1.00x` |
| `05_quicksort` | 89.24 ms | 89.58 ms | **89.56 ms** | 91.73 ms | `1.00x` | `1.00x` |
| `06_sha256` | 282.26 ms | 334.32 ms | **339.95 ms** | 300.32 ms | `1.20x` | `1.02x` |
| `07_hashmap` | 122.75 ms | 124.06 ms | **121.45 ms** | 120.05 ms | `0.99x` | `0.98x` |
| `08_binary_trees` | 145.37 ms | 84.89 ms | **82.38 ms** | 139.59 ms | `0.57x` | `0.97x` |
| `09_json_parse` | 10.05 ms | 8.82 ms | **9.28 ms** | 10.01 ms | `0.92x` | `1.05x` |
| `10_dijkstra` | 91.31 ms | 90.67 ms | **98.02 ms** | 281.04 ms | `1.07x` | `1.08x` |
| `11_fft` | 81.19 ms | 72.52 ms | **71.56 ms** | 77.32 ms | `0.88x` | `0.99x` |
| `12_raytrace` | 16.80 ms | 16.59 ms | **16.38 ms** | 23.20 ms | `0.98x` | `0.99x` |
| `13_lz77` | 33.66 ms | 34.43 ms | **35.06 ms** | 46.71 ms | `1.04x` | `1.02x` |
| `14_blake3` | 127.77 ms | 139.84 ms | **140.05 ms** | 130.46 ms | `1.10x` | `1.00x` |
| `15_regex_nfa` | 387.17 ms | 310.73 ms | **320.78 ms** | 388.71 ms | `0.83x` | `1.03x` |
| `16_mt_mandelbrot` | 206.76 ms | 219.79 ms | **220.08 ms** | 244.44 ms | `1.06x` | `1.00x` |
| `17_mt_matmul` | 18.97 ms | 18.33 ms | **17.90 ms** | 17.46 ms | `0.94x` | `0.98x` |
| `18_mt_raytrace` | 71.91 ms | 68.75 ms | **74.62 ms** | 104.86 ms | `1.04x` | `1.09x` |
| `19_mt_blake3` | 23.06 ms | 27.63 ms | **27.88 ms** | 24.77 ms | `1.21x` | `1.01x` |
| `20_mt_binary_trees` | 51.42 ms | 79.67 ms | **78.78 ms** | 351.47 ms | `1.53x` | `0.99x` |

### HV Per-Benchmark Stats (`hvc 0.0.1`, `7cdc3ce`)

| Benchmark | Median | Min – Max | SD | p95 | Ratio vs C | Compile | Size | Parity Checksum |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `01_sieve` | **68.64 ms** | 66.98 – 72.38 ms | 2.07 ms | 71.66 ms | `0.81x` | `545.0 ms` | `192.9 KiB` | `RESULT=5761455:17422162` |
| `02_nbody` | **752.14 ms** | 747.00 – 757.12 ms | 4.59 ms | 756.98 ms | `0.99x` | `505.4 ms` | `192.9 KiB` | `RESULT=-169031665` |
| `03_matmul` | **19.54 ms** | 18.57 – 21.03 ms | 0.88 ms | 20.77 ms | `1.06x` | `495.4 ms` | `192.9 KiB` | `RESULT=26242188:15750000` |
| `04_mandelbrot` | **824.39 ms** | 822.31 – 825.81 ms | 1.39 ms | 825.54 ms | `1.07x` | `501.1 ms` | `192.9 KiB` | `RESULT=1594960:14681621457362101993` |
| `05_quicksort` | **89.56 ms** | 89.19 – 91.70 ms | 1.08 ms | 91.50 ms | `1.00x` | `506.2 ms` | `192.9 KiB` | `RESULT=1:19606741146561:9231308693830019223:18446737634249660920` |
| `06_sha256` | **339.95 ms** | 336.18 – 345.38 ms | 4.28 ms | 345.38 ms | `1.20x` | `531.5 ms` | `192.9 KiB` | `RESULT=52bc53846995fd9be5576e1806b9aa336ed6c8a7ca6dba6ee19ca791617d1a53` |
| `07_hashmap` | **121.45 ms** | 117.45 – 126.91 ms | 3.60 ms | 126.26 ms | `0.99x` | `516.6 ms` | `192.9 KiB` | `RESULT=1500000:1500000:5625008250000` |
| `08_binary_trees` | **82.38 ms** | 81.12 – 85.87 ms | 1.94 ms | 85.33 ms | `0.57x` | `514.9 ms` | `192.9 KiB` | `RESULT=262143:14592688:131071` |
| `09_json_parse` | **9.28 ms** | 9.05 – 9.89 ms | 0.39 ms | 9.85 ms | `0.92x` | `551.9 ms` | `196.9 KiB` | `RESULT=200000:3250000:4999950000:4999950000:66666` |
| `10_dijkstra` | **98.02 ms** | 92.68 – 99.92 ms | 2.78 ms | 99.65 ms | `1.07x` | `516.0 ms` | `192.8 KiB` | `RESULT=1301433947 4191` |
| `11_fft` | **71.56 ms** | 70.68 – 74.25 ms | 1.51 ms | 74.10 ms | `0.88x` | `497.8 ms` | `197.0 KiB` | `RESULT=3998720:789757` |
| `12_raytrace` | **16.38 ms** | 16.12 – 16.82 ms | 0.28 ms | 16.75 ms | `0.98x` | `514.2 ms` | `201.0 KiB` | `RESULT=9817260:12124669:15460613` |
| `13_lz77` | **35.06 ms** | 34.59 – 35.88 ms | 0.50 ms | 35.80 ms | `1.04x` | `527.7 ms` | `196.9 KiB` | `RESULT=1843973:6235489784869813101` |
| `14_blake3` | **140.05 ms** | 136.96 – 141.37 ms | 2.05 ms | 141.28 ms | `1.10x` | `536.8 ms` | `196.9 KiB` | `RESULT=4ec337e3aad2c0aaa15e0b62f2e7d10c41aba0c3a4fa48f439e41c686e797ca7` |
| `15_regex_nfa` | **320.78 ms** | 319.52 – 354.78 ms | 15.21 ms | 348.37 ms | `0.83x` | `534.8 ms` | `192.9 KiB` | `RESULT=99806:12534607399846086761` |
| `16_mt_mandelbrot` | **220.08 ms** | 219.39 – 220.77 ms | 0.62 ms | 220.72 ms | `1.06x` | `506.9 ms` | `192.9 KiB` | `RESULT=6380124:1738002543:16431120539883852268` |
| `17_mt_matmul` | **17.90 ms** | 16.10 – 23.59 ms | 2.90 ms | 22.74 ms | `0.94x` | `528.9 ms` | `192.9 KiB` | `RESULT=2000000:148533203` |
| `18_mt_raytrace` | **74.62 ms** | 66.07 – 81.73 ms | 5.72 ms | 80.44 ms | `1.04x` | `530.3 ms` | `201.0 KiB` | `RESULT=39265129:48494499:61838188` |
| `19_mt_blake3` | **27.88 ms** | 24.58 – 29.01 ms | 1.86 ms | 28.84 ms | `1.21x` | `544.6 ms` | `197.0 KiB` | `RESULT=7e55f4b606e0aa92765d4bddc23eedee246c3007f5f09ea69c06433f806f1d2c:4276244280556121230` |
| `20_mt_binary_trees` | **78.78 ms** | 68.30 – 94.63 ms | 10.67 ms | 91.52 ms | `1.53x` | `507.1 ms` | `192.9 KiB` | `RESULT=262143:29185376:131071` |

---

## Dual-Plane Boot Overhead (`empty_main`, `50` Timed Runs)

To isolate HV's fixed startup cost from benchmark compute time, an empty `main() -> I32` binary (returning `0` immediately) was timed on the same machine (`warmup = 5`, `runs = 50`, wall-clock medians):

| Language | Median Startup | Notes |
| :--- | ---: | :--- |
| **V** (`v -prod`) | `0.437 ms` | Single process |
| **C** (`gcc -O3`) | `0.452 ms` | Single process |
| **H** (`hlc -O3`) | `0.538 ms` | Single process |
| **HV** (`hvc`, strict) | **`0.999 ms`** | Full `_hv_entry`: HVBC BLAKE3 verify + `AF_UNIX` + shm + `fork()` + `seccomp-bpf` + Landlock |

Net dual-plane sandbox boot cost over standalone **H** is **`~0.46 ms`** per process invocation. Once inside the locked-down Target process, steady-state compute runs at native LLVM speed (`1.00x` parity with **H** on pure compute workloads; short ~9–20 ms binaries absorb the ~0.46 ms boot cost in cold-start runs).

---

## Reproducing Locally

```bash
git clone https://github.com/hlangdev/hbench.git
cd hbench
python3 scripts/run.py --langs c,h,hv,v --mode cold --warmup 1 --runs 5
# Or using the native H harness:
make build
./build/hlbench all --langs c,h,hv,v --warmup 1 --runs 5 --compile-time --binary-size
```
