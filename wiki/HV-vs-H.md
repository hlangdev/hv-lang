# HV vs H

HV (`.hlv`) is a dialect of **H** (`.hln`), not a separate ecosystem. It shares H's block syntax, naming conventions (`UpperCamel` types, `lower_snake` functions and variables), compile-time `nil` safety (`T?`), native LLVM codegen (`hlc`), and `@[nogc]` escape hatch.

The main difference is where your code runs and what privileges it holds.

## Side-by-Side Comparison

| Area | H (`.hln`) | HV (`.hlv`) |
| :--- | :--- | :--- |
| **Execution model** | Single process with direct OS access | Dual-plane executable: precompiled `@[nogc]` Broker supervisor (`libhv_runtime.a`) plus kernel-sandboxed Target worker |
| **Memory model** | Default GC, `@[nogc]`, scoped arenas, `--no-gc`, `--freestanding` | Default GC and `@[nogc]` drop-downs preserved in Target; strictly `@[nogc]` static-arena Broker |
| **Target environment** | Hosted OS userspace or bare-metal (`--freestanding`, zero libc) | Hosted OS userspace only (requires host kernel isolation) |
| **C FFI** | Direct `extern "C"` | Rejected by default unless marked `@[opaque]` or built with `--allow-trusted-ffi` |
| **Provenance and effects** | Static types and compile-time `nil` checks | Five-point `Origin` lattice, `pc_bits`, `res_bits`, `with_intent` DCA, staged CoW commits, 64-byte Causal Ledger |
| **Policy enforcement** | Standard application logic | Top-level `meta` blocks compiled into verified loop-free HVBC in `.rodata.hv_bc` |
| **Startup overhead** | Standard process startup (`~0.54 ms` on Linux reference machine) | Adds `~0.46 ms` for HVBC verification, IPC setup, `fork()`, and sandbox lockdown |
| **Best fit** | General apps, engines, GUIs, drivers, kernels, bare-metal | Untrusted parsers, AI-agent tools, sandboxed CLI workers, high-risk config or secrets daemons |

## Memory Model in Practice

You do not give up low-level control when writing `.hlv`. Hot loops inside the Target can still use `@[nogc]`, `with_arena`, and raw `Ptr[T]` indexing just like in H. Standard GC code also works inside the Target sandbox (on Linux, the runtime pre-initializes GC stack bounds before installing `seccomp-bpf`).

The Broker plane is different. It runs strictly `@[nogc]` code on a fixed static arena, links no application functions, and never loads dynamic libraries or maps executable memory.

## When to Pick H

Pick **H** when you need:

- Direct access to files, sockets, displays, GPUs, or hardware devices without Broker mediation.
- Freestanding or bare-metal binaries (`--freestanding`) with no OS kernel underneath.
- Multi-threaded GPU hosts that should not call `fork()` themselves. You can still delegate untrusted tasks to HV workers via [Host-Worker Mode](Host-Worker-Mode.md) (for example, `hl_prism`'s optional `prism_worker.hlv` in `hllibs`).

## When to Pick HV

Pick **HV** when you want native compiled performance around code that handles hostile input, LLM output, or opaque C libraries:

- Config-patching daemons or CLI tools where a crash or prompt injection must not overwrite arbitrary files.
- Parsers and converters processing untrusted bytes or archives.
- Isolated worker binaries or shared libraries spawned by a larger H application.

## Mixing `.hln` and `.hlv`

HV uses the **H** standard library (`std/`) directly for pure userspace modules (strings, math, collections, JSON/TOML/CSV/regex parsers, binary/hex/base64 encoding, hashing, compression, etc.), while OS capability operations route through HV's Broker-backed `std/hv` module inside `with_intent` (and optional in-Target guest isolates use `std/hv_sandbox`).

Pure `.hln` modules import directly into `.hlv` files with `import "path" as alias` and `-I <dir>`. Under `hvc`, imported `.hln` files are scanned recursively so unannotated `extern "C"` declarations cannot sneak past `--policy=strict`. See [Using hllibs](Using-hllibs.md) for practical details.
