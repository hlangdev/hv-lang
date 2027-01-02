> [!WARNING]
> **Experimental software — do not use for real security hardening.**
> HV is an early prototype under active development and has not been audited. Do not rely on it to isolate untrusted code, protect secrets, or enforce security boundaries in production.

<div align="center">
<p>
  <a href="https://github.com/hlangdev/hv-lang"><img src="logo.png" alt="HV" width="96" /></a>
</p>
<h1><strong>The HV ("H Vigil") Programming Language</strong></h1>

[Wiki](wiki/Home.md)
| [Spec](SPEC.md)
| [Examples](examples/)
| [Benchmarks](BENCHMARKS.md)
| [Changelog](CHANGELOG.md)
| [H Language](https://h-lang.dev)

<p>
  <a href="https://github.com/hlangdev/hv-lang/actions/workflows/ci.yml"><img src="https://github.com/hlangdev/hv-lang/actions/workflows/ci.yml/badge.svg" alt="CI" height="18" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" height="18" /></a>
  <img alt="Views" src="https://raw.githubusercontent.com/hlangdev/.github/main/badges/views-hv-lang.svg" height="18" />
  <img alt="OS: FreeBSD" src="assets/badges/os-freebsd.svg" height="18" />
  <img alt="OS: Linux" src="assets/badges/os-linux.svg" height="18" />
  <img alt="OS: macOS" src="assets/badges/os-macos.svg" height="18" />
  <img alt="OS: Windows" src="assets/badges/os-windows.svg" height="18" />
</p>

</div>

`hv-lang` is the repository for **HV ("H Vigil")** (`.hlv`), a security-hardened userspace dialect of the **H** programming language ([h-lang.dev/hv/](https://h-lang.dev/hv/)).

> [!NOTE]
> HV also uses the **H** standard library (`std/`) for pure userspace modules (strings, math, collections, parsers, encoding, hashing, compression, etc.). OS capability operations (filesystem, networking, processes, environment reads, and Broker-held crypto) go through HV's Broker-backed `std/hv` module inside `with_intent`, since direct ambient OS syscalls are blocked in the sandboxed Target.

## HV vs H: Choosing the Right Dialect

HV shares H's core syntax, static `nil` safety, native LLVM/C11 codegen, and hybrid GC + `@[nogc]` model, so hot paths inside the Target still drop down to `@[nogc]` and raw pointers just like H. The difference is the execution model and target environment:

| | **H (`.hln`)** | **HV (`.hlv`)** |
| :--- | :--- | :--- |
| **Execution model** | Single native process with direct ambient OS access | Dual-plane `@[nogc]` Broker + kernel-sandboxed Target worker |
| **Memory model** | Default GC + `@[nogc]`, scoped arenas, `--no-gc`, `--freestanding` | Default GC + `@[nogc]` drop-downs in Target; strictly `@[nogc]` static-arena Broker |
| **Freestanding / bare-metal** | Supported (`--freestanding`, zero libc) | Not freestanding — hosted OS userspace only (depends on host kernel isolation) |
| **C FFI** | Direct `extern "C"` | Blocked by default unless annotated `@[opaque(bits: N)]` or `--allow-trusted-ffi` |
| **Provenance & effects** | Static types and compile-time `nil` checks | Five-point `Origin` lattice, `pc_bits`/`res_bits`, `with_intent` DCA, staged CoW commits, Causal Ledger |
| **Best fit** | General applications, engines, GUIs, drivers, bare-metal / kernels | Sandboxed CLI workers, AI automation, untrusted parsers, high-risk config/secrets daemons |

Use **H** when you need direct OS/hardware access, GPUs, or freestanding bare-metal builds. Use **HV** when you want native H performance with kernel-enforced isolation and provenance tracking around untrusted inputs or FFI.

## Key Features of HV

- **Dual-plane Broker / Target isolation:** Single-source `.hlv` programs compile into an OS-sandboxed Target worker (`seccomp-bpf` + Landlock on Linux, Capsicum on FreeBSD, Seatbelt on macOS, Restricted Token + Job Object + Win32k lockdown on Windows) supervised by an `@[nogc]` Broker over IPC and shared memory
- **Quantitative causal provenance:** Five-point origin join-semilattice (`trusted` -> `human_attested` -> `delegated` -> `ai_output` -> `net_untrusted`), Q8.8 Shannon branch-bit accounting (`pc_bits`), and `@[opaque]` residual capacity tracking (`res_bits`)
- **Scoped capability envelopes:** `with_intent` blocks lower into Deterministic Capability Automata (`DCA`) with path scoping (`openat2` `RESOLVE_BENEATH` / `O_RESOLVE_BENEATH` / Win32 canonical + reparse-point checks), Broker-scoped `Fs.stat` and `Fs.list_dir`, `net_allow` host allowlists (`tcp://`, `udp://`, `tls://`, and `Net.listen`), `egress_bytes_max` caps, Broker-held Ed25519/AEAD (`Crypto.sign`/`seal`/`unseal`), and an append-only 64-byte Causal Ledger with optional `HV_LEDGER_OUT` audit streaming
- **Copy-on-write staged commits:** `EffectMode.staged` filesystem writes and deferred deletes stage into shadow descriptors (`FICLONE` on Linux, `copy_file_range` on FreeBSD, `clonefileat` on macOS, or scoped shadow siblings with atomic `renameat` / `MoveFileExA`) with read-your-own-writes and in-flight Shannon entropy-delta inspection, discarding staged files on revocation or Target crash
- **Out-of-band human presence:** `CausalAuth.live_human` gates high-impact operations behind Broker-exclusive pre-fork channels (CTAP2 CBOR `GetAssertion` with Ed25519 signature + `UP` flag verification over CTAPHID, U2F HID touch presence fallback on Linux `/dev/hidraw*` and FreeBSD `/dev/uhid*`, `/dev/tty` fallback, and non-inheritable Windows console handles; fails closed when headless)
- **Verified HVBC policy engine:** Top-level `meta` blocks compile into loop-free 32-bit register bytecode (`.rodata.hv_bc`) verified in linear time at `_hv_entry`, paired with 192-byte `.note.hv` build metadata carrying a multi-file BLAKE3 source Merkle root and Ed25519 attestation signature
- **H ecosystem interoperability:** Self-hosted compiler (`hvc`) written in `.hln` and built with `hlc` (linking the precompiled `@[nogc]` runtime archive on `--backend=llvm`, with `--backend=c11` fallback), compatible with pure `.hln` modules and Broker-backed capability interfaces

## Example

```ruby
import "std/hv" as hv

@[opaque(bits: 4)]
extern "C" def c_normalize_kv(ptr: Ptr[U8], len: Usize) -> String~ai_output

meta DaemonWarden
  on Event.ipc_burst(jitter_ms, rate_hz) do |ev|
    if ev.jitter_ms < 0.5 and ev.rate_hz > 200
      return Action.throttle(ms: 250)
    end
    Action.allow
  end

  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "Blocked high-entropy overwrite")
  end

  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA call-sequence violation in Target worker")
  end
end

@[max_branch_bits(2)]
@[max_residual_bits(4)]
def apply_config_patch(patch_raw: String~ai_output) -> Result[Unit, HvErr]
  cleaned = c_normalize_kv(patch_raw.cstr, patch_raw.len)

  with_intent(
    label: "staged_daemon_conf",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/etc/service/",
    max_ops: 2,
    max_entropy_delta: 1.4,
    auth: CausalAuth.delegated
  ) do |ctx|
    current = Fs.read(ctx, "/etc/service/daemon.conf")?
    Fs.write(ctx, "/etc/service/daemon.conf", current + cleaned)?
    commit_intent(ctx)?
  end

  Result[Unit, HvErr].ok(Unit.zero())
end
```

Inspect quantitative provenance flow with `hvc check --explain-flow examples/service_guard.hlv`, build a dual-plane binary with `hvc build --attest examples/staged_demo.hlv -o build/staged_demo`, and inspect embedded bytecode with `hvc inspect-bc build/staged_demo`.

## Install

Linux (`x86_64`, `aarch64`), macOS (`arm64`), and FreeBSD (`x86_64`):

```sh
curl -fsSL https://raw.githubusercontent.com/hlangdev/hv-lang/main/scripts/install.sh | sh
```

Windows (`x86_64`) via PowerShell:

```powershell
irm https://raw.githubusercontent.com/hlangdev/hv-lang/main/scripts/install.ps1 | iex
```

Homebrew (macOS and Linux):

```sh
brew install hlangdev/hlang/hv-lang
```

## Building from Source

Requires the [H toolchain](https://github.com/hlangdev/h-lang) (`hlc` with LLVM 19+ recommended) and a C11 compiler (`cc`).

```sh
git clone https://github.com/hlangdev/hv-lang.git
cd hv-lang
make build
make test
make install
```

## CLI

```sh
hvc check <entry.hlv> [-I <dir>] [--explain-flow] [--format=json] [--policy=strict|audit] [--allow-trusted-ffi]
hvc build <entry.hlv> [-o <bin>] [-O0|-O1|-O2|-O3] [-I <dir>] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest] [--attest-key <file>] [--worker-entry <prefix>]
hvc run <entry.hlv> [build flags...] [-- <args...>]
hvc test <file.hlv|dir> [build flags...]
hvc inspect-bc <binary> [--verify-note] [--pubkey <hex>]
hvc inspect-ledger <file.hvlg> [--json] [--verify] [--sig <file.sig>] [--pubkey <hex>]
hvc build-guest <entry.hlv> [-o <out.hvgm>] [--mem-pages <1..16>] [--max-branch-bits <N>] [--max-residual-bits <N>] [--entry <fn>] [--explain]
hvc inspect-guest <file.hvgm>
hvc keygen [-o <keyfile>]
```

## Documentation

- **Language Specification:** [SPEC.md](SPEC.md)
- **Benchmarks:** [BENCHMARKS.md](BENCHMARKS.md)
- **Reference Examples:** [examples/service_guard.hlv](examples/service_guard.hlv) and [examples/staged_demo.hlv](examples/staged_demo.hlv)

## License

Copyright 2026 The H Project Contributors. The compiler, runtime, standard library, and tools are licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE); see [NOTICE](NOTICE)).

The **HV** logo (`logo.png`) and marks are trademarks of **buntatoes** (`All rights reserved`).

Windows® is a registered trademark of Microsoft Corporation. Apple® and macOS® are registered trademarks of Apple Inc. Linux® is the registered trademark of Linus Torvalds in the U.S. and other countries (Tux penguin originally created by Larry Ewing). FreeBSD® and the FreeBSD Logo are registered trademarks of The FreeBSD Foundation. Platform badges indicate OS target support; HV is an independent open-source project and is not affiliated with or endorsed by Microsoft Corporation, Apple Inc., The Linux Foundation, or The FreeBSD Foundation.
