# HV (`hv-lang`) — Agent & Contributor Guide

Short guide for contributors and coding agents working in **HV ("H Vigil")** (`hv-lang`). Always refer to the language as **HV** (never `"HV-lang"`).

Full reference: [SPEC.md](SPEC.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [agent-quickstart.md](https://h-lang.dev/agent-quickstart.md)

## Core Rules
- **Frozen syntax & spec:** Do not edit `SPEC.md` or invent syntax outside Draft v0.0.1 unless explicitly agreed. Report spec-vs-implementation conflicts before changing syntax.
- **Static `README.md`:** Leave `README.md` evergreen; record changes in `CHANGELOG.md`.
- **Licensing:** Strictly OSI-permissive and corporate-friendly (Apache-2.0, MIT, BSD-2/3-Clause, ISC, Zlib, Unlicense). Contributions are under Apache-2.0 (Section 5).
- **Hygiene:** Keep changes scoped to the task. Never add personal names, local home paths, hostnames, secrets, or AI meta-commentary to files or commit messages. Email addresses are okay if you are comfortable with having them in the repo forever (otherwise use a noreply address).

## Build & Verify
Requires **H** (`hlc`) and a C11 compiler (GCC or Clang).
```sh
make build   # builds OS shim, runtime archive, and build/bin/hvc
make test    # unit tests, dual-plane e2e tests, and adversarial sandbox tests
```
Run `make install` to install locally when verifying CLI changes.

## Installing HV
- Linux / macOS / FreeBSD: `curl -fsSL https://raw.githubusercontent.com/hlangdev/HV/main/scripts/install.sh | sh`
- Homebrew: `brew tap hlangdev/hlang && brew install hv-lang`
- Release archives: https://github.com/hlangdev/HV/releases

## Key HV Concepts
- **Dual-plane runtime:** `hvc` splits each binary into a supervising `@[nogc]` Broker and an OS-sandboxed Target (Linux `seccomp-bpf` + Landlock, FreeBSD Capsicum, macOS Seatbelt, Windows restricted token + Job Object).
- **Provenance (`T~origin`):** `trusted < human_attested < delegated < ai_output < net_untrusted`. Narrowing requires `.declassify_trusted` inside an `@[sanitizer]` function.
- **FFI & policy:** Mark `extern "C"` declarations in `.hlv` and imported `.hln` modules with `@[opaque(bits: N)]` unless `--allow-trusted-ffi` is passed. Keep `--backend=llvm` as the default while preserving `--backend=c11`.
- **Scoped intents:** Wrap capability calls (`Fs`, `Net`, `Env`, `Crypto`, `Process`) in `with_intent(...) do |ctx| ... end` (`EffectMode.staged` or `.immediate`).
- **Useful commands:** `hvc check entry.hlv [--explain-flow] [--policy=strict|audit]`, `hvc build entry.hlv [-o bin] [--attest]`, `hvc run entry.hlv`, `hvc test <path>`, `hvc inspect-bc bin`, `hvc inspect-ledger file.hvlg`, `hvc build-guest entry.hlv -o out.hvgm`.
