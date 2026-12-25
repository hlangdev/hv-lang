# Getting Started

This page covers installing `hvc`, building from source, and running the CLI.

## Install

`hvc build` invokes the **H** compiler (`hlc`) and a C11 compiler (`cc` on Unix, `cl.exe` on Windows) to compile lowered Target code, runtime shims, and embedded policy sections. Install the H toolchain if you plan to build native binaries.

### Linux, macOS, and FreeBSD

Supported prebuilt targets are Linux (`x86_64`, `aarch64`), macOS (`arm64`), and FreeBSD (`x86_64`):

```sh
curl -fsSL https://raw.githubusercontent.com/hlangdev/hv-lang/main/scripts/install.sh | sh
```

The installer downloads the release archive, checks it against `SHA256SUMS.txt`, and installs `hvc` and its runtime files under `~/.local/bin` and `~/.local/share/hv-lang`.

### Homebrew (macOS and Linux)

```sh
brew install hlangdev/hlang/hv-lang
```

### Windows (`x86_64`)

Run in PowerShell:

```powershell
irm https://raw.githubusercontent.com/hlangdev/hv-lang/main/scripts/install.ps1 | iex
```

The PowerShell script installs to `%LOCALAPPDATA%\hv` by default and adds `%LOCALAPPDATA%\hv\bin` to your user `PATH` (pass `-NoPath` to skip that). Building executables on Windows also requires `hlc.exe` and Visual Studio Build Tools with the C++ workload.

> **Note on Windows binaries:** Prebuilt Windows executables are not Authenticode-signed. Windows SmartScreen or Defender may warn the first time you run an unsigned binary downloaded from GitHub Releases. The installer verifies the file's SHA-256 hash against `SHA256SUMS.txt` before extracting it.

## Build from Source

You need the H toolchain (`hlc` with LLVM 14+; LLVM 19+ recommended) and a C11 compiler (`cc`).

```sh
git clone https://github.com/hlangdev/hv-lang.git
cd hv-lang
make build
make test
make install
```

`make build` runs `make runtime` first — compiling `runtime/hv_os.c` into `build/lib/hv_os.o` and precompiling `runtime/hv_broker.hln` into the `@[nogc]` static archive `build/lib/libhv_runtime.a` (`hlc --static-lib --no-gc --pic --symbol-prefix _hvrt_ -O2`) — and then builds `build/bin/hvc` with `hlc -O2`. `make install` copies `hvc`, `runtime/`, `std/`, `lib/hv_os.o`, and `lib/libhv_runtime.a` (`hv_runtime.lib` on Windows) into `$(PREFIX)` (defaults to `~/.local`). Installed `hvc` resolves its runtime files relative to its own binary path, so you do not need to set `HV_HOME`.

## CLI Reference

```sh
hvc check <entry.hlv> [-I <dir>] [--explain-flow] [--format=json] [--policy=strict|audit] [--allow-trusted-ffi]
hvc build <entry.hlv> [-o <bin>] [-O0|-O1|-O2|-O3] [-I <dir>] [-L <dir>] [-l <lib>] [extra.o|extra.a|extra.obj|extra.lib] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest] [--attest-key <file>] [--worker-entry <prefix>]
hvc inspect-bc <binary> [--verify-note] [--pubkey <hex>]
hvc keygen [-o <keyfile>]
hvc --version
hvc --help
```

### Subcommands

- `hvc check` parses the entry file, runs the quantitative provenance and FFI checks, builds the HVBC image in memory, and verifies it. Add `--explain-flow` to print each capability sink and opaque boundary with its `Origin`, `pc_bits`, `res_bits`, and check status, or `--format=json` for machine-readable diagnostics and provenance flow output.
- `hvc build` runs the same checks, writes `.rodata.hv_bc` and `.note.hv` into a C section object, lowers the `.hlv` file to `.hln`, and compiles the final executable or library through `hlc`. On `--backend=llvm` (default), `hvc build` links the precompiled `libhv_runtime.a` (`hv_runtime.lib` on Windows) automatically so the Broker, HVBC verifier/VM, BLAKE3, and Ed25519/AEAD modules are not recompiled on every build; `--backend=c11` (or builds without the precompiled archive) falls back to compiling the runtime from source. Under `--policy=strict`, linked `.o`/`.a`/`.obj`/`.lib` inputs are scanned for static constructors across ELF64 (`.init_array`, `.preinit_array`, `.ctors`), Mach-O 64-bit (`__mod_init_func`, `__mod_term_func`), and COFF (`.CRT$XC*`). The default output path is `a.out`.
- `hvc inspect-bc` extracts and verifies the embedded `.rodata.hv_bc` section from a binary, disassembles its intent descriptors, DCA edges, and `meta` handlers, and inspects `.note.hv` when present (including non-ELF tampered `.note.hv` fallback detection). It exits with code `126` if HVBC or `.note.hv` verification fails.
- `hvc keygen` generates a 32-byte Ed25519 signing seed (`-o <keyfile>` or printed to stdout) and prints its 64-char hex public key.

### Flags

| Flag | Applies to | Description |
| :--- | :--- | :--- |
| `-o <path>` | `build`, `keygen` | Output binary, library, or keyfile path (default for `build`: `a.out`). |
| `-O0`, `-O1`, `-O2`, `-O3` | `build` | Optimization level forwarded to `hlc` (default: `-O2`). |
| `-I <dir>` | `check`, `build` | Repeatable module search directory for imported `.hln` files (also scanned recursively for unannotated `extern "C"`). |
| `-L <dir>` | `build` | Repeatable library search directory forwarded to `hlc`. |
| `-l <lib>` | `build` | Repeatable link library forwarded to `hlc`. |
| `extra.o` / `.a` / `.obj` / `.lib` | `build` | Extra object or archive inputs linked directly into the output (scanned for static constructors under `--policy=strict`). |
| `--explain-flow` | `check` | Prints each capability sink and opaque boundary with `Origin`, `pc_bits`, `res_bits`, and check status. |
| `--format=json` | `check` | Emits machine-readable JSON diagnostics and provenance flow reports. |
| `--backend=llvm\|c11` | `build` | Codegen backend forwarded to `hlc` (`llvm` default using precompiled `libhv_runtime.a`; `c11` compiles through `hlc --backend c` with full `StaticArray`, payload `Result[T, E]`, and `?` support). |
| `--policy=strict\|audit` | `check`, `build` | Policy strictness (`strict` default). `strict` rejects `@[ambient_caps(...)]`, static constructors in linked objects/archives, and compile-time `pc_bits`/`res_bits` overruns even when a `meta` handler exists. |
| `--allow-trusted-ffi` | `check`, `build` | Permits unannotated `extern "C"` declarations in `.hlv` and imported `.hln` files and marks `.note.hv` with `FfiPosture.unverified`. |
| `--attest` | `build` | Embeds a 192-byte `.note.hv` lineage note signed with RFC 8032 Ed25519 (using `--attest-key <file>`, `HV_ATTEST_KEY`, or an ephemeral CSPRNG seed when unset; external signer authentication requires `--attest-key` and `--pubkey <hex>`). |
| `--attest-key <file>` | `build` | 32-byte raw or 64-char hex Ed25519 seed file used to sign `.note.hv` (implies `--attest`). |
| `--worker-entry <prefix>` | `build` | Builds a shared library (or static library when `-o` ends in `.a` or `.lib`) without `main()`, exporting `<prefix>_run` and namespaced section accessors. See [Host-Worker Mode](Host-Worker-Mode.md). |
| `--verify-note` | `inspect-bc` | Fails with exit code `126` if `.note.hv` is missing, malformed, or fails BLAKE3 / Ed25519 verification. |
| `--pubkey <hex>` | `inspect-bc` | Requires `.note.hv` to be attested by the specified 64-char hex Ed25519 public key (implies `--verify-note`). |

## Environment Variables

| Variable | Used by | Purpose |
| :--- | :--- | :--- |
| `HV_HOME` | `hvc` | Overrides runtime/stdlib root lookup (auto-resolved relative to the `hvc` binary by default). |
| `HV_ATTEST_KEY` | `hvc build` | Ed25519 seed file path or 64-char hex seed used by `--attest` when `--attest-key` is omitted. |
| `HV_BROKER_KEY_FILE` | Broker runtime | Persistent key file for `Crypto.sign`, `Crypto.public_key`, `Crypto.seal`, and `Crypto.unseal` (ephemeral CSPRNG fallback when unset). |
| `HV_LEDGER_OUT` | Broker runtime | File path for streaming Broker-only causal ledger audit records (`HVLG\x04\x00\x00\x00` header + exact 64-byte `LedgerEntry` records). |
| `HV_FIDO_HID_DEV` | Broker runtime (FreeBSD) | Explicit `/dev/uhid*` device path for pre-fork FIDO U2F HID touch-presence checks. |

## First Run

Try the bundled examples from the repository root:

```sh
hvc check --explain-flow examples/service_guard.hlv
hvc build --attest examples/staged_demo.hlv -o build/staged_demo
hvc inspect-bc --verify-note build/staged_demo

# Hybrid OS + in-Target HVGM Guest VM sandbox
hvc build --attest examples/hv_sandbox.hlv -o build/hv_sandbox
HV_SANDBOX_MODE=selftest ./build/hv_sandbox
```
