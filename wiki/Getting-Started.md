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

You need the H toolchain (`hlc` with LLVM 15+; LLVM 19+ recommended) and a C11 compiler (`cc`).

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
hvc build <entry.hlv> [-o <bin>] [-O0|-O1|-O2|-O3] [-I <dir>] [-L <dir>] [-l <lib>] [extra.o|extra.a] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest] [--attest-key <file>] [--worker-entry <prefix>]
hvc run <entry.hlv> [build flags...] [-- <args...>]
hvc test <file.hlv|dir> [build flags...]
hvc check <entry.hlv> [-I <dir>] [--explain-flow] [--format=json] [--policy=strict|audit] [--allow-trusted-ffi]
hvc inspect-bc <binary> [--verify-note] [--pubkey <hex>]
hvc inspect-ledger <file.hvlg> [--json] [--verify] [--sig <file.sig>] [--pubkey <hex>]
hvc build-guest <entry.hlv> [-o <out.hvgm>] [--mem-pages <1..16>] [--max-branch-bits <N>] [--max-residual-bits <N>] [--entry <fn>] [--explain]
hvc inspect-guest <file.hvgm>
hvc keygen [-o <keyfile>]
hvc --version
hvc --help
```

### Subcommands

- `hvc build` runs static checks, writes `.rodata.hv_bc` and `.note.hv` into a C section object, lowers the `.hlv` file (and imported `.hlv` modules) to `.hln`, and compiles the final executable or library through `hlc`. On `--backend=llvm` (default), `hvc build` links the precompiled `libhv_runtime.a` (`hv_runtime.lib` on Windows) automatically; `--backend=c11` (or builds without the precompiled archive) falls back to compiling the runtime from source. Under `--policy=strict`, linked `.o`/`.a`/`.obj`/`.lib` inputs and non-core `-l` candidates (resolved canonically via `realpath`) are scanned for static constructors across ELF64 (`.init_array`, `.preinit_array`, `.ctors`, `PT_DYNAMIC`), Mach-O 64-bit / universal slices (`__mod_init_func`, `__mod_term_func`), and COFF (`.CRT$XC*`, `.CRT$XI*`). The default output path is `a.out`.
- `hvc run` compiles `<entry.hlv>` into a temporary executable and runs it immediately, forwarding any arguments after `--`.
- `hvc test` discovers `*_test.hlv` files in a directory (or runs a single `.hlv` test file) and executes each inside the dual-plane runtime.
- `hvc check` parses the entry file, runs the quantitative provenance and FFI checks, builds the HVBC image in memory, and verifies it. Add `--explain-flow` to print each capability sink and opaque boundary with its `Origin`, `pc_bits`, `res_bits`, and check status, or `--format=json` for RFC 8259 JSON diagnostics and provenance output.
- `hvc inspect-bc` extracts and verifies the embedded `.rodata.hv_bc` section from a binary, disassembles its intent descriptors, DCA edges, and `meta` handlers, and inspects `.note.hv` when present (supports `--` before paths starting with `-`). Exits with code `126` if HVBC or `.note.hv` verification fails.
- `hvc inspect-ledger` decodes a Broker `.hvlg` causal ledger file, optionally emitting JSON (`--json`) and verifying the running BLAKE3 chain and Ed25519 `"HVCP"` checkpoint sidecar (`--verify`, `--sig <file.sig>`, `--pubkey <hex>`).
- `hvc build-guest` compiles a safe pure/integer `.hlv` subset directly to a verified `HVGM` v1 bytecode image (`.hvgm`) for execution inside `SandboxIsolate`.
- `hvc inspect-guest` verifies and disassembles an `.hvgm` image (magic, header fields, `blake3_prefix`, instructions, and constant pool).
- `hvc keygen` generates a 32-byte Ed25519 signing seed (`-o <keyfile>` or printed to stdout) and prints its 64-char hex public key.

### Flags

| Flag | Applies to | Description |
| :--- | :--- | :--- |
| `-o <path>` | `build`, `build-guest`, `keygen` | Output binary, library, `.hvgm` image, or keyfile path (default for `build`: `a.out`). |
| `-O0`, `-O1`, `-O2`, `-O3` | `build`, `run`, `test` | Optimization level forwarded to `hlc` (default: `-O2`). |
| `-I <dir>` | `check`, `build`, `run`, `test` | Repeatable module search directory for imported `.hlv` and `.hln` files (scanned recursively for unannotated `extern "C"`). |
| `-L <dir>` | `build`, `run`, `test` | Repeatable library search directory forwarded to `hlc`. |
| `-l <lib>` | `build`, `run`, `test` | Repeatable link library forwarded to `hlc` (non-core libraries scanned for static constructors under `--policy=strict`). |
| `extra.o` / `.a` / `.obj` / `.lib` | `build`, `run`, `test` | Extra object or archive inputs linked directly into the output (scanned for static constructors under `--policy=strict`). |
| `--explain-flow` | `check` | Prints each capability sink and opaque boundary with `Origin`, `pc_bits`, `res_bits`, and check status. |
| `--format=json` | `check` | Emits RFC 8259 JSON diagnostics and provenance flow reports. |
| `--backend=llvm\|c11` | `build`, `run`, `test` | Codegen backend forwarded to `hlc` (`llvm` default using precompiled `libhv_runtime.a`; `c11` compiles through `hlc --backend c`). |
| `--policy=strict\|audit` | `check`, `build`, `run`, `test` | Policy strictness (`strict` default). `strict` rejects `@[ambient_caps(...)]`, foreign C/C++/V imports, static constructors in linked objects/archives, and compile-time `pc_bits`/`res_bits` overruns even when a `meta` handler exists. |
| `--allow-trusted-ffi` | `check`, `build`, `run`, `test` | Permits unannotated `extern "C"` declarations in `.hlv` and imported `.hln` files (and foreign imports under `--policy=audit`) and marks `.note.hv` with `FfiPosture.unverified`. |
| `--attest` | `build`, `run`, `test` | Embeds a 192-byte `.note.hv` lineage note signed with RFC 8032 Ed25519 (using `--attest-key <file>`, `HV_ATTEST_KEY`, or a deterministic fallback seed when unset; external signer authentication requires `--attest-key` and `--pubkey <hex>`). |
| `--attest-key <file>` | `build`, `run`, `test` | 32-byte raw or 64-char hex Ed25519 seed file used to sign `.note.hv` (implies `--attest`). |
| `--worker-entry <prefix>` | `build` | Builds a shared library (or static library when `-o` ends in `.a` or `.lib`) without `main()`, exporting `<prefix>_run` and namespaced section accessors. See [Host-Worker Mode](Host-Worker-Mode.md). |
| `--verify-note` | `inspect-bc` | Fails with exit code `126` if `.note.hv` is missing, malformed, or fails BLAKE3 / Ed25519 verification. |
| `--pubkey <hex>` | `inspect-bc`, `inspect-ledger` | Requires `.note.hv` or `.hvlg` checkpoint sidecar to verify against the specified 64-char hex Ed25519 public key (implies `--verify-note` / `--verify`). |
| `--json` | `inspect-ledger` | Emits RFC 8259 JSON ledger summary and entries. |
| `--verify` / `--sig <file>` | `inspect-ledger` | Verifies the BLAKE3 entry chain and Ed25519 `"HVCP"` checkpoint sidecar (`<ledger>.sig` by default). |
| `--mem-pages <1..16>` | `build-guest` | Linear memory page count (4 KiB each) embedded in the `.hvgm` header. |
| `--max-branch-bits <N>` | `build-guest` | Embedded guest `max_branch_q8` provenance budget. |
| `--max-residual-bits <N>` | `build-guest` | Embedded guest `max_res_q8` provenance budget. |
| `--entry <fn>` | `build-guest` | Guest entry function name (default: `main`). |
| `--explain` | `build-guest` | Prints lowered guest bytecode summary after compilation. |
| `--` | `run`, `inspect-*`, `build-guest` | Separates CLI flags from target arguments (`run`) or literal file paths starting with `-`. |

## Environment Variables

| Variable | Used by | Purpose |
| :--- | :--- | :--- |
| `HV_HOME` | `hvc` | Overrides runtime/stdlib root lookup (auto-resolved relative to the `hvc` binary by default). |
| `HV_ATTEST_KEY` | `hvc build` | Ed25519 seed file path or 64-char hex seed used by `--attest` when `--attest-key` is omitted. |
| `HV_TRUST_PUBKEY` | `_hv_entry` | Optional 64-char hex Ed25519 public key pinning allowed binary signers at boot (exits `126` on mismatch or unattested binary). |
| `HV_BROKER_KEY_FILE` | Broker runtime | Persistent 32-byte raw or 64-char hex key file for `Crypto.sign`, `Crypto.public_key`, `Crypto.seal`, and `Crypto.unseal` (ephemeral CSPRNG when unset; fails closed with exit `126` if set to a missing/corrupt file). |
| `HV_LEDGER_OUT` | Broker runtime | File path for streaming Broker-only causal ledger audit records (`HVLG\x04\x00\x00\x00` header + exact 64-byte `LedgerEntry` records; fails closed with exit `126` on open/write error). |
| `HV_LEDGER_SIGN` / `HV_LEDGER_CHECKPOINT` | Broker runtime | Emits a 160-byte Ed25519-signed `"HVCP"` checkpoint sidecar (`<ledger>.sig` or explicit path) verified by `hvc inspect-ledger --verify` (fails closed without valid `HV_LEDGER_OUT`). |
| `HV_FIDO_HID_DEV` | Broker runtime (FreeBSD) | Explicit `/dev/uhid*` device path for pre-fork FIDO HID presence checks. |
| `HV_FIDO_PUBKEY` / `HV_FIDO_CRED_ID` / `HV_FIDO_RP_ID` / `HV_FIDO_CRED_FILE` | Broker runtime | CTAP2 CBOR `GetAssertion` Ed25519 credential pinning for `CausalAuth.live_human` (fails closed on error without downgrading to U2F/TTY). |
| `HV_SPAWN_MAX_FILE_BYTES`, `HV_SPAWN_MAX_MEM_BYTES`, `HV_SPAWN_MAX_CPU_SECS`, `HV_SPAWN_MAX_NOFILE`, `HV_SPAWN_MAX_PROCS`, `HV_SPAWN_TIMEOUT_MS` | Broker runtime | Child-process resource limits and wall-clock timeout for `Process.spawn*` (defaults: 512 MiB file, 2 GiB AS on non-macOS, 60 s CPU, 1024 FDs, 16 Windows procs, 120000 ms timeout; `0` inherits OS limit; malformed values fail closed). |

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
