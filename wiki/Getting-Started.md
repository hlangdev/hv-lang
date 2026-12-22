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

You need the H toolchain (`hlc`, LLVM 19+ recommended) and a C11 compiler (`cc`).

```sh
git clone https://github.com/hlangdev/hv-lang.git
cd hv-lang
make build
make test
make install
```

`make build` compiles `runtime/hv_os.c` into `build/lib/hv_os.o` and builds `build/bin/hvc` with `hlc -O2`. `make install` copies `hvc`, `runtime/`, `std/`, and `lib/hv_os.o` into `$(PREFIX)` (defaults to `~/.local`). Installed `hvc` finds its runtime files relative to its own binary path, so you do not need to set `HV_HOME`.

## CLI Reference

```sh
hvc check <entry.hlv> [-I <dir>] [--explain-flow] [--policy=strict|audit] [--allow-trusted-ffi]
hvc build <entry.hlv> [-o <bin>] [-O0|-O1|-O2|-O3] [-I <dir>] [-L <dir>] [-l <lib>] [extra.o|extra.a|extra.obj|extra.lib] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest] [--attest-key <file>] [--worker-entry <prefix>]
hvc inspect-bc <binary> [--verify-note] [--pubkey <hex>]
hvc keygen [-o <keyfile>]
hvc --version
hvc --help
```

### Subcommands

- `hvc check` parses the entry file, runs the quantitative provenance and FFI checks, builds the HVBC image in memory, and verifies it. Add `--explain-flow` to print each capability sink and opaque boundary with its `Origin`, `pc_bits`, `res_bits`, and check status.
- `hvc build` runs the same checks, writes `.rodata.hv_bc` and `.note.hv` into a C section object, lowers the `.hlv` file to `.hln`, and compiles the final executable or library through `hlc`. The default output path is `a.out`.
- `hvc inspect-bc` extracts and verifies the embedded `.rodata.hv_bc` section from a binary, disassembles its intent descriptors, DCA edges, and `meta` handlers, and inspects `.note.hv` when present. It exits with code `126` if HVBC verification fails.

### Flags

| Flag | Applies to | Description |
| :--- | :--- | :--- |
| `-o <path>` | `build` | Output binary or library path (default: `a.out`). |
| `-O0`, `-O1`, `-O2`, `-O3` | `build` | Optimization level forwarded to `hlc` (default: `-O2`). |
| `-I <dir>` | `check`, `build` | Repeatable module search directory for imported `.hln` files (also scanned recursively for unannotated `extern "C"`). |
| `-L <dir>` | `build` | Repeatable library search directory forwarded to `hlc`. |
| `-l <lib>` | `build` | Repeatable link library forwarded to `hlc`. |
| `extra.o` / `.a` / `.obj` / `.lib` | `build` | Extra object or archive inputs linked directly into the output. |
| `--backend=llvm\|c11` | `build` | Codegen backend forwarded to `hlc` (`llvm` default; `c11` compiles through `hlc --backend c` with full `StaticArray`, payload `Result[T, E]`, and `?` support). |
| `--policy=strict\|audit` | `check`, `build` | Policy strictness (`strict` default). `strict` rejects `@[ambient_caps(...)]` and enforces compile-time `pc_bits`/`res_bits` limits even when a `meta` handler exists. |
| `--allow-trusted-ffi` | `check`, `build` | Permits unannotated `extern "C"` declarations in `.hlv` and imported `.hln` files and marks `.note.hv` with `FfiPosture.unverified`. |
| `--attest` | `build` | Embeds a 192-byte `.note.hv` lineage note signed with RFC 8032 Ed25519 (using `--attest-key <file>`, `HV_ATTEST_KEY`, or an ephemeral CSPRNG seed). |
| `--attest-key <file>` | `build` | 32-byte raw or 64-char hex Ed25519 seed file used to sign `.note.hv` (implies `--attest`). |
| `--worker-entry <prefix>` | `build` | Builds a shared library (or static library when `-o` ends in `.a` or `.lib`) without `main()`, exporting `<prefix>_run` and namespaced section accessors. See [Host-Worker Mode](Host-Worker-Mode.md). |
| `--verify-note` | `inspect-bc` | Fails with exit code `126` if `.note.hv` is missing, malformed, or fails BLAKE3 / Ed25519 verification. |
| `--pubkey <hex>` | `inspect-bc` | Requires `.note.hv` to be attested by the specified 64-char hex Ed25519 public key (implies `--verify-note`). |

## First Run

Try the two bundled examples from the repository root:

```sh
hvc check --explain-flow examples/service_guard.hlv
hvc build --attest examples/staged_demo.hlv -o build/staged_demo
hvc inspect-bc --verify-note build/staged_demo
```
