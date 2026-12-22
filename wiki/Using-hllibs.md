# Using hllibs

Pure **H** modules from [`hllibs`](https://github.com/hlangdev/hllibs) import into `.hlv` files using H's standard `import` syntax and `-I` include flags.

## Import Path Setup

Pass each package's `src` directory with `-I` to both `hvc check` and `hvc build`:

```sh
hvc check -I path/to/hllibs/hl_linalg/src my_worker.hlv
hvc build -O3 -I path/to/hllibs/hl_linalg/src my_worker.hlv -o my_worker
```

You can repeat `-I` when a worker depends on multiple packages. `hvc` forwards every `-I` directory to `hlc` and scans imported `.hln` files recursively (including bare unquoted imports like `import codec`) for unannotated `extern "C"` declarations.

## Verified Packages

These six `hllibs` packages have been checked against `hvc`'s strict FFI rules:

| Package | Strict mode (`hvc check`) | With `--allow-trusted-ffi` | Notes |
| :--- | :--- | :--- | :--- |
| `hl_linalg` | Accepted | Accepted | Pure H math (`@[nogc]`, no `extern "C"`, no ambient I/O) |
| `hl_crypto` | Accepted | Accepted | Pure H cryptography (no `extern "C"`, no ambient I/O) |
| `hl_yaml` | Accepted | Accepted | Pure H parser/emitter (no `extern "C"`, no ambient I/O) |
| `hl_xml` | Accepted | Accepted | Pure H tokenizer/DOM (no `extern "C"`, no ambient I/O) |
| `hl_markdown` | Accepted | Accepted | Pure H parser/renderer (no `extern "C"`, no ambient I/O) |
| `hl_zip` | **Rejected** | Accepted (`FfiPosture.unverified`) | Contains unannotated `extern "C"` calls (`memcpy`, `memset`, `sysconf`) and imports `std/fs` and `std/env` |

## Package Grouping (Static Source Scan)

Based on scanning `hllibs/*/src` for `extern "C"` and direct `std/fs`, `std/net`, `std/process`, `std/env`, `std/http`, or `std/os` imports:

### Pure H (no `extern "C"`, no ambient stdlib I/O imports)

These fit inside strict HV Targets with no FFI flag required:

- `hl_crypto`, `hl_ecs`, `hlgui`, `hl_image`, `hl_linalg`, `hl_markdown`, `hl_physics`, `hl_pool`, `hlshaders`, `hl_sqlite` (uses dynamic `std/ffi` loading, which will fail at runtime inside a locked-down Target), `hl_wire`, `hl_xml`, `hl_yaml`

### Ambient Stdlib I/O Imports

These compile if they do not declare unannotated `extern "C"`, but direct filesystem, socket, or process calls will be denied by the Target kernel sandbox at runtime:

- `hl_audio`, `hl_cli`, `hl_datetime`, `hl_gltf`, `hl_redis`, `hl_web`, `hl_ws`

### Both `extern "C"` and Ambient Stdlib I/O

Rejected under default `--policy=strict` unless you pass `--allow-trusted-ffi` (which marks `.note.hv` with `FfiPosture.unverified`). Direct OS calls inside them remain blocked by the Target sandbox:

- `hlflock`, `hlgpu`, `hltensor`, `hl_zbench`, `hl_zip`

### `extern "C"` (no ambient stdlib I/O imports in scan)

Rejected under default `--policy=strict` unless you pass `--allow-trusted-ffi`, and OS/windowing calls remain blocked by the Target sandbox:

- `hlev`, `hl_gamepad`, `hlgraphics`, `hl_nogc_io`, `hlwin`, `hl_tui`

For workloads that need GPU compute, audio, or windowing, keep those subsystems in a plain-H host and offload untrusted parsing or compute to an HV worker via [Host-Worker Mode](Host-Worker-Mode.md).
