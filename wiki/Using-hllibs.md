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

These packages have been checked against `hvc`'s strict FFI rules (`hvc check --policy=strict`):

| Package | Strict mode (`hvc check`) | With `--allow-trusted-ffi` | Notes |
| :--- | :--- | :--- | :--- |
| `hl_linalg` | Accepted | Accepted | Pure H math (`@[nogc]`, no `extern "C"`, no ambient I/O) |
| `hl_crypto` | Accepted | Accepted | Pure H cryptography (no `extern "C"`, no ambient I/O) |
| `hl_yaml` | Accepted | Accepted | Pure H parser/emitter (no `extern "C"`, no ambient I/O) |
| `hl_xml` | Accepted | Accepted | Pure H tokenizer/DOM (no `extern "C"`, no ambient I/O) |
| `hl_markdown` | Accepted | Accepted | Pure H parser/renderer (no `extern "C"`, no ambient I/O) |
| `hl_math_big` | Accepted | Accepted | Pure H `BigInt` & scaled `Decimal` (no `extern "C"`, no ambient I/O) |
| `hl_diff` | Accepted | Accepted | Pure H Myers diff, unified patch & 3-way merge |
| `hl_cron` | Accepted | Accepted | Pure H 5-field UTC cron parser & schedule math |
| `hl_prop` | Accepted | Accepted | Pure H deterministic PRNG & property-based shrinking |
| `hl_mime` | Accepted | Accepted | Pure H MIME headers, quoted-printable, multipart & RFC 5322 |
| `hl_svg` | Accepted | Accepted | Pure H SVG builder/parser (depends on `hl_xml`) |
| `hl_pdf` | Accepted | Accepted | Pure H PDF 1.4 writer |
| `hl_metrics` | **Rejected** | Not tested | No direct `extern "C"`; transitively imports `std/rand` (`c_os_random_bytes` without `@[opaque]`) |
| `hl_auth` | **Rejected** | Not tested | No direct `extern "C"`; transitively imports `std/rand` (`c_os_random_bytes` without `@[opaque]`) |
| `hl_glob` | **Rejected** | Not tested | No direct `extern "C"`; transitively imports `std/fs` (unannotated `extern "C"`) |
| `hl_dns` | **Rejected** | Not tested | No direct `extern "C"`; transitively imports `std/net` (unannotated `extern "C"`) |
| `hl_pg` | **Rejected** | Not tested | No direct `extern "C"`; transitively imports `std/net`, `std/tls`, and `std/rand` |
| `hl_zip` | **Rejected** | Accepted (`FfiPosture.unverified`) | Contains unannotated `extern "C"` calls (`memcpy`, `memset`, `sysconf`) and imports `std/fs` and `std/env` |

## Package Grouping (45 Packages)

Based on scanning all 45 `hllibs/*/src` directories (plus live `hvc check --policy=strict` checks on the 12 `v0.5.7` pure-H additions) for `extern "C"` and direct `std/fs`, `std/net`, `std/process`, `std/env`, `std/http`, `std/tls`, `std/rand`, `std/ffi`, or `os` imports:

### Pure H (no `extern "C"`, no ambient stdlib I/O imports)

These fit inside strict HV Targets with no FFI flag required:

- `hl_cron`, `hl_crypto`, `hl_diff`, `hl_ecs`, `hl_image`, `hl_linalg`, `hl_markdown`, `hl_math_big`, `hl_mime`, `hl_pdf`, `hl_physics`, `hl_pool`, `hl_prop`, `hlshaders` (graphics packs are pure H; `gpu_sim` depends on `hlgpu`), `hl_svg`, `hl_wire`, `hl_xml`, `hl_yaml`

### Ambient Stdlib I/O, `std/rand`, or `std/ffi` Imports (no direct `extern "C"`)

These packages contain no direct `extern "C"` declarations, though modules importing `std/fs`, `std/net`, `std/tls`, or `std/rand` trigger strict-policy rejection on transitive unannotated stdlib `extern "C"` declarations under `hvc 0.1.3` (and direct filesystem, socket, or dynamic-library calls remain blocked by the Target kernel sandbox at runtime):

- `hl_audio`, `hl_auth` (`std/rand`), `hl_cli`, `hl_datetime`, `hl_dns` (`std/net`), `hl_glob` (`std/fs`), `hl_gltf`, `hl_metrics` (`std/rand`), `hl_pg` (`std/net`, `std/tls`, `std/rand`), `hl_redis`, `hl_sqlite` (loads `libsqlite3` dynamically via `std/ffi`), `hl_web`, `hl_ws`, `hlgui` (imports `std/fs`/`std/env` in `theme_io.hln` and depends on `hlwin`/`hlgraphics`)

### Both `extern "C"` and Ambient Stdlib I/O

Rejected under default `--policy=strict` unless you pass `--allow-trusted-ffi` (which marks `.note.hv` with `FfiPosture.unverified`). Direct OS calls inside them remain blocked by the Target sandbox:

- `hlev`, `hlflock`, `hl_gamepad`, `hlgpu`, `hl_prism` (host app uses `hlgui`/`hl_tui` and spawns an optional `prism_worker.hlv` HV worker over `HVHM` IPC), `hlqlora` (Vulkan LoRA/QLoRA host trainer depending on `hlgpu`/`hltensor`), `hltensor`, `hlwin`, `hl_zbench`, `hl_zip`

### `extern "C"` (no ambient stdlib I/O imports in scan)

Rejected under default `--policy=strict` unless you pass `--allow-trusted-ffi`, and OS/windowing/terminal calls remain blocked by the Target sandbox:

- `hlgraphics`, `hl_nogc_io`, `hl_tui`

For workloads that need GPU compute, audio, or windowing, keep those subsystems in a plain-H host and offload untrusted parsing or compute to an HV worker via [Host-Worker Mode](Host-Worker-Mode.md). See [`hllibs/wiki/HV-Compatibility.md`](https://github.com/hlangdev/hllibs/wiki/HV-Compatibility) for the companion compatibility table.
