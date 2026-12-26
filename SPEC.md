# HV ("H Vigil") Language Specification

**Version:** Draft v0.1.1
**Language Name:** HV ("H Vigil")
**Source File Extension:** `.hlv` (interoperable with standard H `.hln` modules)
**Compiler Binary:** `hvc` (self-hosted in `.hln`, bootstrapped via `hlc`)
**Companion Tooling:** `hlpkg` (package manager), `hlfmt` (formatter), `hl-lsp` (language server with `.hlv` provenance diagnostics)
**Compilation Backends:** AOT native code via LLVM (`LLVM-C`, default, linking precompiled `libhv_runtime.a` / `hv_runtime.lib`) and C11 (`--backend=c11`)
**Supported Targets:** FreeBSD (`x86_64`), Linux (`x86_64`, `aarch64`), macOS (`arm64`), Windows (`x86_64`)

---

## 1. Overview & Design Philosophy

HV ("H Vigil") is a security-hardened systems dialect of the **H** programming language (`h-lang.dev`). It extends H's `.hln` block syntax, compile-time `nil` safety (`T?`), explicit value semantics, and `@[nogc]` / `with_arena` memory model with first-class primitives designed to contain AI-agent automation, prompt injection, hijacked dependencies, and unsafe C FFI.

Most application guardrails fail once an attacker or runaway automation subverts userspace control flow. HV addresses this architectural gap by compiling single-source `.hlv` programs into a kernel-partitioned **Broker / Target** executable:

- **Zero Ambient Authority in Worker Code:** Application logic and C FFI execute inside an unprivileged Target sandbox stripped of direct filesystem, network, and process-spawning syscalls.
- **Quantitative Information-Flow Budgets:** Rather than brittle boolean taint, `hvc` tracks Shannon branch-entropy budgets (`pc_bits`) across control flow and residual capacity (`res_bits`) across opaque transformations such as LLM calls or C FFI.
- **Deterministic Capability Automata & Staged Commits:** Scoped `with_intent` blocks compile into loop-free **HV Broker Bytecode (`HVBC`)** state machines backed by Broker-authoritative `DcaEdge.flags`, an append-only 64-byte **Causal Ledger** (with optional `HV_LEDGER_OUT` audit streaming), and copy-on-write staging descriptors.
- **Out-of-Band Causal Presence:** High-impact or anomalous machine-speed bursts step up to Broker-exclusive hardware HID or console presence channels held outside `stdin` or PTY streams controlled by an AI driver.
- **Optional Two-Wall Guest Isolation (`HVGM` v1):** Programs hosting untrusted scripts or dense multi-isolate plugins can additionally run HV's pure-H `@[nogc]` Guest Security VM (`runtime/hv_guest_vm.hln`, `std/hv_sandbox.hln`) inside the locked-down Target with dynamic register- and byte-level provenance bridged into the Broker Causal Ledger.

---

## 2. Dual-Plane Execution Architecture

Every binary emitted by `hvc` links a privileged runtime entry point (`_hv_entry`, exported as `hv_rt_boot_and_run_with_note` from the precompiled `@[nogc]` runtime archive `libhv_runtime.a` / `hv_runtime.lib` built with `--symbol-prefix _hvrt_` on `--backend=llvm`, or compiled from source on `--backend=c11`) alongside the compiled Base-Level program, a verified `.rodata.hv_bc` policy image, and a 192-byte `.note.hv` build lineage record.

### 2.1 Boot & Partition Sequence

Before entering Base-Level `main()`, `_hv_entry` executes four steps in order. Under `--policy=strict`, `hvc build` rejects linked `.o`/`.a`/`.obj`/`.lib` inputs containing non-empty static constructor sections (ELF64 `.init_array`, `.preinit_array`, `.ctors`, `SHT_INIT_ARRAY`, `SHT_PREINIT_ARRAY`; Mach-O 64-bit `__mod_init_func`, `__mod_term_func`; COFF `.CRT$XC*`) so untrusted C constructors cannot execute prior to Target lockdown.

1. **Bytecode & Lineage Verification:** Runs the embedded `@[nogc]` `.hln` verifier over `.rodata.hv_bc` (HVBC) and validates the 192-byte `.note.hv` manifest (magic, version, flag ranges, zeroed reserved bytes, `hvbc_blake3`, zeroed key/sig when `attested == 0`, and RFC 8032 Ed25519 signature when `attested == 1`). If `HV_TRUST_PUBKEY` (64-hex Ed25519 public key) is set in the environment, `_hv_entry` additionally requires an attested binary whose `.note.hv` public key matches the pinned key. If any check fails, the process aborts immediately with exit code `126`.
2. **Broker Arena, IPC & Audit Setup:** Maps a fixed-size static `@[nogc]` arena for the Broker, allocates the append-only Causal Ledger and a `128 KiB` anonymous shared-memory SPSC payload buffer paired with a control IPC channel (`AF_UNIX` `SOCK_SEQPACKET` with `FD_CLOEXEC` on Linux/FreeBSD, `SOCK_DGRAM` fallback on macOS; anonymous pipes + file mapping on Windows). Target-side IPC calls serialize shared-memory access under a per-process IPC mutex (`pthread_mutex_t` / `SRWLOCK`) with thread-local dynamic provenance slots (`_Thread_local` / `__declspec(thread)`). If `HV_LEDGER_OUT=<path>` is set, the Broker opens a Broker-only audit sink and writes the 8-byte `HVLG\x04\x00\x00\x00` header (and opens a companion `<path>.sig` checkpoint file when `HV_LEDGER_SIGN=1` or `HV_LEDGER_CHECKPOINT=<path>` is set). The Broker also probes pre-fork Broker-only presence descriptors (FIDO HID / `/dev/tty` duplicated to FDs `>= 64` on POSIX; non-inheritable `CONIN$`/`CONOUT$` on Windows) and host-worker pipes if spawned by a host process.
3. **Plane Fork:** Spawns the Target worker process (`fork()` on POSIX; fail-closed `CreateRestrictedToken` + Job Object `CreateProcessA`/`CreateProcessAsUserA` on Windows) while retaining OS capability handles, staging directory descriptors, audit/host pipes, and hardware/console presence descriptors exclusively inside the Broker (closing all privileged descriptors inside the Target).
4. **GC Pre-Init & Target Kernel Lockdown:** Inside the Target child, the runtime calls `hl_gc_init()` first so H's garbage collector records stack bounds before `/proc/self/maps` becomes unreachable under Linux `seccomp-bpf`. It then applies OS kernel lockdown before jumping to user `main()`, aborting with exit code `126` if lockdown fails on any platform:
   - **Linux:** Default-deny `seccomp-bpf` syscall allowlist (`SECCOMP_RET_ERRNO(EPERM)` default), enforcing strict `W^X` (`PROT_EXEC` denied on `mmap`/`mprotect`), connected-socket-only `sendto` (`dest_addr == NULL`), `ENOSYS` for `clone3` with BPF-verified in-process thread-only `clone(CLONE_VM | CLONE_THREAD | CLONE_SIGHAND)` (zero upper 32 bits, zero namespace/ptrace/vfork flags), and self-thread-group `tgkill` (zero upper 32 bits), paired with Landlock LSM (ABI v1–v3+) and `PR_SET_NO_NEW_PRIVS`.
   - **FreeBSD:** Capsicum (`cap_enter()`, `cap_rights_limit()` on the Target IPC descriptor).
   - **macOS:** Seatbelt deny-default profile scoped to `(target self)` without blanket `mach-lookup`.
   - **Windows:** Fail-closed `CreateRestrictedToken` (`DISABLE_MAX_PRIVILEGE`), Job Object (`ActiveProcessLimit=1`, `UILIMIT_ALL`), `ProcessStrictHandleCheckPolicy`, and `DisallowWin32kSystemCalls`.

### 2.2 Plane Isolation Rules

- **Target Plane (Havoc-Assumed Worker):** Executes Base-Level `.hlv` and imported `.hln` code, standard H arenas/GC, `@[nogc]` hot paths, optional `HVGM` guest isolates, and `extern "C"` libraries. Under HV's threat model, the Target may suffer arbitrary memory corruption, ROP, or hostile prompt-driven inputs without gaining direct kernel authority.
- **Broker Plane (`@[nogc]` Supervisor):** Executes strictly `@[nogc]` runtime code and verified HVBC. It links zero Base-Level functions, forbids runtime `dlopen` or executable `mmap`, snapshots every IPC path and payload out of shared memory into Broker-private `@[nogc]` memory once before validation (preventing multi-threaded Target TOCTOU races), rejects embedded NUL (`0x00`) bytes in path/host/spawn arguments, and validates every Target IPC request against active intent automata, `DcaEdge.flags`, and `meta` rules.

### 2.3 Interoperability with `.hln` & Multi-File `.hlv` Modules

- `.hlv` files can import other `.hlv` modules recursively across `.`, the entry directory, and `-I` include paths (`import "path/mod" as alias` or bare `import mod`). `hvc` preserves cross-module `T~Origin` annotations, `@[sanitizer]`, `@[sensitive]`, `@[auth]`, `@[max_branch_bits]`, `@[max_residual_bits]`, and `@[opaque]` rules, rebases `with_intent` `intent_id`s globally across modules, includes imported `.hlv` files in the `.note.hv` BLAKE3 source Merkle root, and lowers imported `.hlv` modules cleanly on both `--backend=llvm` and `--backend=c11`.
- Pure `.hln` modules (including H's pure userspace `std/` modules for strings, math, collections, parsers, encoding, hashing, and compression) import seamlessly into `.hlv` files via H's `import "path" as alias` or bare `import mod` and compile into the Target plane.
- `hvc` scans transitively imported `.hln` modules recursively (cycle-safe, up to depth 16) across `.`, the entry directory, and all `-I` include paths. Unannotated `extern "C"` declarations inside imported `.hln` modules fail compilation under `hvc` unless marked `@[opaque]` or built with `--allow-trusted-ffi`.

### 2.4 Embeddable Host-Worker Mode (`std/hv_host.hln` / `runtime/hv_host.h`)

Multi-threaded or GPU host applications (such as plain-H engines or GUIs that should not call `fork()` themselves) can spawn standalone HV worker binaries via `posix_spawn` (Unix) or `CreateProcessA` (Windows) — including `hv_host.spawn_verified` / `hv_os_host_spawn_verified`, which pins `HV_TRUST_PUBKEY` in the spawned worker — or link isolated worker libraries built with `hvc build --worker-entry <prefix>`:

- **Framed Host-Broker IPC (`HvHostMsgHdr`):** 16-byte header (`magic = 0x4856484D` `"HVHM"`, `msg_type: U32`, `len: U32`, `reserved: U32`) with binary-safe payloads up to `65,536` bytes per frame. Host pipe descriptors (`HV_HOST_RX_FD`/`HV_HOST_TX_FD` with `FD_CLOEXEC` on Unix; non-inheritable `HV_HOST_IPC` handles on Windows) are held exclusively by the worker Broker and closed in the Target on `fork()`.
- **Target Helpers:** Target code exchanges frames through `hv.host_send(msg_type, data)` and `hv.host_recv(&out_msg_type)` (`IpcOp.host_send` / `IpcOp.host_recv`); every relay is logged to the Broker Causal Ledger, and standalone workers without a host fail closed (`HvErr.io_error`).
- **Worker Libraries (`--worker-entry <prefix>`):** Emits a shared library (or static library when `-o` ends in `.a`/`.lib`) without exporting `main`, exporting `<prefix>_run() -> I32` and namespaced `<prefix>_hv_{bc,note}_{ptr,len}` accessors so multiple workers can link into one host without symbol collisions.

---

## 3. Lexical & Grammar Extensions (Over `.hln`)

HV preserves H's lexical conventions verbatim: `UpperCamel` (`[A-Z][A-Za-z0-9_]*`) strictly for types, structs, enums, interfaces, and modules; `lower_snake` (`[a-z_][A-Za-z0-9_]*`) for variables, functions, parameters, constants, and enum variants; `@field` for instance members; `def ... end` and `match ... when ... else ... end` blocks; `unless`, `while`, `for`, `with_arena`, and compound assignments (`+=`, `-=`, `*=`, `/=`, `%=`); `?` nil/error propagation; `Usize` and `Void` builtins; `StaticArray[T, N]` inline arrays; and `@[...]` attributes.

### 3.1 Reserved Keywords & Operators

HV adds one postfix/infix type operator (`~`, disambiguated cleanly from unary bitwise-NOT `~expr` because type names always begin with `[A-Z]`) and four contextual keywords (`meta`, `on`, `with_intent`, `commit_intent`) to the `.hln` grammar:

```ebnf
provenance_type ::= type_expr "~" origin_ident
origin_ident    ::= "trusted" | "human_attested" | "delegated" | "ai_output" | "net_untrusted"

intent_stmt     ::= "with_intent" "(" named_arg_list ")" "do" "|" ident "|" stmt_list "end"
commit_expr     ::= "commit_intent" "(" expr ")"

meta_decl       ::= "meta" UpperIdent meta_handler+ "end"
meta_handler    ::= "on" "Event" "." lower_ident "(" param_list ")" ("do" "|" ident "|")? stmt_list "end"
```

When `do |ev|` is present on a `meta_handler`, event fields are accessible via `ev.<field>` (and bare `<field>` aliases); when omitted, event fields are bound directly by the names in `param_list`. Inside `meta` handlers, `Action.*` constructors accept both positional arguments (`Action.throttle(250)`) and named arguments (`Action.throttle(ms: 250)`, `Action.revoke(ev.cid, reason: "...")`).

### 3.2 Compiler Attributes

- `@[opaque]` or `@[opaque(bits: U16)]` — Marks an external FFI function, model inference call, or lossy transform whose internal data flow is unverified.
- `@[sanitizer]` — Marks a validation function permitted to convert `T~Origin` into `Result[U~trusted, HvErr]` using `.declassify_trusted`.
- `@[sensitive(Cap, ...)]` — Declares required Broker capabilities on standard library or FFI wrappers.
- `@[max_branch_bits(M)]` — Caps cumulative untrusted control-flow influence (`pc_bits`) allowed on entry to or inside a function/sink.
- `@[max_residual_bits(N)]` — Caps cumulative opaque-regeneration capacity (`res_bits`) allowed at a capability sink.
- `@[auth(CausalAuth)]` — Sets the baseline operator presence requirement for a function or capability wrapper.
- `@[ambient_caps(Cap, ...)]` — Explicitly permits listed ambient capability calls outside `with_intent` in non-strict builds (rejected under `--policy=strict`).

---

## 4. Type System: Quantitative Causal Provenance

HV tracks both data origin and quantitative laundering budgets so programs can branch naturally on untrusted inputs (such as dispatching a bounded enum command from an AI model) while blocking byte-by-byte reconstruction or FFI laundering.

### 4.1 The Origin Join-Semilattice

Every value carries a compile-time provenance tag `T~Origin` ordered along a five-point join-semilattice (from highest trust `0` to lowest trust `4`):

```text
trusted (0)  -->  human_attested (1)  -->  delegated (2)  -->  ai_output (3)  -->  net_untrusted (4)
```

- Unannotated types `T` default to `T~trusted` for compile-time literals and propagate origin polymorphically across generic containers (`Array[T~ai_output]`, `Result[String~net_untrusted, HvErr]`).
- Combining two expressions `e1 : T1~O1` and `e2 : T2~O2` via arithmetic, string concatenation, string interpolation (`"#{var}"`), compound assignments (`+=`, etc.), struct construction, or slice indexing yields `join(O1, O2) = max(O1, O2)` (the least trusted of the two origins).
- Implicit widening toward lower trust (`String~trusted` passed where `String~ai_output` is expected) is legal; implicit narrowing toward higher trust on returns, assignments, typed locals (`x: String~trusted = ai`), or per-argument call sites is a compile-time type error.
- Branch environments (`if`, `unless`, `match`) are cloned per arm and joined pointwise on merge; `x = match ...` joins arm tail provenance; nested calls inside arguments, conditions, expressions, and returns are analyzed recursively; and trusted loops stabilize via multi-pass (4-pass) fixed-point iteration with loop-back DCA edges.

### 4.2 Implicit-Flow Branch-Bit Accounting (`pc_bits`)

When Base-Level code branches on a condition whose origin is `ai_output` or `net_untrusted`, `hvc`'s control-dependence pass charges the dominated basic blocks with the branch's Shannon channel capacity (stored in Q8.8 fixed-point bits, where `1.0` bit = `256`):

- **Binary Branch (`if` / `else` / `unless`):** Charges `1.0` bit (`256` in Q8.8).
- **Multi-Way Branch (`K`-arm `match`, counting all `when` arms plus `else` / wildcard):** Charges `ceil_q8(log2(K))` bits (e.g., `K = 2` -> `256` / `1.00` bits, `K = 3` -> `406` / `1.59` bits, `K = 4` -> `512` / `2.00` bits).
- **Data-Dependent Loop (`while` / `for` / cyclic CFG conditioned on untrusted data):** Charges `unbounded` (`0xFFFF`).

Any variable mutated or capability invoked inside the dominated region accumulates the enclosing `pc_bits` total:

- Capability sinks enforce `@[max_branch_bits(M)]` (default `0` for `Process.spawn` and `Crypto.sign`; configurable on user functions).
- Matching 1 of 4 outcomes (3 known subcommands plus wildcard `else`) from a `String~ai_output` charges `2.0` bits (`512` Q8.8), passing `@[max_branch_bits(2)]`.
- Reconstructing an arbitrary shell command or file path character-by-character across branches rapidly exceeds `M` (or hits `unbounded` inside a loop), failing compilation under `--policy=strict` or deferring to `Event.branch_budget_exceeded` in the Broker under `--policy=audit` when a `meta` handler is declared.

### 4.3 Opaque Residual Capacity (`res_bits`)

Classical taint and branch tracking lose visibility across the Semantic-Information Flow Gap (SIFG): when tainted text passes through an LLM call, neural embedding, or opaque C library, structural provenance is lost even though hazardous semantics may survive.

- Every `extern "C"` declaration in `.hlv` or transitively imported `.hln` modules requires `@[opaque]` (or `@[opaque(bits: K)]`) unless compiled with `--allow-trusted-ffi` (which records `FfiPosture.unverified` in `.note.hv`).
- Crossing an `@[opaque]` boundary preserves the joined `Origin` of all arguments and adds a residual charge to the output's `res_bits` counter:
  - `@[opaque(bits: K)]` charges `K` bits (`K * 256` in Q8.8) whenever any input has origin `ai_output` or `net_untrusted` (and `0` bits when all inputs are `trusted`).
  - Bare `@[opaque]` charges the default full ceiling (`64.0` bits = `16384` in Q8.8) whenever any input has origin `ai_output` or `net_untrusted`, and `0` bits when all inputs are `trusted`.
- Downstream capability sinks enforce `@[max_residual_bits(N)]` (default `0` for `EffectMode.immediate` operations, `64` for `Cap.fs_read`, `16` for `Cap.env_read`). Exceeding `N` fails static check under `--policy=strict`, or defers to `Event.residual_exceeded` in the Broker under `--policy=audit` when a `meta` handler is declared.

### 4.4 Explicit Sanitization (`@[sanitizer]`)

Functions decorated with `@[sanitizer]` act as audited parsing gates:

```ruby
@[sanitizer]
def parse_port(raw: String~net_untrusted) -> Result[U16~trusted, HvErr]
  val = U16.parse_ascii(raw)?
  if val >= 1024 and val <= 65535
    return Result[U16~trusted, HvErr].ok(val.declassify_trusted)
  end
  Result[U16~trusted, HvErr].err(HvErr.port_out_of_range)
end
```

`.declassify_trusted` is syntactically restricted to `@[sanitizer]` bodies and resets `Origin` to `trusted` (clearing `pc_bits` and `res_bits` on the validated value). When executed inside an active `with_intent` scope, the Target emits an `hv_sanitizer_note` IPC call recording which sanitizer routine cleared the value in the Broker Causal Ledger.

---

## 5. Intent Envelopes (`with_intent`) & Capability Automata

Ambient capability calls outside `with_intent` are rejected at compile time unless the enclosing function explicitly declares `@[ambient_caps(...)]` under `--policy=audit` (disallowed in `--policy=strict` builds). Functions annotated `@[sensitive(Cap, ...)]` or `@[auth(CausalAuth)]` require callers to hold matching capabilities and an equal-or-stronger authorization tier in an enclosing `with_intent`.

### 5.1 Capability Primitives (`Cap`) & Broker Stdlib (`std/hv.hln`)

| Capability Variant | Governed `std/hv` Operations | Default Mode | Default `@[max_residual_bits]` |
| :--- | :--- | :--- | :--- |
| `Cap.fs_read` | `Fs.read`, `Fs.read_bytes` (transparent chunked streaming past `128 KiB`), `Fs.stat` (24B `FsStatInfo`), `Fs.list_dir` (`Array[String]`) | `immediate` | `64` |
| `Cap.fs_write` | `Fs.write`, `Fs.write_bytes` (transparent chunked streaming past `128 KiB` with cross-chunk entropy inspection) | `staged` | `0` (unless staged + bounded) |
| `Cap.fs_delete` | `Fs.delete` (deferred until commit in `staged` mode) | `staged` | `0` |
| `Cap.net_dial` | `Net.dial`, `Net.send`, `Net.send_bytes` (`tcp://`, `udp://`, `tls://`, opt-in `tls+insecure://`; transparent chunked streaming past `128 KiB` and DNS-rebinding/SSRF private-IP guard on domain names) | `immediate` | `0` |
| `Cap.net_listen` | `Net.listen`, `Net.listen_bytes` (scoped TCP/UDP listener) | `immediate` | `0` |
| `Cap.process_spawn` | `Process.spawn`, `Process.spawn_argv`, `Process.spawn_argv_env` (direct `fork` + `execv`/`execve`, closes Broker FDs, scrubs `HV_*` env vars, never `/bin/sh`) | `immediate` | `0` |
| `Cap.crypto_sign` | `Crypto.sign` (64B RFC 8032 Ed25519), `Crypto.public_key`, `Crypto.seal` / `Crypto.unseal` (RFC 8439 ChaCha20-Poly1305 AEAD, optional `HV_BROKER_KEY_FILE`) | `immediate` | `0` |
| `Cap.env_read` | `Env.get` | `immediate` | `16` |

Binary-safe helpers (`Fs.read_bytes`, `Fs.write_bytes`, `Net.send_bytes`, `Net.listen_bytes`) preserve embedded `0x00` bytes in payloads while the Broker still rejects embedded `0x00` bytes in path, host, and process-spawn argument strings. Payloads exceeding the `128 KiB` shared-memory ring stream transparently across Broker IPC continuation operations (`stream_read_next`, `stream_write_next`, `stream_net_write`, `stream_net_read`). For `net_allow` entries specified as hostnames (not literal IPs or `localhost`), the Broker resolves and rejects private/special destination ranges (loopback, RFC 1918, CGNAT, link-local / cloud metadata, multicast/reserved, IPv6 ULA/link-local, and IPv4-mapped private addresses) before connecting.

Target code bridging dynamic provenance (such as from an in-Target `HVGM` guest isolate) can call thread-local `hv.hv_set_dynamic_flow(orig, pc_q8, res_q8)` and `hv.hv_clear_dynamic_flow()` to monotonically widen outgoing `IpcReq` metadata without weakening static `DcaEdge.flags` floors.

### 5.2 `with_intent` Envelope Parameters

```ruby
with_intent(
  label: "config_patch",               # Static string identifier compiled into HVBC
  caps: [Cap.fs_read, Cap.fs_write],   # Static capability allowlist
  mode: EffectMode.staged,             # EffectMode.staged or EffectMode.immediate
  path_prefix: "/etc/myapp/",          # Canonicalized directory/FD scope (optional)
  net_allow: ["api.internal:443"],     # Exact host:port / scheme://host:port allowlist (optional)
  max_ops: 4,                          # Maximum Broker capability transitions
  max_entropy_delta: 1.5,              # Max Shannon entropy jump in bits/byte (optional)
  egress_bytes_max: 65536,             # Max outbound bytes across block lifetime (optional)
  auth: CausalAuth.delegated           # Baseline authorization tier
) do |ctx|
  ...
end
```

### 5.3 Deterministic Capability Automata (DCA) & Broker-Authoritative `DcaEdge.flags`

`hvc` extracts the control-flow subgraph of capability calls referencing `ctx` inside each `with_intent` block (across branches and loops) and lowers it into a Deterministic Capability Automaton inside `.rodata.hv_bc`:

- Each static call site receives a transition edge `(intent_id, state_current, call_site_id, cap_kind) -> state_next` along with a 32-bit compiler-verified `DcaEdge.flags` word:
  - `bit 0`: static `pc_bits` exceeded sink budget (forces `Event.branch_budget_exceeded`).
  - `bit 1`: static `res_bits` exceeded sink budget (forces `Event.residual_exceeded`).
  - `bit 2`: enclosing `@[auth(CausalAuth.live_human)]` requirement.
  - `bits 3..5`: static minimum `Origin` floor (`0..4`).
  - `bits 8..19`: static `pc_bits` floor (`pc_q8 >> 4`, `0xFFF` = unbounded).
  - `bits 20..31`: static `res_bits` floor (`res_q8 >> 4`, `0xFFF` = unbounded).
- At runtime, the Broker tracks `state_current` and `op_count` per active intent instance and enforces `DcaEdge.flags` authoritatively via `step_dca_ex`, taking the monotonic maximum of compiler floors and Target `IpcReq` fields so a compromised Target cannot forge lower provenance metadata to bypass policy.
- Authorized capability transitions advance `dca_state` and `op_count` uniformly even when returning operational errors (`HvErr.path_escape`, `HvErr.io_error`, `HvErr.invalid_argument`, `HvErr.exec_failed`) so error-handling paths inside `with_intent` remain valid.
- Path traversal and symlink escapes (`..`, intermediate or leaf symlinks, drive letters, NTFS ADS, or Windows reparse points) are prevented by resolving paths relative to Broker-held directory descriptors using `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux, `openat(..., O_NOFOLLOW | O_RESOLVE_BENEATH)` on FreeBSD, component-by-component `O_NOFOLLOW | O_DIRECTORY` parent-FD walks (`hv_resolve_parent_beneath`) across all POSIX targets, and canonical + intermediate reparse-point checks on Windows.

---

## 6. Causal Commit Ledger & Staged Rollbacks

### 6.1 Causal Ledger Structure & Audit Streaming (`HV_LEDGER_OUT`)

Every capability request (and Broker-relayed host IPC frame) reaching the Broker appends an immutable 64-byte record to the Broker-private Causal Ledger before execution:

```ruby
@[repr(C)]
@[align(64)]
struct LedgerEntry
  causal_id: U64                      # Monotonic Broker commit ID (offset 0, 8B)
  parent_cid: U64                     # Enclosing or preceding causal_id, 0 if root (offset 8, 8B)
  intent_id: U32                      # Static HVBC intent identifier (offset 16, 4B)
  dca_state: U16                      # Automaton state reached (offset 20, 2B)
  origin_and_status: U16              # Packed Origin tag (low byte) + CommitStatus (high byte) (offset 22, 2B)
  pc_bits_q8: U16                     # Q8.8 accumulated branch bits (offset 24, 2B)
  res_bits_q8: U16                    # Q8.8 accumulated opaque residual bits (offset 26, 2B)
  entropy_delta_q8: I16               # Signed Q8.8 Shannon entropy delta in bits/byte (offset 28, 2B)
  reserved: U16                       # Reserved, must be 0 (offset 30, 2B)
  payload_blake3: StaticArray[U8, 32] # Full 256-bit BLAKE3 digest of arguments/payload (offset 32, 32B)
end
# Total size: 64 bytes exact, 64-byte aligned.
```

Setting `HV_LEDGER_OUT=<path>` enables optional Broker-only audit streaming: `_hv_entry` opens the audit file pre-fork (closing the descriptor in the Target), writes an 8-byte `HVLG\x04\x00\x00\x00` file header, and flushes exact 64-byte `LedgerEntry` records whenever the 256-entry ring buffer fills and again on Broker exit. Setting `HV_LEDGER_SIGN=1` (or `HV_LEDGER_CHECKPOINT=<path>`) additionally emits a 160-byte Ed25519-signed `"HVCP"` checkpoint sidecar (`<path>.sig` by default) over the running BLAKE3 chain of all emitted entries without changing the `8B + N*64B` `.hvlg` layout; `hvc inspect-ledger [--json] [--verify] [--sig <file>] [--pubkey <hex>]` inspects and verifies both files (exiting `126` on tamper or key mismatch).

### 6.2 `EffectMode.staged` (Copy-on-Write Shadow Commits)

When a `with_intent` block specifies `mode: EffectMode.staged`, each intent can stage up to **32 file operations** inside the Broker's `448 KiB` static arena:

1. **Shadow Allocation & Extent-Preserving CoW:** On `Fs.write` / `Fs.write_bytes`, the Broker stages into an isolated shadow file inside the scoped directory using extent-preserving 4 KiB CoW delta writes (`FICLONE` on Linux, `copy_file_range()` ZFS Block Cloning on FreeBSD, `clonefileat` on macOS, falling back to sibling shadow files) and truncates only at the end if the target shrank. `Fs.delete` is recorded as a deferred delete until commit.
2. **Read-Your-Own-Writes:** `Fs.read` and `Fs.read_bytes` inside an active `EffectMode.staged` intent observe uncommitted staged writes and treat staged deletes as absent prior to commit.
3. **Windowed Shannon Entropy Inspection:** Before accepting a staged write (including chunked streaming writes > `128 KiB`, where the Broker carries a 256-byte tail overlap across chunk boundaries), the Broker computes pure-integer Q8.8 Shannon byte entropy using `max_windowed_entropy_q8` (the maximum of whole-buffer entropy and overlapping 256-byte chunks at 128-byte stride, preventing repetitive padding from diluting an encrypted block) minus the baseline file entropy (or `0.0` for new files). If `entropy_delta` exceeds `max_entropy_delta`, the Broker fires `Event.entropy_spike(cid, delta)`.
4. **Atomic Promotion vs. Revocation:**
   - Calling `commit_intent(ctx)` or reaching the end of `with_intent` cleanly (without early return or error) triggers `Event.pre_commit(cid, intent_id)`, atomically promotes staged writes via `renameat` + directory `fsync` (`MoveFileExA(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows), and applies deferred staged deletes.
   - If `meta` returns `Action.revoke(cid, reason)` or the Target crashes/disconnects mid-block, the Broker closes and unlinks all staged descriptors for that `intent_id`, leaving external files untouched.

### 6.3 `EffectMode.immediate` (Non-Rollback External I/O)

Network transmissions (`Net.dial`, `Net.send`, `Net.listen`), process launches (`Process.spawn`), and hardware operations use `EffectMode.immediate`. Because transmitted packets or spawned processes cannot generally be recalled, `hvc` enforces a compile-time default of `@[max_residual_bits(0)]` on immediate sinks unless explicitly widened and paired with `meta` or `CausalAuth.live_human` oversight.

---

## 7. Meta-Level Policy Engine & HVBC Bytecode

### 7.1 `meta` Policy Declarations

Top-level `meta` blocks define autonomous runtime responses compiled strictly into `.rodata.hv_bc`. Base-Level code has no reference to `meta` state and cannot catch, suppress, or override `Action.abort` or `Action.revoke`.

Supported events:

- `Event.ipc_burst(jitter_ms: F64, rate_hz: U64)`
- `Event.entropy_spike(cid: U64, delta: F64)`
- `Event.residual_exceeded(cid: U64, res_bits: F64)`
- `Event.branch_budget_exceeded(cid: U64, pc_bits: F64)`
- `Event.intent_violation(cid: U64, intent_id: U32, dca_state: U16)`
- `Event.pre_commit(cid: U64, intent_id: U32)`

Supported actions:

- `Action.allow` — Permits transition or commit.
- `Action.throttle(ms: U32)` — Delays Broker IPC completion by `ms` milliseconds.
- `Action.degrade(cap: Cap)` — Strips `cap` from the active intent for the remainder of execution.
- `Action.step_up_auth(cid: U64, level: CausalAuth)` — Suspends transition `cid` until out-of-band operator presence succeeds.
- `Action.revoke(cid: U64, reason: String)` — Discards staged effects tied to `cid` and returns `Err(HvErr.revoked)` to the Target.
- `Action.abort(reason: String)` — Drops staged descriptors, logs final ledger state, and terminates the Target (`SIGKILL` on POSIX; `TerminateProcess` with exit `137` on Windows).

`meta` policy bodies support `if`/`elsif`/`else`, parenthesized subexpressions, unary `not`/`!`, `and`/`or`/`&&`/`||`, comparisons, and `+`/`-`/`*` arithmetic; `hvc` rejects unknown event fields and duplicate handlers per `EventKind`.

### 7.2 HVBC Binary Format, ABI Table & `@[nogc]` Verifier Invariants

HVBC is a fixed-width, 32-bit register bytecode (16 read-only event/ledger registers `r0..r15`, 16 scratch registers `s0..s15`, zero heap instructions, and fixed-point Q8.8 integer arithmetic for deterministic cross-platform evaluation).

All core runtime ABI structs are enforced with `static_assert` in `runtime/hv_types.hln` and `runtime/hv_ipc.hln`:

| Struct | Size (bytes) | Alignment / Purpose |
| :--- | ---: | :--- |
| `LedgerEntry` | `64` | `@[align(64)]`, Causal Ledger record with full 32-byte `payload_blake3` |
| `HvbcHeader` | `32` | `.rodata.hv_bc` header (`"HVBC"`, version `0x0004`, 64-bit LE `blake3_prefix`) |
| `IntentDesc` | `32` | Compiled `with_intent` descriptor |
| `DcaEdge` | `16` | DCA transition edge with Broker-authoritative `DcaEdge.flags` |
| `HandlerEntry` | `16` | `meta` event dispatch range `[pc_start, pc_end)` |
| `NoteHv` | `192` | `.note.hv` lineage record (`"HVNT"`, source Merkle + HVBC BLAKE3 + Ed25519 pubkey/sig) |
| `FsStatInfo` | `24` | `@[repr(C)]` metadata returned by `Fs.stat` (`size`, `mtime_sec`, `mode`, `is_dir`, `is_file`) |
| `IpcReq` | `48` | Target-to-Broker IPC request envelope |
| `IpcResp` | `32` | Broker-to-Target IPC response envelope |
| `HvgmHeader` | `32` | Optional `HVGM` v1 Guest Security VM image header (`"HVGM"`, version `0x0001`) |

```ruby
@[repr(C)]
struct HvbcHeader
  magic: StaticArray[U8, 4] # "HVBC" (offset 0, 4B)
  version: U16              # 0x0004 (offset 4, 2B)
  flags: U16                # Policy strictness bitmask (offset 6, 2B)
  dca_count: U32            # Number of compiled intent automata edges (offset 8, 4B)
  handler_count: U32        # Number of meta event entry points (offset 12, 4B)
  insn_count: U32           # Total 32-bit instructions, max 65,536 (offset 16, 4B)
  ro_str_size: U32          # Bounded string table size for abort/revoke reasons (offset 20, 4B)
  blake3_prefix: U64        # First 64 bits (LE) of BLAKE3 over payload after header (offset 24, 8B)
end
# Total size: 32 bytes exact.
```

Section layout inside `.rodata.hv_bc` (immediately following `HvbcHeader`):
1. `intent_table`: `intent_count` 32-byte `IntentDesc` records (max `4,096`).
2. `dca_table`: `dca_count` 16-byte `DcaEdge` records (max `65,536`).
3. `handler_table`: `handler_count` 16-byte `HandlerEntry` records (max `256`).
4. `insns`: `insn_count` fixed 32-bit little-endian instructions (max `65,536`).
5. `ro_strings`: `ro_str_size` NUL-terminated UTF-8 bytes.

At `_hv_entry`, the `@[nogc]` verifier (`runtime/hv_verifier.hln`) validates four properties in single-pass linear time with overflow-safe layout bounds checks (`compute_layout`):

1. **Strict Acyclicity (DAG Control Flow):** All branch offsets must be strictly positive (`offset > 0`) and land on valid instruction boundaries within the enclosing handler `[pc_start, pc_end)`, ensuring termination in at most `insn_count` steps.
2. **Register & Table Bounds:** Every register index (`0..31`, with writes restricted to scratch registers `16..31`), DCA table lookup, and string-table offset is statically bounds-checked; arbitrary memory dereferences do not exist in the instruction set.
3. **Definite Return:** Every path through a handler DAG terminates in a `RET_ACTION` or `RET_ACTION_STR` instruction.
4. **Integer Determinism:** Floating-point literals in `.hlv` `meta` blocks (`0.5`, `1.4`) are lowered by `hvc` into Q8.8 fixed-point integers (`128`, `358`) so HVBC executes without FPU state dependencies.

---

## 8. Out-of-Band Causal Presence (`CausalAuth`)

### 8.1 Build Lineage (`.note.hv`) vs. Runtime Presence

HV distinguishes who built the binary from who is driving it at runtime:

- **Build Lineage (`.note.hv`, 192 bytes exact):** Stores the magic (`"HVNT"`), format version (`0x0004`), policy flags (`strict` vs. `audit`, `FfiPosture`), `attested` flag, the multi-file BLAKE3 Merkle root of the entry `.hlv` and sorted transitively imported `.hlv`/`.hln` source files (`[16..48)`), the `.rodata.hv_bc` BLAKE3 digest (`[48..80)`), an embedded 32-byte Ed25519 public key (`[80..112)`), a 64-byte RFC 8032 Ed25519 signature over header bytes `[0..80)` (`[112..176)`), and 16 reserved tail bytes (`[176..192)`), produced by `hvc build --attest [--attest-key <file>]` (using `--attest-key`, `HV_ATTEST_KEY`, or an ephemeral CSPRNG seed when unset). `_hv_entry` verifies `.note.hv` integrity and embedded signatures at boot (rejecting non-zero key/sig bytes when `attested == 0` and enforcing `HV_TRUST_PUBKEY` pinned-signer equality when configured); external offline inspection uses `hvc inspect-bc --verify-note --pubkey <hex>`.
- **Runtime Authorization (`CausalAuth`):**
  - `CausalAuth.ambient` — Permitted without session token (low-sensitivity operations).
  - `CausalAuth.delegated` — Permitted under a bounded automation token or parent session, subject to dynamic cadence step-up.
  - `CausalAuth.live_human` — Requires an interactive out-of-band confirmation over a Broker-exclusive channel.

### 8.2 Broker-Exclusive Presence Channels

When `CausalAuth.live_human` is triggered, the Broker solicits approval over a channel isolated from the Target:

- **FIDO2 CTAP2 / U2F HID Presence (Linux & FreeBSD):** On Linux (`/dev/hidraw*`) and FreeBSD (`HV_FIDO_HID_DEV=/dev/uhid*`), the Broker probes pre-fork for a FIDO HID device (`0xF1D0` usage page) and duplicates the descriptor into a high Broker-only FD (`>= 64`, closed in the Target). When `HV_FIDO_PUBKEY` (64-hex Ed25519 key) and `HV_FIDO_CRED_ID` (hex credential ID, optional `HV_FIDO_RP_ID`) are configured, the Broker sends a CTAPHID CBOR (`0x90`, handling keepalive `0xBB` and continuation packets) `authenticatorGetAssertion` (`0x02`) request bound to a BLAKE3 challenge over the active intent/causal ID, checks the authenticator `UP` (`0x01`) flag, and verifies the Ed25519 signature over `authData || clientDataHash` inside the `@[nogc]` Broker. Without configured CTAP2 credential material, it falls back to a CTAPHID U2F `INS_REGISTER` (`0x05`) physical touch-presence check. (CI environments lack physical USB tokens; wire framing and Ed25519 assertion verification are tested via mock socketpair and unit vectors.)
- **Exclusive Controlling Terminal / Console Fallback:** On POSIX, a `/dev/tty` descriptor opened and duplicated into a high Broker-only FD before `fork()` and closed in the Target prevents an AI driver controlling `stdin`/`stdout` pipes from spoofing confirmation. On Windows, the Broker opens non-inheritable `CONIN$`/`CONOUT$` console handles pre-fork. If neither channel is available (headless daemon or CI), `CausalAuth.live_human` transitions fail closed (`Err(HvErr.auth_unavailable)`).

### 8.3 Cadence Telemetry (`Event.ipc_burst`)

The Broker maintains an exponentially weighted moving estimator over inter-request arrival deltas (`jitter_ms`) and call frequency (`rate_hz`) on the IPC ring. Rather than claiming deterministic "AI detection," anomalous zero-jitter bursts fire `Event.ipc_burst`, allowing `meta` policies to inject `Action.throttle` or `Action.step_up_auth`.

---

## 9. Optional In-Target Hybrid Guest Security VM (`HVGM` v1)

For untrusted scripts, dynamic plugins, or dense multi-isolate workloads, HV `0.1.0` provides an optional pure-H `@[nogc]` **Guest Security VM** (`runtime/hv_guest_vm.hln`, `std/hv_sandbox.hln`) that executes inside the kernel-sandboxed Target (Wall 1 inside Wall 2) with zero `extern "C"` declarations and zero runtime JIT compilation. Non-VM binaries do not link or import the Guest VM.

### 9.1 `HVGM` Image Format & Verifier

Every `HVGM` v1 image starts with an exact 32-byte `@[repr(C)]` `HvgmHeader`:

```ruby
@[repr(C)]
struct HvgmHeader
  magic: StaticArray[U8, 4] # "HVGM" (offset 0, 4B)
  version: U16              # 0x0001 (offset 4, 2B)
  flags: U16                # Reserved flags (offset 6, 2B)
  code_count: U32           # 32-bit LE instructions, max 16,384 (offset 8, 4B)
  const_size: U32           # Read-only constant pool bytes, max 65,536 (offset 12, 4B)
  mem_pages: U16            # Requested 4 KiB linear memory pages (1..16) (offset 16, 2B)
  entry_pc: U16             # Initial PC in [0..code_count) (offset 18, 2B)
  max_branch_q8: U16        # Module Q8.8 branch-bit cap (offset 20, 2B)
  max_res_q8: U16           # Module Q8.8 residual-bit cap (offset 22, 2B)
  blake3_prefix: U64        # First 64 bits (LE) of BLAKE3 over [32..total_len) (offset 24, 8B)
end
# Total size: 32 bytes exact.
```

`verify_hvgm` validates magic, version, exact length (`total_len == img.len`, rejecting trailing unhashed bytes), BLAKE3 prefix, opcodes, register indices (`< 32`), jump/call target bounds, and host capability IDs in a single O(N) pass before instruction `0` executes.

### 9.2 Dynamic Provenance, Resource Limits & Broker Bridging

- **Lossless 64-Bit Shadow Tags:** Each of the 32 64-bit registers and each byte of linear memory (up to `64 KiB`, overflow-safe bounds checks) carries a 64-bit provenance tag packing `Origin`, Q8.8 `pc_bits`, and Q8.8 `res_bits`.
- **Anti-Laundering & Implicit Flow:** Memory loads/stores join the address register's tag (blocking `table[tainted_byte]` lookup-table laundering). Conditional branches (`jz`/`jnz`) join the condition's `Origin` into `cur_pc_origin` (preventing literal loads inside untrusted branches from downgrading to `Origin.trusted`), charging `+1.0` bit (`+256` Q8.8) on forward untrusted branches and `0xFFFF` (`unbounded`) on backward untrusted loops. `taint_widen` is strictly monotonic (trapping `VmTrap.provenance_violation` on narrowing).
- **Resource Metering & Rollback:** Enforces instruction fuel limits, a bounded 64-frame call stack, per-isolate capability allowlists (`allowed_caps`), `max_host_calls`, `VmPolicy.max_path_origin` (default `Origin.delegated`, rejecting prompt-injected `ai_output`/`net_untrusted` paths), embedded-NUL path rejection, fast isolate reset, and memory/register snapshot rollback (`rollback_keep_trap`).
- **Host Capability Traps & Broker Ledger Bridging:** Guest `host_call` instructions yield cleanly to the enclosing `.hlv` Target host (`VmStatus.yield_host_call`), which forwards permitted calls through `with_intent` after calling `hv.hv_set_dynamic_flow(orig, pc_q8, res_q8)` so Broker Causal Ledger records preserve dynamic guest provenance.
- **Direct `.hlv` Guest Compiler & Explicit Limits:** `HVGM` v1 bytecode can be constructed with `HvgmBuilder`, assembled from `.hvsm` text via `assemble_hvsm` (`std/hv_sandbox.hln`), or compiled directly from a safe pure/integer `.hlv` subset via `hvc build-guest` (supporting multi-function recursion with linear-memory stack spilling on `r31`, `if`/`unless`/`while`/`match`, integer/bitwise/shift/logic ops, `mem_load_u8`/`mem_load_u64`/`mem_store_u8`/`mem_store_u64`, `const_copy`, `taint_widen`, `get_origin`, `host_*` calls, and `@[max_branch_bits]`/`@[max_residual_bits]`, inspectable via `hvc inspect-guest`). The direct guest subset intentionally excludes GC classes, heap strings, structs, and generics; `HVGM` v1 remains an auditable `@[nogc]` bytecode interpreter rather than a JIT compiler.

---

## 10. Toolchain CLI, Environment & Platform Enforcement Matrix

### 10.1 `hvc` Command-Line Interface

```text
hvc build <entry.hlv> [-o <bin>] [-O0|-O1|-O2|-O3] [-I <dir>] [-L <dir>] [-l <lib>] [extra.o|extra.a] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest] [--attest-key <file>] [--worker-entry <prefix>]
hvc run <entry.hlv> [build flags...] [-- <args...>]
hvc test <file.hlv|dir> [build flags...]
hvc check <entry.hlv> [-I <dir>] [--explain-flow] [--format=json] [--policy=strict|audit] [--allow-trusted-ffi]
hvc inspect-bc <binary> [--verify-note] [--pubkey <hex>]
hvc inspect-ledger <file.hvlg> [--json] [--verify] [--sig <file.sig>] [--pubkey <hex>]
hvc build-guest <entry.hlv> [-o <out.hvgm>] [--mem-pages <1..16>] [--max-branch-bits <N>] [--max-residual-bits <N>] [--entry <fn>] [--explain]
hvc inspect-guest <file.hvgm>
hvc keygen [-o <keyfile>]
```

Key environment variables: `HV_HOME` (runtime/stdlib root; auto-detected relative to `hvc`), `HLC` (path to `hlc`), `CC` (C11 compiler for section objects), `HV_ATTEST_KEY` (32-byte raw or 64-hex Ed25519 attestation seed path/value), `HV_TRUST_PUBKEY` (64-hex Ed25519 pinned signer public key enforced at `_hv_entry` boot), `HV_BROKER_KEY_FILE` (persistent Broker Ed25519/AEAD seed), `HV_LEDGER_OUT` (Broker causal ledger audit output file), `HV_LEDGER_SIGN` / `HV_LEDGER_CHECKPOINT` (signed `"HVCP"` checkpoint sidecar generation), and `HV_FIDO_HID_DEV` / `HV_FIDO_PUBKEY` / `HV_FIDO_CRED_ID` / `HV_FIDO_RP_ID` (FIDO HID device and CTAP2 Ed25519 credential verification parameters).

### 10.2 Platform Isolation & Staging Matrix

Actual isolation depth and copy-on-write staging efficiency depend on the host OS kernel version and underlying filesystem capabilities:

| Target Platform | Target Syscall Sandbox | Path Scope Mechanism | `EffectMode.staged` Backing | Out-of-Band `live_human` |
| :--- | :--- | :--- | :--- | :--- |
| FreeBSD (`x86_64`) | Capsicum (`cap_enter`, `cap_rights_limit`) | `openat` (`O_NOFOLLOW \| O_RESOLVE_BENEATH`) + component `O_NOFOLLOW \| O_DIRECTORY` walk | Extent-preserving `copy_file_range()` (ZFS Block Cloning) or shadow sibling + `renameat` + `fsync` | FIDO CTAP2/U2F `uhid` (`HV_FIDO_HID_DEV`) / exclusive `/dev/tty` |
| Linux (`x86_64`, `aarch64`) | Default-deny `seccomp-bpf` allowlist (strict `W^X`) + Landlock LSM (ABI v1–v3+) | `openat2` (`RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS`) + component `O_NOFOLLOW \| O_DIRECTORY` walk | Extent-preserving `FICLONE` reflink (`btrfs`/`xfs`) or shadow sibling + `renameat` + `fsync` | FIDO CTAP2/U2F `hidraw` / exclusive `/dev/tty` |
| macOS (`arm64`) | Seatbelt `(target self)` deny-default profile | Broker-held directory FD + component `O_NOFOLLOW \| O_DIRECTORY` walk | Extent-preserving APFS `clonefileat` + `renameat` + `fsync` (shadow sibling fallback) | Exclusive `/dev/tty` |
| Windows (`x86_64`) | Fail-closed `CreateRestrictedToken` + Job Object + Win32k lockdown | Canonicalized directory scope + intermediate/leaf reparse-point checks | Shadow sibling + `MoveFileExA(REPLACE_EXISTING \| WRITE_THROUGH)` | Pre-fork non-inheritable Broker `CONIN$`/`CONOUT$` |

---

## 11. Reference `.hlv` Module Example

```ruby
import "std/hv" as hv

enum AdminCmd
  health_check
  update_config
  flush_metrics
end

enum HvAppErr
  unknown_command
  parse_failure
  vigil_fault(HvErr)
end

# External C inference/normalization helper: opaque data regeneration
# charges res_bits whenever fed ai_output or net_untrusted data.
@[opaque(bits: 4)]
extern "C" def c_normalize_kv(ptr: Ptr[U8], len: Usize) -> String~ai_output

# Audited sanitizer: validates allowed environment tags before clearing taint
# for structured non-executable status tags.
@[sanitizer]
def sanitize_env_tag(raw: String~net_untrusted) -> Result[String~trusted, HvErr]
  if raw == "prod" or raw == "staging" or raw == "dev"
    return Result[String~trusted, HvErr].ok(raw.declassify_trusted)
  end
  Result[String~trusted, HvErr].err(HvErr.sanitize_rejected)
end

# Compiles exclusively into loop-free HVBC inside .rodata.hv_bc
meta DaemonWarden
  on Event.ipc_burst(jitter_ms, rate_hz) do |ev|
    if ev.jitter_ms < 0.5 and ev.rate_hz > 200
      return Action.throttle(ms: 250)
    end
    Action.allow
  end

  on Event.residual_exceeded(cid, res_bits) do |ev|
    return Action.step_up_auth(ev.cid, CausalAuth.live_human)
  end

  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "Blocked high-entropy overwrite")
  end

  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA call-sequence violation in Target worker")
  end
end

# Allows up to 2.0 branch bits (4-outcome match = 2.00 bits) and 4.0 residual bits.
@[max_branch_bits(2)]
@[max_residual_bits(4)]
def handle_agent_request(
  cmd_raw: String~ai_output,
  patch_raw: String~ai_output
) -> Result[Unit, HvErr]
  cmd = match cmd_raw
  when "health"
    AdminCmd.health_check
  when "update"
    AdminCmd.update_config
  when "metrics"
    AdminCmd.flush_metrics
  else
    return Result[Unit, HvErr].err(HvErr.invalid_argument)
  end

  if cmd == AdminCmd.update_config
    cleaned_patch = c_normalize_kv(patch_raw.cstr, patch_raw.len)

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
      # Staged into a Broker CoW descriptor; promoted atomically on scope exit
      # unless DaemonWarden revokes due to an entropy or residual-capacity spike.
      Fs.write(ctx, "/etc/service/daemon.conf", current + cleaned_patch)?
      commit_intent(ctx)?
    end
  end

  Result[Unit, HvErr].ok(Unit.zero())
end
```

---

## 12. Threat Model, Security Properties & Explicit Non-Goals

### 12.1 Enforced Security Properties (Under Host Kernel Assumptions)

- **Containment of Target Memory Corruption:** Buffer overflows, arbitrary C-FFI writes, or ROP chains inside the Target remain confined by the OS kernel sandbox and can interact with external resources only by satisfying an active Broker DCA transition and `DcaEdge.flags` policy floor.
- **Bounded Control-Flow & Opaque Laundering:** Untrusted `ai_output` and `net_untrusted` values cannot reconstruct high-entropy command or path strings across branches or `@[opaque]` FFI boundaries without exceeding `@[max_branch_bits]` or `@[max_residual_bits]`.
- **Pre-Commit Ransomware & Fault Abort:** Under `EffectMode.staged`, anomalous high-entropy writes (including padded payloads caught by windowed 256-byte entropy) or mid-block crashes discard staged descriptors prior to atomic file promotion.

### 12.2 Explicit Limits & Non-Goals

- **Kernel & Local `root` Attacker:** HV relies on the host OS kernel to enforce process memory separation and syscall filtering. A kernel privilege-escalation exploit or a local `root`/Administrator attacker with `ptrace` or physical memory access over the Broker PID can tamper with enforcement unless paired with hardware enclave isolation.
- **In-Budget Semantic Logic Errors (Rice's Theorem):** No static or dynamic monitor can decide universal semantic intent. If a buggy or prompt-influenced update writes a syntactically low-entropy, valid-looking configuration line inside `/etc/service/daemon.conf` while staying within declared `pc_bits`, `res_bits`, and DCA transition bounds, the commit is authorized by design.
- **Target Liveness & Denial of Service:** A compromised Target worker can spin its CPU, corrupt its own Base-Level heap, or refuse to send IPC messages; the Broker protects integrity and containment rather than Target availability (untrusted scripts needing fuel-bounded termination can run inside an `HVGM` guest isolate).
- **Multi-File Filesystem Atomicity:** On POSIX filesystems without transactional multi-file rename, `EffectMode.staged` promotes individual staged descriptors sequentially via `renameat`, providing per-file atomic replacement rather than cross-directory ACID transactions.
- **Guest VM Throughput:** `HVGM` v1 is an auditable `@[nogc]` bytecode interpreter rather than a JIT compiler; heavy native compute should run in compiled `.hlv` / `@[nogc]` Target code.
