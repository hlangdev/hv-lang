# HV ("H Vigil") Language Specification

**Version:** Draft v0.0.1
**Language Name:** HV ("H Vigil")
**Source File Extension:** `.hlv` (interoperable with standard H `.hln` modules)
**Compiler Binary:** `hvc` (self-hosted in `.hln`, bootstrapped via `hlc`)
**Companion Tooling:** `hlpkg` (package manager), `hlfmt` (formatter), `hl-lsp` (language server with `.hlv` provenance diagnostics)
**Compilation Backends:** AOT native code via LLVM (`LLVM-C`) and C11 (`--backend=c11`)
**Supported Targets:** FreeBSD (`x86_64`), Linux (`x86_64`, `aarch64`), macOS (`arm64`), Windows (`x86_64`)

---

## 1. Overview & Design Philosophy

HV ("H Vigil") is a security-hardened systems dialect of the **H** programming language (`h-lang.dev`). It extends H's `.hln` block syntax, compile-time `nil` safety (`T?`), explicit value semantics, and `@[nogc]` / `with_arena` memory model with first-class primitives designed to contain AI-agent automation, prompt injection, hijacked dependencies, and unsafe C FFI.

Most application guardrails fail once an attacker or runaway automation subverts userspace control flow. HV addresses this architectural gap by compiling single-source `.hlv` programs into a kernel-partitioned **Broker / Target** executable:

- **Zero Ambient Authority in Worker Code:** Application logic and C FFI execute inside an unprivileged Target sandbox stripped of direct filesystem, network, and process-spawning syscalls.
- **Quantitative Information-Flow Budgets:** Rather than brittle boolean taint, `hvc` tracks Shannon branch-entropy budgets (`pc_bits`) across control flow and residual capacity (`res_bits`) across opaque transformations such as LLM calls or C FFI.
- **Deterministic Capability Automata & Staged Commits:** Scoped `with_intent` blocks compile into loop-free **HV Broker Bytecode (`HVBC`)** state machines backed by an append-only **Causal Ledger** and copy-on-write staging descriptors.
- **Out-of-Band Causal Presence:** High-impact or anomalous machine-speed bursts step up to hardware or exclusive TTY presence channels held strictly by the Broker, outside `stdin` or PTY streams controlled by an AI driver.

---

## 2. Dual-Plane Execution Architecture

Every binary emitted by `hvc` links a privileged runtime entry point (`_hv_entry`) alongside the compiled Base-Level program and a signed `.rodata.hv_bc` policy image (plus `.note.hv` build lineage metadata).

### 2.1 Boot & Partition Sequence

Before entering Base-Level `main()`, `_hv_entry` executes four steps in order (and under `--policy=strict`, `hvc` rejects untrusted C `.init_array` static constructors so no third-party constructor executes prior to Target lockdown; on ELF targets `_hv_entry` is also eligible for `.preinit_array` early hook verification):

1. **Bytecode Verification:** Runs the embedded `@[nogc]` `.hln` verifier over `.rodata.hv_bc` (HVBC) and validates the `.note.hv` manifest structure and `blake3_prefix`. If verification fails, the process aborts immediately with exit code `126`.
2. **Broker Arena & IPC Allocation:** Maps a fixed-size static `@[nogc]` arena for the Broker, allocates the append-only Causal Ledger, opens any Broker-exclusive `/dev/tty` or HID presence handle, and creates an anonymous shared-memory SPSC ring buffer paired with a descriptor-passing channel (`AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` on POSIX; named pipe + handle duplication on Windows).
3. **Plane Fork:** Spawns the Target worker process while retaining OS capability handles, staging directory descriptors, and hardware/TTY presence descriptors exclusively inside the Broker (closing all privileged descriptors inside the Target).
4. **Target Kernel Lockdown:** The Target drops ambient kernel privileges (`cap_enter()` on FreeBSD; `seccomp-bpf` + `Landlock` on Linux; Seatbelt profile on macOS; Restricted Token + Job Object on Windows) prior to jumping into user `main()`.

### 2.2 Plane Isolation Rules

- **Target Plane (Havoc-Assumed Worker):** Executes Base-Level `.hlv` and imported `.hln` code, standard H arenas/GC, and `extern "C"` libraries. Under HV's threat model, the Target may suffer arbitrary memory corruption, ROP, or hostile prompt-driven inputs without gaining direct kernel authority.
- **Broker Plane (`@[nogc]` Supervisor):** Executes strictly `@[nogc]` runtime code and verified HVBC. It links zero Base-Level functions, forbids runtime `dlopen` or executable `mmap`, and validates every Target IPC request against active intent automata and `meta` rules.

### 2.3 Interoperability with `.hln` Modules

- Pure `.hln` modules (data structures, math, parsers, formatting) import seamlessly into `.hlv` files via H's standard `import "path" as alias` and compile into the Target plane.
- Direct OS syscall wrappers or unannotated `extern "C"` declarations inside imported `.hln` modules fail compilation under `hvc` unless routed through HV's Broker-backed `std` capability interfaces or explicitly marked `@[opaque]`.

---

## 3. Lexical & Grammar Extensions (Over `.hln`)

HV preserves H's lexical conventions verbatim: `UpperCamel` (`[A-Z][A-Za-z0-9_]*`) strictly for types, structs, enums, interfaces, and modules; `lower_snake` (`[a-z_][A-Za-z0-9_]*`) for variables, functions, parameters, constants, and enum variants; `@field` for instance members; `def ... end` and `match ... when ... else ... end` blocks; `?` nil/error propagation; `Usize` and `Void` builtins; `StaticArray[T, N]` inline arrays; and `@[...]` attributes.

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
- Combining two expressions `e1 : T1~O1` and `e2 : T2~O2` via arithmetic, string concatenation, struct construction, or slice indexing yields `join(O1, O2) = max(O1, O2)` (the least trusted of the two origins).
- Implicit widening toward lower trust (`String~trusted` passed where `String~ai_output` is expected) is legal; implicit narrowing toward higher trust is a compile-time type error.

### 4.2 Implicit-Flow Branch-Bit Accounting (`pc_bits`)

When Base-Level code branches on a condition whose origin is `ai_output` or `net_untrusted`, `hvc`'s control-dependence pass charges the dominated basic blocks with the branch's Shannon channel capacity (stored in Q8.8 fixed-point bits, where `1.0` bit = `256`):

- **Binary Branch (`if` / `else` / `unless`):** Charges `1.0` bit (`256` in Q8.8).
- **Multi-Way Branch (`K`-arm `match`, counting all `when` arms plus `else` / wildcard):** Charges `ceil_q8(log2(K))` bits (e.g., `K = 2` -> `256` / `1.00` bits, `K = 3` -> `406` / `1.59` bits, `K = 4` -> `512` / `2.00` bits).
- **Data-Dependent Loop (`while` / `for` / cyclic CFG conditioned on untrusted data):** Charges `unbounded` (`0xFFFF`).

Any variable mutated or capability invoked inside the dominated region accumulates the enclosing `pc_bits` total:

- Capability sinks enforce `@[max_branch_bits(M)]` (default `0` for `Process.spawn` and `Crypto.sign`; configurable on user functions).
- Matching 1 of 4 outcomes (3 known subcommands plus wildcard `else`) from a `String~ai_output` charges `2.0` bits (`512` Q8.8), passing `@[max_branch_bits(2)]`.
- Reconstructing an arbitrary shell command or file path character-by-character across branches rapidly exceeds `M` (or hits `unbounded` inside a loop), failing compilation or triggering `Event.branch_budget_exceeded` in the Broker.

### 4.3 Opaque Residual Capacity (`res_bits`)

Classical taint and branch tracking lose visibility across the Semantic-Information Flow Gap (SIFG): when tainted text passes through an LLM call, neural embedding, or opaque C library, structural provenance is lost even though hazardous semantics may survive.

- Every `extern "C"` declaration in `.hlv` requires `@[opaque]` (or `@[opaque(bits: K)]`) unless compiled with `--allow-trusted-ffi` (which records `FfiPosture.unverified` in `.note.hv`).
- Crossing an `@[opaque]` boundary preserves the joined `Origin` of all arguments and adds a residual charge to the output's `res_bits` counter:
  - `@[opaque(bits: K)]` charges `K` bits (`K * 256` in Q8.8) whenever any input has origin `ai_output` or `net_untrusted` (and `0` bits when all inputs are `trusted`).
  - Bare `@[opaque]` charges the default full ceiling (`64.0` bits = `16384` in Q8.8) whenever any input has origin `ai_output` or `net_untrusted`, and `0` bits when all inputs are `trusted`.
- Downstream capability sinks enforce `@[max_residual_bits(N)]` (default `0` for `EffectMode.immediate` operations). Exceeding `N` fails static check when statically provable or raises `Event.residual_exceeded` in the Broker, allowing `meta` policy to demand live human step-up authorization or revoke staged writes.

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

`.declassify_trusted` is syntactically restricted to `@[sanitizer]` bodies and resets `Origin` to `trusted` (clearing `pc_bits` and `res_bits` on the validated value). When executed inside an active `with_intent` scope, the Target emits a lightweight ledger annotation recording which sanitizer routine cleared the value.

---

## 5. Intent Envelopes (`with_intent`) & Capability Automata

Ambient capability calls outside `with_intent` are rejected at compile time unless `main()` or the enclosing function explicitly declares `@[ambient_caps(...)]` (disallowed in `--policy=strict` builds).

### 5.1 Capability Primitives (`Cap`)

| Capability Variant | Governed Operations | Default Mode | Default `@[max_residual_bits]` |
| :--- | :--- | :--- | :--- |
| `Cap.fs_read` | File reads, stat, directory listing | `immediate` | `64` |
| `Cap.fs_write` | File creation, write, truncate, replace | `staged` | `0` (unless staged + bounded) |
| `Cap.fs_delete` | File unlink, directory removal | `staged` | `0` |
| `Cap.net_dial` | Outbound TCP/UDP/TLS connections & sends | `immediate` | `0` |
| `Cap.net_listen` | Socket bind and inbound accept | `immediate` | `0` |
| `Cap.process_spawn` | Subprocess execution | `immediate` | `0` |
| `Cap.crypto_sign` | Signing or unsealing with Broker-held keys | `immediate` | `0` |
| `Cap.env_read` | Reading process environment variables | `immediate` | `16` |

### 5.2 `with_intent` Envelope Parameters

```ruby
with_intent(
  label: "config_patch",               # Static string identifier compiled into HVBC
  caps: [Cap.fs_read, Cap.fs_write],   # Static capability allowlist
  mode: EffectMode.staged,             # EffectMode.staged or EffectMode.immediate
  path_prefix: "/etc/myapp/",          # Canonicalized directory/FD scope (optional)
  net_allow: ["api.internal:443"],     # Host:port allowlist for Cap.net_dial (optional)
  max_ops: 4,                          # Maximum Broker capability transitions
  max_entropy_delta: 1.5,              # Max Shannon entropy jump in bits/byte (optional)
  egress_bytes_max: 65536,             # Max outbound bytes across block lifetime (optional)
  auth: CausalAuth.delegated           # Baseline authorization tier
) do |ctx|
  ...
end
```

### 5.3 Deterministic Capability Automata (DCA)

`hvc` extracts the control-flow subgraph of capability calls referencing `ctx` inside each `with_intent` block and lowers it into a Deterministic Capability Automaton inside `.rodata.hv_bc`:

- Each static call site receives a distinct transition edge `(intent_id, state_current, call_site_id, cap_kind) -> state_next`.
- At runtime, the Broker tracks `state_current` and `op_count` per active intent instance. If a hijacked function pointer, C-FFI corruption, or injected loop attempts to invoke an allowed capability out of call order or past `max_ops`, the transition fails in the Broker and fires `Event.intent_violation`.
- Path traversal attacks (`..`, symlink escapes) are prevented by resolving `path_prefix` relative to Broker-held directory descriptors using `openat(..., O_NOFOLLOW | O_RESOLVE_BENEATH)` on FreeBSD and `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux (with canonical parent-FD walk validation on platforms lacking `openat2`).

---

## 6. Causal Commit Ledger & Staged Rollbacks

### 6.1 Causal Ledger Structure

Every capability request reaching the Broker appends an immutable 64-byte record to the Broker-private Causal Ledger before execution:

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

### 6.2 `EffectMode.staged` (Copy-on-Write Shadow Commits)

When a `with_intent` block specifies `mode: EffectMode.staged`:

1. **Shadow Allocation:** On the first `Fs.write`, `Fs.replace`, or `Fs.delete`, the Broker creates an isolated staging copy—using `FICLONE` reflinks or `O_TMPFILE` on Linux, ZFS copy-on-write clones or shadow descriptors on FreeBSD, APFS `clonefileat` on macOS, or sibling shadow files inside the scoped directory where CoW is unavailable.
2. **In-Flight Entropy & Policy Inspection:** The Broker computes the Shannon byte entropy of the staged payload relative to the baseline file (or `0.0` for newly created files). If `entropy_delta` exceeds `max_entropy_delta` (a common signature of ransomware encryption), the Broker fires `Event.entropy_spike(cid, delta)`.
3. **Atomic Promotion vs. Revocation:**
   - Reaching the end of `with_intent` cleanly (or invoking `commit_intent(ctx)`) triggers `Event.pre_commit(cid, intent_id)` and atomically promotes staged descriptors via `renameat` + directory `fsync`.
   - If `meta` returns `Action.revoke(cid, reason)` or the Target crashes/disconnects mid-block, the Broker closes and unlinks all staged descriptors for that `intent_id`, leaving external files untouched.

### 6.3 `EffectMode.immediate` (Non-Rollback External I/O)

Network transmissions (`Net.dial`, `Net.send`), process launches (`Process.spawn`), and hardware operations use `EffectMode.immediate`. Because transmitted packets or spawned processes cannot generally be recalled, `hvc` enforces a compile-time default of `@[max_residual_bits(0)]` on immediate sinks unless explicitly widened and paired with `meta` or `CausalAuth.live_human` oversight.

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
- `Action.degrade(cap: Cap)` — Strips `cap` from the active intent or session for the remainder of execution.
- `Action.step_up_auth(cid: U64, level: CausalAuth)` — Suspends transition `cid` until out-of-band operator presence succeeds.
- `Action.revoke(cid: U64, reason: String)` — Discards staged effects tied to `cid` and returns `Err(HvErr.revoked)` to the Target.
- `Action.abort(reason: String)` — Drops staged descriptors, logs final ledger state, and terminates the Target (`SIGKILL`).

### 7.2 HVBC Binary Format & `@[nogc]` Verifier Invariants

HVBC is a fixed-width, 32-bit register bytecode (16 read-only event/ledger registers `r0..r15`, 16 scratch registers `s0..s15`, zero heap instructions, and fixed-point Q8.8 integer arithmetic for deterministic cross-platform evaluation).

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
1. `intent_table`: `intent_count` intent policy descriptors (`intent_id`, `caps_mask`, `mode`, `max_ops`, `max_entropy_delta_q8`, `egress_bytes_max`, `auth`, `label_off`, `prefix_off`).
2. `dca_table`: `dca_count` fixed 16-byte `DcaEdge` records (`intent_id: U32`, `state_current: U16`, `call_site_id: U16`, `cap_kind: U16`, `state_next: U16`, `flags: U32`).
3. `handler_table`: `handler_count` fixed 16-byte `HandlerEntry` records (`event_kind: U16`, `reserved: U16`, `pc_start: U32`, `pc_end: U32`, `reserved2: U32`).
4. `insns`: `insn_count` fixed 32-bit little-endian instructions (`opcode: U8`, `dst: U8`, `src_a: U8`, `src_b_or_imm: U8` / 16-bit immediate forms).
5. `ro_strings`: `ro_str_size` NUL-terminated UTF-8 bytes.

At `_hv_entry`, the `@[nogc]` verifier (written in `.hln`) validates four properties in single-pass linear time relative to `insn_count`:

1. **Strict Acyclicity (DAG Control Flow):** All branch offsets (`JMP`, `JEQ`, `JNE`, `JLT`, `JLE`, `JGT`, `JGE`) must be strictly positive (`offset > 0`) and land on valid instruction boundaries within the enclosing handler `[pc_start, pc_end)`, ensuring termination in at most `insn_count` steps.
2. **Register & Table Bounds:** Every register index (`0..31`, with writes restricted to scratch registers `16..31`), DCA table lookup, and string-table offset is statically bounds-checked; arbitrary memory dereferences do not exist in the instruction set.
3. **Definite Return:** Every path through a handler DAG terminates in a `RET_ACTION` instruction.
4. **Integer Determinism:** Floating-point literals in `.hlv` `meta` blocks (`0.5`, `1.4`) are lowered by `hvc` into Q8.8 fixed-point integers (`128`, `358`) so HVBC executes without FPU state dependencies.

---

## 8. Out-of-Band Causal Presence (`CausalAuth`)

### 8.1 Build Lineage (`.note.hv`) vs. Runtime Presence

HV distinguishes who built the binary from who is driving it at runtime:

- **Build Lineage (`.note.hv`, 192 bytes exact):** Stores the magic (`"HVNT"`), format version (`0x0004`), policy flags (`strict` vs. `audit`, `FfiPosture`), `attested` flag, the BLAKE3 Merkle root of all compiled `.hlv`/`.hln` source files (`[16..48)`), the `.rodata.hv_bc` BLAKE3 digest (`[48..80)`), an embedded 32-byte Ed25519 public key (`[80..112)`), a 64-byte RFC 8032 Ed25519 signature over header bytes `[0..80)` (`[112..176)`), and 16 reserved tail bytes (`[176..192)`), produced by `hvc build --attest [--attest-key <file>]`.
- **Runtime Authorization (`CausalAuth`):**
  - `CausalAuth.ambient` — Permitted without session token (low-sensitivity operations).
  - `CausalAuth.delegated` — Permitted under a bounded automation token or parent session, subject to dynamic cadence step-up.
  - `CausalAuth.live_human` — Requires an interactive out-of-band assertion bound to `(causal_id, intent_label, payload_blake3)`.

### 8.2 Broker-Exclusive Presence Channels

When `CausalAuth.live_human` is triggered, the Broker solicits approval over a channel isolated from the Target:

- **Hardware Token (Preferred):** FIDO2 / CTAP2 user-presence tap over a Broker-owned HID handle signing `(causal_id || payload_blake3)`, or macOS Secure Enclave / Windows Hello presence verification.
- **Exclusive Controlling Terminal Fallback:** A `/dev/tty` descriptor opened and duplicated into a high Broker-only FD before `fork()`, then closed in the Target prior to sandboxing—preventing an AI agent driving `stdin`/`stdout` pipes from spoofing confirmation. If neither channel is available (headless daemon without hardware or out-of-band socket), `CausalAuth.live_human` transitions fail closed (`Err(HvErr.auth_unavailable)`).

### 8.3 Cadence Telemetry (`Event.ipc_burst`)

The Broker maintains an exponentially weighted moving estimator over inter-request arrival deltas (`jitter_ms`) and call frequency (`rate_hz`) on the IPC ring. Rather than claiming deterministic "AI detection," anomalous zero-jitter bursts fire `Event.ipc_burst`, allowing `meta` policies to inject `Action.throttle` or `Action.step_up_auth`.

---

## 9. Toolchain CLI & Platform Enforcement Matrix

### 9.1 `hvc` Command-Line Interface

```text
hvc build <entry.hlv> [-o <bin>] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest] [--attest-key <file>] [--worker-entry <prefix>]
hvc check <entry.hlv> [--explain-flow] [--policy=strict|audit] [--allow-trusted-ffi]
hvc inspect-bc <binary> [--verify-note] [--pubkey <hex>]
hvc keygen [-o <keyfile>]
```

### 9.2 Platform Isolation & Staging Matrix

Actual isolation depth and copy-on-write staging efficiency depend on the host OS kernel version and underlying filesystem capabilities:

| Target Platform | Target Syscall Sandbox | Path Scope Mechanism | `EffectMode.staged` Backing | Out-of-Band `live_human` |
| :--- | :--- | :--- | :--- | :--- |
| FreeBSD (`x86_64`) | Capsicum (`cap_enter`, `cap_rights_limit`) | `openat` + `O_RESOLVE_BENEATH` | ZFS CoW clone or shadow sibling + `renameat` | FIDO2 `uhid` / exclusive `/dev/tty` |
| Linux (`x86_64`, `aarch64`) | `seccomp-bpf` + Landlock LSM (ABI v3+) | `openat2` (`RESOLVE_BENEATH`) | `FICLONE` reflink (`btrfs`/`xfs`) or `O_TMPFILE` / shadow | FIDO2 `hidraw` / exclusive `/dev/tty` |
| macOS (`arm64`) | Seatbelt (`sandbox_init` deny-default) | Broker canonicalized FD | APFS `clonefileat` + atomic `renameat` | Touch ID (`LocalAuthentication`) / FIDO2 |
| Windows (`x86_64`) | Restricted Token + Job Object + Win32k lockdown | Broker handle duplication | Shadow temp file + `MoveFileExW(REPLACE_EXISTING)` | Windows Hello / WebAuthn CTAP2 |

---

## 10. Reference `.hlv` Module Example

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

## 11. Threat Model, Security Properties & Explicit Non-Goals

### 11.1 Enforced Security Properties (Under Host Kernel Assumptions)

- **Containment of Target Memory Corruption:** Buffer overflows, arbitrary C-FFI writes, or ROP chains inside the Target remain confined by the OS kernel sandbox and can interact with external resources only by satisfying an active Broker DCA transition.
- **Bounded Control-Flow & Opaque Laundering:** Untrusted `ai_output` and `net_untrusted` values cannot reconstruct high-entropy command or path strings across branches or `@[opaque]` FFI boundaries without exceeding `@[max_branch_bits]` or `@[max_residual_bits]`.
- **Pre-Commit Ransomware & Fault Abort:** Under `EffectMode.staged`, anomalous high-entropy writes or mid-block crashes discard staged descriptors prior to atomic file promotion.

### 11.2 Explicit Limits & Non-Goals

- **Kernel & Local `root` Attacker:** HV relies on the host OS kernel to enforce process memory separation and syscall filtering. A kernel privilege-escalation exploit or a local `root`/Administrator attacker with `ptrace` or physical memory access over the Broker PID can tamper with enforcement unless paired with hardware enclave isolation.
- **In-Budget Semantic Logic Errors (Rice's Theorem):** No static or dynamic monitor can decide universal semantic intent. If a buggy or prompt-influenced update writes a syntactically low-entropy, valid-looking configuration line inside `/etc/service/daemon.conf` while staying within declared `pc_bits`, `res_bits`, and DCA transition bounds, the commit is authorized by design.
- **Target Liveness & Denial of Service:** A compromised Target worker can spin its CPU, corrupt its own Base-Level heap, or refuse to send IPC messages; the Broker protects integrity and containment rather than Target availability.
- **Multi-File Filesystem Atomicity:** On POSIX filesystems without transactional multi-file rename, `EffectMode.staged` promotes individual staged descriptors sequentially via `renameat`, providing per-file atomic replacement rather than cross-directory ACID transactions.
