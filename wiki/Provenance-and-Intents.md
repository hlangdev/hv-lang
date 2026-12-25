# Provenance and Intents

HV tracks data trust at compile time and pairs it with runtime intent envelopes enforced by the Broker. This lets programs branch naturally on bounded untrusted input while stopping high-bandwidth laundering, unexpected call sequences, and destructive overwrites.

## The 5-Point `Origin` Lattice

Every value carries a provenance tag `T~Origin` ordered from highest trust (`0`) to lowest trust (`4`):

```text
trusted (0) -> human_attested (1) -> delegated (2) -> ai_output (3) -> net_untrusted (4)
```

- Unannotated types default to `trusted` for compile-time literals.
- Combining values with different origins takes `max(O1, O2)` (the least trusted origin).
- Passing a more trusted value where a less trusted origin is expected is allowed. Implicit narrowing back toward higher trust (on returns, assignments, typed locals such as `x: String~trusted = ai`, or per-argument call sites) is a compile-time error unless routed through a `@[sanitizer]`.
- Branch environments (`if`/`unless`/`match`) are cloned and joined pointwise on merge, `x = match ...` joins arm tail provenance, string interpolation (`"#{var}"`) and compound assignments (`+=`, etc.) propagate taint, and trusted loops stabilize via a 4-pass fixed point with loop-back DCA edges.

## Branch-Bit Accounting (`pc_bits`)

Branching on `ai_output` or `net_untrusted` data charges the dominated region with Shannon branch capacity stored in Q8.8 fixed-point bits (`1.0` bit = `256`):

- Binary branch (`if` / `else`): `1.0` bit (`256`).
- `K`-arm `match` (counting all `when` arms plus `else`): `ceil_q8(log2(K))` (for example, `K = 2` is `256`, `K = 3` is `406`, `K = 4` is `512`).
- Loop conditioned on untrusted data (`while` / `for`): `unbounded` (`0xFFFF`).

Functions and capability sinks enforce `@[max_branch_bits(M)]`. `Process.spawn` and `Crypto.sign` default to `0` branch bits. A 4-way dispatch over an AI-provided command charges `2.0` bits and passes `@[max_branch_bits(2)]`, while rebuilding an arbitrary string character by character exceeds the budget.

## Opaque Residual Capacity (`res_bits`)

Classical taint tracking loses sight of meaning across opaque boundaries such as C libraries or model calls. In `.hlv`, every `extern "C"` declaration requires `@[opaque]` or `@[opaque(bits: N)]` unless you pass `--allow-trusted-ffi` (which sets `FfiPosture.unverified` in `.note.hv`).

Calling an `@[opaque]` function preserves the joined `Origin` of its inputs and adds a residual charge whenever any input is `ai_output` or `net_untrusted`:

- `@[opaque(bits: N)]` adds `N` bits (`N * 256` in Q8.8).
- Bare `@[opaque]` adds `64.0` bits (`16384` in Q8.8).
- When all inputs are `trusted`, the residual charge is `0`.

Capability sinks check `@[max_residual_bits(N)]` (default `0` for `EffectMode.immediate` sinks, `64` for `Cap.fs_read`, `16` for `Cap.env_read`) and `@[max_branch_bits(M)]`. Under `--policy=strict`, exceeding `pc_bits` or `res_bits` fails at compile time. Under `--policy=audit` with an `Event.residual_exceeded` or `Event.branch_budget_exceeded` handler in `meta`, the check defers to the Broker for step-up auth, capability degradation, throttling, revocation, or abort. Functions may also declare `@[sensitive(Cap, ...)]` to require matching `with_intent` capabilities and `@[auth(CausalAuth)]` to enforce a minimum intent authorization tier.

## Sanitizers (`@[sanitizer]`)

Audited validation functions marked `@[sanitizer]` are the only place where `.declassify_trusted` is legal:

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

`.declassify_trusted` resets the value's `Origin` to `trusted` and clears its `pc_bits` and `res_bits`. Inside an active `with_intent` block, `hvc` emits an `hv_sanitizer_note` IPC call so the Broker records which sanitizer cleared the value in the Causal Ledger.

## Recursive `.hln` Import FFI Guard

When `hvc` checks or builds an `.hlv` file, `compiler/flow.hln` walks imported `.hln` modules recursively (up to depth 16, cycle-safe) across `.`, the entry file's directory, and every `-I` include path. It handles both quoted imports (`import "sub/codec" as c`) and bare unquoted H imports (`import codec`, `import foo/bar as b`).

If any reachable `.hln` module declares an `extern "C"` function without `@[opaque]`, `hvc` rejects the build unless `--allow-trusted-ffi` is set. Under `--policy=strict`, `hvc build` also scans linked `.o`/`.a`/`.obj`/`.lib` inputs and rejects non-empty static constructor sections (ELF64 `.init_array`/`.preinit_array`/`.ctors`, Mach-O 64-bit `__mod_init_func`/`__mod_term_func`, and COFF `.CRT$XC*`).

## Intent Envelopes (`with_intent`)

Capability calls (`Fs.read`, `Fs.read_bytes`, `Fs.stat`, `Fs.list_dir`, `Fs.write`, `Fs.write_bytes`, `Fs.delete`, `Net.send`, `Net.send_bytes`, `Net.dial`, `Net.listen`, `Net.listen_bytes`, `Env.get`, `Crypto.sign`, `Crypto.public_key`, `Crypto.seal`, `Crypto.unseal`, `Process.spawn`) must run inside a `with_intent` block (including inside `unless` and `with_arena` blocks). Nested calls inside arguments, binary expressions, conditions, and returns are analyzed recursively so nested `@[opaque]` calls and nested ambient capabilities cannot bypass checks. Ambient calls outside `with_intent` are rejected unless the enclosing function carries `@[ambient_caps(...)]` in non-strict mode.

```ruby
with_intent(
  label: "config_patch",
  caps: [Cap.fs_read, Cap.fs_write],
  mode: EffectMode.staged,
  path_prefix: "/etc/service/",
  max_ops: 2,
  max_entropy_delta: 1.4,
  auth: CausalAuth.delegated
) do |ctx|
  cur = Fs.read(ctx, "/etc/service/daemon.conf")?
  Fs.write(ctx, "/etc/service/daemon.conf", cur + "mode=safe\n")?
  commit_intent(ctx)?
end
```

Envelope parameters:

| Parameter | Purpose |
| :--- | :--- |
| `label` | Static identifier stored in HVBC and shown in `CausalAuth.live_human` prompts. |
| `caps` | Static capability allowlist (`Cap.fs_read`, `fs_write`, `fs_delete`, `net_dial`, `net_listen`, `process_spawn`, `crypto_sign`, `env_read`). |
| `mode` | `EffectMode.staged` (shadow write until commit) or `EffectMode.immediate` (direct effect). |
| `path_prefix` | Directory scope for filesystem capabilities. |
| `net_allow` | Exact allowlist for `Cap.net_dial` and `Cap.net_listen` (supports `host:port`, `tcp://host:port`, `udp://host:port`, `tls://host:port`, and opt-in `tls+insecure://host:port`). |
| `max_ops` | Maximum Broker capability transitions allowed inside the block. |
| `max_entropy_delta` | Max Shannon entropy increase in bits/byte before `Event.entropy_spike` fires. |
| `egress_bytes_max` | Cumulative outbound byte cap across the intent lifetime. |
| `auth` | Baseline authorization tier (`ambient`, `delegated`, or `live_human`). |

## Deterministic Capability Automata (DCA) and Broker-Authoritative `DcaEdge.flags`

`hvc` lowers each capability call referencing `ctx` inside a `with_intent` block into a `DcaEdge` transition: `(intent_id, state_current, call_site_id, cap_kind) -> state_next`, along with compiler-verified `DcaEdge.flags` packing `Origin` floors, `pc_bits`/`res_bits` floors, budget-exceeded bits, and `live_human` requirements.

At runtime, the Broker tracks `dca_state` and `op_count` for each active intent and enforces `DcaEdge.flags` authoritatively via `step_dca_ex`, so a compromised Target cannot bypass provenance or step-up requirements by forging `IpcReq` metadata. Calling an allowed capability out of sequence, forging a call-site ID, or exceeding `max_ops` fails the transition and triggers `Event.intent_violation`. Authorized transitions that return `HvErr.path_escape` or `HvErr.io_error` still advance `dca_state` uniformly across all `fs_*` handlers so error-handling paths inside `with_intent` stay valid.

## Staged CoW Commits and Entropy Checks

Under `EffectMode.staged`, each intent can stage up to **32 file operations** inside the Broker's `448 KiB` static arena:

- `Fs.write` and `Fs.write_bytes` write into isolated shadow files inside the scoped directory using extent-preserving 4 KiB CoW delta writes (`FICLONE` on Linux, `copy_file_range()` ZFS Block Cloning on FreeBSD, or `clonefileat` on macOS when supported, falling back to sibling shadow files) and truncate only at the end if the file shrank. Before accepting the staged write, the Broker calculates the pure-integer Q8.8 Shannon byte entropy using `max_windowed_entropy_q8` (the maximum of whole-buffer entropy and overlapping 256-byte chunks at 128-byte stride, preventing repetitive padding from diluting an encrypted block) minus the baseline file entropy (or `0.0` for new files).
- `Fs.delete` is deferred until commit, leaving the original file intact if the intent rolls back.
- **Read-your-own-writes:** `Fs.read` and `Fs.read_bytes` inside an active `EffectMode.staged` intent observe uncommitted staged writes and treat staged deletes as absent before commit.
- **Dynamic provenance widening:** Target hosts running in-Target guest isolates (such as `std/hv_sandbox`) can call `hv.hv_set_dynamic_flow(orig, pc_q8, res_q8)` and `hv.hv_clear_dynamic_flow()` to monotonically widen outgoing `IpcReq` metadata so the Broker's Causal Ledger preserves dynamic provenance without weakening static `DcaEdge.flags` floors.
- If `entropy_delta` exceeds `max_entropy_delta`, the Broker fires `Event.entropy_spike`. A `meta` handler returning `Action.revoke` discards all staged files and returns `HvErr.revoked` to the Target.
- Calling `commit_intent(ctx)` (or reaching the end of the `with_intent` block cleanly without an early return or error) fires `Event.pre_commit`, then promotes each staged write atomically with `renameat` + directory `fsync` (or `MoveFileExA` on Windows) and applies deferred staged deletes.
- If the Target crashes or disconnects before commit, the Broker unlinks all staged files and leaves the originals untouched.

On POSIX filesystems without transactional multi-file rename, staged promotion is atomic per file rather than across multiple files as a single database-style transaction.

## Causal Commit Ledger and Audit Streaming

Before executing a capability request (or Broker-relayed host IPC message), the Broker appends a 64-byte `LedgerEntry` to its private static arena:

- `causal_id` (`U64`) and `parent_cid` (`U64`) link records into a causal chain.
- `intent_id` (`U32`), `dca_state` (`U16`), and packed `origin_and_status` (`U16`) record execution context.
- `pc_bits_q8` (`U16`), `res_bits_q8` (`U16`), and `entropy_delta_q8` (`I16`) store the quantitative metrics.
- `payload_blake3` (`StaticArray[U8, 32]`) holds the full 256-bit BLAKE3 digest of the payload or arguments.

Setting `HV_LEDGER_OUT=<path>` enables optional Broker-only causal ledger streaming: `_hv_entry` writes an 8-byte `HVLG\x04\x00\x00\x00` file header followed by exact 64-byte `LedgerEntry` records, flushing whenever the 256-entry ring buffer fills and again on Broker exit so long-running intents never silently drop audit records.
