# HVBC and Policy Engine

Top-level `meta` blocks define runtime policy logic that runs exclusively inside the `@[nogc]` Broker. `hvc` compiles them into **HVBC**, a fixed-width, loop-free 32-bit register bytecode embedded in `.rodata.hv_bc`. Target code cannot read, catch, or override `meta` decisions.

## `meta` Policy Blocks

```ruby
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
```

Supported events:

- `Event.ipc_burst(jitter_ms, rate_hz)`
- `Event.entropy_spike(cid, delta)`
- `Event.residual_exceeded(cid, res_bits)`
- `Event.branch_budget_exceeded(cid, pc_bits)`
- `Event.intent_violation(cid, intent_id, dca_state)`
- `Event.pre_commit(cid, intent_id)`

Supported actions:

- `Action.allow` permits the transition or commit.
- `Action.throttle(ms: U32)` delays the Broker IPC response.
- `Action.degrade(cap: Cap)` removes `cap` from the active intent for the rest of execution.
- `Action.step_up_auth(cid: U64, level: CausalAuth)` requires out-of-band operator approval before proceeding.
- `Action.revoke(cid: U64, reason: String)` discards staged files for the intent and returns `HvErr.revoked`.
- `Action.abort(reason: String)` discards staged files and terminates the Target (`SIGKILL` on POSIX, `TerminateProcess` with exit `137` on Windows).

Floating-point literals in `meta` blocks (`0.5`, `1.4`) are lowered into Q8.8 fixed-point integers (`128`, `358`), so the Broker VM does not depend on FPU state.

## Exact ABI Sizes

All core runtime records are verified with `static_assert` in `runtime/hv_types.hln`:

| Struct | Size (bytes) | Alignment / Notes |
| :--- | ---: | :--- |
| `LedgerEntry` | `64` | `@[align(64)]`, includes full 32-byte `payload_blake3` |
| `HvbcHeader` | `32` | Magic `"HVBC"`, version `0x0004`, 64-bit LE `blake3_prefix` over payload |
| `IntentDesc` | `32` | Capability mask, mode, auth tier, `max_ops`, `egress_bytes_max`, entropy limit, string offsets |
| `DcaEdge` | `16` | `(intent_id, state_current, call_site_id, cap_kind, state_next, flags)` |
| `HandlerEntry` | `16` | Event kind and instruction range `[pc_start, pc_end)` |
| `NoteHv` | `128` | Magic `"HVNT"`, version `0x0004`, policy flags, `ffi_posture`, `attested`, source Merkle BLAKE3, HVBC BLAKE3, 48-byte signature/commitment slot |

Note on `--attest`: `build_note_hv` in `compiler/hvbc_gen.hln` currently writes a deterministic 32-byte BLAKE3 commitment over `(source_merkle_blake3 || hvbc_blake3)` into the signature slot of `.note.hv` when `--attest` is passed.

## Linear-Time `@[nogc]` Verifier

At startup (`_hv_entry`), `runtime/hv_verifier.hln` validates the embedded HVBC image in a single linear pass and exits with code `126` on any failure. Checks include:

- Magic (`"HVBC"`), version (`0x0004`), and maximum instruction count (`65,536`).
- Overflow-safe table-size bounds checks in `compute_layout()` so malformed `ro_str_size` or table counts cannot wrap `Usize` (capped at 4,096 intents, 65,536 DCA edges, and 256 handlers).
- 64-bit LE BLAKE3 prefix verification over payload bytes `[32..total_len)`.
- Strict acyclicity: all jump offsets must be strictly positive (`> 0`) and stay within the handler's `[pc_start, pc_end)` range.
- Register bounds: 16 read-only event registers (`r0..r15`) and 16 writable scratch registers (`s0..s15`). Arbitrary memory loads and stores do not exist.
- Definite return: a backward reachability pass confirms every path ends in `RET_ACTION` or `RET_ACTION_STR`.
- Valid NUL-terminated string offsets for all intent labels, prefixes, allowlists, and action reason strings.

## Cadence Telemetry (`Event.ipc_burst`)

The Broker tracks an exponentially weighted moving average (EWMA) of inter-request arrival times and jitter on the IPC channel. After four requests, it computes `jitter_ms` (in Q8.8) and `rate_hz` and dispatches `Event.ipc_burst` to `meta`. This lets policies slow down or stop machine-speed loops without claiming to detect AI deterministically.

## Out-of-Band Presence (`CausalAuth.live_human`)

HV separates build lineage (`.note.hv`) from runtime operator presence (`CausalAuth`).

- On POSIX (Linux, FreeBSD, macOS), `hv_os_request_live_human` currently uses the pre-fork Broker-only `/dev/tty` handle (duplicated to a high FD before `fork()` and closed in the Target). An AI driver controlling `stdin`/`stdout` pipes cannot spoof it.
- When no controlling `/dev/tty` exists (such as headless CI or daemon runs), the Broker fails closed and returns `HvErr.auth_unavailable`.
- On Windows, `hv_os_request_live_human` currently fails closed (`HvErr.auth_unavailable`) pending Broker-owned `CONIN$` / Windows Hello integration.
- Hardware FIDO2 / CTAP2 token support is planned in `SPEC.md` and not yet implemented in `runtime/hv_os.c`.
