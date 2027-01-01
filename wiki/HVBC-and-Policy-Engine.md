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

Floating-point literals in `meta` blocks (`0.5`, `1.4`) are lowered into Q8.8 fixed-point integers (`128`, `358`), so the Broker VM does not depend on FPU state. `meta` policy bodies support `if`/`elsif`/`else`, parenthesized subexpressions, unary `not`/`!`, `and`/`or`/`&&`/`||`, comparisons, and `+`/`-`/`*` arithmetic; the compiler rejects unknown event fields and duplicate handlers per `EventKind`.

## Exact ABI Sizes

All core runtime records are verified with `static_assert` in `runtime/hv_types.hln` and `runtime/hv_ipc.hln`:

| Struct | Size (bytes) | Alignment / Notes |
| :--- | ---: | :--- |
| `LedgerEntry` | `64` | `@[align(64)]`, includes full 32-byte `payload_blake3` |
| `HvbcHeader` | `32` | Magic `"HVBC"`, version `0x0004`, 64-bit LE `blake3_prefix` over header `[0..24)` + payload `[32..total_len)` |
| `IntentDesc` | `32` | Capability mask, mode, auth tier, `max_ops`, `egress_bytes_max`, entropy limit, string offsets |
| `DcaEdge` | `16` | `(intent_id, state_current, call_site_id, cap_kind, state_next, flags)` with Broker-authoritative `DcaEdge.flags` (`Origin`/`pc_bits`/`res_bits` floors, budget-exceeded bits, and `live_human` requirements) |
| `HandlerEntry` | `16` | Event kind and instruction range `[pc_start, pc_end)` |
| `NoteHv` | `192` | Magic `"HVNT"`, version `0x0004`, policy flags, `ffi_posture`, `attested`, source Merkle BLAKE3, HVBC BLAKE3, 32-byte Ed25519 pubkey, 64-byte Ed25519 signature over `[0..80)`, 16-byte reserved tail |
| `FsStatInfo` | `24` | `@[repr(C)]` metadata returned by `Fs.stat` (`size`, `mtime`, `kind`, `mode`) |
| `IpcReq` | `48` | Target-to-Broker IPC request envelope (`runtime/hv_ipc.hln`) |
| `IpcResp` | `32` | Broker-to-Target IPC response envelope (`runtime/hv_ipc.hln`) |

Notes on `--attest` and `Crypto`:
- `build_note_hv_signed` in `compiler/hvbc_gen.hln` computes a BLAKE3 Merkle root over the entry `.hlv` file and all transitively imported `.hlv`/`.hln` files, and embeds a full RFC 8032 Ed25519 public key and 64-byte signature over `.note.hv` bytes `[0..80)` when `--attest` is passed (using `--attest-key <file>`, `HV_ATTEST_KEY`, or a deterministic fallback seed when unset). `hvc keygen [-o <file>]` generates developer Ed25519 key files, `hvc inspect-bc --verify-note [--pubkey <hex>]` verifies `.note.hv` offline, and `_hv_entry` verifies both the signature and optional `HV_TRUST_PUBKEY` signer pin at boot (exiting `126` on mismatch or unattested binary).
- `Crypto.sign` returns a 64-byte RFC 8032 Ed25519 signature (128 hex chars), `Crypto.public_key` returns the 32-byte Broker public key (64 hex chars), and `Crypto.seal` / `Crypto.unseal` provide RFC 8439 ChaCha20-Poly1305 AEAD using a Broker-held key loaded from `HV_BROKER_KEY_FILE` (ephemeral CSPRNG when unset; fails closed with exit `126` if set to a missing or corrupt file). Target code never receives raw key bytes.

## Linear-Time `@[nogc]` Verifier

At startup (`_hv_entry`), `runtime/hv_verifier.hln` validates the embedded HVBC image in a single linear pass and exits with code `126` on any failure. Checks include:

- Magic (`"HVBC"`), version (`0x0004`), and maximum instruction count (`65,536`).
- Overflow-safe table-size bounds checks in `compute_layout()` so malformed `ro_str_size` or table counts cannot wrap `Usize` (capped at 4,096 intents, 65,536 DCA edges, and 256 handlers), plus exact image length (`total_len == img.len`).
- 64-bit LE BLAKE3 prefix verification over header bytes `[0..24)` and payload bytes `[32..total_len)`.
- Strict acyclicity: all jump offsets must be strictly positive (`> 0`) and stay within the handler's `[pc_start, pc_end)` range.
- Register bounds: 16 read-only event registers (`r0..r15`) and 16 writable scratch registers (`s0..s15`). Arbitrary memory loads and stores do not exist.
- Definite return: a backward reachability pass confirms every path ends in `RET_ACTION` or `RET_ACTION_STR`.
- Valid NUL-terminated string offsets for all intent labels, prefixes, allowlists, and action reason strings.

## Cadence Telemetry (`Event.ipc_burst`)

The Broker tracks an exponentially weighted moving average (EWMA) of inter-request arrival times and jitter on the IPC channel. After four requests, it computes `jitter_ms` (in Q8.8) and `rate_hz` and dispatches `Event.ipc_burst` to `meta`. This lets policies slow down or stop machine-speed loops without claiming to detect AI deterministically.

## Out-of-Band Presence (`CausalAuth.live_human`)

HV separates build lineage (`.note.hv`) from runtime operator presence (`CausalAuth`).

- On Linux (`/dev/hidraw*`) and FreeBSD (`HV_FIDO_HID_DEV=/dev/uhid*`), the Broker probes for a FIDO HID token (`0xF1D0` usage page) before `fork()`, duplicates the handle to a high Broker-only FD (`>= 64`, closed in the Target), and runs CTAP2 CBOR `authenticatorGetAssertion` with Ed25519 signature and `UP` flag verification when configured via `HV_FIDO_PUBKEY` / `HV_FIDO_CRED_ID` / `HV_FIDO_RP_ID` / `HV_FIDO_CRED_FILE` (failing closed without downgrading on CTAP2 error or malformed config), falling back to a CTAPHID U2F touch-presence check when CTAP2 credentials are not configured.
- When no FIDO HID token is present on POSIX, the Broker falls back to its pre-fork Broker-only `/dev/tty` handle (closed in the Target), which an AI driver controlling `stdin`/`stdout` pipes cannot spoof.
- On Windows, the Broker opens non-inheritable `CONIN$`/`CONOUT$` console handles pre-fork for interactive confirmation (Windows Hello / WebAuthn is not used).
- When no interactive hardware token or controlling console exists (such as headless CI or daemon runs), the Broker fails closed and returns `HvErr.auth_unavailable`.
