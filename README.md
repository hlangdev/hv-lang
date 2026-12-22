<div align="center">
<p>
  <a href="https://github.com/hlangdev/hv-lang"><img src="logo.png" alt="HV" width="96" /></a>
</p>
<h1><strong>The HV ("H Vigil") Programming Language</strong></h1>

[Spec](SPEC.md)
| [Examples](examples/)
| [Changelog](CHANGELOG.md)
| [H Language](https://h-lang.dev)

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" height="18" /></a>
  <img alt="OS: FreeBSD" src="assets/badges/os-freebsd.svg" height="18" />
  <img alt="OS: Linux" src="assets/badges/os-linux.svg" height="18" />
  <img alt="OS: macOS" src="assets/badges/os-macos.svg" height="18" />
</p>

</div>

`hv-lang` is the repository for **HV ("H Vigil")** (`.hlv`), a security-hardened systems dialect of the **H** programming language (`h-lang.dev`).

## Key Features of HV

- **Dual-plane Broker / Target isolation:** Single-source `.hlv` programs compile into an OS-sandboxed Target worker (`seccomp-bpf` + Landlock on Linux, Capsicum on FreeBSD, Seatbelt on macOS; Windows Restricted Token + Job Object planned per [SPEC.md](SPEC.md)) supervised by an `@[nogc]` Broker over `AF_UNIX SOCK_SEQPACKET` and shared memory
- **Quantitative causal provenance:** Five-point origin join-semilattice (`trusted` -> `human_attested` -> `delegated` -> `ai_output` -> `net_untrusted`), Q8.8 Shannon branch-bit accounting (`pc_bits`), and `@[opaque]` residual capacity tracking (`res_bits`)
- **Scoped capability envelopes:** `with_intent` blocks lower into Deterministic Capability Automata (`DCA`) with path scoping (`openat2` `RESOLVE_BENEATH` / `O_RESOLVE_BENEATH`), `net_allow` host allowlists, `egress_bytes_max` caps, and an append-only 64-byte Causal Ledger
- **Copy-on-write staged commits:** `EffectMode.staged` filesystem writes stage into shadow descriptors (`FICLONE` on Linux, `clonefileat` on macOS, or scoped shadow siblings) with in-flight Shannon entropy-delta inspection before atomic `renameat` promotion, discarding staged files on revocation or Target crash
- **Out-of-band human presence:** `CausalAuth.live_human` gates high-impact operations behind a Broker-exclusive pre-fork `/dev/tty` handle (failing closed when headless; hardware FIDO2/CTAP2 planned)
- **Verified HVBC policy engine:** Top-level `meta` blocks compile into loop-free 32-bit register bytecode (`.rodata.hv_bc`) verified in linear time at `_hv_entry`, paired with `.note.hv` BLAKE3 build lineage metadata
- **H ecosystem interoperability:** Self-hosted compiler (`hvc`) written in `.hln` and built with `hlc` (LLVM or C11 backend), compatible with pure `.hln` modules and Broker-backed capability interfaces

## Example

```ruby
import "std/hv" as hv

@[opaque(bits: 4)]
extern "C" def c_normalize_kv(ptr: Ptr[U8], len: Usize) -> String~ai_output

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

@[max_branch_bits(2)]
@[max_residual_bits(4)]
def apply_config_patch(patch_raw: String~ai_output) -> Result[Unit, HvErr]
  cleaned = c_normalize_kv(patch_raw.cstr, patch_raw.len)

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
    Fs.write(ctx, "/etc/service/daemon.conf", current + cleaned)?
    commit_intent(ctx)?
  end

  Result[Unit, HvErr].ok(Unit.zero())
end
```

Inspect quantitative provenance flow with `hvc check --explain-flow examples/service_guard.hlv`, build a dual-plane binary with `hvc build --attest examples/staged_demo.hlv -o build/staged_demo`, and inspect embedded bytecode with `hvc inspect-bc build/staged_demo`.

## Building from Source

Requires the [H toolchain](https://github.com/hlangdev/h-lang) (`hlc` with LLVM 19+ recommended) and a C11 compiler (`cc`).

```sh
git clone https://github.com/hlangdev/hv-lang.git
cd hv-lang
make build
make test
make install
```

## CLI

```sh
hvc check <entry.hlv> [--explain-flow] [--policy=strict|audit] [--allow-trusted-ffi]
hvc build <entry.hlv> [-o <bin>] [--backend=llvm|c11] [--policy=strict|audit] [--allow-trusted-ffi] [--attest]
hvc inspect-bc <binary>
```

## Documentation

- **Language Specification:** [SPEC.md](SPEC.md)
- **Reference Examples:** [examples/service_guard.hlv](examples/service_guard.hlv) and [examples/staged_demo.hlv](examples/staged_demo.hlv)

## License

Copyright 2026 buntatoes. The compiler, runtime, standard library, and tools are licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE); see [NOTICE](NOTICE)).

The **HV** logo (`logo.png`) and marks are trademarks of **buntatoes** (`All rights reserved`).

Apple® and macOS® are registered trademarks of Apple Inc. Linux® is the registered trademark of Linus Torvalds in the U.S. and other countries (Tux penguin originally created by Larry Ewing). FreeBSD® and the FreeBSD Logo are registered trademarks of The FreeBSD Foundation. Platform badges indicate OS target support; HV is an independent open-source project and is not affiliated with or endorsed by Apple Inc., The Linux Foundation, or The FreeBSD Foundation.
