# Hybrid Guest Security VM (`HVGM`)

HV's default execution model partitions each executable into an OS-sandboxed Target and a separate `@[nogc]` Broker process. Starting in `0.1.0`, HV also includes an optional, pure-H **`@[nogc]` Guest Security VM (`HVGM` v1)** (`runtime/hv_guest_vm.hln` + `std/hv_sandbox.hln`) that runs *inside* the kernel-sandboxed Target for untrusted scripts, dynamic plugins, or dense multi-isolate workloads.

## Two-Wall Defense-in-Depth

- **Wall 1 (In-Target Guest VM — `runtime/hv_guest_vm.hln`):** Linear-time BLAKE3-verified 32-bit bytecode, bounded linear memory (up to 64 KiB, overflow-safe range checks), lossless 64-bit dynamic provenance shadow tags per register and per byte of linear memory, instruction fuel metering, bounded 64-frame call stack, explicit per-isolate capability allowlists, fast isolate reset, and memory/register snapshot rollback.
- **Wall 2 (OS Kernel + Separate `@[nogc]` Broker — `std/hv.hln`):** Even if a guest isolate is allowed to call host capabilities (or if a bug were ever found in the Guest VM), every external operation still passes through HV's `with_intent` DCA state machine, Broker path/symlink confinement, staged CoW commits with windowed entropy checks, and the OS kernel syscall sandbox (`seccomp-bpf` W^X + Landlock, Capsicum, Seatbelt, or Restricted Token + Job Object).

Non-VM HV binaries pay zero size or compile-time overhead: `std/hv.hln` and `libhv_runtime.a` do not import the Guest VM, and `runtime/hv_guest_vm.hln` / `std/hv_sandbox.hln` declare zero `extern "C"` functions so they pass `hvc --policy=strict` on both `--backend=llvm` and `--backend=c11`.

## Binary Image Format (`HvgmHeader`)

Every `HVGM` binary begins with an exact 32-byte `@[repr(C)]` header (`static_assert(sizeof == 32)`):

- `magic`: `"HVGM"` (4B)
- `version`: `0x0001` (2B), `flags` (2B)
- `code_count`: 32-bit LE instruction count (max `16384`)
- `const_size`: read-only constant pool size in bytes (max `65536`)
- `mem_pages`: requested 4 KiB linear memory pages (`1..16`, clamped by `VmPolicy.max_mem_bytes`)
- `entry_pc`: initial PC in `[0..code_count)`
- `max_branch_q8`, `max_res_q8`: module Q8.8 provenance caps (clamped via `min(policy, module)`)
- `blake3_prefix`: first 64 bits (LE) of BLAKE3 over header `[0..24)` and payload `[32..total_len)`

Before executing instruction `0`, `verify_hvgm` checks magic, version, exact image length (`total_len == img.len`, rejecting trailing unhashed bytes), BLAKE3 hash prefix, opcodes, register indices (`< 32`), jump/call target bounds, and host capability IDs in a single O(N) pass.

## Dynamic Provenance & Anti-Laundering

Each of the 32 64-bit guest registers and each byte of guest linear memory carries an exact 64-bit provenance tag packing `Origin` (`0..4`), `pc_bits_q8` (`U16`), and `res_bits_q8` (`U16`):

- **ALU & Memory Propagation:** Arithmetic, bitwise, comparison, and memory instructions join operand tags with the active branch context (`cur_pc_origin` and `cur_pc_q8`). Memory loads and stores also join the address register's tag so lookup-table indexing (`table[tainted_byte]`) cannot launder provenance.
- **Implicit-Flow Tracking:** Conditional branches (`jz`/`jnz`) join the condition's `Origin` into `cur_pc_origin` (preventing literal loads inside an untrusted branch from downgrading back to `Origin.trusted`). Forward untrusted branches charge `+1.0` bit (`+256` Q8.8); backward untrusted loops charge `0xFFFF` (`unbounded`).
- **Monotonic Only:** `taint_widen` allows widening toward lower trust and traps `VmTrap.provenance_violation` on any narrowing attempt.
- **Path & NUL Guards:** `VmPolicy.max_path_origin` defaults to `Origin.delegated` (rejecting prompt-injected `Origin.ai_output` and `Origin.net_untrusted` paths with `VmTrap.provenance_violation` unless explicitly opted in), and `host_call` rejects embedded `0x00` bytes in path/host arguments.
- **Dynamic Broker Ledger Propagation:** When a `.hlv` host dispatches yielded `host_call` traps inside `with_intent(...)`, calling `hv.hv_set_dynamic_flow(iso.pending_origin(), iso.pending_pc_q8(), iso.pending_res_q8())` before `Fs.*`/`Net.*`/`Crypto.*` (and `hv.hv_clear_dynamic_flow()` afterward) monotonically widens `IpcReq` so the Broker's Causal Ledger preserves the Guest VM's dynamic provenance without weakening static `DcaEdge.flags` floors.

## Readable `.hvsm` Assembler & Example

`std/hv_sandbox.hln` provides `HvgmBuilder`, the `.hvsm` text assembler (`assemble_hvsm` with `const`, `\xHH` escapes, labels, and named `HostCap` slots), and `SandboxIsolate`.

Try the bundled hybrid sandbox in `examples/hv_sandbox.hlv`:

```sh
hvc build --attest examples/hv_sandbox.hlv -o build/hv_sandbox
HV_SANDBOX_MODE=selftest ./build/hv_sandbox
HV_SANDBOX_MODE=bench100 ./build/hv_sandbox
```

`HV_SANDBOX_MODE=run` executes a `.hvsm` script loaded via Broker-scoped `Fs.read` inside `/tmp/hv_sandbox_scope/`, rolling back both staged Broker writes and the VM memory snapshot (`rollback_keep_trap`) if the guest traps or the Broker revokes an operation.

## Direct `.hlv` -> `HVGM` Compilation & Explicit Limits

- `hvc build-guest <entry.hlv> [-o <out.hvgm>] [--mem-pages <1..16>] [--max-branch-bits <N>] [--max-residual-bits <N>] [--entry <fn>] [--explain]` compiles a safe pure/integer `.hlv` subset (multi-function recursion via linear-memory stack `r31`, control flow, arithmetic/bitwise/logic, linear memory ops, `const_copy`, `taint_widen`, `get_origin`, and `host_*` calls) directly to verified `HVGM` v1 bytecode, and `hvc inspect-guest <file.hvgm>` verifies and disassembles the resulting image.
- The Guest VM is an interpreter designed for small trusted computing base and auditable bounds/provenance enforcement, not JIT compute throughput. Keep heavy native compute in compiled `.hlv` / `@[nogc]` Target code.
