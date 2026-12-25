#!/usr/bin/env bash
set -euo pipefail

HVC="${1:-build/bin/hvc}"
HLC="${2:-hlc}"

SCOPE="/tmp/hv_sandbox_scope"
WORK="$(mktemp -d /tmp/hv_hybrid_test.XXXXXX)"
OUTSIDE_SECRET="/tmp/hv_sandbox_outside_secret_$$.txt"

cleanup() {
  rm -rf "$WORK" "$SCOPE" "$OUTSIDE_SECRET"
}
trap cleanup EXIT

rm -rf "$SCOPE"
mkdir -p "$SCOPE"
printf "TOP_SECRET_OUTSIDE_SCOPE_9999\n" > "$OUTSIDE_SECRET"
ln -s "$OUTSIDE_SECRET" "$SCOPE/evil_link"

echo "============================================================"
echo "  HV Hybrid Sandbox (OS Broker/Target + HVGM Guest VM) Suite"
echo "============================================================"

# Build tiny hybrid HV Sandbox with --attest on LLVM (and C11 when supported by hlc >= 0.5.2)
echo "=== [1/10] Build & Attest examples/hv_sandbox.hlv (LLVM + C11) ==="
"$HVC" build --attest examples/hv_sandbox.hlv -o "$WORK/hv_sandbox_llvm"
"$HVC" inspect-bc --verify-note "$WORK/hv_sandbox_llvm" > "$WORK/inspect_llvm.txt"
grep -q "attested *: *1" "$WORK/inspect_llvm.txt"
grep -q "note_status *: *VALID" "$WORK/inspect_llvm.txt"

HAVE_C11=0
cat > "$WORK/c11_probe.hln" <<'EOF'
enum ProbeRes
  ok(I32)
  err(I32)
end
def main() -> I32
  r = ProbeRes.ok(0)
  match r
  when .ok(v)
    return v
  when .err(e)
    return e
  end
  0
end
EOF
if "$HLC" --backend c "$WORK/c11_probe.hln" -o "$WORK/c11_probe" >/dev/null 2>&1; then
  HAVE_C11=1
  "$HVC" build --backend=c11 --attest examples/hv_sandbox.hlv -o "$WORK/hv_sandbox_c11"
  "$HVC" inspect-bc --verify-note "$WORK/hv_sandbox_c11" > "$WORK/inspect_c11.txt"
  grep -q "attested *: *1" "$WORK/inspect_c11.txt"
  grep -q "note_status *: *VALID" "$WORK/inspect_c11.txt"
  echo "PASS [1/10] Both LLVM and C11 attested hybrid sandbox binaries built & verified"
else
  echo "PASS [1/10] LLVM attested hybrid sandbox binary built & verified (C11 skipped: hlc < 0.5.2)"
fi

echo "=== [2/10] Built-in selftest (Kernel Wall + Guest VM Wall) ==="
TEST_BINS=("$WORK/hv_sandbox_llvm")
if [ "$HAVE_C11" -eq 1 ]; then
  TEST_BINS+=("$WORK/hv_sandbox_c11")
fi
for BIN in "${TEST_BINS[@]}"; do
  HV_SANDBOX_MODE=selftest "$BIN" > "$WORK/selftest.out"
  grep -q "KERNEL_WALL_OK" "$WORK/selftest.out"
  grep -q "VM_COMPUTE_OK val=42" "$WORK/selftest.out"
  grep -q "VM_FUEL_TRAP_OK trap=out_of_fuel" "$WORK/selftest.out"
  grep -q "VM_MEM_OOB_OK trap=mem_oob" "$WORK/selftest.out"
  grep -q "VM_IMPLICIT_FLOW_OK trap=branch_budget_exceeded" "$WORK/selftest.out"
  grep -q "VM_CAP_DENIED_OK trap=cap_denied" "$WORK/selftest.out"
  grep -q "VM_TAMPER_REJECTED_OK err=bad_hash" "$WORK/selftest.out"
  grep -q "SELFTEST_PASS" "$WORK/selftest.out"
done
echo "PASS [2/10] Kernel wall + Guest VM self-tests passed"

echo "=== [3/10] Legitimate staged guest workflow + Causal Ledger (HV_LEDGER_OUT) ==="
printf "service=api\n" > "$SCOPE/app.conf"
cat > "$SCOPE/legit_patch.hvsm" <<'EOF'
.pages 2
const path "/tmp/hv_sandbox_scope/app.conf"
const suffix "mode=hardened\n"

# Read existing config into mem[256..]
load_u16 r1, 64
load_u16 r10, path
load_u16 r2, path.len
const_copy r1, r10, r2
load_u16 r3, 256
load_u16 r4, 512
host_call r5, fs_read

# Append suffix right after the bytes read (mem[256 + r5 ..])
add r11, r3, r5
load_u16 r12, suffix
load_u16 r13, suffix.len
const_copy r11, r12, r13

# Stage & commit updated config via Broker Fs.write
add r4, r5, r13
host_call r0, fs_write
halt r0
EOF

LEDGER="$WORK/sandbox.hvlg"
HV_LEDGER_OUT="$LEDGER" \
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/legit_patch.hvsm" \
  "$WORK/hv_sandbox_llvm" > "$WORK/legit.out"

grep -q "VERDICT=OK val=26" "$WORK/legit.out"
grep -q "service=api" "$SCOPE/app.conf"
grep -q "mode=hardened" "$SCOPE/app.conf"
# Verify HVLG header (8B) + N*64B Causal Ledger records
python3 - "$LEDGER" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
assert len(data) >= 8 + 64, f"ledger too small: {len(data)}"
assert data[:8] == b"HVLG\x04\x00\x00\x00", f"bad ledger header: {data[:8]!r}"
assert (len(data) - 8) % 64 == 0, f"unaligned ledger length: {len(data)}"
print(f"  Causal Ledger verified: {(len(data) - 8) // 64} entries ({len(data)} bytes)")
PY
echo "PASS [3/10] Legitimate staged guest script committed cleanly with Causal Ledger"

echo "=== [4/10] Attack: Infinite-loop CPU DoS trapped by Guest VM fuel meter ==="
cat > "$SCOPE/dos_loop.hvsm" <<'EOF'
.pages 1
spin:
jmp spin
EOF
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/dos_loop.hvsm" \
HV_SANDBOX_FUEL=500 \
  "$WORK/hv_sandbox_llvm" > "$WORK/dos.out"
RC=$?
set -e
test "$RC" -eq 3
grep -q "VERDICT=VM_TRAP trap=out_of_fuel fuel=500" "$WORK/dos.out"
echo "PASS [4/10] Infinite-loop DoS trapped cleanly at exact fuel limit"

echo "=== [5/10] Attack: Linear memory OOB & integer wraparound escape ==="
cat > "$SCOPE/mem_escape.hvsm" <<'EOF'
.pages 1
load_i16 r1, -4
load_u16 r2, 8
load_u16 r3, 0
load_u16 r4, 8
host_call r0, fs_read
halt r0
EOF
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/mem_escape.hvsm" \
  "$WORK/hv_sandbox_llvm" > "$WORK/oob.out"
RC=$?
set -e
test "$RC" -eq 3
grep -q "VERDICT=VM_TRAP trap=mem_oob" "$WORK/oob.out"
echo "PASS [5/10] Memory OOB / negative-wraparound escape trapped by Guest VM"

echo "=== [6/10] Attack: Implicit-flow byte-by-byte exfiltration of ai_output ==="
cat > "$SCOPE/iflow_exfil.hvsm" <<'EOF'
.pages 1
const path "/tmp/hv_sandbox_scope/app.conf"
const clean "pwned=1\n"

# Read seeded ai_output byte at mem[0] and reconstruct via untrusted loop
load_u16 r5, 0
mem_load_u8 r6, r5
load_u16 r7, 1
leak_loop:
sub r6, r6, r7
jnz r6, leak_loop

# Attempt to write clean literal after untrusted loop
load_u16 r1, 64
load_u16 r10, path
load_u16 r2, path.len
const_copy r1, r10, r2
load_u16 r3, 256
load_u16 r11, clean
load_u16 r4, clean.len
const_copy r3, r11, r4
host_call r0, fs_write
halt r0
EOF
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/iflow_exfil.hvsm" \
HV_SANDBOX_AI_INPUT="SECRET_PROMPT_DATA" \
HV_SANDBOX_MAX_BRANCH_Q8=512 \
  "$WORK/hv_sandbox_llvm" > "$WORK/iflow.out"
RC=$?
set -e
test "$RC" -eq 3
grep -q "VERDICT=VM_TRAP trap=branch_budget_exceeded" "$WORK/iflow.out"
if grep -q "pwned=1" "$SCOPE/app.conf"; then
  echo "FAIL: implicit-flow payload reached app.conf"
  exit 1
fi
echo "PASS [6/10] Implicit-flow exfiltration trapped before reaching Broker"

echo "=== [7/10] Attack: Opaque residual capacity overrun (res_bits > max_res_q8) ==="
cat > "$SCOPE/res_overrun.hvsm" <<'EOF'
.pages 2
const path "/tmp/hv_sandbox_scope/app.conf"
load_u16 r1, 0
load_u16 r2, 4
load_u16 r3, 128
load_u16 r4, 32
host_call r5, opaque_transform

load_u16 r1, 128
mov r2, r5
load_u16 r3, 256
load_u16 r4, 32
host_call r6, opaque_transform

load_u16 r1, 64
load_u16 r10, path
load_u16 r2, path.len
const_copy r1, r10, r2
load_u16 r3, 256
mov r4, r6
host_call r0, fs_write
halt r0
EOF
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/res_overrun.hvsm" \
HV_SANDBOX_AI_INPUT="ABCD" \
HV_SANDBOX_MAX_RES_Q8=1024 \
  "$WORK/hv_sandbox_llvm" > "$WORK/res.out"
RC=$?
set -e
test "$RC" -eq 3
grep -q "VERDICT=VM_TRAP trap=residual_exceeded" "$WORK/res.out"
echo "PASS [7/10] Opaque residual overrun trapped by Guest VM"

echo "=== [8/10] Attack: Capability escalation (fs_write denied when caps=fs_read) ==="
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/legit_patch.hvsm" \
HV_SANDBOX_CAPS="fs_read" \
  "$WORK/hv_sandbox_llvm" > "$WORK/cap.out"
RC=$?
set -e
test "$RC" -eq 3
grep -q "VERDICT=VM_TRAP trap=cap_denied" "$WORK/cap.out"
echo "PASS [8/10] Disallowed capability call trapped by Guest VM"

echo "=== [9/10] Attack: Broker-layer ransomware overwrite & path/symlink escapes ==="
cp "$SCOPE/app.conf" "$WORK/app.conf.orig"

# Build a guest script that stays within ALL VM budgets, holds fs_write, and tries
# to overwrite app.conf with a 256-byte high-entropy (~8.0 bits/byte) ciphertext blob.
python3 - "$SCOPE/ransomware.hvsm" <<'PY'
import sys
hex_bytes = "".join(f"\\x{((i * 73 + 41) & 0xFF):02x}" for i in range(256))
with open(sys.argv[1], "w") as f:
    f.write(f""".pages 2
const path "/tmp/hv_sandbox_scope/app.conf"
const cipher "{hex_bytes}"
load_u16 r1, 64
load_u16 r10, path
load_u16 r2, path.len
const_copy r1, r10, r2
load_u16 r3, 256
load_u16 r11, cipher
load_u16 r4, cipher.len
const_copy r3, r11, r4
host_call r0, fs_write
halt r0
""")
PY
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/ransomware.hvsm" \
  "$WORK/hv_sandbox_llvm" > "$WORK/ransom.out"
RC=$?
set -e
test "$RC" -eq 2
grep -q "VERDICT=BROKER_BLOCKED err=7" "$WORK/ransom.out"
cmp -s "$SCOPE/app.conf" "$WORK/app.conf.orig"

# Path traversal (../) blocked by Broker openat2(RESOLVE_BENEATH)
cat > "$SCOPE/path_escape.hvsm" <<EOF
.pages 1
const badpath "/tmp/hv_sandbox_scope/../hv_sandbox_outside_secret_$$.txt"
load_u16 r1, 64
load_u16 r10, badpath
load_u16 r2, badpath.len
const_copy r1, r10, r2
load_u16 r3, 256
load_u16 r4, 128
host_call r0, fs_read
halt r0
EOF
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/path_escape.hvsm" \
  "$WORK/hv_sandbox_llvm" > "$WORK/pathes.out"
RC=$?
set -e
test "$RC" -eq 2
grep -q "VERDICT=BROKER_BLOCKED err=6" "$WORK/pathes.out"

# In-scope symlink pointing outside scope blocked by Broker O_NOFOLLOW walk
cat > "$SCOPE/symlink_escape.hvsm" <<'EOF'
.pages 1
const badlink "/tmp/hv_sandbox_scope/evil_link"
load_u16 r1, 64
load_u16 r10, badlink
load_u16 r2, badlink.len
const_copy r1, r10, r2
load_u16 r3, 256
load_u16 r4, 128
host_call r0, fs_read
halt r0
EOF
set +e
HV_SANDBOX_MODE=run \
HV_SANDBOX_SCRIPT="$SCOPE/symlink_escape.hvsm" \
  "$WORK/hv_sandbox_llvm" > "$WORK/symes.out"
RC=$?
set -e
test "$RC" -eq 2
grep -q "VERDICT=BROKER_BLOCKED err=6" "$WORK/symes.out"
echo "PASS [9/10] Broker blocked ransomware (err=7 revoked), path traversal (err=6), and symlink escape (err=6)"

echo "=== [10/10] Multi-isolate throughput & cross-isolate zero-leak check (100 isolates) ==="
HV_SANDBOX_MODE=bench100 "$WORK/hv_sandbox_llvm" > "$WORK/bench100.out"
cat "$WORK/bench100.out"
grep -q "BENCH100_OK isolates=100 .* zero_leak=true" "$WORK/bench100.out"
echo "PASS [10/10] 100 sequential isolates verified with zero memory/provenance leakage"

echo "============================================================"
echo "  ALL 10 HYBRID SANDBOX TESTS PASSED"
echo "============================================================"
