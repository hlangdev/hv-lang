#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The H Project Contributors
set -euo pipefail

HVC_ARG="${1:-build/bin/hvc}"
HVC="$(cd "$(dirname "$HVC_ARG")" && pwd)/$(basename "$HVC_ARG")"
WORK="$(mktemp -d /tmp/hv_cli_flags_test.XXXXXX)"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT

PASS=0

expect_err() {
  local label="$1"
  local expected_sub="$2"
  shift 2
  local err_file="$WORK/stderr.txt"
  local out_file="$WORK/stdout.txt"
  set +e
  "$HVC" "$@" >"$out_file" 2>"$err_file"
  local rc=$?
  set -e
  if [ "$rc" -ne 1 ]; then
    echo "FAIL [$label]: expected exit 1, got $rc (args: $*)"
    echo "  stdout: $(cat "$out_file")"
    echo "  stderr: $(cat "$err_file")"
    exit 1
  fi
  if ! grep -Fq -- "$expected_sub" "$err_file"; then
    echo "FAIL [$label]: stderr missing '$expected_sub' (args: $*)"
    echo "  stderr: $(cat "$err_file")"
    exit 1
  fi
  PASS=$((PASS + 1))
}

# Prepare tiny valid inputs for positive checks.
cat > "$WORK/ok.hlv" <<'EOF'
def main() -> I32
  0
end
EOF

cat > "$WORK/guest.hlv" <<'EOF'
def main() -> I64
  7
end
EOF

"$HVC" keygen -o "$WORK/dev.key" > "$WORK/keygen.out"
PUB_HEX="$(awk '/^ed25519_pubkey:/ {print $2}' "$WORK/keygen.out")"

"$HVC" build --attest-key "$WORK/dev.key" "$WORK/ok.hlv" -o "$WORK/-dash_bin"
"$HVC" build-guest "$WORK/guest.hlv" -o "$WORK/-dash.hvgm"

# Minimal valid HVLG ledger (8-byte header, 0 records).
python3 - "$WORK/-dash.hvlg" <<'PY'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"HVLG\x04\x00\x00\x00")
PY

echo "=== CLI Flags Test: trailing missing flag values ==="

# keygen
expect_err "keygen -o trailing" "missing value for '-o'" keygen -o
expect_err "keygen -o empty" "missing value for '-o'" keygen -o ""

# inspect-bc
expect_err "inspect-bc --pubkey trailing" "missing value for '--pubkey'" inspect-bc --pubkey
expect_err "inspect-bc --pubkey after path" "missing value for '--pubkey'" inspect-bc "$WORK/-dash_bin" --pubkey
expect_err "inspect-bc --pubkey= empty" "missing value for '--pubkey'" inspect-bc --pubkey= "$WORK/-dash_bin"
expect_err "inspect-bc --pubkey empty" "missing value for '--pubkey'" inspect-bc --pubkey "" "$WORK/-dash_bin"

# inspect-ledger
expect_err "inspect-ledger --sig trailing" "missing value for '--sig'" inspect-ledger --sig
expect_err "inspect-ledger --sig after path" "missing value for '--sig'" inspect-ledger "$WORK/-dash.hvlg" --sig
expect_err "inspect-ledger --sig= empty" "missing value for '--sig'" inspect-ledger --sig= "$WORK/-dash.hvlg"
expect_err "inspect-ledger --sig empty" "missing value for '--sig'" inspect-ledger --sig "" "$WORK/-dash.hvlg"
expect_err "inspect-ledger --pubkey trailing" "missing value for '--pubkey'" inspect-ledger --pubkey
expect_err "inspect-ledger --pubkey after path" "missing value for '--pubkey'" inspect-ledger "$WORK/-dash.hvlg" --pubkey
expect_err "inspect-ledger --pubkey= empty" "missing value for '--pubkey'" inspect-ledger --pubkey= "$WORK/-dash.hvlg"
expect_err "inspect-ledger --pubkey empty" "missing value for '--pubkey'" inspect-ledger --pubkey "" "$WORK/-dash.hvlg"
expect_err "inspect-ledger --format trailing" "missing value for '--format'" inspect-ledger "$WORK/-dash.hvlg" --format
expect_err "inspect-ledger --format= empty" "missing value for '--format'" inspect-ledger --format= "$WORK/-dash.hvlg"
expect_err "inspect-ledger --format space" "use '--format=json'" inspect-ledger "$WORK/-dash.hvlg" --format json
expect_err "inspect-ledger --format=xml" "invalid format 'xml'" inspect-ledger --format=xml "$WORK/-dash.hvlg"

# build-guest
for fl in -o --entry --mem-pages --max-branch-bits --max-residual-bits; do
  expect_err "build-guest $fl trailing" "missing value for '$fl'" build-guest "$WORK/guest.hlv" "$fl"
  expect_err "build-guest $fl empty" "missing value for '$fl'" build-guest "$fl" "" "$WORK/guest.hlv"
done
for fl in --entry --mem-pages --max-branch-bits --max-residual-bits; do
  expect_err "build-guest ${fl}= empty" "missing value for '$fl'" build-guest "${fl}=" "$WORK/guest.hlv"
done

# build, run, test, check
for sub in build run test check; do
  for fl in -o -I -L -l --worker-entry --attest-key --format --backend --policy; do
    expect_err "$sub $fl trailing" "missing value for '$fl'" "$sub" "$WORK/ok.hlv" "$fl"
  done
  for fl in -o -I -L -l --worker-entry --attest-key; do
    expect_err "$sub $fl empty" "missing value for '$fl'" "$sub" "$fl" "" "$WORK/ok.hlv"
  done
  for fl in --worker-entry --attest-key --format --backend --policy; do
    expect_err "$sub ${fl}= empty" "missing value for '$fl'" "$sub" "${fl}=" "$WORK/ok.hlv"
  done
  expect_err "$sub --format space" "use '--format=json'" "$sub" "$WORK/ok.hlv" --format json
  expect_err "$sub --format=xml" "invalid format 'xml'" "$sub" --format=xml "$WORK/ok.hlv"
  expect_err "$sub --backend space" "use '--backend=llvm|c11'" "$sub" "$WORK/ok.hlv" --backend llvm
  expect_err "$sub --policy space" "use '--policy=strict|audit'" "$sub" "$WORK/ok.hlv" --policy strict
done

echo "=== CLI Flags Test: unknown flags & extra args ==="

expect_err "keygen unknown" "unrecognized argument '--bogus'" keygen --bogus
expect_err "keygen positional" "unrecognized argument 'extra'" keygen extra

expect_err "inspect-bc typo --verify-notes" "unrecognized argument '--verify-notes'" inspect-bc --verify-notes "$WORK/-dash_bin"
expect_err "inspect-bc typo alone" "unrecognized argument '--verify-notes'" inspect-bc --verify-notes
expect_err "inspect-bc unknown -x" "unrecognized argument '-x'" inspect-bc -x "$WORK/-dash_bin"
expect_err "inspect-bc extra positional" "unrecognized argument 'extra'" inspect-bc "$WORK/-dash_bin" extra
expect_err "inspect-bc -- missing path" "missing <binary> path" inspect-bc --
expect_err "inspect-bc -- extra positional" "unrecognized argument '--verify-note'" inspect-bc -- "$WORK/-dash_bin" --verify-note

expect_err "inspect-ledger typo --jsn" "unrecognized argument '--jsn'" inspect-ledger --jsn "$WORK/-dash.hvlg"
expect_err "inspect-ledger typo --verify-notes" "unrecognized argument '--verify-notes'" inspect-ledger --verify-notes "$WORK/-dash.hvlg"
expect_err "inspect-ledger typo alone" "unrecognized argument '--jsn'" inspect-ledger --jsn
expect_err "inspect-ledger unknown -z" "unrecognized argument '-z'" inspect-ledger -z "$WORK/-dash.hvlg"
expect_err "inspect-ledger extra positional" "unrecognized argument 'extra'" inspect-ledger "$WORK/-dash.hvlg" extra
expect_err "inspect-ledger -- missing path" "missing <file.hvlg> path" inspect-ledger --
expect_err "inspect-ledger -- extra positional" "unrecognized argument '--json'" inspect-ledger -- "$WORK/-dash.hvlg" --json

expect_err "inspect-guest unknown" "unrecognized argument '--bogus'" inspect-guest --bogus
expect_err "inspect-guest extra positional" "unrecognized argument 'extra'" inspect-guest "$WORK/-dash.hvgm" extra
expect_err "inspect-guest -- missing path" "missing <file.hvgm> path" inspect-guest --
expect_err "inspect-guest -- extra positional" "unrecognized argument '--bogus'" inspect-guest -- "$WORK/-dash.hvgm" --bogus

expect_err "build-guest unknown" "unrecognized argument '--bogus'" build-guest --bogus "$WORK/guest.hlv"
expect_err "build-guest extra positional" "unrecognized argument 'extra'" build-guest "$WORK/guest.hlv" extra
expect_err "build-guest -- missing path" "missing <entry.hlv> source file" build-guest --
expect_err "build-guest -- extra positional" "unrecognized argument '--explain'" build-guest -- "$WORK/guest.hlv" --explain

for sub in build run test check; do
  expect_err "$sub unknown" "unrecognized flag '--bogus'" "$sub" --bogus "$WORK/ok.hlv"
done

echo "=== CLI Flags Test: valid flags & '--' literal paths ==="

# Leading-dash paths with '--' in inspect-bc, inspect-ledger, inspect-guest, build-guest.
(
  cd "$WORK"
  "$HVC" inspect-bc --verify-note --pubkey "$PUB_HEX" -- -dash_bin | grep -q "note_status   : VALID"
  "$HVC" inspect-ledger --json -- -dash.hvlg | grep -q '"count": 0'
  "$HVC" inspect-guest -- -dash.hvgm | grep -q "hvgm"
  cp guest.hlv -- -dash_guest.hlv
  "$HVC" build-guest -o "$WORK/from_dash.hvgm" -- -dash_guest.hlv
  test -f "$WORK/from_dash.hvgm"
)
PASS=$((PASS + 4))

# Confirm run '--' still passes trailing flag-like args to target binary without tripping hvc.
"$HVC" run "$WORK/ok.hlv" -- -o --bogus --format
PASS=$((PASS + 1))

# Confirm valid check --format=json and keygen stdout still work.
"$HVC" check --format=json "$WORK/ok.hlv" | grep -q '"ok":'
"$HVC" keygen | grep -q '^ed25519_pubkey:'
PASS=$((PASS + 2))

# Confirm integer overflow values wrap-reject cleanly in build-guest.
expect_err "build-guest --mem-pages overflow" "--mem-pages must be 1..16" build-guest --mem-pages 18446744073709551618 "$WORK/guest.hlv"
expect_err "build-guest --mem-pages= overflow" "--mem-pages must be 1..16" build-guest --mem-pages=18446744073709551618 "$WORK/guest.hlv"
expect_err "build-guest --max-branch-bits overflow" "--max-branch-bits must be 0..255" build-guest --max-branch-bits 18446744073709551617 "$WORK/guest.hlv"
expect_err "build-guest --max-residual-bits overflow" "--max-residual-bits must be 0..255" build-guest --max-residual-bits 18446744073709551617 "$WORK/guest.hlv"

echo "=== CLI Flags Test: compiler & strict-policy security regressions (#19, #20, #23, #26) ==="

# #20: Non-canonical -L path traversal must not bypass --policy=strict static constructor scan.
if [ -d /usr/lib ] && command -v cc >/dev/null 2>&1 && command -v ar >/dev/null 2>&1; then
  mkdir -p "$WORK/ctor_lib"
  cat > "$WORK/ctor_lib/evil_ctor.c" <<'EOF'
volatile int g_hv_test_ctor_ran = 0;
__attribute__((constructor))
static void evil_ctor(void) { g_hv_test_ctor_ran = 1; }
int evil_sym(void) { return 42 + g_hv_test_ctor_ran; }
EOF
  cat > "$WORK/ctor_lib/use_evil.hlv" <<'EOF'
@[opaque(bits: 0)]
extern "C" def evil_sym() -> I32 = "evil_sym"

def main() -> I32
  _ = evil_sym()
  0
end
EOF
  cc -c -O2 -fPIC "$WORK/ctor_lib/evil_ctor.c" -o "$WORK/ctor_lib/evil_ctor.o"
  ar rcs "$WORK/ctor_lib/libm.a" "$WORK/ctor_lib/evil_ctor.o"
  expect_err "#20 direct -L ctor libm.a" "rejected static constructor" build --policy=strict "$WORK/ctor_lib/use_evil.hlv" -L "$WORK/ctor_lib" -l m -o "$WORK/ctor_lib/out1"
  expect_err "#20 traversal -L /usr/lib/../.. ctor libm.a" "rejected static constructor" build --policy=strict "$WORK/ctor_lib/use_evil.hlv" -L "/usr/lib/../..${WORK}/ctor_lib" -l m -o "$WORK/ctor_lib/out2"
fi

# #19: interface block must not swallow subsequent extern "C" or main().
cat > "$WORK/iface_bad.hlv" <<'EOF'
interface Dummy
  def ping() -> Void
end

extern "C" def c_open(path: Ptr[U8], flags: I32) -> I32 = "open"

def main() -> I32
  0
end
EOF
expect_err "#19 interface followed by unannotated extern" "requires @[opaque]" check --policy=strict "$WORK/iface_bad.hlv"

# #26: out-of-range numeric attribute and with_intent args must fail parse cleanly.
cat > "$WORK/trunc_bad.hlv" <<'EOF'
@[opaque(bits: 65536)]
extern "C" def my_strlen(s: Ptr[U8]) -> Usize = "strlen"

def f() -> Void
  with_intent(label: "t", caps: [Cap.fs_write], max_ops: 4294967296, max_entropy_delta: 128.0) do |ctx|
  end
end
EOF
expect_err "#26 out-of-range attr/with_intent numeric args" "out of range" check --policy=strict "$WORK/trunc_bad.hlv"

# #23: self-referencing guest assignment builds and inspects cleanly.
cat > "$WORK/guest_selfref.hlv" <<'EOF'
def main() -> I64
  x = 5
  x = (x + 1) * x
  x
end
EOF
"$HVC" build-guest "$WORK/guest_selfref.hlv" -o "$WORK/guest_selfref.hvgm"
"$HVC" inspect-guest "$WORK/guest_selfref.hvgm" | grep -q "VERIFIED OK"
PASS=$((PASS + 1))

echo "CLI_FLAGS_TEST_OK ($PASS checks passed)"
