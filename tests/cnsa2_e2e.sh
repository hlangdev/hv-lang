#!/usr/bin/env bash
# End-to-end CNSA 2.0 compliance verification for HV (ML-DSA-87 / Hybrid / LMS attestation,
# Broker PQC + AES-256-GCM IPC, cnsa2-strict legacy denial, HVCP v2 ML-DSA-87+SHA-384
# ledger checkpoints, and CTAP2 ECDSA P-384 ES384 verification).
set -euo pipefail

HVC="${1:-build/bin/hvc}"
HLC="${2:-hlc}"
HV_OS_OBJ="${3:-build/lib/hv_os.o}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== CNSA2 E2E 1: hvc keygen --alg ml-dsa-87 & --alg lms ==="
"$HVC" keygen --alg ml-dsa-87 -o "$TMP_DIR/mldsa.key" >/dev/null
"$HVC" keygen --alg ml-dsa-87 -o "$TMP_DIR/mldsa_wrong.key" >/dev/null
"$HVC" keygen --alg lms -o "$TMP_DIR/lms.key" >/dev/null
"$HVC" keygen -o "$TMP_DIR/ed25519.key" >/dev/null
test -s "$TMP_DIR/mldsa.key"
test -s "$TMP_DIR/mldsa.key.pub"
test -s "$TMP_DIR/lms.key"
test -s "$TMP_DIR/lms.key.pub"
grep -q "^mldsa87:" "$TMP_DIR/mldsa.key"
grep -q "^mldsa87:" "$TMP_DIR/mldsa.key.pub"
grep -q "^lms:" "$TMP_DIR/lms.key"
grep -q "^lms:" "$TMP_DIR/lms.key.pub"
echo "CNSA2_KEYGEN_OK"

cat << 'EOF' > "$TMP_DIR/cnsa2_broker_app.hlv"
import "std/hv" as hv
import "std/hex" as hex
import "std/crypto/ml_dsa_87" as mldsa87
import "std/crypto/ml_kem_1024" as mlkem1024

def hex_to_bytes(s: String) -> Array[U8]
  match hex.decode(s)
  when .ok(bs)
    bs
  when .err(_)
    Array[U8].new()
  end
end

def run_pqc() -> Result[Unit, HvErr]
  with_intent(
    label: "cnsa2_crypto_ops",
    caps: [Cap.crypto_sign],
    mode: EffectMode.immediate
  ) do |ctx|
    pk_hex = Crypto.public_key_mldsa87(ctx)?
    pk = hex_to_bytes(pk_hex)
    if pk.len != 2592
      puts("BAD_MLDSA_PK_LEN")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end
    sig_hex = Crypto.sign_mldsa87(ctx, "CNSA 2.0 compliance check")?
    sig = hex_to_bytes(sig_hex)
    if sig.len != 4627
      puts("BAD_MLDSA_SIG_LEN")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end
    msg = "CNSA 2.0 compliance check"
    if !mldsa87.verify(pk.as_slice, msg.slice(0, msg.len), sig.as_slice)
      puts("BAD_MLDSA_VERIFY")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end

    ct_hex = Crypto.seal_aes256_gcm(ctx, "top-secret-payload")?
    pt = Crypto.unseal_aes256_gcm(ctx, ct_hex)?
    if pt != "top-secret-payload"
      puts("BAD_AES_ROUNDTRIP")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end
    ct_raw = hex_to_bytes(ct_hex)
    ct_raw[ct_raw.len - 1] = ct_raw[ct_raw.len - 1] ^ 0xFF
    bad_ct = Crypto.unseal_aes256_gcm(ctx, hex.encode(ct_raw.as_slice))
    match bad_ct
    when .ok(_)
      puts("BAD_AES_TAMPER_ACCEPTED")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    when .err(_)
    end

    ek_hex = Crypto.kem_public_key(ctx)?
    ek = hex_to_bytes(ek_hex)
    if ek.len != 1568
      puts("BAD_KEM_EK_LEN")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end
    m_seed = StaticArray[U8, 32].zero()
    i: Usize = 0
    while i < 32
      m_seed[i] = (0x41 + i).to_u8
      i += 1
    end
    kem_ct = StaticArray[U8, 1568].zero()
    ss_client = StaticArray[U8, 32].zero()
    if !mlkem1024.encaps_internal(ek.as_slice, m_seed.as_slice, kem_ct.as_slice, ss_client.as_slice)
      puts("BAD_KEM_ENCAPS")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end
    ss_broker_hex = Crypto.kem_decaps(ctx, hex.encode(kem_ct.as_slice))?
    ss_broker = hex_to_bytes(ss_broker_hex)
    if ss_broker.len != 32
      puts("BAD_KEM_SS_LEN")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    end
    i = 0
    while i < 32
      if ss_broker[i] != ss_client[i]
        puts("BAD_KEM_SS_MISMATCH")
        return Result[Unit, HvErr].err(HvErr.invalid_argument)
      end
      i += 1
    end

    # Legacy Ed25519 and ChaCha20 must be denied under cnsa2-strict
    leg_sig = Crypto.sign(ctx, "legacy")
    match leg_sig
    when .ok(_)
      puts("LEGACY_SIGN_SHOULD_FAIL")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    when .err(e)
      if e != HvErr.crypto_policy_denied
        puts("LEGACY_SIGN_WRONG_ERR")
        return Result[Unit, HvErr].err(HvErr.invalid_argument)
      end
    end

    leg_seal = Crypto.seal(ctx, "legacy")
    match leg_seal
    when .ok(_)
      puts("LEGACY_SEAL_SHOULD_FAIL")
      return Result[Unit, HvErr].err(HvErr.invalid_argument)
    when .err(e)
      if e != HvErr.crypto_policy_denied
        puts("LEGACY_SEAL_WRONG_ERR")
        return Result[Unit, HvErr].err(HvErr.invalid_argument)
      end
    end

    puts("BROKER_CNSA2_CRYPTO_OK")
  end
  Result[Unit, HvErr].ok(Unit.new(0))
end

def main() -> I32
  match run_pqc()
  when .ok(_)
    0
  when .err(_)
    1
  end
end
EOF

echo "=== CNSA2 E2E 2: ML-DSA-87 attestation, cnsa2-strict, Broker PQC IPC & HVCP v2 ledger ==="
# Reject legacy Ed25519 attestation under --crypto-profile=cnsa2-strict
if "$HVC" build --attest --attest-alg ed25519 --attest-key "$TMP_DIR/ed25519.key" --crypto-profile=cnsa2-strict \
    "$TMP_DIR/cnsa2_broker_app.hlv" -o "$TMP_DIR/should_fail" 2>/dev/null; then
  echo "FAIL: cnsa2-strict allowed Ed25519 attestation" >&2
  exit 1
fi

"$HVC" build --attest --attest-alg ml-dsa-87 --attest-key "$TMP_DIR/mldsa.key" --crypto-profile=cnsa2-strict \
  "$TMP_DIR/cnsa2_broker_app.hlv" -o "$TMP_DIR/cnsa2_app"

"$HVC" inspect-bc --cnsa2 --pubkey "$TMP_DIR/mldsa.key.pub" "$TMP_DIR/cnsa2_app" | grep -q "note_status   : VALID"

# Wrong public key must exit 126
set +e
"$HVC" inspect-bc --cnsa2 --pubkey "$TMP_DIR/mldsa_wrong.key.pub" "$TMP_DIR/cnsa2_app" >/dev/null 2>&1
RC_WPK=$?
set -e
test "$RC_WPK" -eq 126

# Run with HV_TRUST_PUBKEY + HV_LEDGER_OUT + HV_LEDGER_SIGN=1 (must emit 7331B HVCP v2 ML-DSA-87+SHA-384 checkpoint)
OUT_RUN="$(HV_TRUST_PUBKEY="$TMP_DIR/mldsa.key.pub" HV_LEDGER_OUT="$TMP_DIR/cnsa2.hvlg" HV_LEDGER_SIGN=1 "$TMP_DIR/cnsa2_app")"
echo "$OUT_RUN" | grep -q "BROKER_CNSA2_CRYPTO_OK"

# Wrong HV_TRUST_PUBKEY at runtime must fail closed with exit 126
set +e
HV_TRUST_PUBKEY="$TMP_DIR/mldsa_wrong.key.pub" "$TMP_DIR/cnsa2_app" >/dev/null 2>&1
RC_RT_WPK=$?
set -e
test "$RC_RT_WPK" -eq 126

# Verify HVCP v2 checkpoint size (7331 bytes) and cryptographic verification with --cnsa2
SIG_SIZE="$(wc -c < "$TMP_DIR/cnsa2.hvlg.sig" | tr -d ' ')"
test "$SIG_SIZE" -eq 7331
"$HVC" inspect-ledger --verify --cnsa2 "$TMP_DIR/cnsa2.hvlg" | grep -q "ml-dsa-87-sha384"

# Tamper 1 byte of the ledger -> inspect-ledger --verify --cnsa2 must exit 126
cp "$TMP_DIR/cnsa2.hvlg" "$TMP_DIR/cnsa2_tampered.hvlg"
cp "$TMP_DIR/cnsa2.hvlg.sig" "$TMP_DIR/cnsa2_tampered.hvlg.sig"
python3 - "$TMP_DIR/cnsa2_tampered.hvlg" << 'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
b[-1] ^= 0x01
open(p, "wb").write(b)
PY
set +e
"$HVC" inspect-ledger --verify --cnsa2 "$TMP_DIR/cnsa2_tampered.hvlg" >/dev/null 2>&1
RC_TAMP_LEDGER=$?
set -e
test "$RC_TAMP_LEDGER" -eq 126

# Tamper 1 byte inside .rodata.hv_pqc of binary -> execution must exit 126
cp "$TMP_DIR/cnsa2_app" "$TMP_DIR/cnsa2_app_tampered"
chmod +x "$TMP_DIR/cnsa2_app_tampered"
python3 - "$TMP_DIR/cnsa2_app_tampered" << 'PY'
import sys
p = sys.argv[1]
b = bytearray(open(p, "rb").read())
idx = b.find(b"HVPQ\x01\x00\x02\x00")
assert idx >= 0, "HVPQ not found"
b[idx + 128] ^= 0xFF
open(p, "wb").write(b)
PY
set +e
"$TMP_DIR/cnsa2_app_tampered" >/dev/null 2>&1
RC_TAMP_BIN=$?
set -e
test "$RC_TAMP_BIN" -eq 126
echo "CNSA2_MLDSA87_BROKER_LEDGER_TAMPER_OK"

echo "=== CNSA2 E2E 3: Hybrid (Ed25519+ML-DSA-87) & LMS SHA-256/192 attestation + Legacy rejection ==="
cat << 'EOF' > "$TMP_DIR/simple.hlv"
import "std/hv" as hv

def main() -> I32
  puts("SIMPLE_OK")
  0
end
EOF

"$HVC" build --attest --attest-alg hybrid --attest-key "$TMP_DIR/mldsa.key" --crypto-profile=cnsa2 \
  "$TMP_DIR/simple.hlv" -o "$TMP_DIR/simple_hybrid"
"$HVC" inspect-bc --cnsa2 --pubkey "$TMP_DIR/mldsa.key.pub" "$TMP_DIR/simple_hybrid" | grep -q "attested      : 3"
HV_TRUST_PUBKEY="$TMP_DIR/mldsa.key.pub" "$TMP_DIR/simple_hybrid" | grep -q "SIMPLE_OK"

"$HVC" build --attest --attest-alg lms --attest-key "$TMP_DIR/lms.key" --crypto-profile=cnsa2-strict \
  "$TMP_DIR/simple.hlv" -o "$TMP_DIR/simple_lms"
"$HVC" inspect-bc --cnsa2 --pubkey "$TMP_DIR/lms.key.pub" "$TMP_DIR/simple_lms" | grep -q "attested      : 4"
HV_TRUST_PUBKEY="$TMP_DIR/lms.key.pub" "$TMP_DIR/simple_lms" | grep -q "SIMPLE_OK"

# Legacy Ed25519 binary must be rejected by inspect-bc --cnsa2, and legacy HVCP v1 rejected by inspect-ledger --cnsa2
"$HVC" build --attest --attest-key "$TMP_DIR/ed25519.key" "$TMP_DIR/simple.hlv" -o "$TMP_DIR/simple_ed"
set +e
"$HVC" inspect-bc --cnsa2 "$TMP_DIR/simple_ed" >/dev/null 2>&1
RC_LEG_BC=$?
set -e
test "$RC_LEG_BC" -eq 126

HV_LEDGER_OUT="$TMP_DIR/legacy.hvlg" HV_LEDGER_SIGN=1 "$TMP_DIR/simple_ed" >/dev/null
"$HVC" inspect-ledger --verify "$TMP_DIR/legacy.hvlg" | grep -q "VERIFIED"
set +e
"$HVC" inspect-ledger --verify --cnsa2 "$TMP_DIR/legacy.hvlg" >/dev/null 2>&1
RC_LEG_LEDGER=$?
set -e
test "$RC_LEG_LEDGER" -eq 126
echo "CNSA2_HYBRID_LMS_AND_LEGACY_REJECT_OK"

echo "=== CNSA2 E2E 4: CTAP2 ECDSA P-384 (ES384) Broker verification & Ed25519 CNSA2 denial ==="
python3 - "$TMP_DIR" << 'PY'
import subprocess, os, sys

td = sys.argv[1]
key_pem = os.path.join(td, "p384.pem")
msg_bin = os.path.join(td, "ctap_msg.bin")
sig_der = os.path.join(td, "ctap_sig.der")

subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key_pem], check=True)
# Extract 97-byte uncompressed public key (0x04 || X[48] || Y[48])
pub_txt = subprocess.check_output(["openssl", "ec", "-in", key_pem, "-pubout", "-text", "-noout"], text=True, stderr=subprocess.DEVNULL)
hex_lines = []
in_pub = False
for line in pub_txt.splitlines():
    if "pub:" in line:
        in_pub = True
        continue
    if in_pub:
        if line.startswith("    "):
            hex_lines.append(line.strip())
        else:
            break
pub_bytes = bytes.fromhex("".join(hex_lines).replace(":", ""))
assert len(pub_bytes) == 97 and pub_bytes[0] == 4, f"bad pub len {len(pub_bytes)}"
pub_xy = pub_bytes[1:]

# authData (37B, UP bit set at [32] = 0x01) || clientDataHash (32B)
auth_data = bytearray(37)
for i in range(32):
    auth_data[i] = (0xA0 + i) & 0xFF
auth_data[32] = 0x01  # UP flag
client_hash = bytes((0x50 + i) & 0xFF for i in range(32))
open(msg_bin, "wb").write(bytes(auth_data) + client_hash)
subprocess.run(["openssl", "dgst", "-sha384", "-sign", key_pem, "-out", sig_der, msg_bin], check=True)
sig_bytes = open(sig_der, "rb").read()

def fmt_arr(name, bs):
    vals = ", ".join(str(b) for b in bs)
    return f"  {name} = [{vals}]\n"

hln = f'''import "runtime/hv_broker" as brk
import "runtime/hv_ipc" as ipc

def to_u8_arr(xs: Array[I64]) -> Array[U8]
  out = Array[U8].new()
  i: Usize = 0
  while i < xs.len
    out.push(xs[i].to_u8)
    i += 1
  end
  out
end

def main() -> I32
{fmt_arr("ad_i", auth_data)}
{fmt_arr("ch_i", client_hash)}
{fmt_arr("pk_i", pub_xy)}
{fmt_arr("sg_i", sig_bytes)}
  ad = to_u8_arr(ad_i)
  ch = to_u8_arr(ch_i)
  pk = to_u8_arr(pk_i)
  sg = to_u8_arr(sg_i)

  ipc.hv_os_set_crypto_profile(2)
  # ES384 (alg=2) with UP bit set must PASS under CNSA 2.0 strict
  if !brk.verify_ctap2_assertion_ex(ad.as_slice, ch.as_slice, sg.as_slice, pk.as_slice, 2)
    puts("FAIL_P384_VERIFY")
    return 1
  end
  # Clearing UP flag must FAIL
  ad[32] = 0
  if brk.verify_ctap2_assertion_ex(ad.as_slice, ch.as_slice, sg.as_slice, pk.as_slice, 2)
    puts("FAIL_UP_FLAG_IGNORED")
    return 1
  end
  ad[32] = 1
  # Tampering signature must FAIL
  sg[sg.len - 1] = sg[sg.len - 1] ^ 0xFF
  if brk.verify_ctap2_assertion_ex(ad.as_slice, ch.as_slice, sg.as_slice, pk.as_slice, 2)
    puts("FAIL_TAMPER_SIG_ACCEPTED")
    return 1
  end
  # Ed25519 (alg=1) must be DENIED under CNSA 2.0 profile >= 1
  z32 = StaticArray[U8, 32].zero()
  z64 = StaticArray[U8, 64].zero()
  if brk.verify_ctap2_assertion_ex(ad.as_slice, ch.as_slice, z64.as_slice, z32.as_slice, 1)
    puts("FAIL_ED25519_NOT_DENIED")
    return 1
  end
  puts("CTAP2_P384_ES384_OK")
  0
end
'''
open(os.path.join(td, "ctap2_p384_test.hln"), "w").write(hln)
PY

"$HLC" -O2 -I . "$TMP_DIR/ctap2_p384_test.hln" "$HV_OS_OBJ" -o "$TMP_DIR/ctap2_p384_test"
"$TMP_DIR/ctap2_p384_test" | grep -q "CTAP2_P384_ES384_OK"

echo "ALL HV CNSA 2.0 E2E CHECKS PASSED"
