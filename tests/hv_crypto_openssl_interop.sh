#!/usr/bin/env sh
# Bidirectional OpenSSL black-box interoperability tests for HV runtime/hv_crypto.hln
# (RFC 8032 Ed25519 and RFC 8439 ChaCha20-Poly1305).
set -eu

HLC="${1:-hlc}"
REPO_ROOT="${2:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"

if ! command -v openssl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  echo "  hv_crypto_openssl_interop: skipped (openssl or python3 not found)"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat << 'EOF' > "$TMP_DIR/hv_crypto_interop.hln"
import "runtime/hv_crypto" as cry
import "std/hex" as hex
import "std/fs" as fs
import "std/process" as proc

def must_read(path: String) -> Array[U8]
  match fs.read_bytes(path)
  when .ok(bs)
    bs
  when .err(_)
    Array[U8].new()
  end
end

def main() -> I32
  args = proc.args()
  if args.len < 3
    return 2
  end
  mode = args[1]
  dir = args[2]

  if mode == "gen_ed25519"
    seed = StaticArray[U8, 32].zero()
    i: Usize = 0
    while i < 32
      seed[i] = (0x21 + i).to_u8
      i += 1
    end
    pk = cry.ed25519_public_key(seed)
    msg = "HV-OpenSSL-Ed25519-interop"
    sig = cry.ed25519_sign(seed, msg.slice(0, msg.len))
    _ = fs.write_bytes("#{dir}/hv_ed_pk.bin", pk.as_slice)
    _ = fs.write_bytes("#{dir}/hv_ed_sig.bin", sig.as_slice)
    _ = fs.write_bytes("#{dir}/msg.bin", msg.slice(0, msg.len))
    return 0
  end

  if mode == "ver_ed25519"
    pk = must_read("#{dir}/ossl_ed_pk.bin")
    sig = must_read("#{dir}/ossl_ed_sig.bin")
    msg = must_read("#{dir}/msg.bin")
    if !cry.ed25519_verify(pk.as_slice, msg.as_slice, sig.as_slice)
      return 1
    end
    sig[10] = sig[10] ^ 0x01
    if cry.ed25519_verify(pk.as_slice, msg.as_slice, sig.as_slice)
      return 1
    end
    return 0
  end

  if mode == "seal_chacha"
    key = must_read("#{dir}/cc_key.bin")
    nonce = must_read("#{dir}/cc_nonce.bin")
    aad = must_read("#{dir}/cc_aad.bin")
    pt = must_read("#{dir}/cc_pt.bin")
    ct = StaticArray[U8, 128].zero()
    ct_sl = ct.as_slice.slice(0, pt.len)
    tag = cry.aead_seal_raw(key.as_slice, nonce.as_slice, aad.as_slice, pt.as_slice, ct_sl)
    _ = fs.write_bytes("#{dir}/hv_cc_ct.bin", ct_sl)
    _ = fs.write_bytes("#{dir}/hv_cc_tag.bin", tag.as_slice)

    out_pt = StaticArray[U8, 128].zero()
    out_sl = out_pt.as_slice.slice(0, pt.len)
    if !cry.aead_open_raw(key.as_slice, nonce.as_slice, aad.as_slice, ct_sl, tag.as_slice, out_sl)
      return 1
    end
    if hex.encode(out_sl) != hex.encode(pt.as_slice)
      return 1
    end
    bad_tag = tag
    bad_tag[0] = bad_tag[0] ^ 0x01
    if cry.aead_open_raw(key.as_slice, nonce.as_slice, aad.as_slice, ct_sl, bad_tag.as_slice, out_sl)
      return 1
    end
    if out_sl[0] != 0
      return 1
    end
    return 0
  end

  2
end
EOF

"$HLC" -O2 -I "$REPO_ROOT" "$TMP_DIR/hv_crypto_interop.hln" -o "$TMP_DIR/hv_crypto_interop"

python3 - "$TMP_DIR" << 'PY'
import subprocess, sys

td = sys.argv[1]

def run_ok(cmd):
    subprocess.run(cmd, check=True, capture_output=True)

# 1. Ed25519 bidirectional against OpenSSL
run_ok([f"{td}/hv_crypto_interop", "gen_ed25519", td])
# SPKI prefix for Ed25519 (OID 1.3.101.112)
ed_spki = bytes.fromhex("302a300506032b6570032100") + open(f"{td}/hv_ed_pk.bin", "rb").read()
open(f"{td}/hv_ed_pk.der", "wb").write(ed_spki)
run_ok([
    "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
    "-inkey", f"{td}/hv_ed_pk.der", "-rawin",
    "-in", f"{td}/msg.bin", "-sigfile", f"{td}/hv_ed_sig.bin",
])
bad_sig = bytearray(open(f"{td}/hv_ed_sig.bin", "rb").read())
bad_sig[10] ^= 0x01
open(f"{td}/hv_ed_sig_bad.bin", "wb").write(bad_sig)
r_bad = subprocess.run([
    "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
    "-inkey", f"{td}/hv_ed_pk.der", "-rawin",
    "-in", f"{td}/msg.bin", "-sigfile", f"{td}/hv_ed_sig_bad.bin",
], capture_output=True)
assert r_bad.returncode != 0, "OpenSSL accepted tampered Ed25519 sig"

run_ok(["openssl", "genpkey", "-algorithm", "ED25519", "-out", f"{td}/ossl_ed_sk.pem"])
run_ok(["openssl", "pkey", "-in", f"{td}/ossl_ed_sk.pem", "-pubout", "-outform", "DER", "-out", f"{td}/ossl_ed_pk.der"])
open(f"{td}/ossl_ed_pk.bin", "wb").write(open(f"{td}/ossl_ed_pk.der", "rb").read()[-32:])
run_ok([
    "openssl", "pkeyutl", "-sign", "-inkey", f"{td}/ossl_ed_sk.pem", "-rawin",
    "-in", f"{td}/msg.bin", "-out", f"{td}/ossl_ed_sig.bin",
])
run_ok([f"{td}/hv_crypto_interop", "ver_ed25519", td])
print("  HV Ed25519 OpenSSL interop passed")

# 2. ChaCha20-Poly1305 RFC 8439 Section 2.8.2 vector + tampered-tag zeroization
cc_key = bytes(range(0x80, 0xA0))
cc_nonce = bytes.fromhex("070000004041424344454647")
cc_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
cc_pt = (
    b"Ladies and Gentlemen of the class of '99: "
    b"If I could offer you only one tip for the future, sunscreen would be it."
)
expected_ct = bytes.fromhex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116"
)
expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
open(f"{td}/cc_key.bin", "wb").write(cc_key)
open(f"{td}/cc_nonce.bin", "wb").write(cc_nonce)
open(f"{td}/cc_aad.bin", "wb").write(cc_aad)
open(f"{td}/cc_pt.bin", "wb").write(cc_pt)
run_ok([f"{td}/hv_crypto_interop", "seal_chacha", td])
got_ct = open(f"{td}/hv_cc_ct.bin", "rb").read()
got_tag = open(f"{td}/hv_cc_tag.bin", "rb").read()
assert got_ct == expected_ct, f"ChaCha20 CT mismatch: {got_ct.hex()}"
assert got_tag == expected_tag, f"Poly1305 tag mismatch: {got_tag.hex()}"
print("  HV ChaCha20-Poly1305 RFC 8439 vector passed")
PY
