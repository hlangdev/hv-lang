#!/usr/bin/env sh
# CNSA 2.0 release checksum (SHA-384 / SHA-512) and ML-DSA-87 / LMS signing helper for HV.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
HLC="${HLC:-$(command -v hlc 2>/dev/null || echo "$HOME/.local/bin/hlc")}"

TMP_SRC="$(mktemp "${TMPDIR:-/tmp}/hv_release_sign.XXXXXX.hln")"
trap 'rm -f "$TMP_SRC"' EXIT

cat << 'EOF' > "$TMP_SRC"
import "std/fs" as fs
import "std/hex" as hex
import "std/str" as str
import "std/process" as proc
import "std/rand" as rand
import "std/hash/sha384" as sha384
import "std/hash/sha512" as sha512
import "std/crypto/ml_dsa_87" as mldsa87
import "std/crypto/lms" as lms

def starts_with(s: String, pfx: String) -> Bool
  if s.len < pfx.len
    return false
  end
  s.slice(0, pfx.len).to_string == pfx
end

def decode_fixed32(s: String, out: Ptr[StaticArray[U8, 32]]) -> Bool
  t = str.trim(s)
  if t.len != 64
    return false
  end
  match hex.decode(t)
  when .ok(bs)
    if bs.len != 32
      return false
    end
    i: Usize = 0
    while i < 32
      out.*[i] = bs[i]
      i += 1
    end
    true
  when .err(_)
    false
  end
end

def decode_fixed16(s: String, out: Ptr[StaticArray[U8, 16]]) -> Bool
  t = str.trim(s)
  if t.len != 32
    return false
  end
  match hex.decode(t)
  when .ok(bs)
    if bs.len != 16
      return false
    end
    i: Usize = 0
    while i < 16
      out.*[i] = bs[i]
      i += 1
    end
    true
  when .err(_)
    false
  end
end

def make_domain_msg(file_bytes: Slice[U8]) -> Array[U8]
  h384 = sha384.digest(file_bytes)
  h512 = sha512.digest(file_bytes)
  out = Array[U8].new()
  dom = "HV-CNSA2-REL-V1"
  i: Usize = 0
  while i < dom.len
    out.push(dom.cstr[i])
    i += 1
  end
  out.push(0)
  i = 0
  while i < 48
    out.push(h384[i])
    i += 1
  end
  i = 0
  while i < 64
    out.push(h512[i])
    i += 1
  end
  out
end

def main() -> I32
  argv = proc.args()
  if argv.len < 2
    puts("Usage: sign-release.sh <sign|verify|digest> ...")
    return 1
  end
  cmd = argv[1]
  if cmd == "digest"
    i: Usize = 2
    while i < argv.len
      f = argv[i]
      match fs.read_bytes(f)
      when .ok(bs)
        h384 = sha384.digest(bs.as_slice)
        h512 = sha512.digest(bs.as_slice)
        puts("SHA384 #{hex.encode(h384.as_slice)}  #{f}")
        puts("SHA512 #{hex.encode(h512.as_slice)}  #{f}")
      when .err(msg)
        proc.eputs("sign-release: cannot read '#{f}': #{msg}")
        return 1
      end
      i += 1
    end
    return 0
  elsif cmd == "sign"
    key_path = ""
    out_sig = ""
    target = ""
    lms_q: U32 = 0
    i: Usize = 2
    while i < argv.len
      if argv[i] == "--key" and i + 1 < argv.len
        key_path = argv[i + 1]
        i += 2
      elsif argv[i] == "-o" and i + 1 < argv.len
        out_sig = argv[i + 1]
        i += 2
      elsif argv[i] == "--lms-q" and i + 1 < argv.len
        qo = str.parse_i64(argv[i + 1])
        if qo != nil and qo >= 0
          lms_q = qo.to_u32
        end
        i += 2
      else
        target = argv[i]
        i += 1
      end
    end
    k_opt = fs.read_file(key_path)
    if k_opt == nil or target.len == 0
      proc.eputs("sign-release: missing key or target file")
      return 1
    end
    ktxt = str.trim(k_opt)
    raw = Array[U8].new()
    match fs.read_bytes(target)
    when .ok(bs)
      raw = bs
    when .err(msg)
      proc.eputs("sign-release: #{msg}")
      return 1
    end
    msg = make_domain_msg(raw.as_slice)
    if starts_with(ktxt, "mldsa87:")
      seed = StaticArray[U8, 32].zero()
      if !decode_fixed32(ktxt.slice(8, ktxt.len).to_string, &seed)
        return 1
      end
      pk = StaticArray[U8, 2592].zero()
      sk = StaticArray[U8, 4896].zero()
      sig = StaticArray[U8, 4627].zero()
      _ = mldsa87.keygen_internal(seed.as_slice, pk.as_slice, sk.as_slice)
      _ = mldsa87.sign_deterministic(sk.as_slice, msg.as_slice, sig.as_slice)
      sp = out_sig
      if sp.len == 0
        sp = "#{target}.mldsa87.sig"
      end
      if !fs.write_file(sp, "mldsa87-sha384-v1:#{hex.encode(sig.as_slice)}\n")
        return 1
      end
      puts("signed #{target} -> #{sp} (ML-DSA-87)")
      return 0
    elsif starts_with(ktxt, "lms:")
      seed = StaticArray[U8, 32].zero()
      ident = StaticArray[U8, 16].zero()
      if ktxt.len != 101 or !decode_fixed32(ktxt.slice(4, 68).to_string, &seed) or !decode_fixed16(ktxt.slice(69, 101).to_string, &ident)
        return 1
      end
      crand = StaticArray[U8, 24].zero()
      _ = rand.fill_bytes(crand.as_slice)
      sig = StaticArray[U8, 780].zero()
      if !lms.sign_m24_h5_w8(seed.as_slice, ident.as_slice, lms_q, crand.as_slice, msg.as_slice, sig.as_slice)
        return 1
      end
      sp = out_sig
      if sp.len == 0
        sp = "#{target}.lms.sig"
      end
      if !fs.write_file(sp, "lms-sha256-192-v1:#{hex.encode(sig.as_slice)}\n")
        return 1
      end
      puts("signed #{target} -> #{sp} (LMS SHA-256/192)")
      return 0
    end
    return 1
  elsif cmd == "verify"
    pub_path = ""
    sig_path = ""
    target = ""
    i: Usize = 2
    while i < argv.len
      if argv[i] == "--pubkey" and i + 1 < argv.len
        pub_path = argv[i + 1]
        i += 2
      elsif argv[i] == "--sig" and i + 1 < argv.len
        sig_path = argv[i + 1]
        i += 2
      else
        target = argv[i]
        i += 1
      end
    end
    p_opt = fs.read_file(pub_path)
    s_opt = fs.read_file(sig_path)
    if p_opt == nil or s_opt == nil or target.len == 0
      return 1
    end
    ptxt = str.trim(p_opt)
    stxt = str.trim(s_opt)
    raw = Array[U8].new()
    match fs.read_bytes(target)
    when .ok(bs)
      raw = bs
    when .err(_)
      return 1
    end
    msg = make_domain_msg(raw.as_slice)
    if starts_with(ptxt, "mldsa87:") and starts_with(stxt, "mldsa87-sha384-v1:")
      match hex.decode(ptxt.slice(8, ptxt.len).to_string)
      when .ok(pk_bs)
        match hex.decode(stxt.slice(18, stxt.len).to_string)
        when .ok(sg_bs)
          if mldsa87.verify(pk_bs.as_slice, msg.as_slice, sg_bs.as_slice)
            puts("VERIFIED OK (ML-DSA-87 + SHA-384/SHA-512): #{target}")
            return 0
          end
        when .err(_)
        end
      when .err(_)
      end
      return 126
    elsif starts_with(ptxt, "lms:") and starts_with(stxt, "lms-sha256-192-v1:")
      match hex.decode(ptxt.slice(4, ptxt.len).to_string)
      when .ok(pk_bs)
        match hex.decode(stxt.slice(18, stxt.len).to_string)
        when .ok(sg_bs)
          if lms.verify(pk_bs.as_slice, msg.as_slice, sg_bs.as_slice)
            puts("VERIFIED OK (LMS SHA-256/192 + SHA-384/SHA-512): #{target}")
            return 0
          end
        when .err(_)
        end
      when .err(_)
      end
      return 126
    end
    return 126
  end
  1
end
EOF

TMP_BIN="$(mktemp "${TMPDIR:-/tmp}/hv_release_sign_bin.XXXXXX")"
trap 'rm -f "$TMP_SRC" "$TMP_BIN"' EXIT
"$HLC" -O2 "$TMP_SRC" -o "$TMP_BIN"
"$TMP_BIN" "$@"
