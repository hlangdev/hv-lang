#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The H Project Contributors
#
# Regression tests for RFC 8259 JSON escaping in `hvc check --format=json`
# and `hvc inspect-ledger --json`.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HVC="${1:-$ROOT/build/bin/hvc}"
HLC="${2:-$(command -v hlc 2>/dev/null || echo "$HOME/.local/bin/hlc")}"

WORK="$(mktemp -d /tmp/hv_json_escape_test.XXXXXX)"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== [1/4] Unit test: bcg.json_escape_str & flw.json_escape_str (0x00..0x1F, quote, backslash, UTF-8) ==="
cat > "$WORK/esc_unit.hln" <<'EOF'
import "compiler/hvbc_gen" as bcg
import "compiler/flow" as flw

def main() -> I32
  buf = Array[U8].new()
  b: Usize = 0
  while b < 32
    buf.push(b.to_u8)
    b += 1
  end
  # '"' (0x22), '\\' (0x5C), ' ' (0x20), '/' (0x2F), DEL (0x7F), UTF-8 "é" (0xC3 0xA9)
  buf.push(34)
  buf.push(92)
  buf.push(32)
  buf.push(47)
  buf.push(127)
  buf.push(195)
  buf.push(169)
  s = buf.as_slice.to_string
  e1 = bcg.json_escape_str(s)
  e2 = flw.json_escape_str(s)
  if e1 != e2
    puts("MISMATCH")
    return 1
  end
  puts("\"#{e1}\"")
  0
end
EOF
"$HLC" run -I "$ROOT" "$WORK/esc_unit.hln" > "$WORK/esc_unit.out"
python3 - "$WORK/esc_unit.out" <<'PY'
import json, sys
raw = open(sys.argv[1], "rb").read()
assert raw.endswith(b"\n"), raw
body = raw[:-1]
# No unescaped control byte 0x00..0x1F inside the JSON string token
bad = [b for b in body if b < 0x20]
assert not bad, f"unescaped control bytes in JSON output: {bad}"
text = body.decode("utf-8")
expected_inner = (
    r"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007"
    r"\b\t\n\u000b\f\r\u000e\u000f"
    r"\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017"
    r"\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f"
    r"\"\\ /" + "\x7fé"
)
expected_raw = '"' + expected_inner + '"'
assert text == expected_raw, f"got:  {text!r}\nwant: {expected_raw!r}"
decoded = json.loads(text, strict=True)
expected_decoded = "".join(chr(i) for i in range(32)) + '"\\ /\x7fé'
assert decoded == expected_decoded, f"got: {decoded!r}\nwant: {expected_decoded!r}"
PY
echo "PASS [1/4] json_escape_str handles 0x00..0x1F (lowercase \\u00xx), \\b, \\f, \\n, \\r, \\t, quote, backslash, UTF-8"

echo "=== [2/4] hvc check --format=json (valid file with control chars, quote, backslash in path & label) ==="
python3 - "$HVC" "$WORK" <<'PY'
import json, os, subprocess, sys

hvc, work = sys.argv[1], sys.argv[2]
ctrl = "".join(chr(i) for i in range(1, 32))
tricky_name = f'ok_{ctrl}_q"b\\.hlv'
tricky_path = os.path.join(work, tricky_name)

src = (
    'def run_job() -> Result[Unit, HvErr]\n'
    '  with_intent(label: "lbl\\t\\"q\\"\\\\\\b\\f\\n\\r\x01\x1f", caps: [Cap.fs_read], path_prefix: "/tmp/") do |ctx|\n'
    '    _ = Fs.read(ctx, "/tmp/sample.txt")?\n'
    '  end\n'
    '  Result[Unit, HvErr].ok(Unit.zero())\n'
    'end\n'
)
with open(tricky_path, "wb") as f:
    f.write(src.encode("utf-8"))

res = subprocess.run([hvc, "check", "--format=json", tricky_path], capture_output=True)
assert res.returncode == 0, f"rc={res.returncode} stderr={res.stderr!r} stdout={res.stdout!r}"
raw = res.stdout
bad = [b for b in raw if b < 0x20 and b != 0x0A]
assert not bad, f"unescaped control bytes in check JSON: {bad}"
obj = json.loads(raw.decode("utf-8"), strict=True)
assert obj["file"] == tricky_path, (obj["file"], tricky_path)
assert obj["ok"] is True, obj
assert obj["hvbc_bytes"] > 0, obj
assert obj["diagnostics"] == [], obj
assert isinstance(obj["sinks"], list) and len(obj["sinks"]) >= 1, obj
PY
echo "PASS [2/4] hvc check --format=json valid path + label round-trips strictly"

echo "=== [3/4] hvc check --format=json (parse error & flow error with control chars, quote, backslash) ==="
python3 - "$HVC" "$WORK" <<'PY'
import json, os, subprocess, sys

hvc, work = sys.argv[1], sys.argv[2]
ctrl = "".join(chr(i) for i in range(1, 32))

# Parse error carrying control chars, quote, backslash in path and token lexeme
parse_name = f'parse_{ctrl}_q"b\\.hlv'
parse_path = os.path.join(work, parse_name)
with open(parse_path, "wb") as f:
    f.write(b'def bad_fn(x: \x01\x08\x0c\x1f) -> Void\nend\n')

res_p = subprocess.run([hvc, "check", "--format=json", parse_path], capture_output=True)
assert res_p.returncode != 0, f"expected non-zero rc for parse error"
raw_p = res_p.stdout
bad_p = [b for b in raw_p if b < 0x20 and b != 0x0A]
assert not bad_p, f"unescaped control bytes in parse-error JSON: {bad_p}"
obj_p = json.loads(raw_p.decode("utf-8"), strict=True)
assert obj_p["file"] == parse_path, (obj_p["file"], parse_path)
assert obj_p["ok"] is False, obj_p
assert len(obj_p["diagnostics"]) >= 1 and obj_p["diagnostics"][0]["kind"] == "parse", obj_p
assert "\x01" in obj_p["diagnostics"][0]["message"] or any(
    ch in d["message"] for d in obj_p["diagnostics"] for ch in ("\x01", "\x08", "\x0c", "\x1f")
), obj_p["diagnostics"]

# Flow error with control chars, quote, backslash in path
flow_name = f'flow_{ctrl}_q"b\\.hlv'
flow_path = os.path.join(work, flow_name)
with open(flow_path, "wb") as f:
    f.write(b'def leak(x: String~ai_output) -> String~trusted\n  return x\nend\n')

res_f = subprocess.run([hvc, "check", "--format=json", flow_path], capture_output=True)
assert res_f.returncode != 0, f"expected non-zero rc for flow error"
raw_f = res_f.stdout
bad_f = [b for b in raw_f if b < 0x20 and b != 0x0A]
assert not bad_f, f"unescaped control bytes in flow-error JSON: {bad_f}"
obj_f = json.loads(raw_f.decode("utf-8"), strict=True)
assert obj_f["file"] == flow_path, (obj_f["file"], flow_path)
assert obj_f["ok"] is False, obj_f
assert len(obj_f["diagnostics"]) >= 1 and obj_f["diagnostics"][0]["kind"] == "flow", obj_f
PY
echo "PASS [3/4] hvc check --format=json parse & flow errors round-trip strictly"

echo "=== [4/4] hvc inspect-ledger --json (synthetic .hvlg with control chars, quote, backslash in path) ==="
python3 - "$HVC" "$WORK" <<'PY'
import json, os, struct, subprocess, sys

hvc, work = sys.argv[1], sys.argv[2]
ctrl = "".join(chr(i) for i in range(1, 32))
ledger_name = f'ledger_{ctrl}_q"b\\.hvlg'
ledger_path = os.path.join(work, ledger_name)

header = b"HVLG" + struct.pack("<HH", 4, 0)
# Record layout (64 bytes):
# causal_id: u64, parent_cid: u64, intent_id: u32, dca_state: u16,
# origin_status: u16 (low=origin, high=status), pc_q8: u16, res_q8: u16,
# entropy_delta_q8: i16, reserved: u16 (=0), payload_blake3: [32]u8
r1 = struct.pack("<QQIHHHHhH", 1, 0, 7, 1, (0 | (1 << 8)), 256, 512, 128, 0) + bytes(range(32))
r2 = struct.pack("<QQIHHHHhH", 2, 1, 9, 2, (255 | (255 << 8)), 0xFFFF, 0, -256, 0) + bytes([0xAA] * 32)
assert len(r1) == 64 and len(r2) == 64

with open(ledger_path, "wb") as f:
    f.write(header + r1 + r2)

res = subprocess.run([hvc, "inspect-ledger", "--json", ledger_path], capture_output=True)
assert res.returncode == 0, f"rc={res.returncode} stderr={res.stderr!r} stdout={res.stdout!r}"
raw = res.stdout
bad = [b for b in raw if b < 0x20 and b != 0x0A]
assert not bad, f"unescaped control bytes in inspect-ledger JSON: {bad}"
d = json.loads(raw.decode("utf-8"), strict=True)
assert d["file"] == ledger_path, (d["file"], ledger_path)
assert d["version"] == 4, d
assert d["count"] == 2, d
assert d["first_cid"] == 1 and d["last_cid"] == 2, d
assert d["checkpoint_status"] == "none", d
assert len(d["entries"]) == 2, d
assert d["entries"][0]["origin"] == "trusted", d["entries"][0]
assert d["entries"][0]["status"] == "staged", d["entries"][0]
assert d["entries"][0]["pc_bits"] == "1.00", d["entries"][0]
assert d["entries"][1]["origin"] == "unknown(255)", d["entries"][1]
assert d["entries"][1]["status"] == "unknown(255)", d["entries"][1]
assert d["entries"][1]["pc_bits"] == "unbounded", d["entries"][1]
assert d["entries"][1]["entropy_delta"] == "-1.00", d["entries"][1]
PY
echo "PASS [4/4] hvc inspect-ledger --json synthetic .hvlg round-trips strictly"
echo "ALL JSON ESCAPE TESTS PASSED"
