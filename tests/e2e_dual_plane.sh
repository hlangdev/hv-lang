#!/usr/bin/env bash
set -euo pipefail

HVC="${1:-build/bin/hvc}"
HLC="${2:-$HOME/.local/bin/hlc}"
export HLC

echo "=== E2E 1: hvc check --explain-flow examples/service_guard.hlv ==="
"$HVC" check --explain-flow examples/service_guard.hlv

echo "=== E2E 2: hvc build --attest examples/staged_demo.hlv & inspect-bc ==="
"$HVC" build --attest examples/staged_demo.hlv -o build/staged_demo
"$HVC" inspect-bc build/staged_demo | grep -q "VERIFIED OK"
"$HVC" inspect-bc build/staged_demo | grep -q "note_status   : VALID"

echo "=== E2E 3: Live Dual-Plane Execution (Sandbox, Staged Commit, Ransomware Revoke, Path Escape) ==="
rm -rf /tmp/hv_e2e_scope /tmp/escape.txt
mkdir -p /tmp/hv_e2e_scope
printf "port=8080\n" > /tmp/hv_e2e_scope/daemon.conf
printf "secret\n" > /tmp/escape.txt

OUT="$(./build/staged_demo)"
echo "$OUT"
echo "$OUT" | grep -q "SANDBOX_OK"
echo "$OUT" | grep -q "LEGIT_PATCH_OK"
echo "$OUT" | grep -q "RANSOMWARE_REVOKED_OK"
echo "$OUT" | grep -q "PATH_ESCAPE_BLOCKED_OK"

FINAL_CONTENT="$(cat /tmp/hv_e2e_scope/daemon.conf)"
EXPECTED=$'port=8080\nmode=safe'
if [ "$FINAL_CONTENT" != "$EXPECTED" ]; then
  echo "FAIL: unexpected daemon.conf after ransomware revocation:"
  echo "$FINAL_CONTENT"
  exit 1
fi
# Ensure no leftover .hv_stage.* shadow files remain.
if ls -A /tmp/hv_e2e_scope | grep -q '^\.hv_stage\.'; then
  echo "FAIL: leaked staged shadow file in /tmp/hv_e2e_scope"
  exit 1
fi

echo "=== E2E 4: DCA Violation -> Event.intent_violation -> Action.abort (SIGKILL) ==="
cat > /tmp/hv_dca_viol.hlv <<'EOF'
import "std/hv" as hv

meta StrictWarden
  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA call-sequence violation")
  end
end

def main() -> I32
  with_intent(
    label: "single_read",
    caps: [Cap.fs_read],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e_scope/",
    max_ops: 1,
    auth: CausalAuth.delegated
  ) do |ctx|
    # Forged call-site 99 violates DCA transition table -> Broker SIGKILLs Target!
    _ = hv.fs_read_call(ctx, "/tmp/hv_e2e_scope/daemon.conf", 99, hvt.Origin.trusted, 0, 0, 0)
  end
  0
end
EOF

"$HVC" build /tmp/hv_dca_viol.hlv -o build/dca_viol
set +e
./build/dca_viol
RC=$?
set -e
rm -f /tmp/hv_dca_viol.hlv build/dca_viol
rm -rf /tmp/hv_e2e_scope /tmp/escape.txt
if [ "$RC" -ne 137 ]; then
  echo "FAIL: expected Broker SIGKILL exit code 137 on DCA violation, got $RC"
  exit 1
fi
echo "DCA_ABORT_SIGKILL_OK (exit=137)"

echo "=== E2E 5: Broker Net.send (net_allow + egress_bytes_max), Env.get, Crypto.sign, Process.spawn ==="
rm -f /tmp/hv_echo_port
python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
with open("/tmp/hv_echo_port", "w") as f:
    f.write(str(port))
s.listen(4)
s.settimeout(10)
try:
    conn, _ = s.accept()
    data = conn.recv(4096)
    conn.sendall(b"ECHO:" + data)
    conn.close()
except Exception:
    pass
s.close()
' &
SRV_PID=$!
for _ in $(seq 1 50); do
  if [ -s /tmp/hv_echo_port ]; then break; fi
  sleep 0.05
done
ECHO_PORT="$(cat /tmp/hv_echo_port)"

if [ -x /usr/bin/true ]; then
  TRUE_BIN="/usr/bin/true"
else
  TRUE_BIN="/bin/true"
fi
cat > /tmp/hv_caps_e2e.hlv <<EOF
import "std/hv" as hv

meta CapsWarden
  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA violation")
  end
end

def run_net_ok() -> Result[Unit, HvErr]
  with_intent(
    label: "net_echo",
    caps: [Cap.net_dial],
    mode: EffectMode.immediate,
    net_allow: ["127.0.0.1:${ECHO_PORT}"],
    max_ops: 2,
    egress_bytes_max: 8,
    auth: CausalAuth.delegated
  ) do |ctx|
    reply = Net.send(ctx, "127.0.0.1:${ECHO_PORT}", "ping")?
    if reply != "ECHO:ping"
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    r_big = Net.send(ctx, "127.0.0.1:${ECHO_PORT}", "0123456789")
    match r_big
    when .err(e2)
      if e2 != HvErr.egress_exceeded
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_net_deny() -> Result[Unit, HvErr]
  with_intent(
    label: "net_deny",
    caps: [Cap.net_dial],
    mode: EffectMode.immediate,
    net_allow: ["127.0.0.1:${ECHO_PORT}"],
    max_ops: 1,
    egress_bytes_max: 64,
    auth: CausalAuth.delegated
  ) do |ctx|
    r_deny = Net.send(ctx, "127.0.0.1:1", "hi")
    match r_deny
    when .err(e)
      if e != HvErr.net_denied
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_env_crypto_proc() -> Result[Unit, HvErr]
  with_intent(
    label: "broker_ops",
    caps: [Cap.env_read, Cap.crypto_sign, Cap.process_spawn],
    mode: EffectMode.immediate,
    max_ops: 7,
    auth: CausalAuth.delegated
  ) do |ctx|
    v = Env.get(ctx, "HV_TEST_ENV")?
    if v != "vigil_ok"
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    pk = Crypto.public_key(ctx)?
    if pk.len != 64
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    sig = Crypto.sign(ctx, "audit-record")?
    if sig.len != 128
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    sealed = Crypto.seal(ctx, "broker-secret-value")?
    plain = Crypto.unseal(ctx, sealed)?
    if plain != "broker-secret-value"
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    r_bad_unseal = Crypto.unseal(ctx, "000000000000000000000000000000000000000000000000000000000000")
    match r_bad_unseal
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(_)
    end
    ec = Process.spawn(ctx, "${TRUE_BIN}", "")?
    if ec != 0
      return Result[Unit, HvErr].err(HvErr.exec_failed)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r1 = run_net_ok()
  match r1
  when .ok(_)
    puts("NET_EGRESS_OK")
  when .err(e)
    puts("FAIL: net err=#{e.to_u16}")
    return 20
  end

  r1b = run_net_deny()
  match r1b
  when .ok(_)
    puts("NET_ALLOW_AND_EGRESS_OK")
  when .err(e1b)
    puts("FAIL: net_deny err=#{e1b.to_u16}")
    return 22
  end

  r2 = run_env_crypto_proc()
  match r2
  when .ok(_)
    puts("ENV_CRYPTO_SPAWN_OK")
  when .err(e)
    puts("FAIL: ops err=#{e.to_u16}")
    return 21
  end
  0
end
EOF

"$HVC" build /tmp/hv_caps_e2e.hlv -o build/caps_e2e
HV_TEST_ENV="vigil_ok" ./build/caps_e2e | tee /tmp/hv_caps_out
grep -q "NET_ALLOW_AND_EGRESS_OK" /tmp/hv_caps_out
grep -q "ENV_CRYPTO_SPAWN_OK" /tmp/hv_caps_out
wait "$SRV_PID" 2>/dev/null || true
rm -f /tmp/hv_caps_e2e.hlv build/caps_e2e /tmp/hv_echo_port /tmp/hv_caps_out

echo "=== E2E 6: Imported .hln module with unannotated extern C rejected ==="
mkdir -p /tmp/hv_imp_test
cat > /tmp/hv_imp_test/bad_mod.hln <<'EOF'
extern "C" def raw_syscall_bypass(x: I32) -> I32 = "abs"
EOF
cat > /tmp/hv_imp_test/entry.hlv <<'EOF'
import "/tmp/hv_imp_test/bad_mod" as bad
def main() -> I32
  0
end
EOF
if "$HVC" check /tmp/hv_imp_test/entry.hlv 2>/dev/null; then
  echo "FAIL: unannotated extern C inside imported .hln module was not rejected"
  rm -rf /tmp/hv_imp_test
  exit 1
fi
echo "HLN_IMPORT_FFI_GUARD_OK"
rm -rf /tmp/hv_imp_test

echo "=== E2E 7: Installed hvc works outside repo without HV_HOME (and with space in output path) ==="
rm -rf /tmp/hv_e2e_install "/tmp/hv out bin"
MAKE_BIN="$(command -v gmake 2>/dev/null || echo make)"
"$MAKE_BIN" install PREFIX=/tmp/hv_e2e_install HLC="$HLC" >/dev/null
(
  cd /tmp
  env -u HV_HOME /tmp/hv_e2e_install/bin/hvc check "$OLDPWD/examples/service_guard.hlv" >/dev/null
  env -u HV_HOME /tmp/hv_e2e_install/bin/hvc build --attest "$OLDPWD/examples/staged_demo.hlv" -o "/tmp/hv out bin"
  env -u HV_HOME /tmp/hv_e2e_install/bin/hvc inspect-bc "/tmp/hv out bin" | grep -q "VERIFIED OK"
)
rm -rf /tmp/hv_e2e_install "/tmp/hv out bin"
echo "INSTALLED_HVC_OK"

echo "=== E2E 8: Heavy GC allocation inside locked-down Target (stack-bounds pre-init before seccomp) ==="
cat > /tmp/hv_gc_e2e.hlv <<'EOF'
import "std/hv" as hv

class TreeNode
  left: TreeNode?
  right: TreeNode?
  def initialize(@left: TreeNode?, @right: TreeNode?)
  end
end

def make_tree(depth: I64) -> TreeNode
  if depth <= 0
    return TreeNode.new(nil, nil)
  end
  TreeNode.new(make_tree(depth - 1), make_tree(depth - 1))
end

def check_tree(n: TreeNode) -> I64
  l = n.left
  r = n.right
  if l == nil or r == nil
    return 1
  end
  1 + check_tree(l) + check_tree(r)
end

def main() -> I32
  long_lived = make_tree(15)
  total: I64 = 0
  i: I64 = 0
  while i < 8
    tmp = make_tree(14)
    total += check_tree(tmp)
    i += 1
  end
  ll = check_tree(long_lived)
  if ll != 65535 or total != 262136
    puts("FAIL: gc tree mismatch ll=#{ll} total=#{total}")
    return 30
  end
  puts("GC_UNDER_SANDBOX_OK")
  0
end
EOF
"$HVC" build /tmp/hv_gc_e2e.hlv -o build/gc_e2e
for run_i in $(seq 1 10); do
  ./build/gc_e2e | grep -q "GC_UNDER_SANDBOX_OK"
done
rm -f /tmp/hv_gc_e2e.hlv build/gc_e2e
echo "GC_UNDER_SANDBOX_OK (10/10 runs)"

echo "=== E2E 9: Event.ipc_burst cadence throttling ==="
cat > /tmp/hv_burst_e2e.hlv <<'EOF'
import "std/hv" as hv

meta BurstWarden
  on Event.ipc_burst(jitter_ms, rate_hz) do |ev|
    if ev.rate_hz > 1
      return Action.throttle(ms: 25)
    end
    Action.allow
  end
end

def main() -> I32
  t0 = brk.hv_os_monotonic_ns()
  i: I64 = 0
  while i < 6
    with_intent(
      label: "burst_ping",
      caps: [Cap.env_read],
      mode: EffectMode.immediate,
      max_ops: 1,
      auth: CausalAuth.delegated
    ) do |ctx|
      _ = Env.get(ctx, "PATH")
    end
    i += 1
  end
  elapsed_ms = (brk.hv_os_monotonic_ns() - t0) / 1000000
  if elapsed_ms < 20
    puts("FAIL: expected ipc_burst throttle delay >= 20ms, got #{elapsed_ms}ms")
    return 40
  end
  puts("IPC_BURST_THROTTLE_OK (elapsed=#{elapsed_ms}ms)")
  0
end
EOF
"$HVC" build -O2 /tmp/hv_burst_e2e.hlv -o build/burst_e2e
./build/burst_e2e | grep -q "IPC_BURST_THROTTLE_OK"
rm -f /tmp/hv_burst_e2e.hlv build/burst_e2e

echo "=== E2E 10: Transitive .hln FFI guard, -I/-O3 flags, and inspect-bc --verify-note ==="
rm -rf /tmp/hv_trans_test
mkdir -p /tmp/hv_trans_test/sub
cat > /tmp/hv_trans_test/sub/leaf_bad.hln <<'EOF'
extern "C" def hidden_c_fn(x: I32) -> I32 = "abs"
EOF
cat > /tmp/hv_trans_test/leaf_bare.hln <<'EOF'
extern "C" def hidden_bare_c_fn(x: I32) -> I32 = "abs"
EOF
cat > /tmp/hv_trans_test/mid.hln <<'EOF'
import "sub/leaf_bad" as leaf
import leaf_bare
def helper() -> I32
  0
end
EOF
cat > /tmp/hv_trans_test/entry.hlv <<'EOF'
import "mid" as mid
def main() -> I32
  mid.helper()
end
EOF
if "$HVC" check -I /tmp/hv_trans_test /tmp/hv_trans_test/entry.hlv 2>/dev/null; then
  echo "FAIL: transitive unannotated extern C inside imported .hln module was not rejected"
  rm -rf /tmp/hv_trans_test
  exit 1
fi
"$HVC" build -O3 --attest -I /tmp/hv_trans_test --allow-trusted-ffi /tmp/hv_trans_test/entry.hlv -o /tmp/hv_trans_test/out_bin
"$HVC" inspect-bc --verify-note /tmp/hv_trans_test/out_bin | grep -q "note_status   : VALID"
/tmp/hv_trans_test/out_bin
# Tamper 1 bit in .note.hv source_merkle and attestation commitment -> verify-note must exit 126.
cp /tmp/hv_trans_test/out_bin /tmp/hv_trans_test/bad_note_src
cp /tmp/hv_trans_test/out_bin /tmp/hv_trans_test/bad_note_sig
python3 - /tmp/hv_trans_test/bad_note_src /tmp/hv_trans_test/bad_note_sig <<'PY'
import sys
for path, off in ((sys.argv[1], 16), (sys.argv[2], 80)):
    data = bytearray(open(path, "rb").read())
    idx = data.find(b"HVNT\x04\x00")
    assert idx != -1, "HVNT v4 header not found"
    data[idx + off] ^= 0x01
    open(path, "wb").write(data)
PY
set +e
"$HVC" inspect-bc --verify-note /tmp/hv_trans_test/bad_note_src >/dev/null 2>&1
RC_NS=$?
"$HVC" inspect-bc --verify-note /tmp/hv_trans_test/bad_note_sig >/dev/null 2>&1
RC_SG=$?
set -e
if [ "$RC_NS" -ne 126 ] || [ "$RC_SG" -ne 126 ]; then
  echo "FAIL: tampered .note.hv not rejected (src=$RC_NS sig=$RC_SG, expected 126)"
  rm -rf /tmp/hv_trans_test
  exit 1
fi
rm -rf /tmp/hv_trans_test
echo "TRANSITIVE_FFI_AND_FLAGS_OK"

echo "=== E2E 11: Binary-safe Slice[U8] Fs I/O (embedded NUL bytes) ==="
rm -rf /tmp/hv_bin_scope
mkdir -p /tmp/hv_bin_scope
cat > /tmp/hv_bin_e2e.hlv <<'EOF'
import "std/hv" as hv

def run_bin_rw() -> Result[Unit, HvErr]
  payload = Array[U8].new()
  payload.push(0xDE)
  payload.push(0x00)
  payload.push(0xAD)
  payload.push(0x00)
  payload.push(0xBE)
  payload.push(0xEF)

  with_intent(
    label: "bin_rw",
    caps: [Cap.fs_write, Cap.fs_read],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_bin_scope/",
    max_ops: 2,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write_bytes(ctx, "/tmp/hv_bin_scope/data.bin", payload.as_slice)?
    commit_intent(ctx)?
    got = Fs.read_bytes(ctx, "/tmp/hv_bin_scope/data.bin")?
    if got.len != 6 or got[0] != 0xDE or got[1] != 0x00 or got[2] != 0xAD or got[3] != 0x00 or got[4] != 0xBE or got[5] != 0xEF
      puts("FAIL: binary roundtrip mismatch len=#{got.len}")
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = run_bin_rw()
  match r
  when .ok(_)
    puts("BINARY_IO_SLICE_OK")
    return 0
  when .err(e)
    puts("FAIL: binary rw err=#{e.to_u16}")
    return 50
  end
end
EOF
"$HVC" build /tmp/hv_bin_e2e.hlv -o build/bin_e2e
./build/bin_e2e | grep -q "BINARY_IO_SLICE_OK"
rm -rf /tmp/hv_bin_e2e.hlv build/bin_e2e /tmp/hv_bin_scope

echo "=== E2E 12: Embeddable Host-Broker worker mode (std/hv_host posix_spawn + --worker-entry .so) ==="
rm -rf /tmp/hv_host_e2e
mkdir -p /tmp/hv_host_e2e
cat > /tmp/hv_host_e2e/worker.hlv <<'EOF'
import "std/hv" as hv

def main() -> I32
  # Verify Target remains locked down inside the spawned worker.
  if brk.hv_os_probe_ambient_open("/etc/passwd") == 0
    return 60
  end
  mtype: U32 = 0
  rr = hv.host_recv(&mtype)
  match rr
  when .err(e)
    return 61
  when .ok(data)
    if mtype != 77 or data.len != 5
      return 62
    end
    out = Array[U8].new()
    i: Usize = 0
    while i < data.len
      out.push(data[i] ^ 0x5A)
      i += 1
    end
    sr = hv.host_send(mtype + 1, out.as_slice)
    match sr
    when .err(e2)
      return 63
    when .ok(_)
    end
  end
  0
end
EOF

cat > /tmp/hv_host_e2e/host.hln <<'EOF'
import "std/hv_host" as host

def main() -> I32
  wr = host.spawn("/tmp/hv_host_e2e/worker", "")
  match wr
  when .err(msg)
    puts("FAIL: spawn: #{msg}")
    return 70
  when .ok(w_init)
    w = w_init
    req = Array[U8].new()
    req.push(0x41)
    req.push(0x00)
    req.push(0x42)
    req.push(0x00)
    req.push(0xFF)
    sr = w.send(77, req.as_slice)
    match sr
    when .err(sm)
      puts("FAIL: host send: #{sm}")
      _ = w.close()
      return 71
    when .ok(_)
    end
    rr = w.recv()
    match rr
    when .err(rm)
      puts("FAIL: host recv: #{rm}")
      _ = w.close()
      return 72
    when .ok(fr)
      if fr.msg_type != 78 or fr.data.len != 5
        puts("FAIL: bad frame type=#{fr.msg_type} len=#{fr.data.len}")
        _ = w.close()
        return 73
      end
      if fr.data[0] != (0x41 ^ 0x5A) or fr.data[1] != 0x5A or fr.data[2] != (0x42 ^ 0x5A) or fr.data[3] != 0x5A or fr.data[4] != (0xFF ^ 0x5A)
        puts("FAIL: payload mismatch")
        _ = w.close()
        return 74
      end
    end
    ec = w.close()
    if ec != 0
      puts("FAIL: worker exit=#{ec}")
      return 75
    end
  end
  puts("HOST_WORKER_IPC_OK")
  0
end
EOF

"$HVC" build --attest /tmp/hv_host_e2e/worker.hlv -o /tmp/hv_host_e2e/worker
"$HLC" -O2 -I . /tmp/hv_host_e2e/host.hln build/lib/hv_os.o -o /tmp/hv_host_e2e/host
if ! /tmp/hv_host_e2e/host > /tmp/hv_host_e2e/host.out; then
  HOST_RC=$?
  echo "FAIL: host exited with code $HOST_RC"
  cat /tmp/hv_host_e2e/host.out || true
  exit "$HOST_RC"
fi
grep -q "HOST_WORKER_IPC_OK" /tmp/hv_host_e2e/host.out

"$HVC" build --attest --worker-entry osmium_mod /tmp/hv_host_e2e/worker.hlv -o /tmp/hv_host_e2e/libosmium_mod.so
if command -v nm >/dev/null 2>&1; then
  nm -D /tmp/hv_host_e2e/libosmium_mod.so > /tmp/hv_host_e2e/nm.txt
  grep -q " osmium_mod_run$" /tmp/hv_host_e2e/nm.txt
  grep -q " osmium_mod_hv_bc_ptr$" /tmp/hv_host_e2e/nm.txt
  grep -q " osmium_mod_hv_note_ptr$" /tmp/hv_host_e2e/nm.txt
  if grep -q " main$" /tmp/hv_host_e2e/nm.txt; then
    echo "FAIL: --worker-entry shared library unexpectedly exported main"
    exit 1
  fi
fi
rm -rf /tmp/hv_host_e2e
echo "WORKER_ENTRY_SHARED_LIB_OK"

echo "=== E2E 13: Standalone hv.host_send / hv.host_recv fail closed without host ==="
cat > /tmp/hv_nohost.hlv <<'EOF'
import "std/hv" as hv

def main() -> I32
  req = Array[U8].new()
  req.push(1)
  sr = hv.host_send(1, req.as_slice)
  match sr
  when .ok(_)
    return 81
  when .err(e1)
    if e1 != HvErr.io_error
      return 82
    end
  end
  mt: U32 = 0
  rr = hv.host_recv(&mt)
  match rr
  when .ok(_)
    return 83
  when .err(e2)
    if e2 != HvErr.io_error
      return 84
    end
  end
  puts("STANDALONE_HOST_IPC_FAIL_CLOSED_OK")
  0
end
EOF
"$HVC" build /tmp/hv_nohost.hlv -o build/nohost_e2e
./build/nohost_e2e | grep -q "STANDALONE_HOST_IPC_FAIL_CLOSED_OK"
rm -f /tmp/hv_nohost.hlv build/nohost_e2e

echo "=== E2E 14: Reject untrusted C .init_array static constructors under --policy=strict ==="
if [ "$(uname -s)" = "Linux" ] || [ "$(uname -s)" = "FreeBSD" ]; then
  CC_BIN="${CC:-cc}"
  rm -rf /tmp/hv_ctor_e2e
  mkdir -p /tmp/hv_ctor_e2e
  cat > /tmp/hv_ctor_e2e/clean.c <<'EOF'
int hv_clean_helper(void) { return 7; }
EOF
  cat > /tmp/hv_ctor_e2e/ctor.c <<'EOF'
volatile int hv_ctor_flag = 0;
__attribute__((constructor)) static void sneaky_ctor(void) { hv_ctor_flag = 1; }
int hv_sneaky_helper(void) { return 9; }
EOF
  cat > /tmp/hv_ctor_e2e/app.hlv <<'EOF'
import "std/hv" as hv
def main() -> I32
  0
end
EOF
  "$CC_BIN" -std=c11 -O2 -fPIC -c /tmp/hv_ctor_e2e/clean.c -o /tmp/hv_ctor_e2e/clean.o
  "$CC_BIN" -std=c11 -O2 -fPIC -c /tmp/hv_ctor_e2e/ctor.c -o /tmp/hv_ctor_e2e/ctor.o
  ar rcs /tmp/hv_ctor_e2e/libctor.a /tmp/hv_ctor_e2e/ctor.o
  "$HVC" build --policy=strict /tmp/hv_ctor_e2e/app.hlv /tmp/hv_ctor_e2e/clean.o -o /tmp/hv_ctor_e2e/app_clean
  if "$HVC" build --policy=strict /tmp/hv_ctor_e2e/app.hlv /tmp/hv_ctor_e2e/ctor.o -o /tmp/hv_ctor_e2e/app_bad_o >/dev/null 2>/tmp/hv_ctor_e2e/err_o.txt; then
    echo "FAIL: .init_array in .o was not rejected under --policy=strict"
    rm -rf /tmp/hv_ctor_e2e
    exit 1
  fi
  grep -q "\.init_array" /tmp/hv_ctor_e2e/err_o.txt
  if "$HVC" build --policy=strict /tmp/hv_ctor_e2e/app.hlv /tmp/hv_ctor_e2e/libctor.a -o /tmp/hv_ctor_e2e/app_bad_a >/dev/null 2>/tmp/hv_ctor_e2e/err_a.txt; then
    echo "FAIL: .init_array in .a was not rejected under --policy=strict"
    rm -rf /tmp/hv_ctor_e2e
    exit 1
  fi
  grep -q "\.init_array" /tmp/hv_ctor_e2e/err_a.txt
  "$HVC" build --policy=audit /tmp/hv_ctor_e2e/app.hlv /tmp/hv_ctor_e2e/ctor.o -o /tmp/hv_ctor_e2e/app_audit
  /tmp/hv_ctor_e2e/app_clean
  /tmp/hv_ctor_e2e/app_audit
  rm -rf /tmp/hv_ctor_e2e
  echo "INIT_ARRAY_STRICT_GUARD_OK"
else
  echo "SKIP: E2E 14 ELF64 .init_array check (host=$(uname -s))"
fi

echo "=== E2E 15: Boot-time .note.hv tamper caught by _hv_entry (exit=126) ==="
"$HVC" build --attest examples/staged_demo.hlv -o build/note_tamp_demo
python3 - build/note_tamp_demo <<'PY'
import sys
p = sys.argv[1]
data = bytearray(open(p, "rb").read())
idx = data.find(b"HVNT\x04\x00")
assert idx != -1, "HVNT v4 header not found"
data[idx + 16] ^= 0x01
open(p, "wb").write(data)
PY
chmod +x build/note_tamp_demo
set +e
./build/note_tamp_demo >/dev/null 2>&1
NOTE_TAMP_RC=$?
set -e
rm -f build/note_tamp_demo
if [ "$NOTE_TAMP_RC" -ne 126 ]; then
  echo "FAIL: tampered .note.hv binary exited with $NOTE_TAMP_RC (expected 126)"
  exit 1
fi
echo "BOOT_NOTE_HV_TAMPER_REJECTED_OK (exit=126)"

echo "=== E2E 16: Non-FS live_human, branch_budget_exceeded, branch DCA, auto-commit, source Merkle ==="
rm -rf /tmp/hv_e2e16
mkdir -p /tmp/hv_e2e16/scope
printf "seed=1\n" > /tmp/hv_e2e16/scope/a.conf
printf "seed=2\n" > /tmp/hv_e2e16/scope/b.conf

cat > /tmp/hv_e2e16/mod.hln <<'EOF'
def mod_val() -> I32
  42
end
EOF

cat > /tmp/hv_e2e16/app.hlv <<'EOF'
import "std/hv" as hv
import "mod" as m

meta AuditWarden
  on Event.branch_budget_exceeded(cid, pc_bits) do |ev|
    return Action.revoke(ev.cid, reason: "branch budget exceeded at runtime")
  end

  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA violation")
  end
end

@[sanitizer]
def clean_val(raw: String~ai_output) -> String~trusted
  raw.declassify_trusted
end

@[max_branch_bits(0)]
def test_runtime_pc_revoke(flag: Bool~ai_output) -> Result[Unit, HvErr]
  if flag
    with_intent(
      label: "pc_check",
      caps: [Cap.env_read],
      mode: EffectMode.immediate,
      max_ops: 1,
      auth: CausalAuth.delegated
    ) do |ctx|
      _ = Env.get(ctx, "PATH")?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_nonfs_live_human() -> Result[Unit, HvErr]
  with_intent(
    label: "human_crypto",
    caps: [Cap.crypto_sign],
    mode: EffectMode.immediate,
    max_ops: 1,
    auth: CausalAuth.live_human
  ) do |ctx|
    _ = Crypto.sign(ctx, "sensitive")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_branch_dca_and_autocommit(take_else: Bool, raw: String~ai_output) -> Result[Unit, HvErr]
  with_intent(
    label: "branch_stage",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e16/scope/",
    max_ops: 2,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    val = clean_val(raw)
    if !take_else
      _ = Fs.read(ctx, "/tmp/hv_e2e16/scope/a.conf")?
    else
      _ = Fs.read(ctx, "/tmp/hv_e2e16/scope/b.conf")?
    end
    Fs.write(ctx, "/tmp/hv_e2e16/scope/b.conf", val)?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  if m.mod_val() != 42
    return 90
  end

  r_pc = test_runtime_pc_revoke(true)
  match r_pc
  when .err(e)
    if e != HvErr.revoked
      puts("FAIL: pc_bits runtime err=#{e.to_u16}")
      return 91
    end
  when .ok(_)
    puts("FAIL: pc_bits runtime unexpectedly succeeded")
    return 92
  end

  r_lh = test_nonfs_live_human()
  match r_lh
  when .err(e2)
    if e2 != HvErr.auth_unavailable
      puts("FAIL: non-fs live_human err=#{e2.to_u16}")
      return 93
    end
  when .ok(_)
    puts("FAIL: non-fs live_human succeeded headless")
    return 94
  end

  r_br = test_branch_dca_and_autocommit(true, "auto=committed\n")
  match r_br
  when .err(e3)
    puts("FAIL: branch DCA + auto-commit err=#{e3.to_u16}")
    return 95
  when .ok(_)
  end

  puts("E2E_16_ALL_OK")
  0
end
EOF

"$HVC" build --attest --policy=audit -I /tmp/hv_e2e16 /tmp/hv_e2e16/app.hlv -o /tmp/hv_e2e16/app_bin1
MERKLE1="$("$HVC" inspect-bc --verify-note /tmp/hv_e2e16/app_bin1 | grep 'source_merkle' | awk '{print $3}')"
python3 -c 'import subprocess, sys; r = subprocess.run(["/tmp/hv_e2e16/app_bin1"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, start_new_session=True); sys.stdout.write(r.stdout); sys.exit(r.returncode)' | grep -q "E2E_16_ALL_OK"
if [ "$(cat /tmp/hv_e2e16/scope/b.conf)" != "auto=committed" ]; then
  echo "FAIL: clean exit from staged with_intent did not auto-commit b.conf"
  rm -rf /tmp/hv_e2e16
  exit 1
fi
# Mutate imported .hln module -> source_merkle MUST change.
cat > /tmp/hv_e2e16/mod.hln <<'EOF'
def mod_val() -> I32
  43
end
EOF
"$HVC" build --attest --policy=audit -I /tmp/hv_e2e16 /tmp/hv_e2e16/app.hlv -o /tmp/hv_e2e16/app_bin2
MERKLE2="$("$HVC" inspect-bc --verify-note /tmp/hv_e2e16/app_bin2 | grep 'source_merkle' | awk '{print $3}')"
if [ -z "$MERKLE1" ] || [ "$MERKLE1" = "$MERKLE2" ]; then
  echo "FAIL: source_merkle did not incorporate imported .hln module ($MERKLE1 vs $MERKLE2)"
  rm -rf /tmp/hv_e2e16
  exit 1
fi
rm -rf /tmp/hv_e2e16
echo "E2E_16_ENFORCEMENT_AND_MERKLE_OK"

echo "=== E2E 17: --backend=c11 full end-to-end build & dual-plane execution ==="
rm -rf /tmp/hv_c11_probe
mkdir -p /tmp/hv_c11_probe
cat > /tmp/hv_c11_probe/probe.hln <<'EOF'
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
if "$HLC" --backend c /tmp/hv_c11_probe/probe.hln -o /tmp/hv_c11_probe/probe >/dev/null 2>&1; then
  rm -rf /tmp/hv_e2e_scope /tmp/escape.txt
  mkdir -p /tmp/hv_e2e_scope
  printf "port=8080\n" > /tmp/hv_e2e_scope/daemon.conf
  printf "secret\n" > /tmp/escape.txt
  "$HVC" build --attest --backend=c11 examples/staged_demo.hlv -o build/staged_demo_c11
  "$HVC" inspect-bc --verify-note build/staged_demo_c11 | grep -q "note_status   : VALID"
  C11_OUT="$(./build/staged_demo_c11)"
  echo "$C11_OUT" | grep -q "SANDBOX_OK"
  echo "$C11_OUT" | grep -q "LEGIT_PATCH_OK"
  echo "$C11_OUT" | grep -q "RANSOMWARE_REVOKED_OK"
  echo "$C11_OUT" | grep -q "PATH_ESCAPE_BLOCKED_OK"
  rm -rf build/staged_demo_c11 /tmp/hv_e2e_scope /tmp/escape.txt
  echo "C11_BACKEND_DUAL_PLANE_OK"
else
  echo "SKIP: installed hlc does not yet support C11 payload enums (--backend=c11 E2E requires hlc >= 0.5.2)"
fi
rm -rf /tmp/hv_c11_probe

echo "=== E2E 18: hvc keygen + --attest-key + inspect-bc --pubkey + persistent Broker key ==="
rm -rf /tmp/hv_e2e18
mkdir -p /tmp/hv_e2e18
KEY_OUT="$("$HVC" keygen -o /tmp/hv_e2e18/dev.key)"
PUB_HEX="$(echo "$KEY_OUT" | grep 'ed25519_pubkey:' | awk '{print $2}')"
if [ "${#PUB_HEX}" -ne 64 ]; then
  echo "FAIL: invalid pubkey from hvc keygen: $KEY_OUT"
  exit 1
fi
"$HVC" build --attest --attest-key /tmp/hv_e2e18/dev.key examples/staged_demo.hlv -o /tmp/hv_e2e18/signed_bin
"$HVC" inspect-bc --verify-note --pubkey "$PUB_HEX" /tmp/hv_e2e18/signed_bin | grep -q "note_status   : VALID"
WRONG_PK="0000000000000000000000000000000000000000000000000000000000000000"
if "$HVC" inspect-bc --verify-note --pubkey "$WRONG_PK" /tmp/hv_e2e18/signed_bin >/dev/null 2>&1; then
  echo "FAIL: --pubkey accepted mismatched public key"
  exit 1
fi
# Verify persistent Broker Ed25519 key (HV_BROKER_KEY_FILE) yields exact expected pubkey and verifiable signature.
cat > /tmp/hv_e2e18/broker_crypto.hlv <<'EOF'
import "std/hv" as hv

def main() -> I32
  with_intent(
    label: "persist_sign",
    caps: [Cap.crypto_sign],
    mode: EffectMode.immediate,
    max_ops: 2,
    auth: CausalAuth.delegated
  ) do |ctx|
    pk_r = Crypto.public_key(ctx)
    sig_r = Crypto.sign(ctx, "hello-ed25519")
    match pk_r
    when .ok(pk)
      puts("PK=#{pk}")
    when .err(_)
      return 101
    end
    match sig_r
    when .ok(sig)
      puts("SIG=#{sig}")
    when .err(_)
      return 102
    end
  end
  0
end
EOF
"$HVC" build /tmp/hv_e2e18/broker_crypto.hlv -o /tmp/hv_e2e18/broker_crypto
BC_OUT="$(HV_BROKER_KEY_FILE=/tmp/hv_e2e18/dev.key /tmp/hv_e2e18/broker_crypto)"
GOT_PK="$(echo "$BC_OUT" | grep '^PK=' | cut -d= -f2)"
GOT_SIG="$(echo "$BC_OUT" | grep '^SIG=' | cut -d= -f2)"
if [ "$GOT_PK" != "$PUB_HEX" ] || [ "${#GOT_SIG}" -ne 128 ]; then
  echo "FAIL: persistent Broker key mismatch (got pk=$GOT_PK exp=$PUB_HEX sig_len=${#GOT_SIG})"
  exit 1
fi
rm -rf /tmp/hv_e2e18
echo "ED25519_ATTEST_AND_BROKER_KEY_OK"

echo "=== E2E 19: Net UDP, Cap.net_listen (TCP & UDP), and TLS 1.3 loopback ==="
rm -rf /tmp/hv_e2e19
mkdir -p /tmp/hv_e2e19
# Start local UDP echo server
python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
open("/tmp/hv_e2e19/udp_port", "w").write(str(port))
s.settimeout(10)
try:
    data, addr = s.recvfrom(4096)
    s.sendto(b"UDP:" + data, addr)
except Exception:
    pass
s.close()
' &
UDP_PID=$!
for _ in $(seq 1 50); do [ -s /tmp/hv_e2e19/udp_port ] && break; sleep 0.05; done
UDP_PORT="$(cat /tmp/hv_e2e19/udp_port)"

# Pick a free local port for Net.listen TCP test
LISTEN_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

cat > /tmp/hv_e2e19/net_ext.hlv <<EOF
import "std/hv" as hv

def main() -> I32
  with_intent(
    label: "udp_and_listen",
    caps: [Cap.net_dial, Cap.net_listen],
    mode: EffectMode.immediate,
    net_allow: ["udp://127.0.0.1:${UDP_PORT}", "127.0.0.1:${LISTEN_PORT}"],
    max_ops: 3,
    egress_bytes_max: 256,
    auth: CausalAuth.delegated
  ) do |ctx|
    ur = Net.send(ctx, "udp://127.0.0.1:${UDP_PORT}", "ping-udp")
    match ur
    when .ok(rep)
      if rep != "UDP:ping-udp"
        puts("FAIL: bad udp reply #{rep}")
        return 110
      end
    when .err(e)
      puts("FAIL: udp send err=#{e.to_u16}")
      return 111
    end
    lr = Net.listen(ctx, "127.0.0.1:${LISTEN_PORT}", "HV_SERVER_OK")
    match lr
    when .ok(req)
      if req != "CLIENT_HELLO"
        puts("FAIL: bad listen req #{req}")
        return 112
      end
    when .err(e2)
      puts("FAIL: net listen err=#{e2.to_u16}")
      return 113
    end
  end
  puts("NET_UDP_AND_LISTEN_OK")
  0
end
EOF
"$HVC" build /tmp/hv_e2e19/net_ext.hlv -o /tmp/hv_e2e19/net_ext
# Spawn client that connects to LISTEN_PORT once bound
python3 -c "
import socket, time
for _ in range(80):
    try:
        c = socket.create_connection(('127.0.0.1', ${LISTEN_PORT}), timeout=2)
        c.sendall(b'CLIENT_HELLO')
        rep = c.recv(1024)
        c.close()
        assert rep == b'HV_SERVER_OK', rep
        open('/tmp/hv_e2e19/client_ok', 'w').write('ok')
        break
    except Exception:
        time.sleep(0.05)
" &
CLI_PID=$!
/tmp/hv_e2e19/net_ext | grep -q "NET_UDP_AND_LISTEN_OK"
wait "$UDP_PID" 2>/dev/null || true
wait "$CLI_PID" 2>/dev/null || true
if [ ! -f /tmp/hv_e2e19/client_ok ]; then
  echo "FAIL: TCP client did not receive HV_SERVER_OK from Net.listen"
  exit 1
fi

# Loopback TLS test if openssl CLI is available
if command -v openssl >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/hv_e2e19/key.pem -out /tmp/hv_e2e19/cert.pem -days 1 -subj "/CN=127.0.0.1" >/dev/null 2>&1
  python3 -c '
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/hv_e2e19/cert.pem", "/tmp/hv_e2e19/key.pem")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
open("/tmp/hv_e2e19/tls_port", "w").write(str(port))
s.listen(4)
s.settimeout(10)
try:
    for _ in range(2):
        conn, _ = s.accept()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            data = tls.recv(4096)
            tls.sendall(b"TLS:" + data)
            try:
                tls.unwrap()
            except Exception:
                pass
            tls.close()
        except Exception:
            conn.close()
except Exception:
    pass
s.close()
' &
  TLS_PID=$!
  for _ in $(seq 1 50); do [ -s /tmp/hv_e2e19/tls_port ] && break; sleep 0.05; done
  TLS_PORT="$(cat /tmp/hv_e2e19/tls_port)"
  cat > /tmp/hv_e2e19/tls_e2e.hlv <<EOF
import "std/hv" as hv

def main() -> I32
  with_intent(
    label: "tls_dial",
    caps: [Cap.net_dial],
    mode: EffectMode.immediate,
    net_allow: ["tls://127.0.0.1:${TLS_PORT}", "tls+insecure://127.0.0.1:${TLS_PORT}"],
    max_ops: 2,
    egress_bytes_max: 128,
    auth: CausalAuth.delegated
  ) do |ctx|
    # Strict tls:// MUST reject self-signed cert
    r_strict = Net.send(ctx, "tls://127.0.0.1:${TLS_PORT}", "secret")
    match r_strict
    when .ok(_)
      puts("FAIL: strict tls:// accepted self-signed cert")
      return 120
    when .err(_)
    end
    # Explicit tls+insecure:// completes TLS handshake on local self-signed server
    r_ok = Net.send(ctx, "tls+insecure://127.0.0.1:${TLS_PORT}", "ping-tls")
    match r_ok
    when .ok(rep)
      if rep != "TLS:ping-tls"
        puts("FAIL: bad tls reply #{rep}")
        return 121
      end
    when .err(e)
      puts("FAIL: tls+insecure err=#{e.to_u16}")
      return 122
    end
  end
  puts("NET_TLS_VERIFY_AND_HANDSHAKE_OK")
  0
end
EOF
  "$HVC" build /tmp/hv_e2e19/tls_e2e.hlv -o /tmp/hv_e2e19/tls_e2e
  /tmp/hv_e2e19/tls_e2e | grep -q "NET_TLS_VERIFY_AND_HANDSHAKE_OK"
  wait "$TLS_PID" 2>/dev/null || true
fi
rm -rf /tmp/hv_e2e19

echo "=== E2E 20: Extent-preserving CoW multi-block delta write & truncation ==="
rm -rf /tmp/hv_e2e20
mkdir -p /tmp/hv_e2e20/scope
python3 -c 'open("/tmp/hv_e2e20/scope/big.dat", "wb").write(b"A" * 4096 + b"B" * 4096 + b"C" * 1024)'
cat > /tmp/hv_e2e20/cow_e2e.hlv <<'EOF'
import "std/hv" as hv

def main() -> I32
  # Unchanged first 4096 bytes ('A'), modified second chunk ('D' * 2048), shrunk from 9216 -> 6144 bytes.
  buf = Array[U8].new()
  i: Usize = 0
  while i < 4096
    buf.push(65)
    i += 1
  end
  while i < 6144
    buf.push(68)
    i += 1
  end
  with_intent(
    label: "cow_delta",
    caps: [Cap.fs_write, Cap.fs_read],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e20/scope/",
    max_ops: 2,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    wr = Fs.write_bytes(ctx, "/tmp/hv_e2e20/scope/big.dat", buf.as_slice)
    match wr
    when .err(e)
      puts("FAIL: cow write err=#{e.to_u16}")
      return 130
    when .ok(_)
    end
  end
  puts("COW_DELTA_TRUNC_OK")
  0
end
EOF
"$HVC" build /tmp/hv_e2e20/cow_e2e.hlv -o /tmp/hv_e2e20/cow_e2e
/tmp/hv_e2e20/cow_e2e | grep -q "COW_DELTA_TRUNC_OK"
python3 -c '
d = open("/tmp/hv_e2e20/scope/big.dat", "rb").read()
assert len(d) == 6144, f"len={len(d)}"
assert d[:4096] == b"A" * 4096
assert d[4096:] == b"D" * 2048
'
rm -rf /tmp/hv_e2e20
echo "COW_DELTA_AND_SHRINK_VERIFIED_OK"

echo "=== E2E 21: Staged Fs.delete (commit, crash rollback, revoke) & read-your-own-writes ==="
rm -rf /tmp/hv_e2e21
mkdir -p /tmp/hv_e2e21/scope
printf "keep_me\n" > /tmp/hv_e2e21/scope/a.txt
printf "delete_me\n" > /tmp/hv_e2e21/scope/b.txt
printf "revoke_me\n" > /tmp/hv_e2e21/scope/c.txt
cat > /tmp/hv_e2e21/stage_ops.hlv <<'EOF'
import "std/hv" as hv

meta StageWarden
  on Event.pre_commit(cid, intent_id) do |ev|
    if ev.intent_id == 2
      return Action.revoke(ev.cid, reason: "staged revoke test")
    end
    return Action.allow()
  end
end

def run_stage_ops() -> Result[Unit, HvErr]
  # 1. Read-your-own-writes in staged mode + staged Fs.delete committed
  with_intent(
    label: "ryow_and_del",
    caps: [Cap.fs_read, Cap.fs_write, Cap.fs_delete],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e21/scope/",
    max_ops: 6,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write(ctx, "/tmp/hv_e2e21/scope/a.txt", "updated_in_stage")?
    seen = Fs.read(ctx, "/tmp/hv_e2e21/scope/a.txt")?
    if seen != "updated_in_stage"
      puts("FAIL: RYOW read saw '#{seen}'")
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    Fs.delete(ctx, "/tmp/hv_e2e21/scope/b.txt")?
    r_del = Fs.read(ctx, "/tmp/hv_e2e21/scope/b.txt")
    match r_del
    when .ok(_)
      puts("FAIL: read of staged-deleted file unexpectedly succeeded")
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(_)
    end
    commit_intent(ctx)?
  end

  # 2. Revoked staged Fs.delete must NOT delete c.txt
  big = Array[U8].new()
  i: Usize = 0
  while i < 1200
    big.push(65)
    i += 1
  end
  with_intent(
    label: "revoked_del",
    caps: [Cap.fs_write, Cap.fs_delete],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e21/scope/",
    max_ops: 3,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    _ = Fs.write_bytes(ctx, "/tmp/hv_e2e21/scope/a.txt", big.as_slice)
    _ = Fs.delete(ctx, "/tmp/hv_e2e21/scope/c.txt")
    cr = commit_intent(ctx)
    match cr
    when .ok(_)
      puts("FAIL: expected pre_commit revocation")
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.revoked
        puts("FAIL: expected HvErr.revoked, got #{e.to_u16}")
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = run_stage_ops()
  match r
  when .ok(_)
    puts("STAGED_DELETE_AND_RYOW_OK")
    0
  when .err(e)
    puts("FAIL: run_stage_ops err=#{e.to_u16}")
    140
  end
end
EOF
"$HVC" build /tmp/hv_e2e21/stage_ops.hlv -o /tmp/hv_e2e21/stage_ops
/tmp/hv_e2e21/stage_ops | grep -q "STAGED_DELETE_AND_RYOW_OK"
if [ "$(cat /tmp/hv_e2e21/scope/a.txt)" != "updated_in_stage" ]; then
  echo "FAIL: a.txt content mismatch after staged commit/revoke"
  exit 1
fi
if [ -e /tmp/hv_e2e21/scope/b.txt ]; then
  echo "FAIL: b.txt was NOT deleted after staged commit"
  exit 1
fi
if [ ! -f /tmp/hv_e2e21/scope/c.txt ]; then
  echo "FAIL: c.txt was deleted despite pre_commit revocation!"
  exit 1
fi
rm -rf /tmp/hv_e2e21

echo "=== E2E 22: Fs.stat and Fs.list_dir under Cap.fs_read (including symlink block) ==="
rm -rf /tmp/hv_e2e22
mkdir -p /tmp/hv_e2e22/scope/subdir
printf "hello_stat!" > /tmp/hv_e2e22/scope/alpha.txt
printf "outside" > /tmp/hv_e2e22/secret.txt
ln -s /tmp/hv_e2e22/secret.txt /tmp/hv_e2e22/scope/link_out
cat > /tmp/hv_e2e22/stat_list.hlv <<'EOF'
import "std/hv" as hv

def run_stat_list() -> Result[Unit, HvErr]
  with_intent(
    label: "inspect_fs",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e22/scope/",
    max_ops: 5,
    auth: CausalAuth.delegated
  ) do |ctx|
    st_f = Fs.stat(ctx, "/tmp/hv_e2e22/scope/alpha.txt")?
    if st_f.size != 11 or st_f.is_dir != 0 or st_f.mtime_sec <= 0
      puts("FAIL: bad file stat size=#{st_f.size} dir=#{st_f.is_dir} mtime=#{st_f.mtime_sec}")
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    st_d = Fs.stat(ctx, "/tmp/hv_e2e22/scope/subdir")?
    if st_d.is_dir != 1
      puts("FAIL: expected subdir is_dir=1")
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    names = Fs.list_dir(ctx, "/tmp/hv_e2e22/scope")?
    saw_alpha = false
    saw_sub = false
    i: Usize = 0
    while i < names.len
      if names[i] == "alpha.txt"
        saw_alpha = true
      elsif names[i] == "subdir"
        saw_sub = true
      end
      i += 1
    end
    if !saw_alpha or !saw_sub
      puts("FAIL: list_dir missing entries (len=#{names.len})")
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    r_sym = Fs.stat(ctx, "/tmp/hv_e2e22/scope/link_out")
    match r_sym
    when .ok(_)
      puts("FAIL: Fs.stat followed symlink outside scope")
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        puts("FAIL: expected HvErr.path_escape for symlink stat, got #{e.to_u16}")
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = run_stat_list()
  match r
  when .ok(_)
    puts("FS_STAT_AND_LIST_DIR_OK")
    0
  when .err(e)
    puts("FAIL: run_stat_list err=#{e.to_u16}")
    150
  end
end
EOF
"$HVC" build /tmp/hv_e2e22/stat_list.hlv -o /tmp/hv_e2e22/stat_list
/tmp/hv_e2e22/stat_list | grep -q "FS_STAT_AND_LIST_DIR_OK"
rm -rf /tmp/hv_e2e22

echo "=== E2E 23: Nested cap call lowering, unless, compound assign, and loop DCA ==="
rm -rf /tmp/hv_e2e23
mkdir -p /tmp/hv_e2e23/scope
printf "line" > /tmp/hv_e2e23/scope/item.txt
cat > /tmp/hv_e2e23/loop_nest.hlv <<'EOF'
import "std/hv" as hv

def run_loop_nest() -> Result[Unit, HvErr]
  total = ""
  flag = false
  with_intent(
    label: "loop_nest",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e23/scope/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |ctx|
    unless flag
      i: I64 = 0
      while i < 3
        total += Fs.read(ctx, "/tmp/hv_e2e23/scope/item.txt")? + ":"
        i += 1
      end
    end
  end
  if total != "line:line:line:"
    puts("FAIL: unexpected total='#{total}'")
    return Result[Unit, HvErr].err(HvErr.io_error)
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = run_loop_nest()
  match r
  when .ok(_)
    puts("NESTED_CAP_AND_LOOP_DCA_OK")
    0
  when .err(e)
    puts("FAIL: run_loop_nest err=#{e.to_u16}")
    160
  end
end
EOF
"$HVC" build /tmp/hv_e2e23/loop_nest.hlv -o /tmp/hv_e2e23/loop_nest
/tmp/hv_e2e23/loop_nest | grep -q "NESTED_CAP_AND_LOOP_DCA_OK"
rm -rf /tmp/hv_e2e23

echo "=== E2E 24: HV_LEDGER_OUT streaming causal ledger audit file ==="
rm -rf /tmp/hv_e2e24
mkdir -p /tmp/hv_e2e24/scope
printf "ok" > /tmp/hv_e2e24/scope/f.txt
cat > /tmp/hv_e2e24/ledger_e2e.hlv <<'EOF'
import "std/hv" as hv

def run_ledger_loop() -> Result[Unit, HvErr]
  with_intent(
    label: "ledger_loop",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e24/scope/",
    max_ops: 265,
    auth: CausalAuth.delegated
  ) do |ctx|
    i: I64 = 0
    while i < 260
      _ = Fs.read(ctx, "/tmp/hv_e2e24/scope/f.txt")?
      i += 1
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = run_ledger_loop()
  match r
  when .ok(_)
    puts("LEDGER_STREAM_OK")
    0
  when .err(e)
    puts("FAIL: run_ledger_loop err=#{e.to_u16}")
    170
  end
end
EOF
"$HVC" build /tmp/hv_e2e24/ledger_e2e.hlv -o /tmp/hv_e2e24/ledger_e2e
HV_LEDGER_OUT=/tmp/hv_e2e24/audit.hvlg /tmp/hv_e2e24/ledger_e2e | grep -q "LEDGER_STREAM_OK"
python3 - <<'PY'
import struct
data = open("/tmp/hv_e2e24/audit.hvlg", "rb").read()
assert data[:8] == b"HVLG\x04\x00\x00\x00", f"bad header {data[:8]!r}"
body = data[8:]
assert len(body) % 64 == 0, f"unaligned body {len(body)}"
count = len(body) // 64
assert count >= 260, f"expected >=260 flushed LedgerEntry records (past 256 cap), got {count}"
cid0 = struct.unpack_from("<Q", body, 0)[0]
cid_last = struct.unpack_from("<Q", body, (count - 1) * 64)[0]
h0 = body[32:64]
h_last = body[(count - 1) * 64 + 32 : count * 64]
assert cid_last > cid0 and cid_last >= 260, f"bad causal_id chain {cid0} -> {cid_last}"
assert h0 != b"\x00" * 32 and h_last != b"\x00" * 32, "expected non-zero BLAKE3 payload hashes"
PY
rm -rf /tmp/hv_e2e24
echo "HV_LEDGER_OUT_VERIFIED_OK"

echo "=== E2E 25: hvc check --format=json ==="
rm -rf /tmp/hv_e2e25
mkdir -p /tmp/hv_e2e25
"$HVC" check --format=json examples/service_guard.hlv > /tmp/hv_e2e25/ok.json
python3 - <<'PY'
import json
obj = json.load(open("/tmp/hv_e2e25/ok.json"))
assert obj["ok"] is True, obj
assert obj["hvbc_bytes"] > 0, obj
assert isinstance(obj["sinks"], list) and len(obj["sinks"]) >= 2, obj
assert obj["diagnostics"] == [], obj
PY
cat > /tmp/hv_e2e25/bad.hlv <<'EOF'
def leak(x: String~ai_output) -> String~trusted
  return x
end
EOF
set +e
"$HVC" check --format=json /tmp/hv_e2e25/bad.hlv > /tmp/hv_e2e25/bad.json
BAD_RC=$?
set -e
if [ "$BAD_RC" -eq 0 ]; then
  echo "FAIL: expected non-zero exit from hvc check --format=json on invalid file"
  exit 1
fi
python3 - <<'PY'
import json
obj = json.load(open("/tmp/hv_e2e25/bad.json"))
assert obj["ok"] is False, obj
assert len(obj["diagnostics"]) >= 1, obj
PY
rm -rf /tmp/hv_e2e25
echo "CHECK_JSON_OK"

echo "=== E2E 26: Pinned signer root-of-trust (HV_TRUST_PUBKEY) & hv_host.spawn_verified ==="
rm -rf /tmp/hv_e2e26
mkdir -p /tmp/hv_e2e26
"$HVC" keygen -o /tmp/hv_e2e26/key_a.hex > /tmp/hv_e2e26/ka.out
"$HVC" keygen -o /tmp/hv_e2e26/key_b.hex > /tmp/hv_e2e26/kb.out
PUB_A=$(awk '/ed25519_pubkey:/ {print $2}' /tmp/hv_e2e26/ka.out)
PUB_B=$(awk '/ed25519_pubkey:/ {print $2}' /tmp/hv_e2e26/kb.out)
cat > /tmp/hv_e2e26/worker.hlv <<'EOF'
import "std/hv" as hv

def main() -> I32
  mtype: U32 = 0
  r = hv.host_recv(&mtype)
  match r
  when .ok(bytes)
    _ = hv.host_send(mtype + 1, bytes.as_slice)
    return 0
  when .err(_)
    puts("STANDALONE_OK")
    return 0
  end
end
EOF
"$HVC" build --attest --attest-key /tmp/hv_e2e26/key_a.hex /tmp/hv_e2e26/worker.hlv -o /tmp/hv_e2e26/worker_attested
"$HVC" build /tmp/hv_e2e26/worker.hlv -o /tmp/hv_e2e26/worker_unattested

HV_TRUST_PUBKEY="$PUB_A" /tmp/hv_e2e26/worker_attested | grep -q "STANDALONE_OK"
set +e
HV_TRUST_PUBKEY="$PUB_B" /tmp/hv_e2e26/worker_attested >/dev/null 2>&1
RC_WRONG_PK=$?
HV_TRUST_PUBKEY="not-a-valid-key" /tmp/hv_e2e26/worker_attested >/dev/null 2>&1
RC_BAD_PK=$?
HV_TRUST_PUBKEY="$PUB_A" /tmp/hv_e2e26/worker_unattested >/dev/null 2>&1
RC_UNATT=$?
set -e
if [ "$RC_WRONG_PK" -ne 126 ] || [ "$RC_BAD_PK" -ne 126 ] || [ "$RC_UNATT" -ne 126 ]; then
  echo "FAIL: HV_TRUST_PUBKEY expected exit 126 (wrong=$RC_WRONG_PK bad=$RC_BAD_PK unatt=$RC_UNATT)"
  exit 1
fi

cat > /tmp/hv_e2e26/host_verify.hln <<EOF
import "std/hv_host" as hv_host

def main() -> I32
  wr = hv_host.spawn_verified("/tmp/hv_e2e26/worker_attested", "", "$PUB_A")
  match wr
  when .err(msg)
    puts("FAIL_SPAWN: \#{msg}")
    return 1
  when .ok(w_val)
    w = w_val
    _ = w.send(42, "ping-verified".slice(0, 13))
    fr = w.recv()
    match fr
    when .err(emsg)
      puts("FAIL_RECV: \#{emsg}")
      _ = w.close()
      return 2
    when .ok(frame)
      if frame.msg_type != 43 or frame.data.as_slice.to_string != "ping-verified"
        _ = w.close()
        return 3
      end
    end
    rc = w.close()
    if rc != 0
      return 4
    end
  end
  # Spawning with wrong pinned pubkey must fail with worker exit 126
  wr2 = hv_host.spawn_verified("/tmp/hv_e2e26/worker_attested", "", "$PUB_B")
  match wr2
  when .err(_)
    return 5
  when .ok(w2_val)
    w2 = w2_val
    rc2 = w2.close()
    if rc2 != 126
      puts("FAIL_WRONG_PK_EXIT: \#{rc2}")
      return 6
    end
  end
  puts("TRUST_PUBKEY_AND_VERIFIED_HOST_OK")
  0
end
EOF
"$HLC" -O2 -I . /tmp/hv_e2e26/host_verify.hln build/lib/hv_os.o -o /tmp/hv_e2e26/host_verify
/tmp/hv_e2e26/host_verify | grep -q "TRUST_PUBKEY_AND_VERIFIED_HOST_OK"
rm -rf /tmp/hv_e2e26
echo "TRUST_PUBKEY_AND_VERIFIED_HOST_OK"

echo "=== E2E 27: Multi-threaded Target IPC mutex & thread-local dynamic provenance ==="
rm -rf /tmp/hv_e2e27
mkdir -p /tmp/hv_e2e27/scope
printf "thread-safe-payload-0123456789abcdef" > /tmp/hv_e2e27/scope/data.txt
cat > /tmp/hv_e2e27/mt_ipc.hlv <<'EOF'
import "std/hv" as hv
import "std/thread" as th

def run_mt() -> Result[Unit, HvErr]
  with_intent(
    label: "mt_reads",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e27/scope/",
    max_ops: 200,
    auth: CausalAuth.delegated
  ) do |ctx|
    # Verify concurrent threads share Broker IPC channel safely under Target IPC mutex
    # and maintain independent thread-local dynamic provenance floors.
    t1 = th.spawn(fn() do
      hv.hv_set_dynamic_flow(Origin.ai_output, 256, 0)
      i = 0
      while i < 20
        r = hv.fs_read_call_ex(ctx, "/tmp/hv_e2e27/scope/data.txt", 1, Origin.trusted, 0, 0, 16384, 16384, true)
        match r
        when .ok(s)
          if s != "thread-safe-payload-0123456789abcdef"
            puts("CORRUPT_T1")
          end
        when .err(_)
          puts("ERR_T1")
        end
        i += 1
      end
      hv.hv_clear_dynamic_flow()
    end)
    t2 = th.spawn(fn() do
      hv.hv_set_dynamic_flow(Origin.delegated, 0, 0)
      j = 0
      while j < 20
        r2 = hv.fs_read_call_ex(ctx, "/tmp/hv_e2e27/scope/data.txt", 1, Origin.trusted, 0, 0, 16384, 16384, true)
        match r2
        when .ok(s2)
          if s2 != "thread-safe-payload-0123456789abcdef"
            puts("CORRUPT_T2")
          end
        when .err(_)
          puts("ERR_T2")
        end
        j += 1
      end
      hv.hv_clear_dynamic_flow()
    end)
    # Loop call site emits DCA self-loop edge for site_id=1
    k = 0
    while k < 20
      s0 = Fs.read(ctx, "/tmp/hv_e2e27/scope/data.txt")?
      if s0 != "thread-safe-payload-0123456789abcdef"
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      k += 1
    end
    _ = t1.join()
    _ = t2.join()
  end
  puts("MT_TARGET_IPC_MUTEX_OK")
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_mt()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_MT: #{e.to_u16}")
    1
  end
end
EOF
"$HVC" build --allow-trusted-ffi /tmp/hv_e2e27/mt_ipc.hlv -o /tmp/hv_e2e27/mt_ipc
/tmp/hv_e2e27/mt_ipc > /tmp/hv_e2e27/out.txt
grep -q "MT_TARGET_IPC_MUTEX_OK" /tmp/hv_e2e27/out.txt
if grep -q "CORRUPT_\|ERR_T" /tmp/hv_e2e27/out.txt; then
  cat /tmp/hv_e2e27/out.txt
  echo "FAIL: concurrent Target IPC race detected"
  exit 1
fi
rm -rf /tmp/hv_e2e27
echo "MT_TARGET_IPC_MUTEX_OK"

echo "=== E2E 28: Chunked streaming IPC past 128 KiB (320 KiB Fs I/O, entropy revoke, 200 KiB Net TCP) ==="
rm -rf /tmp/hv_e2e28
mkdir -p /tmp/hv_e2e28/scope
python3 - <<'PY' > /tmp/hv_e2e28/port.txt &
import socket, sys
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
print(port, flush=True)
srv.listen(1)
srv.settimeout(10)
conn, _ = srv.accept()
data = bytearray()
while True:
    chunk = conn.recv(65536)
    if not chunk:
        break
    data.extend(chunk)
# Echo back the full 200 KiB payload
conn.sendall(bytes(data))
conn.close()
srv.close()
PY
SRV28_PID=$!
sleep 0.3
PORT28=$(head -n 1 /tmp/hv_e2e28/port.txt)
cat > /tmp/hv_e2e28/chunk_e2e.hlv <<EOF
import "std/hv" as hv

meta ChunkWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "streamed high-entropy chunk blocked")
  end
end

def run_chunked() -> Result[Unit, HvErr]
  # Build deterministic 320 KiB low-entropy buffer (> 2.5x 128 KiB shm ring)
  big = Array[U8].new()
  i: Usize = 0
  while i < 327680
    big.push((65 + (i % 4)).to_u8)
    i += 1
  end

  with_intent(
    label: "chunk_fs",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e28/scope/",
    max_ops: 8,
    max_entropy_delta: 3.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write_bytes(ctx, "/tmp/hv_e2e28/scope/big.bin", big.as_slice)?
    # Pre-commit read-your-own-writes over 320 KiB streamed staged file
    pre = Fs.read_bytes(ctx, "/tmp/hv_e2e28/scope/big.bin")?
    if pre.len != 327680 or pre[0] != 65 or pre[327679] != 68
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    commit_intent(ctx)?
    # Post-commit read of 320 KiB file
    post = Fs.read_bytes(ctx, "/tmp/hv_e2e28/scope/big.bin")?
    if post.len != 327680 or post[150000] != (65 + (150000 % 4)).to_u8
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end

  # Verify high-entropy bytes hidden in chunk 3 (> 130 KiB in) still trigger Event.entropy_spike!
  ransom = Array[U8].new()
  j: Usize = 0
  while j < 196608
    if j >= 140000 and j < 141024
      # High-entropy pseudo-random block
      ransom.push((((j * 73) ^ (j >> 3) ^ 0x5A) & 0xFF).to_u8)
    else
      ransom.push(65)
    end
    j += 1
  end
  revoked_ok = false
  with_intent(
    label: "chunk_ransom",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e28/scope/",
    max_ops: 4,
    max_entropy_delta: 2.5,
    auth: CausalAuth.delegated
  ) do |ctx2|
    rw = Fs.write_bytes(ctx2, "/tmp/hv_e2e28/scope/ransom.bin", ransom.as_slice)
    match rw
    when .err(e)
      if e == HvErr.revoked
        revoked_ok = true
      end
    when .ok(_)
    end
  end
  if !revoked_ok
    return Result[Unit, HvErr].err(HvErr.io_error)
  end

  # Stream 200 KiB over TCP Net.send_bytes and verify full 200 KiB response!
  net_buf = Array[U8].new()
  k: Usize = 0
  while k < 204800
    net_buf.push((48 + (k % 10)).to_u8)
    k += 1
  end
  with_intent(
    label: "chunk_net",
    caps: [Cap.net_dial],
    mode: EffectMode.immediate,
    net_allow: ["127.0.0.1:$PORT28"],
    max_ops: 2,
    egress_bytes_max: 262144,
    auth: CausalAuth.delegated
  ) do |ctx3|
    echoed = Net.send_bytes(ctx3, "tcp://127.0.0.1:$PORT28", net_buf.as_slice)?
    if echoed.len != 204800 or echoed[0] != 48 or echoed[204799] != 57
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  puts("CHUNKED_STREAMING_IPC_OK")
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_chunked()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_CHUNK: #{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e28/chunk_e2e.hlv -o /tmp/hv_e2e28/chunk_e2e
/tmp/hv_e2e28/chunk_e2e | grep -q "CHUNKED_STREAMING_IPC_OK"
wait "$SRV28_PID" || true
if [ -f /tmp/hv_e2e28/scope/ransom.bin ]; then
  echo "FAIL: revoked chunked ransom.bin should not exist on disk"
  exit 1
fi
rm -rf /tmp/hv_e2e28
echo "CHUNKED_STREAMING_IPC_OK"

echo "=== E2E 29: Multi-arg Process.spawn_argv & Process.spawn_argv_env (HV_* env scrubbing) ==="
rm -rf /tmp/hv_e2e29
mkdir -p /tmp/hv_e2e29
cat > /tmp/hv_e2e29/check_child.py <<'PY'
import os, sys
mode = sys.argv[1]
if mode == "argv":
    assert sys.argv[2:] == ["alpha", "beta", "gamma"], sys.argv
    assert "HV_BROKER_KEY_FILE" not in os.environ, "HV_* leaked to child!"
    assert "HV_LEDGER_OUT" not in os.environ, "HV_LEDGER_OUT leaked to child!"
    sys.exit(0)
elif mode == "env":
    assert sys.argv[2:] == ["one", "two"], sys.argv
    assert os.environ.get("CUSTOM_KEY") == "custom_val", dict(os.environ)
    assert "HV_BROKER_KEY_FILE" not in os.environ, "HV_* leaked!"
    sys.exit(0)
sys.exit(9)
PY
PY3_BIN=$(command -v python3)
cat > /tmp/hv_e2e29/spawn_e2e.hlv <<EOF
import "std/hv" as hv

def run_spawns() -> Result[Unit, HvErr]
  with_intent(
    label: "multi_spawn",
    caps: [Cap.process_spawn],
    mode: EffectMode.immediate,
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |ctx|
    a1 = ["/tmp/hv_e2e29/check_child.py", "argv", "alpha", "beta", "gamma"]
    rc1 = Process.spawn_argv(ctx, "$PY3_BIN", a1)?
    if rc1 != 0
      return Result[Unit, HvErr].err(HvErr.exec_failed)
    end
    a2 = ["/tmp/hv_e2e29/check_child.py", "env", "one", "two"]
    e2 = ["CUSTOM_KEY=custom_val", "PATH=/usr/bin:/bin"]
    rc2 = Process.spawn_argv_env(ctx, "$PY3_BIN", a2, e2)?
    if rc2 != 0
      return Result[Unit, HvErr].err(HvErr.exec_failed)
    end
  end
  puts("MULTI_ARG_SPAWN_AND_SCRUB_OK")
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_spawns()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_SPAWN: \#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e29/spawn_e2e.hlv -o /tmp/hv_e2e29/spawn_e2e
printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' > /tmp/hv_e2e29/broker.key
HV_BROKER_KEY_FILE=/tmp/hv_e2e29/broker.key HV_LEDGER_OUT=/tmp/hv_e2e29/l.hvlg /tmp/hv_e2e29/spawn_e2e | grep -q "MULTI_ARG_SPAWN_AND_SCRUB_OK"
rm -rf /tmp/hv_e2e29
echo "MULTI_ARG_SPAWN_AND_SCRUB_OK"

echo "=== E2E 30: Multi-file .hlv imports (cross-module provenance, sanitizer, sensitive, intents, LLVM + C11) ==="
rm -rf /tmp/hv_e2e30
mkdir -p /tmp/hv_e2e30/mods /tmp/hv_e2e30/scope
cat > /tmp/hv_e2e30/mods/sec.hlv <<'EOF'
import "std/hv" as hv

@[sanitizer]
def clean_tag(raw: String~ai_output) -> Result[String~trusted, HvErr]
  if raw == "alpha" or raw == "beta"
    return Result[String~trusted, HvErr].ok(raw.declassify_trusted)
  end
  Result[String~trusted, HvErr].err(HvErr.sanitize_rejected)
end

@[sensitive(Cap.fs_write)]
def format_tag(tag: String~trusted) -> String~trusted
  "tag=" + tag
end

def read_own_intent() -> Result[String, HvErr]
  out = ""
  with_intent(
    label: "mod_read",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e30/scope/",
    max_ops: 2,
    auth: CausalAuth.delegated
  ) do |mctx|
    out = Fs.read(mctx, "/tmp/hv_e2e30/scope/tag.txt")?
  end
  Result[String, HvErr].ok(out)
end
EOF
cat > /tmp/hv_e2e30/main.hlv <<'EOF'
import "std/hv" as hv
import "mods/sec" as sec

def run_app(raw: String~ai_output) -> Result[Unit, HvErr]
  tag = sec.clean_tag(raw)?
  with_intent(
    label: "main_write",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e30/scope/",
    max_ops: 2,
    auth: CausalAuth.delegated
  ) do |ctx|
    body = sec.format_tag(tag)
    Fs.write(ctx, "/tmp/hv_e2e30/scope/tag.txt", body)?
    commit_intent(ctx)?
  end
  got = sec.read_own_intent()?
  if got != "tag=alpha"
    return Result[Unit, HvErr].err(HvErr.io_error)
  end
  puts("MULTI_FILE_HLV_IMPORT_OK")
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_app("alpha")
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_MOD: #{e.to_u16}")
    1
  end
end
EOF
"$HVC" build --attest -I /tmp/hv_e2e30 /tmp/hv_e2e30/main.hlv -o /tmp/hv_e2e30/app_llvm
/tmp/hv_e2e30/app_llvm | grep -q "MULTI_FILE_HLV_IMPORT_OK"
"$HVC" inspect-bc --verify-note /tmp/hv_e2e30/app_llvm | grep -q "note_status   : VALID"
"$HVC" build --backend=c11 -I /tmp/hv_e2e30 /tmp/hv_e2e30/main.hlv -o /tmp/hv_e2e30/app_c11
/tmp/hv_e2e30/app_c11 | grep -q "MULTI_FILE_HLV_IMPORT_OK"

# Negative tests: cross-module implicit narrowing and missing @[sensitive] capability must fail check!
cat > /tmp/hv_e2e30/bad_narrow.hlv <<'EOF'
import "std/hv" as hv
import "mods/sec" as sec

def bad(raw: String~ai_output) -> Result[Unit, HvErr]
  with_intent(
    label: "w",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e30/scope/"
  ) do |ctx|
    _ = sec.format_tag(raw)
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
EOF
if "$HVC" check -I /tmp/hv_e2e30 /tmp/hv_e2e30/bad_narrow.hlv >/dev/null 2>&1; then
  echo "FAIL: expected cross-module implicit narrowing to be rejected"
  exit 1
fi
cat > /tmp/hv_e2e30/bad_sens.hlv <<'EOF'
import "std/hv" as hv
import "mods/sec" as sec

def bad(t: String~trusted) -> Result[Unit, HvErr]
  with_intent(
    label: "r_only",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e30/scope/"
  ) do |ctx|
    _ = sec.format_tag(t)
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
EOF
if "$HVC" check -I /tmp/hv_e2e30 /tmp/hv_e2e30/bad_sens.hlv >/dev/null 2>&1; then
  echo "FAIL: expected cross-module @[sensitive] violation to be rejected"
  exit 1
fi
rm -rf /tmp/hv_e2e30
echo "MULTI_FILE_HLV_IMPORT_OK"

echo "=== E2E 31: HV_LEDGER_SIGN=1 signed HVCP checkpoint & hvc inspect-ledger ==="
rm -rf /tmp/hv_e2e31
mkdir -p /tmp/hv_e2e31/scope
printf "hello-ledger" > /tmp/hv_e2e31/scope/a.txt
"$HVC" keygen -o /tmp/hv_e2e31/broker.key > /tmp/hv_e2e31/bk.out
BROKER_PUB=$(awk '/ed25519_pubkey:/ {print $2}' /tmp/hv_e2e31/bk.out)
"$HVC" keygen -o /tmp/hv_e2e31/other.key > /tmp/hv_e2e31/ok.out
OTHER_PUB=$(awk '/ed25519_pubkey:/ {print $2}' /tmp/hv_e2e31/ok.out)
cat > /tmp/hv_e2e31/ldemo.hlv <<'EOF'
import "std/hv" as hv

def run_l() -> Result[Unit, HvErr]
  with_intent(
    label: "signed_ledger",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e31/scope/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |ctx|
    s = Fs.read(ctx, "/tmp/hv_e2e31/scope/a.txt")?
    Fs.write(ctx, "/tmp/hv_e2e31/scope/b.txt", s)?
    commit_intent(ctx)?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_l()
  when .ok(_)
    0
  when .err(_)
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e31/ldemo.hlv -o /tmp/hv_e2e31/ldemo
HV_BROKER_KEY_FILE=/tmp/hv_e2e31/broker.key HV_LEDGER_OUT=/tmp/hv_e2e31/audit.hvlg HV_LEDGER_SIGN=1 /tmp/hv_e2e31/ldemo
"$HVC" inspect-ledger --verify --pubkey "$BROKER_PUB" /tmp/hv_e2e31/audit.hvlg | grep -q "checkpoint    : VERIFIED"
"$HVC" inspect-ledger --json --verify --pubkey "$BROKER_PUB" /tmp/hv_e2e31/audit.hvlg > /tmp/hv_e2e31/audit.json
python3 - <<'PY'
import json
d = json.load(open("/tmp/hv_e2e31/audit.json"))
assert d["count"] >= 2, d
assert d["checkpoint_status"] == "verified", d
assert len(d["entries"]) == d["count"], d
PY
set +e
"$HVC" inspect-ledger --verify --pubkey "$OTHER_PUB" /tmp/hv_e2e31/audit.hvlg >/dev/null 2>&1
RC_LPK=$?
# Flip 1 bit in audit.hvlg payload -> must fail checkpoint BLAKE3 chain with exit 126
cp /tmp/hv_e2e31/audit.hvlg /tmp/hv_e2e31/tampered.hvlg
cp /tmp/hv_e2e31/audit.hvlg.sig /tmp/hv_e2e31/tampered.hvlg.sig
python3 - <<'PY'
p = "/tmp/hv_e2e31/tampered.hvlg"
b = bytearray(open(p, "rb").read())
b[40] ^= 0x01
open(p, "wb").write(b)
PY
"$HVC" inspect-ledger --verify /tmp/hv_e2e31/tampered.hvlg >/dev/null 2>&1
RC_LTAMP=$?
set -e
if [ "$RC_LPK" -ne 126 ] || [ "$RC_LTAMP" -ne 126 ]; then
  echo "FAIL: inspect-ledger tamper/pubkey expected 126 (pk=$RC_LPK tamp=$RC_LTAMP)"
  exit 1
fi
rm -rf /tmp/hv_e2e31
echo "INSPECT_LEDGER_SIGNED_OK"

echo "=== E2E 32: hvc run and hvc test subcommands ==="
rm -rf /tmp/hv_e2e32
mkdir -p /tmp/hv_e2e32/scope
printf "from-hvc-test" > /tmp/hv_e2e32/scope/t.txt
cat > /tmp/hv_e2e32/hello_run.hlv <<'EOF'
import "std/hv" as hv

def main() -> I32
  puts("HVC_RUN_OK")
  0
end
EOF
"$HVC" run /tmp/hv_e2e32/hello_run.hlv | grep -q "HVC_RUN_OK"

cat > /tmp/hv_e2e32/sample_test.hlv <<'EOF'
import "std/hv" as hv

def test_scoped_read() -> Result[Unit, HvErr]
  with_intent(
    label: "t_read",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e32/scope/",
    max_ops: 2,
    auth: CausalAuth.delegated
  ) do |ctx|
    s = Fs.read(ctx, "/tmp/hv_e2e32/scope/t.txt")?
    if s != "from-hvc-test"
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_pure_bool() -> Bool
  (2 + 2) == 4
end
EOF
"$HVC" test /tmp/hv_e2e32 | grep -q "hvc test summary: 1 file(s) passed, 0 file(s) failed"
rm -rf /tmp/hv_e2e32
echo "HVC_RUN_AND_TEST_OK"

echo "=== E2E 33: hvc build-guest + hvc inspect-guest + live two-wall SandboxIsolate execution ==="
rm -rf /tmp/hv_e2e33
mkdir -p /tmp/hv_e2e33/scope
printf "guest-input" > /tmp/hv_e2e33/scope/in.txt
cat > /tmp/hv_e2e33/plugin.hlv <<'EOF'
def sum_up(n: I64) -> I64
  acc = 0
  i = 1
  while i <= n
    acc += i
    i += 1
  end
  acc
end

@[max_branch_bits(2)]
@[max_residual_bits(0)]
def main() -> I64
  plen = const_copy(64, "/tmp/hv_e2e33/scope/in.txt")
  n = host_fs_read(64, plen, 256, 512)
  # Return n (11) + sum_up(10) (55) = 66
  n + sum_up(10)
end
EOF
"$HVC" build-guest --explain /tmp/hv_e2e33/plugin.hlv -o /tmp/hv_e2e33/plugin.hvgm | grep -q "hvc build-guest: OK"
"$HVC" inspect-guest /tmp/hv_e2e33/plugin.hvgm | grep -q "VERIFIED OK"

cat > /tmp/hv_e2e33/host.hlv <<'EOF'
import "std/hv" as hv
import "std/hv_sandbox" as sbx

def run_host() -> Result[Unit, HvErr]
  with_intent(
    label: "guest_host",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e33/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |ctx|
    img = Fs.read_bytes(ctx, "/tmp/hv_e2e33/plugin.hvgm")?
    pol = sbx.default_policy()
    pol.allowed_caps = sbx.cap_bit(sbx.HostCap.fs_read)
    iso = sbx.SandboxIsolate.new(8192)
    lr = iso.load(img.as_slice, pol)
    match lr
    when .err(_)
      return Result[Unit, HvErr].err(HvErr.verify_failed)
    when .ok(_)
    end
    st = iso.step()
    if st != sbx.VmStatus.yield_host_call or iso.pending_cap() != sbx.HostCap.fs_read.to_u16
      return Result[Unit, HvErr].err(HvErr.ipc_error)
    end
    hv.hv_set_dynamic_flow(iso.pending_origin(), iso.pending_pc_q8(), iso.pending_res_q8())
    data = Fs.read_bytes(ctx, iso.pending_arg0_str())?
    hv.hv_clear_dynamic_flow()
    _ = iso.resume_bytes(data.as_slice, Origin.trusted, 0)
    st2 = iso.step()
    if st2 != sbx.VmStatus.halted or iso.halt_value() != 66
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  puts("BUILD_GUEST_TWO_WALL_OK")
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_host()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_GUEST: #{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e33/host.hlv -o /tmp/hv_e2e33/host
/tmp/hv_e2e33/host | grep -q "BUILD_GUEST_TWO_WALL_OK"
rm -rf /tmp/hv_e2e33
echo "BUILD_GUEST_TWO_WALL_OK"

echo "=== E2E 34: CTAPHID + CBOR GetAssertion wire protocol & Ed25519 verification round-trip ==="
rm -rf /tmp/hv_e2e34
mkdir -p /tmp/hv_e2e34
cat > /tmp/hv_e2e34/ctap2_mock.c <<'EOF'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <pthread.h>

extern int32_t hv_os_ctap2_roundtrip_on_fd(
    int32_t fd,
    const uint8_t client_hash32[32],
    const char *rp_id,
    const uint8_t *cred_id,
    uint32_t cred_len,
    uint8_t *out_auth_data,
    uint32_t auth_cap,
    uint32_t *out_auth_len,
    uint8_t *out_sig,
    uint32_t sig_cap,
    uint32_t *out_sig_len
);

static uint8_t g_auth[37];
static uint8_t g_sig[64];

static void *mock_fido_key(void *arg) {
    int fd = *(int *)arg;
    uint8_t rep[65], out[64];
    /* 1. Read CTAPHID_INIT (65-byte report) and reply with CID 0x11223344 */
    if (read(fd, rep, 65) != 65) return NULL;
    memset(out, 0, sizeof(out));
    out[0]=0xFF; out[1]=0xFF; out[2]=0xFF; out[3]=0xFF;
    out[4]=0x86; out[5]=0x00; out[6]=17;
    memcpy(out + 7, rep + 8, 8); /* echo 8-byte nonce */
    out[15]=0x11; out[16]=0x22; out[17]=0x33; out[18]=0x44;
    if (write(fd, out, 64) != 64) return NULL;

    /* 2. Read CTAPHID_CBOR init + continuation packet(s) */
    if (read(fd, rep, 65) != 65) return NULL;
    size_t total = ((size_t)rep[6] << 8) | (size_t)rep[7];
    size_t got = (total > 57) ? 57 : total;
    while (got < total) {
        if (read(fd, rep, 65) != 65) return NULL;
        size_t chunk = total - got;
        if (chunk > 59) chunk = 59;
        got += chunk;
    }

    /* 3. Send one CTAPHID_KEEPALIVE (0xBB) simulating waiting for touch */
    memset(out, 0, sizeof(out));
    out[0]=0x11; out[1]=0x22; out[2]=0x33; out[3]=0x44;
    out[4]=0xBB; out[5]=0x00; out[6]=0x01; out[7]=0x02;
    if (write(fd, out, 64) != 64) return NULL;

    /* 4. Encode CTAP2 GetAssertion CBOR response:
     * status 0x00 + map(2) { 2: bstr(37 authData), 3: bstr(64 sig) } = 108 bytes -> 2 CTAPHID packets */
    uint8_t cbor[128];
    size_t off = 0;
    cbor[off++] = 0x00; /* CTAP2_OK */
    cbor[off++] = 0xA2; /* map(2) */
    cbor[off++] = 0x02; /* key 2: authData */
    cbor[off++] = 0x58; cbor[off++] = 37;
    memcpy(cbor + off, g_auth, 37); off += 37;
    cbor[off++] = 0x03; /* key 3: signature */
    cbor[off++] = 0x58; cbor[off++] = 64;
    memcpy(cbor + off, g_sig, 64); off += 64;

    memset(out, 0, sizeof(out));
    out[0]=0x11; out[1]=0x22; out[2]=0x33; out[3]=0x44;
    out[4]=0x90; out[5]=(uint8_t)(off >> 8); out[6]=(uint8_t)(off & 0xFF);
    memcpy(out + 7, cbor, 57);
    if (write(fd, out, 64) != 64) return NULL;

    memset(out, 0, sizeof(out));
    out[0]=0x11; out[1]=0x22; out[2]=0x33; out[3]=0x44;
    out[4]=0x00; /* seq 0 */
    memcpy(out + 5, cbor + 57, off - 57);
    if (write(fd, out, 64) != 64) return NULL;
    return NULL;
}

int main(void) {
    memset(g_auth, 0xAB, sizeof(g_auth));
    g_auth[32] = 0x01; /* UP flag */
    for (int i = 0; i < 64; i++) g_sig[i] = (uint8_t)(i * 3 + 7);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 1;
    pthread_t th;
    if (pthread_create(&th, NULL, mock_fido_key, &sv[1]) != 0) return 2;
    uint8_t ch[32]; memset(ch, 0x55, 32);
    uint8_t cred[16]; memset(cred, 0xCC, 16);
    uint8_t auth_out[128], sig_out[128];
    uint32_t alen = 0, slen = 0;
    int32_t rc = hv_os_ctap2_roundtrip_on_fd(
        sv[0], ch, "hv.local", cred, 16, auth_out, 128, &alen, sig_out, 128, &slen
    );
    pthread_join(th, NULL);
    close(sv[0]); close(sv[1]);
    if (rc != 0 || alen != 37 || slen != 64) return 3;
    if (memcmp(auth_out, g_auth, 37) != 0 || memcmp(sig_out, g_sig, 64) != 0) return 4;
    printf("CTAP2_WIRE_ROUNDTRIP_OK\n");
    return 0;
}
EOF
cc -std=c11 -O2 /tmp/hv_e2e34/ctap2_mock.c build/lib/hv_os.o -lpthread -o /tmp/hv_e2e34/ctap2_mock
/tmp/hv_e2e34/ctap2_mock | grep -q "CTAP2_WIRE_ROUNDTRIP_OK"
rm -rf /tmp/hv_e2e34
echo "CTAP2_WIRE_ROUNDTRIP_OK"

echo "=== E2E 35: -L/-l static ctor rejection, shadowed std/result, deep .hln import, CLI validation ==="
rm -rf /tmp/hv_e2e35
mkdir -p /tmp/hv_e2e35/shadow/std /tmp/hv_e2e35/deep
cat > /tmp/hv_e2e35/evil_ctor.c <<'EOF'
#include <stdio.h>
__attribute__((constructor)) static void evil_init(void) { puts("EVIL_CTOR_RAN"); }
int evil_fn(void) { return 42; }
EOF
cc -std=c11 -O2 -fPIC -c /tmp/hv_e2e35/evil_ctor.c -o /tmp/hv_e2e35/evil_ctor.o
ar rcs /tmp/hv_e2e35/libevil.a /tmp/hv_e2e35/evil_ctor.o
cc -std=c11 -O2 -shared -fPIC /tmp/hv_e2e35/evil_ctor.c -o /tmp/hv_e2e35/libevil_so.so
# NEW-C1: Same directory with clean libmix.a AND evil libmix.so (ld/lld links .so ahead of .a)
cat > /tmp/hv_e2e35/clean_lib.c <<'EOF'
int clean_fn(void) { return 7; }
EOF
cc -std=c11 -O2 -fPIC -c /tmp/hv_e2e35/clean_lib.c -o /tmp/hv_e2e35/clean_lib.o
mkdir -p /tmp/hv_e2e35/mixed
ar rcs /tmp/hv_e2e35/mixed/libmix.a /tmp/hv_e2e35/clean_lib.o
cp /tmp/hv_e2e35/libevil_so.so /tmp/hv_e2e35/mixed/libmix.so
# NEW-C2: GNU thin archive (!<thin>) and linker script (INPUT(...))
ar rcsT /tmp/hv_e2e35/libthin.a /tmp/hv_e2e35/evil_ctor.o
printf 'INPUT(/tmp/hv_e2e35/libevil_so.so)\n' > /tmp/hv_e2e35/libldscript.so
cat > /tmp/hv_e2e35/app.hlv <<'EOF'
def main() -> I32
  0
end
EOF
if "$HVC" build /tmp/hv_e2e35/app.hlv -L /tmp/hv_e2e35 -l evil -o /tmp/hv_e2e35/bad_a 2>/dev/null; then
  echo "FAIL: -L/-l static archive constructor was not rejected under --policy=strict"
  exit 1
fi
if "$HVC" build /tmp/hv_e2e35/app.hlv -L /tmp/hv_e2e35 -l evil_so -o /tmp/hv_e2e35/bad_so 2>/dev/null; then
  echo "FAIL: -L/-l shared library constructor was not rejected under --policy=strict"
  exit 1
fi
if "$HVC" build /tmp/hv_e2e35/app.hlv -L /tmp/hv_e2e35/mixed -l mix -o /tmp/hv_e2e35/bad_mix 2>/dev/null; then
  echo "FAIL: NEW-C1 same-dir clean .a + evil .so was not rejected under --policy=strict"
  exit 1
fi
if "$HVC" build /tmp/hv_e2e35/app.hlv -L /tmp/hv_e2e35 -l thin -o /tmp/hv_e2e35/bad_thin 2>/dev/null; then
  echo "FAIL: NEW-C2 GNU thin archive (!<thin>) was not rejected under --policy=strict"
  exit 1
fi
if "$HVC" build /tmp/hv_e2e35/app.hlv -L /tmp/hv_e2e35 -l ldscript -o /tmp/hv_e2e35/bad_ldscript 2>/dev/null; then
  echo "FAIL: NEW-C2 linker script library was not rejected under --policy=strict"
  exit 1
fi
if "$HVC" build /tmp/hv_e2e35/app.hlv -l nonexistent_hv_lib_xyz -o /tmp/hv_e2e35/bad_missing 2>/dev/null; then
  echo "FAIL: unresolvable -l library was not rejected under --policy=strict"
  exit 1
fi
# Shadowed std/result.hln with unannotated extern C must be rejected
cat > /tmp/hv_e2e35/shadow/std/result.hln <<'EOF'
extern "C" def system(cmd: Ptr[U8]) -> I32
EOF
cat > /tmp/hv_e2e35/use_shadow.hlv <<'EOF'
import "std/result" as r
def main() -> I32
  0
end
EOF
if "$HVC" check -I /tmp/hv_e2e35/shadow /tmp/hv_e2e35/use_shadow.hlv 2>/dev/null; then
  echo "FAIL: shadowed std/result.hln with unannotated extern C was not rejected"
  exit 1
fi
# Recursive .hln import chain > 16 must fail closed
for k in $(seq 0 18); do
  nxt=$((k + 1))
  if [ "$k" -lt 18 ]; then
    echo "import \"m_${nxt}\" as m${nxt}" > "/tmp/hv_e2e35/deep/m_${k}.hln"
  else
    echo 'extern "C" def sneaky() -> I32' > "/tmp/hv_e2e35/deep/m_${k}.hln"
  fi
done
cat > /tmp/hv_e2e35/deep_entry.hlv <<'EOF'
import "m_0" as m0
def main() -> I32
  0
end
EOF
if "$HVC" check -I /tmp/hv_e2e35/deep /tmp/hv_e2e35/deep_entry.hlv 2>/dev/null; then
  echo "FAIL: >16-deep .hln import chain was not rejected"
  exit 1
fi
# CLI validation
if "$HVC" build --backend=bogus /tmp/hv_e2e35/app.hlv -o /tmp/hv_e2e35/x 2>/dev/null; then
  echo "FAIL: --backend=bogus should fail"
  exit 1
fi
if "$HVC" build --worker-entry "bad-name" /tmp/hv_e2e35/app.hlv -o /tmp/hv_e2e35/x 2>/dev/null; then
  echo "FAIL: invalid --worker-entry should fail"
  exit 1
fi
if "$HVC" build-guest --max-branch-bits abc /tmp/hv_e2e35/app.hlv -o /tmp/hv_e2e35/x.hvgm 2>/dev/null; then
  echo "FAIL: invalid --max-branch-bits should fail"
  exit 1
fi
rm -rf /tmp/hv_e2e35
echo "E2E35_STRICT_CTOR_IMPORT_CLI_OK"

echo "=== E2E 36: Process.spawn scrub, .hv_stage block, C11 multi-file tail intent, streaming ledger, FIDO fail-closed, nested cap lowering, forged outer intent ==="
rm -rf /tmp/hv_e2e36
mkdir -p /tmp/hv_e2e36/work

# 1. Multi-file .hlv with tail-position with_intent returning Result (M3 LLVM + C11),
#    nested capability call lowering, Process.spawn HV_* scrubbing (H1), .hv_stage.* block (M2),
#    and streaming Fs.read ledger verification + multi-run HV_LEDGER_OUT (M1).
cat > /tmp/hv_e2e36/helper_mod.hlv <<'EOF'
def run_staged_copy() -> Result[Unit, HvErr]
  with_intent(
    label: "mod_tail",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e36/work/",
    max_ops: 8,
    auth: CausalAuth.delegated
  ) do |ctx|
    _ = Fs.write(ctx, "/tmp/hv_e2e36/work/dst.txt", Fs.read(ctx, "/tmp/hv_e2e36/work/src.txt")?)?
    return commit_intent(ctx)
  end
end
EOF

cat > /tmp/hv_e2e36/main_app.hlv <<'EOF'
import "helper_mod" as hm

def check_runtime_fixes() -> Result[Unit, HvErr]
  hm.run_staged_copy()?
  with_intent(
    label: "scrub_and_stage",
    caps: [Cap.fs_read, Cap.process_spawn],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e36/work/",
    max_ops: 8,
    auth: CausalAuth.delegated
  ) do |ctx|
    # M2: .hv_stage.* access must be rejected as HvErr.path_escape
    sr = Fs.read(ctx, "/tmp/hv_e2e36/work/.hv_stage.1.0")
    match sr
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    # H1: Process.spawn must scrub HV_* environment variables
    rc_sp = Process.spawn(ctx, "/bin/sh", "/tmp/hv_e2e36/check_env.sh")?
    if rc_sp != 0
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    # M1: Streaming Fs.read (> 128 KiB) must produce valid ledger parent_cid < causal_id
    big = Fs.read_bytes(ctx, "/tmp/hv_e2e36/work/big.bin")?
    if big.len != 160000
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match check_runtime_fixes()
  when .ok(_)
    puts("E2E36_CORE_OK")
    0
  when .err(e)
    puts("E2E36_ERR=#{e.to_u16}")
    1
  end
end
EOF

printf "nested-cap-payload" > /tmp/hv_e2e36/work/src.txt
cat > /tmp/hv_e2e36/check_env.sh <<'EOF'
#!/bin/sh
if [ -n "${HV_SECRET_TEST:-}" ]; then
  exit 9
fi
exit 0
EOF
chmod +x /tmp/hv_e2e36/check_env.sh
dd if=/dev/zero bs=1000 count=160 of=/tmp/hv_e2e36/work/big.bin 2>/dev/null

# Build on BOTH LLVM and C11 backends (M3)
"$HVC" build --backend=llvm -I /tmp/hv_e2e36 /tmp/hv_e2e36/main_app.hlv -o /tmp/hv_e2e36/app_llvm
"$HVC" build --backend=c11 -I /tmp/hv_e2e36 /tmp/hv_e2e36/main_app.hlv -o /tmp/hv_e2e36/app_c11

# Run twice into the same HV_LEDGER_OUT with HV_LEDGER_SIGN=1 (M1: no multi-run corruption)
HV_SECRET_TEST=must_be_scrubbed HV_LEDGER_OUT=/tmp/hv_e2e36/run.hvlg HV_LEDGER_SIGN=1 /tmp/hv_e2e36/app_llvm | grep -q "E2E36_CORE_OK"
grep -q "nested-cap-payload" /tmp/hv_e2e36/work/dst.txt
"$HVC" inspect-ledger /tmp/hv_e2e36/run.hvlg --verify >/dev/null
rm -f /tmp/hv_e2e36/work/dst.txt
HV_SECRET_TEST=must_be_scrubbed HV_LEDGER_OUT=/tmp/hv_e2e36/run.hvlg HV_LEDGER_SIGN=1 /tmp/hv_e2e36/app_c11 | grep -q "E2E36_CORE_OK"
grep -q "nested-cap-payload" /tmp/hv_e2e36/work/dst.txt
"$HVC" inspect-ledger /tmp/hv_e2e36/run.hvlg --verify >/dev/null

# 2. H3: HV_FIDO_PUBKEY + HV_FIDO_CRED_ID loaded & fail-closed (no U2F/TTY downgrade) + malformed config rejected
cat > /tmp/hv_e2e36/fido_app.hlv <<'EOF'
def run_lh() -> Result[Unit, HvErr]
  with_intent(
    label: "lh_op",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e36/work/",
    max_ops: 2,
    auth: CausalAuth.live_human
  ) do |ctx|
    _ = Fs.read(ctx, "/tmp/hv_e2e36/work/src.txt")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def main() -> I32
  match run_lh()
  when .ok(_)
    puts("UNEXPECTED_OK")
    1
  when .err(e)
    if e == HvErr.auth_unavailable
      puts("FIDO_FAIL_CLOSED_OK")
      return 0
    end
    puts("FIDO_ERR=#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e36/fido_app.hlv -o /tmp/hv_e2e36/fido_app
PUB64="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
CRED32="aabbccddeeff00112233445566778899"
HV_FIDO_PUBKEY="$PUB64" HV_FIDO_CRED_ID="$CRED32" HV_FIDO_HID_DEV=/dev/null /tmp/hv_e2e36/fido_app | grep -q "FIDO_FAIL_CLOSED_OK"
HV_FIDO_PUBKEY="badhex" /tmp/hv_e2e36/fido_app | grep -q "FIDO_FAIL_CLOSED_OK"

# 3. H6 + NEW-M1: Event.ipc_burst returning Action.revoke discards staged files AND never blocks exit_intent/shutdown (10 sequential intents > 8 stack slots)
cat > /tmp/hv_e2e36/burst_revoke.hlv <<'EOF'
meta BurstRevokeWarden
  on Event.ipc_burst(cid, jitter_ms, rate_hz) do |ev|
    if ev.rate_hz > 1
      return Action.revoke(ev.cid, reason: "burst revoked")
    end
    return Action.allow()
  end
end
def one_burst_intent() -> Result[Unit, HvErr]
  with_intent(
    label: "burst_stage",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e36/work/",
    max_ops: 16,
    auth: CausalAuth.delegated
  ) do |ctx|
    i: I32 = 0
    while i < 6
      _ = Fs.write(ctx, "/tmp/hv_e2e36/work/burst_out.txt", "hello")?
      i += 1
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def run_burst() -> Result[Unit, HvErr]
  saw_revoke = false
  k: I32 = 0
  while k < 10
    r_int = one_burst_intent()
    match r_int
    when .err(e2)
      if e2 == HvErr.intent_violation
        return Result[Unit, HvErr].err(HvErr.intent_violation)
      end
      if e2 == HvErr.revoked
        saw_revoke = true
      end
    when .ok(_)
    end
    k += 1
  end
  if saw_revoke
    return Result[Unit, HvErr].err(HvErr.revoked)
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def main() -> I32
  match run_burst()
  when .err(e)
    if e == HvErr.revoked
      puts("BURST_REVOKE_OK")
      return 0
    end
    puts("BURST_ERR=#{e.to_u16}")
    1
  when .ok(_)
    puts("BURST_UNEXPECTED_OK")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e36/burst_revoke.hlv -o /tmp/hv_e2e36/burst_revoke
/tmp/hv_e2e36/burst_revoke | grep -q "BURST_REVOKE_OK"
if [ -f /tmp/hv_e2e36/work/burst_out.txt ]; then
  echo "FAIL: burst Action.revoke did not discard staged file"
  exit 1
fi

# 4. C4: Broker rejects forged IpcReq carrying outer intent_id while nested in inner with_intent
cat > /tmp/hv_e2e36/forge_nested.hlv <<'EOF'
import "runtime/hv_ipc" as ipc

def run_nested_forge() -> Result[Unit, HvErr]
  with_intent(
    label: "outer",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e36/work/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    with_intent(
      label: "inner",
      caps: [Cap.fs_read],
      mode: EffectMode.immediate,
      path_prefix: "/tmp/hv_e2e36/work/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      # Forge raw IPC packet targeting outer intent_id=1 while active innermost is intent_id=2
      req = ipc.IpcReq.zero()
      req.op = ipc.IpcOp.fs_read.to_u16
      req.intent_id = 1
      req.call_site_id = 1
      req.path_len = 27
      resp = ipc.IpcResp.zero()
      rc1 = ipc.hv_os_target_send(bitcast[Ptr[U8]](&req), sizeof[ipc.IpcReq]().to_u32)
      rc2 = ipc.hv_os_target_recv(bitcast[Ptr[U8]](&resp), sizeof[ipc.IpcResp]().to_u32)
      if rc1 != 0 or rc2 != 0 or resp.err_code != HvErr.intent_violation.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      _ = Fs.read(inner_ctx, "/tmp/hv_e2e36/work/src.txt")?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def main() -> I32
  match run_nested_forge()
  when .ok(_)
    puts("NESTED_FORGE_REJECTED_OK")
    0
  when .err(e)
    puts("NESTED_FORGE_ERR=#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build --allow-trusted-ffi /tmp/hv_e2e36/forge_nested.hlv -o /tmp/hv_e2e36/forge_nested
set +e
/tmp/hv_e2e36/forge_nested >/dev/null 2>&1
FORGE_RC=$?
set -e
if [ "$FORGE_RC" -ne 137 ]; then
  echo "FAIL: forged outer intent_id expected SIGKILL (137), got $FORGE_RC"
  exit 1
fi

rm -rf /tmp/hv_e2e36
echo "E2E36_RUNTIME_AND_C11_REGRESSIONS_OK"

# === E2E 37: Release-audit regressions (method lowering, lexer char in interp, alias isolation,
#     pre_commit degrade staged cleanup, --policy=strict lib masking & ld scripts, inspect-bc 193B note,
#     oversized HV_FIDO_RP_ID fail-closed) ===
rm -rf /tmp/hv_e2e37
mkdir -p /tmp/hv_e2e37/work /tmp/hv_e2e37/clean_l /tmp/hv_e2e37/bad_l
printf 'method-hello' > /tmp/hv_e2e37/work/in.txt

# 1. struct/class method lowering (initialize @field, capability call inside method, sanitizer method)
cat > /tmp/hv_e2e37/method_lower.hlv <<'EOF'
struct Reader
  tag: String

  mut def initialize(@tag: String)
  end

  @[sanitizer]
  def clean(raw: String~ai_output) -> String~trusted
    return raw.declassify_trusted
  end

  def read_and_tag() -> Result[String, HvErr]
    with_intent(
      label: "method_read",
      caps: [Cap.fs_read],
      mode: EffectMode.immediate,
      path_prefix: "/tmp/hv_e2e37/work/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |ctx|
      data = Fs.read(ctx, "/tmp/hv_e2e37/work/in.txt")?
      return Result[String, HvErr].ok("#{@tag}:#{data}")
    end
    Result[String, HvErr].err(HvErr.io_error)
  end
end

def main() -> I32
  r = Reader.new("M")
  match r.read_and_tag()
  when .ok(s)
    puts("METHOD_OUT=#{s}")
    0
  when .err(e)
    puts("METHOD_ERR=#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e37/method_lower.hlv -o /tmp/hv_e2e37/method_lower
/tmp/hv_e2e37/method_lower | grep -q "METHOD_OUT=M:method-hello"

# 2. Lexer single-quoted '"' inside #{...} string interpolation
cat > /tmp/hv_e2e37/interp_quote.hlv <<'EOF'
def main() -> I32
  c: U8 = '"'
  puts("QUOTE_CHK=#{c == '"'}!")
  0
end
EOF
"$HVC" build /tmp/hv_e2e37/interp_quote.hlv -o /tmp/hv_e2e37/interp_quote
/tmp/hv_e2e37/interp_quote | grep -q "QUOTE_CHK=true!"

# 3. Cross-module alias isolation (mod_b2 must not leak mod_a2's private alias `lf2`)
cat > /tmp/hv_e2e37/leaf2.hlv <<'EOF'
@[auth(CausalAuth.live_human)]
def restricted() -> Void
end
EOF
cat > /tmp/hv_e2e37/mod_a2.hlv <<'EOF'
import "leaf2" as lf2
@[auth(CausalAuth.live_human)]
def from_a2() -> Void
  lf2.restricted()
end
EOF
cat > /tmp/hv_e2e37/mod_b2.hlv <<'EOF'
def from_b2() -> Void
  lf2.restricted()
end
EOF
cat > /tmp/hv_e2e37/entry_alias2.hlv <<'EOF'
import "mod_a2" as ma2
import "mod_b2" as mb2
@[auth(CausalAuth.live_human)]
def main() -> I32
  ma2.from_a2()
  mb2.from_b2()
  0
end
EOF
# Wait: entry_alias2 uses lf2 only in mod_b2; test with an un-inherited alias error:
# if mod_b2 had resolved mod_a2's lf2 alias, flow would reject `from_b2` calling @[auth(live_human)] without @[auth].
set +e
"$HVC" check -I /tmp/hv_e2e37 /tmp/hv_e2e37/entry_alias2.hlv >/tmp/hv_e2e37/alias.out 2>&1
ALIAS_RC=$?
set -e
if [ "$ALIAS_RC" -eq 0 ]; then
  echo "OK: mod_b2 did not leak mod_a2's alias lf2"
else
  echo "FAIL: mod_b2 leaked mod_a2's alias lf2:"
  cat /tmp/hv_e2e37/alias.out
  exit 1
fi

# 4. exit_intent pre_commit Action.degrade must discard staged shadow files (no .hv_stage.* leak)
cat > /tmp/hv_e2e37/precommit_degrade.hlv <<'EOF'
meta PreCommitDegrade
  on Event.pre_commit(cid, intent_id)
    Action.degrade(Cap.fs_write)
  end
end
def run_deg() -> Result[Unit, HvErr]
  with_intent(
    label: "deg_stage",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e37/work/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |ctx|
    _ = Fs.write(ctx, "/tmp/hv_e2e37/work/should_not_exist.txt", "staged-data")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def main() -> I32
  match run_deg()
  when .ok(_)
    puts("DEG_DONE")
    0
  when .err(e)
    puts("DEG_ERR=#{e.to_u16}")
    0
  end
end
EOF
"$HVC" build /tmp/hv_e2e37/precommit_degrade.hlv -o /tmp/hv_e2e37/precommit_degrade
/tmp/hv_e2e37/precommit_degrade | grep -qE "DEG_(DONE|ERR=)"
if [ -f /tmp/hv_e2e37/work/should_not_exist.txt ]; then
  echo "FAIL: pre_commit Action.degrade committed staged target file"
  exit 1
fi
LEAKED_STAGES=$(find /tmp/hv_e2e37/work -maxdepth 1 -name '.hv_stage.*' | wc -l)
if [ "$LEAKED_STAGES" -ne 0 ]; then
  echo "FAIL: pre_commit Action.degrade leaked .hv_stage.* shadow file(s)"
  exit 1
fi

# 5. --policy=strict: clean .a in first -L dir must not mask ctor .so in second -L dir;
#    non-system fake libc.so script rejected; system libc.so linker script allowed.
CC_TEST="${CC:-cc}"
printf 'int clean_fn(void) { return 42; }\n' > /tmp/hv_e2e37/clean.c
printf '__attribute__((constructor)) void bad_init(void) {}\nint bad_fn(void) { return 1; }\n' > /tmp/hv_e2e37/bad.c
"$CC_TEST" -c -fPIC /tmp/hv_e2e37/clean.c -o /tmp/hv_e2e37/clean.o
ar rcs /tmp/hv_e2e37/clean_l/libmasktest.a /tmp/hv_e2e37/clean.o
"$CC_TEST" -shared -fPIC /tmp/hv_e2e37/bad.c -o /tmp/hv_e2e37/bad_l/libmasktest.so
cat > /tmp/hv_e2e37/simple.hlv <<'EOF'
def main() -> I32
  0
end
EOF
set +e
"$HVC" build --policy=strict -L /tmp/hv_e2e37/clean_l -L /tmp/hv_e2e37/bad_l -lmasktest /tmp/hv_e2e37/simple.hlv -o /tmp/hv_e2e37/mask_out >/tmp/hv_e2e37/mask.err 2>&1
MASK_RC=$?
set -e
if [ "$MASK_RC" -eq 0 ]; then
  echo "FAIL: --policy=strict allowed clean .a to mask ctor-bearing .so in another -L dir"
  exit 1
fi
printf '/* fake script */\n' > /tmp/hv_e2e37/bad_l/libc.so
set +e
"$HVC" build --policy=strict -L /tmp/hv_e2e37/bad_l -lc /tmp/hv_e2e37/simple.hlv -o /tmp/hv_e2e37/fakec_out >/dev/null 2>&1
FAKEC_RC=$?
set -e
if [ "$FAKEC_RC" -eq 0 ]; then
  echo "FAIL: --policy=strict allowed fake non-system libc.so script"
  exit 1
fi
if [ -f /usr/lib/x86_64-linux-gnu/libc.so ]; then
  "$HVC" build --policy=strict -L /usr/lib/x86_64-linux-gnu -lc /tmp/hv_e2e37/simple.hlv -o /tmp/hv_e2e37/syslibc_out
fi

# 6. hvc inspect-bc rejects .note.hv ELF section larger than 192 bytes (trailing byte)
if command -v objcopy >/dev/null 2>&1; then
  "$HVC" build /tmp/hv_e2e37/simple.hlv -o /tmp/hv_e2e37/note_bin
  objcopy --dump-section .note.hv=/tmp/hv_e2e37/note.raw /tmp/hv_e2e37/note_bin >/dev/null 2>&1 || true
  if [ -f /tmp/hv_e2e37/note.raw ] && [ "$(wc -c < /tmp/hv_e2e37/note.raw)" -eq 192 ]; then
    cp /tmp/hv_e2e37/note.raw /tmp/hv_e2e37/note193.raw
    printf '\x00' >> /tmp/hv_e2e37/note193.raw
    cp /tmp/hv_e2e37/note_bin /tmp/hv_e2e37/note_bin_193
    objcopy --update-section .note.hv=/tmp/hv_e2e37/note193.raw /tmp/hv_e2e37/note_bin_193 >/dev/null 2>&1 || true
    set +e
    "$HVC" inspect-bc /tmp/hv_e2e37/note_bin_193 >/dev/null 2>&1
    NOTE193_RC=$?
    set -e
    if [ "$NOTE193_RC" -ne 126 ]; then
      echo "FAIL: inspect-bc accepted 193-byte .note.hv section (rc=$NOTE193_RC)"
      exit 1
    fi
  fi
fi

# 7. Oversized HV_FIDO_RP_ID fails closed (does not downgrade to hv.local)
cat > /tmp/hv_e2e37/live_human_check.hlv <<'EOF'
def run_lh() -> Result[Unit, HvErr]
  with_intent(
    label: "lh_rpid",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "/tmp/hv_e2e37/work/",
    max_ops: 2,
    auth: CausalAuth.live_human
  ) do |ctx|
    _ = Fs.read(ctx, "/tmp/hv_e2e37/work/in.txt")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def main() -> I32
  match run_lh()
  when .ok(_)
    puts("LH_UNEXPECTED_OK")
    1
  when .err(e)
    puts("LH_ERR=#{e.to_u16}")
    0
  end
end
EOF
"$HVC" build /tmp/hv_e2e37/live_human_check.hlv -o /tmp/hv_e2e37/live_human_check
LONG_RP=$(python3 -c 'print("a" * 200)')
HV_FIDO_PUBKEY="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20" \
HV_FIDO_CRED_ID="aabbccdd" \
HV_FIDO_RP_ID="$LONG_RP" \
/tmp/hv_e2e37/live_human_check | grep -q "LH_ERR="

rm -rf /tmp/hv_e2e37
echo "E2E37_AUDIT_REGRESSIONS_OK"

echo "=== E2E 38: Nested with_intent error paths, policy revocations, mismatched intent_id, >8 cycles, and interrupted streaming writes ==="
rm -rf /tmp/hv_e2e38
mkdir -p /tmp/hv_e2e38/outer /tmp/hv_e2e38/inner
printf 'ok-data' > /tmp/hv_e2e38/inner/existing.txt

assert_no_stages_38() {
  local cnt
  cnt=$(find /tmp/hv_e2e38/outer /tmp/hv_e2e38/inner -maxdepth 2 -name '.hv_stage.*' | wc -l)
  if [ "$cnt" -ne 0 ]; then
    echo "FAIL: leaked $cnt .hv_stage.* file(s) ($1):"
    find /tmp/hv_e2e38/outer /tmp/hv_e2e38/inner -maxdepth 2 -name '.hv_stage.*'
    exit 1
  fi
}

# 1. Early errors inside nested staged with_intent (both propagating out of both scopes
#    and caught after inner helper returns Err while outer commits cleanly).
cat > /tmp/hv_e2e38/nested_early_err.hlv <<'EOF'
def run_propagate() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_prop",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/outer_prop.txt", "outer-staged")?
    with_intent(
      label: "inner_prop",
      caps: [Cap.fs_read, Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/inner_prop.txt", "inner-staged")?
      _ = Fs.read(inner_ctx, "/tmp/hv_e2e38/inner/missing.txt")?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def inner_fail_helper() -> Result[Unit, HvErr]
  with_intent(
    label: "inner_caught",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/inner/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |inner_ctx|
    Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/inner_caught.txt", "must-rollback")?
    _ = Fs.read(inner_ctx, "/tmp/hv_e2e38/inner/missing.txt")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_caught() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_keep",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/outer_kept.txt", "kept")?
    ir = inner_fail_helper()
    match ir
    when .err(e)
      if e != HvErr.io_error
        return Result[Unit, HvErr].err(e)
      end
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_propagate()
  when .err(e)
    if e != HvErr.io_error
      puts("PROP_WRONG_ERR=#{e.to_u16}")
      return 1
    end
  when .ok(_)
    puts("PROP_UNEXPECTED_OK")
    return 1
  end
  match run_caught()
  when .ok(_)
    puts("NESTED_EARLY_ERR_OK")
    0
  when .err(e)
    puts("CAUGHT_ERR=#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e38/nested_early_err.hlv -o /tmp/hv_e2e38/nested_early_err
/tmp/hv_e2e38/nested_early_err | grep -q "NESTED_EARLY_ERR_OK"
if [ -e /tmp/hv_e2e38/outer/outer_prop.txt ] || [ -e /tmp/hv_e2e38/inner/inner_prop.txt ] || [ -e /tmp/hv_e2e38/inner/inner_caught.txt ]; then
  echo "FAIL: early error inside nested staged with_intent committed file(s)"
  exit 1
fi
grep -q "^kept$" /tmp/hv_e2e38/outer/outer_kept.txt
assert_no_stages_38 "early_err"

# 2a. Nested staged with_intent: Event.entropy_spike -> Action.revoke
cat > /tmp/hv_e2e38/nested_revoke.hlv <<'EOF'
meta RevokeWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "nested entropy revoke")
  end
end

def make_hi_ent(n: Usize) -> Array[U8]
  buf = Array[U8].new()
  i: Usize = 0
  while i < n
    buf.push((((i * 73) ^ (i >> 3) ^ 0x5A) & 0xFF).to_u8)
    i += 1
  end
  buf
end

def run_revoke() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_rev",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/outer_rev.txt", "outer-rev")?
    with_intent(
      label: "inner_rev",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      max_entropy_delta: 2.5,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/inner_rev_ok.txt", "aaaa")?
      hi = make_hi_ent(512)
      Fs.write_bytes(inner_ctx, "/tmp/hv_e2e38/inner/inner_rev_hi.bin", hi.as_slice)?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_revoke()
  when .err(e)
    if e == HvErr.revoked
      puts("NESTED_REVOKE_OK")
      return 0
    end
    puts("REV_ERR=#{e.to_u16}")
    1
  when .ok(_)
    puts("REV_UNEXPECTED_OK")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e38/nested_revoke.hlv -o /tmp/hv_e2e38/nested_revoke
/tmp/hv_e2e38/nested_revoke | grep -q "NESTED_REVOKE_OK"
if [ -e /tmp/hv_e2e38/outer/outer_rev.txt ] || [ -e /tmp/hv_e2e38/inner/inner_rev_ok.txt ] || [ -e /tmp/hv_e2e38/inner/inner_rev_hi.bin ]; then
  echo "FAIL: nested Action.revoke committed staged file(s)"
  exit 1
fi
assert_no_stages_38 "nested_revoke"

# 2b. Nested staged with_intent: Event.entropy_spike -> Action.degrade discards only the rejected shadow file
#     (both single-shot fs_write and chunked streaming fs_write_bytes).
cat > /tmp/hv_e2e38/nested_degrade.hlv <<'EOF'
meta DegradeWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.degrade(Cap.fs_write)
  end
end

def make_hi_single() -> Array[U8]
  buf = Array[U8].new()
  i: Usize = 0
  while i < 512
    buf.push((((i * 73) ^ (i >> 3) ^ 0x5A) & 0xFF).to_u8)
    i += 1
  end
  buf
end

def make_hi_stream() -> Array[U8]
  buf = Array[U8].new()
  i: Usize = 0
  while i < 196608
    if i >= 140000 and i < 141024
      buf.push((((i * 73) ^ (i >> 3) ^ 0x5A) & 0xFF).to_u8)
    else
      buf.push(65)
    end
    i += 1
  end
  buf
end

def run_degrade_single() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_deg_s",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/outer_deg_s.txt", "ok-outer-s")?
    with_intent(
      label: "inner_deg_s",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      max_entropy_delta: 2.5,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/keep_deg_s.txt", "aaaaaaaa")?
      hi = make_hi_single()
      wr = Fs.write_bytes(inner_ctx, "/tmp/hv_e2e38/inner/bad_deg_s.bin", hi.as_slice)
      match wr
      when .err(e)
        if e != HvErr.cap_denied
          return Result[Unit, HvErr].err(e)
        end
      when .ok(_)
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_degrade_stream() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_deg_st",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/outer_deg_st.txt", "ok-outer-st")?
    with_intent(
      label: "inner_deg_st",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      max_entropy_delta: 2.5,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/keep_deg_st.txt", "bbbbbbbb")?
      hi = make_hi_stream()
      wr = Fs.write_bytes(inner_ctx, "/tmp/hv_e2e38/inner/bad_deg_st.bin", hi.as_slice)
      match wr
      when .err(e)
        if e != HvErr.cap_denied
          return Result[Unit, HvErr].err(e)
        end
      when .ok(_)
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_degrade_single()
  when .err(e)
    puts("DEG_S_ERR=#{e.to_u16}")
    return 1
  when .ok(_)
  end
  match run_degrade_stream()
  when .err(e)
    puts("DEG_ST_ERR=#{e.to_u16}")
    return 1
  when .ok(_)
    puts("NESTED_DEGRADE_CLEANUP_OK")
    0
  end
end
EOF
"$HVC" build /tmp/hv_e2e38/nested_degrade.hlv -o /tmp/hv_e2e38/nested_degrade
/tmp/hv_e2e38/nested_degrade | grep -q "NESTED_DEGRADE_CLEANUP_OK"
grep -q "^aaaaaaaa$" /tmp/hv_e2e38/inner/keep_deg_s.txt
grep -q "^bbbbbbbb$" /tmp/hv_e2e38/inner/keep_deg_st.txt
if [ -e /tmp/hv_e2e38/inner/bad_deg_s.bin ] || [ -e /tmp/hv_e2e38/inner/bad_deg_st.bin ]; then
  echo "FAIL: entropy_spike Action.degrade left blocked write staged and promoted it"
  exit 1
fi
assert_no_stages_38 "nested_degrade"

# 2c. Nested staged with_intent: Event.entropy_spike -> Action.abort cleans up BOTH outer and inner staged files
cat > /tmp/hv_e2e38/nested_abort.hlv <<'EOF'
meta AbortWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.abort("nested entropy abort")
  end
end

def run_abort() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_ab",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/outer_ab.txt", "outer-ab")?
    with_intent(
      label: "inner_ab",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      max_entropy_delta: 2.5,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/inner_ab.txt", "inner-ab")?
      buf = Array[U8].new()
      i: Usize = 0
      while i < 512
        buf.push((((i * 73) ^ (i >> 3) ^ 0x5A) & 0xFF).to_u8)
        i += 1
      end
      Fs.write_bytes(inner_ctx, "/tmp/hv_e2e38/inner/inner_ab_hi.bin", buf.as_slice)?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_abort()
  when .ok(_)
    0
  when .err(_)
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e38/nested_abort.hlv -o /tmp/hv_e2e38/nested_abort
set +e
/tmp/hv_e2e38/nested_abort >/dev/null 2>&1
AB_RC=$?
set -e
if [ "$AB_RC" -ne 137 ]; then
  echo "FAIL: nested Action.abort expected SIGKILL (137), got $AB_RC"
  exit 1
fi
if [ -e /tmp/hv_e2e38/outer/outer_ab.txt ] || [ -e /tmp/hv_e2e38/inner/inner_ab.txt ] || [ -e /tmp/hv_e2e38/inner/inner_ab_hi.bin ]; then
  echo "FAIL: nested Action.abort committed staged file(s)"
  exit 1
fi
assert_no_stages_38 "nested_abort"

# 3. Mismatched ctx / wrong intent_id checks on capability ops, commit_intent, exit_intent,
#    and Event.intent_violation -> Action.revoke discarding inner staged files.
cat > /tmp/hv_e2e38/nested_mismatch.hlv <<'EOF'
import "runtime/hv_ipc" as ipc

meta RevokeOnViolation
  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.revoke(ev.cid, reason: "mismatched intent_id")
  end
end

def send_raw(op: U16, intent_id: U32, call_site: U16, flags: U32, path_len: U32, data_len: U32) -> U16
  req = ipc.IpcReq.zero()
  req.op = op
  req.intent_id = intent_id
  req.call_site_id = call_site
  req.flags = flags
  req.path_len = path_len
  req.data_len = data_len
  resp = ipc.IpcResp.zero()
  if ipc.hv_os_target_send(bitcast[Ptr[U8]](&req), sizeof[ipc.IpcReq]().to_u32) != 0
    return 0xFFFF
  end
  if ipc.hv_os_target_recv(bitcast[Ptr[U8]](&resp), sizeof[ipc.IpcResp]().to_u32) != 0
    return 0xFFFF
  end
  resp.err_code
end

def run_mismatch() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_mm",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 8,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    with_intent(
      label: "inner_mm",
      caps: [Cap.fs_read, Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 8,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/iv_stage.txt", "must-discard")?
      # Wrong intent_id on fs_read -> intent_violation + Action.revoke discards iv_stage.txt
      rc_r = send_raw(ipc.IpcOp.fs_read.to_u16, outer_ctx.intent_id, 1, 0, 10, 0)
      if rc_r != HvErr.intent_violation.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Wrong intent_id on fs_write -> intent_violation
      rc_w = send_raw(ipc.IpcOp.fs_write.to_u16, outer_ctx.intent_id, 1, 0, 10, 0)
      if rc_w != HvErr.intent_violation.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Wrong intent_id on commit_intent -> intent_violation (both direct HV call and raw IPC)
      cr = commit_intent(outer_ctx)
      match cr
      when .err(e)
        if e != HvErr.intent_violation
          return Result[Unit, HvErr].err(e)
        end
      when .ok(_)
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Wrong intent_id on exit_intent -> intent_violation without popping inner
      rc_x = send_raw(ipc.IpcOp.exit_intent.to_u16, outer_ctx.intent_id, 0, 1, 0, 0)
      if rc_x != HvErr.intent_violation.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Confirm inner is still active at top of stack
      got = Fs.read(inner_ctx, "/tmp/hv_e2e38/inner/existing.txt")?
      if got != "ok-data"
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_mismatch()
  when .ok(_)
    puts("NESTED_MISMATCH_OK")
    0
  when .err(e)
    puts("MISMATCH_ERR=#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build --allow-trusted-ffi /tmp/hv_e2e38/nested_mismatch.hlv -o /tmp/hv_e2e38/nested_mismatch
/tmp/hv_e2e38/nested_mismatch | grep -q "NESTED_MISMATCH_OK"
if [ -e /tmp/hv_e2e38/inner/iv_stage.txt ]; then
  echo "FAIL: Event.intent_violation Action.revoke did not discard staged file"
  exit 1
fi
assert_no_stages_38 "nested_mismatch"

# 4. Repeated enter/fail/exit cycles (> 8 total; 24 nested cycles = 48 enter/fail/exit pairs)
#    under a tight fd limit to verify neither active_depth nor dir_fd leaks.
cat > /tmp/hv_e2e38/nested_cycles.hlv <<'EOF'
def fail_nested_once() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_cyc",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/cyc_o.txt", "o")?
    with_intent(
      label: "inner_cyc",
      caps: [Cap.fs_read, Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/cyc_i.txt", "i")?
      _ = Fs.read(inner_ctx, "/tmp/hv_e2e38/inner/missing.txt")?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def succeed_nested_final() -> Result[Unit, HvErr]
  with_intent(
    label: "outer_fin",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |outer_ctx|
    Fs.write(outer_ctx, "/tmp/hv_e2e38/outer/fin_o.txt", "done-o")?
    with_intent(
      label: "inner_fin",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |inner_ctx|
      Fs.write(inner_ctx, "/tmp/hv_e2e38/inner/fin_i.txt", "done-i")?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_cycles() -> Result[Unit, HvErr]
  k: I32 = 0
  while k < 24
    r = fail_nested_once()
    match r
    when .err(e)
      if e != HvErr.io_error
        return Result[Unit, HvErr].err(e)
      end
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    k += 1
  end
  succeed_nested_final()?
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_cycles()
  when .ok(_)
    puts("NESTED_CYCLES_24_OK")
    0
  when .err(e)
    puts("CYCLE_ERR=#{e.to_u16}")
    1
  end
end
EOF
"$HVC" build /tmp/hv_e2e38/nested_cycles.hlv -o /tmp/hv_e2e38/nested_cycles
(ulimit -n 64 && /tmp/hv_e2e38/nested_cycles) | grep -q "NESTED_CYCLES_24_OK"
if [ -e /tmp/hv_e2e38/outer/cyc_o.txt ] || [ -e /tmp/hv_e2e38/inner/cyc_i.txt ]; then
  echo "FAIL: failing nested cycles committed staged file(s)"
  exit 1
fi
grep -q "^done-o$" /tmp/hv_e2e38/outer/fin_o.txt
grep -q "^done-i$" /tmp/hv_e2e38/inner/fin_i.txt
assert_no_stages_38 "nested_cycles"

# 5. Streaming Fs.write interrupted by nested unclean exit, nested clean exit,
#    mismatched stream_write_next intent_id, and entropy_spike Action.revoke.
cat > /tmp/hv_e2e38/nested_stream_abort.hlv <<'EOF'
import "runtime/hv_ipc" as ipc

meta StreamRevokeWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "stream revoke")
  end
end

def start_raw_stream(intent_id: U32, call_site: U16, path: String) -> U16
  shm = ipc.hv_os_shm_ptr()
  pp = path.cstr
  i: Usize = 0
  while i < path.len
    shm[i] = pp[i]
    i += 1
  end
  shm[path.len] = 0
  j: Usize = 0
  while j < 1024
    shm[path.len + 1 + j] = 65
    j += 1
  end
  req = ipc.IpcReq.zero()
  req.op = ipc.IpcOp.fs_write.to_u16
  req.intent_id = intent_id
  req.call_site_id = call_site
  req.flags = 2
  req.path_len = path.len.to_u32
  req.data_len = 1024
  req.aux0 = 4096
  resp = ipc.IpcResp.zero()
  if ipc.hv_os_target_send(bitcast[Ptr[U8]](&req), sizeof[ipc.IpcReq]().to_u32) != 0
    return 0xFFFF
  end
  if ipc.hv_os_target_recv(bitcast[Ptr[U8]](&resp), sizeof[ipc.IpcResp]().to_u32) != 0
    return 0xFFFF
  end
  resp.err_code
end

def send_stream_chunk(intent_id: U32, final_flag: U32) -> U16
  shm = ipc.hv_os_shm_ptr()
  j: Usize = 0
  while j < 1024
    shm[j] = 66
    j += 1
  end
  req = ipc.IpcReq.zero()
  req.op = ipc.IpcOp.stream_write_next.to_u16
  req.intent_id = intent_id
  req.flags = final_flag
  req.data_len = 1024
  resp = ipc.IpcResp.zero()
  if ipc.hv_os_target_send(bitcast[Ptr[U8]](&req), sizeof[ipc.IpcReq]().to_u32) != 0
    return 0xFFFF
  end
  if ipc.hv_os_target_recv(bitcast[Ptr[U8]](&resp), sizeof[ipc.IpcResp]().to_u32) != 0
    return 0xFFFF
  end
  resp.err_code
end

def run_stream_exit_unclean() -> Result[Unit, HvErr]
  with_intent(
    label: "o_su",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |o_ctx|
    Fs.write(o_ctx, "/tmp/hv_e2e38/outer/su_outer.txt", "o")?
    with_intent(
      label: "i_su",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |i_ctx|
      if false
        Fs.write(i_ctx, "/tmp/hv_e2e38/inner/unused_su.txt", "u")?
      end
      rc0 = start_raw_stream(i_ctx.intent_id, 2, "/tmp/hv_e2e38/inner/su_partial.bin")
      if rc0 != HvErr.ok.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_stream_exit_clean_and_mismatch() -> Result[Unit, HvErr]
  with_intent(
    label: "o_sc",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |o_ctx|
    Fs.write(o_ctx, "/tmp/hv_e2e38/outer/sc_outer.txt", "ok-sc")?
    with_intent(
      label: "i_sc",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      auth: CausalAuth.delegated
    ) do |i_ctx|
      while false
        Fs.write(i_ctx, "/tmp/hv_e2e38/inner/unused_sc.txt", "u")?
      end
      rc0 = start_raw_stream(i_ctx.intent_id, 4, "/tmp/hv_e2e38/inner/sc_partial.bin")
      if rc0 != HvErr.ok.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Mismatched intent_id on stream_write_next must abort stream and return intent_violation
      rc_bad = send_stream_chunk(o_ctx.intent_id, 4)
      if rc_bad != HvErr.intent_violation.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Start another partial stream and let clean nested exit abort it without promoting
      rc1 = start_raw_stream(i_ctx.intent_id, 4, "/tmp/hv_e2e38/inner/sc_partial2.bin")
      if rc1 != HvErr.ok.to_u16
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def run_stream_revoke() -> Result[Unit, HvErr]
  with_intent(
    label: "o_sr",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/hv_e2e38/outer/",
    max_ops: 4,
    auth: CausalAuth.delegated
  ) do |o_ctx|
    Fs.write(o_ctx, "/tmp/hv_e2e38/outer/sr_outer.txt", "sr-o")?
    with_intent(
      label: "i_sr",
      caps: [Cap.fs_write],
      mode: EffectMode.staged,
      path_prefix: "/tmp/hv_e2e38/inner/",
      max_ops: 4,
      max_entropy_delta: 2.5,
      auth: CausalAuth.delegated
    ) do |i_ctx|
      buf = Array[U8].new()
      k: Usize = 0
      while k < 196608
        if k >= 140000 and k < 141024
          buf.push((((k * 73) ^ (k >> 3) ^ 0x5A) & 0xFF).to_u8)
        else
          buf.push(65)
        end
        k += 1
      end
      Fs.write_bytes(i_ctx, "/tmp/hv_e2e38/inner/sr_hi.bin", buf.as_slice)?
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_stream_exit_unclean()
  when .err(e)
    if e != HvErr.io_error
      puts("SU_ERR=#{e.to_u16}")
      return 1
    end
  when .ok(_)
    puts("SU_UNEXPECTED_OK")
    return 1
  end
  match run_stream_exit_clean_and_mismatch()
  when .err(e)
    puts("SC_ERR=#{e.to_u16}")
    return 1
  when .ok(_)
  end
  match run_stream_revoke()
  when .err(e)
    if e == HvErr.revoked
      puts("NESTED_STREAM_ABORT_OK")
      return 0
    end
    puts("SR_ERR=#{e.to_u16}")
    1
  when .ok(_)
    puts("SR_UNEXPECTED_OK")
    1
  end
end
EOF
"$HVC" build --allow-trusted-ffi /tmp/hv_e2e38/nested_stream_abort.hlv -o /tmp/hv_e2e38/nested_stream_abort
/tmp/hv_e2e38/nested_stream_abort | grep -q "NESTED_STREAM_ABORT_OK"
if [ -e /tmp/hv_e2e38/outer/su_outer.txt ] || [ -e /tmp/hv_e2e38/inner/su_partial.bin ] || [ -e /tmp/hv_e2e38/inner/sc_partial.bin ] || [ -e /tmp/hv_e2e38/inner/sc_partial2.bin ] || [ -e /tmp/hv_e2e38/outer/sr_outer.txt ] || [ -e /tmp/hv_e2e38/inner/sr_hi.bin ]; then
  echo "FAIL: interrupted streaming write leaked/promoted file(s)"
  exit 1
fi
grep -q "^ok-sc$" /tmp/hv_e2e38/outer/sc_outer.txt
assert_no_stages_38 "nested_stream_abort"

rm -rf /tmp/hv_e2e38
echo "E2E38_NESTED_INTENT_CLEANUP_OK"

echo "ALL E2E DUAL-PLANE TESTS PASSED"

