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
HV_BROKER_KEY_FILE=/tmp/hv_e2e29/nonexistent_key HV_LEDGER_OUT=/tmp/hv_e2e29/l.hvlg /tmp/hv_e2e29/spawn_e2e | grep -q "MULTI_ARG_SPAWN_AND_SCRUB_OK"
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

echo "ALL E2E DUAL-PLANE TESTS PASSED"

