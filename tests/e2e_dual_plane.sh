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
    max_ops: 3,
    auth: CausalAuth.delegated
  ) do |ctx|
    v = Env.get(ctx, "HV_TEST_ENV")?
    if v != "vigil_ok"
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    sig = Crypto.sign(ctx, "audit-record")?
    if sig.len != 64
      return Result[Unit, HvErr].err(HvErr.io_error)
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

echo "ALL E2E DUAL-PLANE TESTS PASSED"

