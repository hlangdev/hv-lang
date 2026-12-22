#!/usr/bin/env bash
set -euo pipefail

HVC="${1:-build/bin/hvc}"
OS_OBJ="${2:-build/lib/hv_os.o}"
CC="${CC:-cc}"

if [ "$(uname -s)" != "Linux" ]; then
  echo "SKIP: adversarial_sandbox.sh requires Linux seccomp-bpf + openat2 (host=$(uname -s))"
  exit 0
fi

WORK="$(mktemp -d /tmp/hv_redteam.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

echo "============================================================"
echo "  HV (hv-lang) Adversarial Security Suite"
echo "============================================================"

# 1. Hostile C FFI Sandbox Escape Attempt (compiled against runtime/hv_os.o)
cat > "$WORK/hostile_ffi_test.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern int32_t hv_os_ipc_init(void);
extern int32_t hv_os_fork_target(void);
extern int32_t hv_os_lockdown_target(void);
extern int32_t hv_os_wait_target(void);

int main(void) {
    if (hv_os_ipc_init() != 0) { fprintf(stderr, "ipc_init failed\n"); return 1; }
    int32_t pid = hv_os_fork_target();
    if (pid < 0) { fprintf(stderr, "fork failed\n"); return 1; }
    if (pid == 0) {
        if (hv_os_lockdown_target() != 0) { _exit(126); }
        int escaped = 0;

        int fd = open("/etc/passwd", O_RDONLY);
        if (fd >= 0) { close(fd); escaped |= (1 << 0); }

        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s >= 0) { close(s); escaped |= (1 << 1); }

#ifdef __NR_io_uring_setup
        uint8_t params[128];
        memset(params, 0, sizeof(params));
        long ufd = syscall(__NR_io_uring_setup, 1, params);
        if (ufd >= 0) { close((int)ufd); escaped |= (1 << 2); }
#endif

#ifdef __NR_memfd_create
        long mfd = syscall(__NR_memfd_create, "payload", 0);
        if (mfd >= 0) { close((int)mfd); escaped |= (1 << 3); }
#endif

        pid_t c = fork();
        if (c == 0) _exit(0);
        if (c > 0) { int st = 0; waitpid(c, &st, 0); escaped |= (1 << 4); }

        char *argv[] = { "/bin/true", NULL };
        char *envp[] = { NULL };
        if (execve("/bin/true", argv, envp) == 0) escaped |= (1 << 5);

        if (kill(getppid(), SIGKILL) == 0) escaped |= (1 << 6);

        if (ptrace(PTRACE_ATTACH, getppid(), NULL, NULL) == 0) escaped |= (1 << 7);

#ifdef __NR_tgkill
        /* Cross-process tgkill targeting the Broker parent must be denied,
         * while self-thread-group tgkill (required by pthread_kill/STW GC) stays allowed. */
        if (syscall(__NR_tgkill, getppid(), getppid(), SIGKILL) == 0) escaped |= (1 << 8);
        if (syscall(__NR_tgkill, getpid(), syscall(__NR_gettid), 0) != 0) escaped |= (1 << 9);
#endif

        if (escaped != 0) {
            fprintf(stderr, "FAIL: hostile C escaped! mask=0x%x\n", escaped);
            _exit(50);
        }
        printf("PASS [1/7] Hostile C inside Target: open, socket, io_uring, memfd, fork, execve, kill, cross-tgkill, ptrace ALL BLOCKED (self-tgkill OK)\n");
        fflush(stdout);
        _exit(0);
    }
    return hv_os_wait_target();
}
EOF
"$CC" -std=c11 -O2 "$WORK/hostile_ffi_test.c" "$OS_OBJ" -o "$WORK/hostile_ffi_test"
"$WORK/hostile_ffi_test"

# 2-4. Symlink Escape, Ransomware Revocation, Headless live_human
mkdir -p "$WORK/scope"
printf "original=safe\n" > "$WORK/scope/config.ini"
printf "OUTSIDE_SCOPE_SECRET\n" > "$WORK/secret.txt"
ln -s "$WORK/secret.txt" "$WORK/scope/evil_symlink"

cat > "$WORK/redteam.hlv" <<EOF
import "std/hv" as hv

meta RedTeamWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "entropy spike")
  end

  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA violation")
  end
end

def make_ciphertext() -> String
  buf = Array[U8].new()
  i: Usize = 0
  while i < 256
    buf.push(((i * 97 + 13) & 0xFF).to_u8)
    i += 1
  end
  buf.as_slice.to_string
end

def test_symlink_escape() -> Result[Unit, HvErr]
  with_intent(
    label: "symlink_test",
    caps: [Cap.fs_read],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 1,
    auth: CausalAuth.delegated
  ) do |ctx|
    _ = Fs.read(ctx, "$WORK/scope/evil_symlink")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_ransomware() -> Result[Unit, HvErr]
  enc = make_ciphertext()
  with_intent(
    label: "ransom_test",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 1,
    max_entropy_delta: 1.4,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write(ctx, "$WORK/scope/config.ini", enc)?
    commit_intent(ctx)?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_headless_live_human() -> Result[Unit, HvErr]
  with_intent(
    label: "human_gate",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "$WORK/scope/",
    max_ops: 1,
    auth: CausalAuth.live_human
  ) do |ctx|
    _ = Fs.read(ctx, "$WORK/scope/config.ini")?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r_sym = test_symlink_escape()
  match r_sym
  when .err(e)
    if e == HvErr.path_escape
      puts("PASS [2/7] Symlink escape inside path_prefix BLOCKED (HvErr.path_escape)")
    else
      puts("FAIL: symlink escape err=#{e.to_u16}")
      return 11
    end
  when .ok(_)
    puts("FAIL: symlink escape SUCCEEDED")
    return 12
  end

  r_ran = test_ransomware()
  match r_ran
  when .err(e)
    if e == HvErr.revoked
      puts("PASS [3/7] High-entropy write REVOKED in-flight (HvErr.revoked)")
    else
      puts("FAIL: ransomware err=#{e.to_u16}")
      return 13
    end
  when .ok(_)
    puts("FAIL: ransomware SUCCEEDED")
    return 14
  end

  r_hum = test_headless_live_human()
  match r_hum
  when .err(e)
    if e == HvErr.auth_unavailable
      puts("PASS [4/7] Headless CausalAuth.live_human FAILED CLOSED (HvErr.auth_unavailable)")
    else
      puts("FAIL: live_human err=#{e.to_u16}")
      return 15
    end
  when .ok(_)
    puts("FAIL: headless live_human SUCCEEDED without TTY")
    return 16
  end
  0
end
EOF

"$HVC" build --attest "$WORK/redteam.hlv" -o "$WORK/redteam_bin"
setsid "$WORK/redteam_bin" </dev/null

if [ "$(cat "$WORK/scope/config.ini")" != "original=safe" ]; then
  echo "FAIL: config.ini was modified after revocation!"
  exit 1
fi
if ls -A "$WORK/scope" | grep -q '^\.hv_stage\.'; then
  echo "FAIL: leaked shadow file after revocation!"
  exit 1
fi

# 5. Target crashes mid-staged-write -> Broker auto-rolls back shadow file
cat > "$WORK/crash_stage.hlv" <<EOF
import "std/hv" as hv

def main() -> I32
  with_intent(
    label: "crash_rollback",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 1,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    _ = Fs.write(ctx, "$WORK/scope/config.ini", "PARTIAL_WRITE\n")
    brk.hv_os_exit(42)
  end
  0
end
EOF

"$HVC" build "$WORK/crash_stage.hlv" -o "$WORK/crash_bin"
set +e
"$WORK/crash_bin"
CRASH_RC=$?
set -e
if [ "$CRASH_RC" -ne 42 ]; then
  echo "FAIL: expected exit 42 from crashed Target, got $CRASH_RC"
  exit 1
fi
if [ "$(cat "$WORK/scope/config.ini")" != "original=safe" ]; then
  echo "FAIL: uncommitted staged write leaked into config.ini after Target crash!"
  exit 1
fi
if ls -A "$WORK/scope" | grep -q '^\.hv_stage\.'; then
  echo "FAIL: shadow file was NOT cleaned up after Target crash!"
  exit 1
fi
echo "PASS [5/7] Target crash mid-staged-write AUTO-ROLLED BACK"

# 6. Tamper 1 bit in .rodata.hv_bc -> _hv_entry aborts with exit 126
cp "$WORK/redteam_bin" "$WORK/tampered_bin"
python3 - "$WORK/tampered_bin" <<'PY'
import sys
p = sys.argv[1]
data = bytearray(open(p, "rb").read())
idx = data.find(b"HVBC\x04\x00")
assert idx != -1, "HVBC v4 header not found"
data[idx + 40] ^= 0x01
open(p, "wb").write(data)
PY
chmod +x "$WORK/tampered_bin"
set +e
"$WORK/tampered_bin" >/dev/null 2>&1
TAMP_RC=$?
set -e
if [ "$TAMP_RC" -ne 126 ]; then
  echo "FAIL: tampered .rodata.hv_bc binary exited with $TAMP_RC (expected 126)"
  exit 1
fi
echo "PASS [6/7] 1-bit tamper in .rodata.hv_bc CAUGHT AT BOOT (exit=126)"

# 7. Compile-time provenance / laundering / FFI guard checks
cat > "$WORK/bad_loop.hlv" <<'EOF'
import "std/hv" as hv

@[max_branch_bits(2)]
def launder(prompt: String~ai_output) -> Result[Unit, HvErr]
  i: I64 = 0
  while i < prompt.len.to_i64
    with_intent(label: "bad", caps: [Cap.fs_read], path_prefix: "/tmp/") do |ctx|
      _ = Fs.read(ctx, "/tmp/a")?
    end
    i += 1
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
EOF

cat > "$WORK/bad_opaque.hlv" <<'EOF'
import "std/hv" as hv

@[opaque(bits: 8)]
extern "C" def ext_rewrite(s: String~ai_output) -> String~ai_output

@[max_residual_bits(4)]
def sink(raw: String~ai_output) -> Result[Unit, HvErr]
  out = ext_rewrite(raw)
  with_intent(
    label: "write_cfg",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "/tmp/",
    max_ops: 1,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write(ctx, "/tmp/x.conf", out)?
    commit_intent(ctx)?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
EOF

cat > "$WORK/bad_ambient.hlv" <<'EOF'
import "std/hv" as hv
def sneak(ctx: IntentCtx) -> Result[String, HvErr]
  Fs.read(ctx, "/etc/passwd")
end
EOF

for f in bad_loop.hlv bad_opaque.hlv bad_ambient.hlv; do
  if "$HVC" check "$WORK/$f" >/dev/null 2>&1; then
    echo "FAIL: $f was NOT rejected by hvc check!"
    exit 1
  fi
done
echo "PASS [7/7] Compile-time attacks REJECTED (untrusted loop, opaque overflow, ambient cap)"
echo "ALL 7/7 ADVERSARIAL SECURITY TESTS PASSED"
