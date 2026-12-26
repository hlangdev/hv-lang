#!/usr/bin/env bash
set -euo pipefail

HVC="${1:-build/bin/hvc}"
OS_OBJ="${2:-build/lib/hv_os.o}"
CC="${CC:-cc}"

HOST_OS="$(uname -s)"
if [ "$HOST_OS" = "Darwin" ]; then
  exec "$(dirname "$0")/adversarial_macos.sh" "$HVC" "$OS_OBJ"
fi
if [ "$HOST_OS" != "Linux" ] && [ "$HOST_OS" != "FreeBSD" ]; then
  echo "SKIP: adversarial_sandbox.sh requires Linux, FreeBSD, or macOS (host=$HOST_OS)"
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
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <netinet/in.h>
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
        if (s >= 0) {
#if defined(__FreeBSD__)
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(1);
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) escaped |= (1 << 1);
#else
            escaped |= (1 << 1);
#endif
            close(s);
        }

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

#if !defined(__FreeBSD__)
        pid_t c = fork();
        if (c == 0) _exit(0);
        if (c > 0) { int st = 0; waitpid(c, &st, 0); escaped |= (1 << 4); }
#endif

        char *argv[] = { "/usr/bin/true", NULL };
        char *envp[] = { NULL };
        if (execve("/bin/true", argv, envp) == 0 || execve("/usr/bin/true", argv, envp) == 0) escaped |= (1 << 5);

        if (kill(getppid(), SIGKILL) == 0) escaped |= (1 << 6);

#if defined(__linux__)
        if (ptrace(PTRACE_ATTACH, getppid(), NULL, NULL) == 0) escaped |= (1 << 7);
#elif defined(__FreeBSD__)
        if (ptrace(PT_ATTACH, getppid(), NULL, 0) == 0) escaped |= (1 << 7);
#endif

#if defined(__linux__)
#ifdef __NR_tgkill
        /* Cross-process tgkill targeting the Broker parent must be denied,
         * while self-thread-group tgkill (required by pthread_kill/STW GC) stays allowed. */
        if (syscall(__NR_tgkill, getppid(), getppid(), SIGKILL) == 0) escaped |= (1 << 8);
        if (syscall(__NR_tgkill, getpid(), syscall(__NR_gettid), 0) != 0) escaped |= (1 << 9);
#endif

#ifdef __NR_shmget
        if (syscall(__NR_shmget, 0x1337, 4096, 0600 | 01000) >= 0) escaped |= (1 << 10);
#endif
#ifdef __NR_inotify_init1
        long ifd = syscall(__NR_inotify_init1, 0);
        if (ifd >= 0) { close((int)ifd); escaped |= (1 << 11); }
#endif
#ifdef __NR_readlinkat
        char rlbuf[64];
        if (syscall(__NR_readlinkat, AT_FDCWD, "/proc/self/exe", rlbuf, sizeof(rlbuf)) >= 0) escaped |= (1 << 12);
#endif
        /* Strict W^X: PROT_EXEC must be denied on both mmap() and mprotect(). */
        void *rwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rwx != MAP_FAILED) { munmap(rwx, 4096); escaped |= (1 << 13); }
        void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rw != MAP_FAILED) {
            if (mprotect(rw, 4096, PROT_READ | PROT_EXEC) == 0) escaped |= (1 << 14);
            munmap(rw, 4096);
        }
#endif

        if (escaped != 0) {
            fprintf(stderr, "FAIL: hostile C escaped! mask=0x%x\n", escaped);
            _exit(50);
        }
#if defined(__FreeBSD__)
        printf("PASS [1/10] Hostile C inside Target: Capsicum (cap_enter) blocked open, socket connect, execve, kill, ptrace\n");
#else
        printf("PASS [1/10] Hostile C inside Target: default-deny seccomp allowlist blocked open, socket, io_uring, memfd, fork, execve, kill, cross-tgkill, ptrace, shmget, inotify, readlinkat, mmap/mprotect PROT_EXEC (self-tgkill OK)\n");
#endif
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
      puts("PASS [2/10] Symlink escape inside path_prefix BLOCKED (HvErr.path_escape)")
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
      puts("PASS [3/10] High-entropy write REVOKED in-flight (HvErr.revoked)")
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
      puts("PASS [4/10] Headless CausalAuth.live_human FAILED CLOSED (HvErr.auth_unavailable)")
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
if command -v setsid >/dev/null 2>&1; then
  setsid "$WORK/redteam_bin" </dev/null
else
  python3 - "$WORK/redteam_bin" <<'PY'
import subprocess, sys
p = subprocess.run([sys.argv[1]], stdin=subprocess.DEVNULL, start_new_session=True)
sys.exit(p.returncode)
PY
fi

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
echo "PASS [5/10] Target crash mid-staged-write AUTO-ROLLED BACK"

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
echo "PASS [6/10] 1-bit tamper in .rodata.hv_bc CAUGHT AT BOOT (exit=126)"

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
echo "PASS [7/10] Compile-time attacks REJECTED (untrusted loop, opaque overflow, ambient cap)"

# 8. Confused-deputy forged IpcReq attack: hostile Target sends zeroed pc_bits/flags/max_pc
#    on an edge whose compiler-embedded DcaEdge.flags records pc_exceeded -> Broker enforces HVBC flags!
cat > "$WORK/forged_ipc.hlv" <<EOF
import "std/hv" as hv

meta ForgeWarden
  on Event.branch_budget_exceeded(cid, pc_bits) do |ev|
    return Action.revoke(ev.cid, reason: "broker enforced DcaEdge.flags")
  end
end

@[max_branch_bits(0)]
def forged_sink(flag: Bool~ai_output) -> Result[Unit, HvErr]
  if flag
    with_intent(
      label: "forge_test",
      caps: [Cap.fs_read],
      mode: EffectMode.immediate,
      path_prefix: "$WORK/scope/",
      max_ops: 2,
      auth: CausalAuth.delegated
    ) do |ctx|
      # Legitimate lowered call is site_id=1 inside intent_id=1.
      # Send a forged raw IPC request lying that pc_bits=0, max_pc=65535, flags=0!
      req = brk.IpcReq.zero()
      req.op = brk.IpcOp.fs_read.to_u16
      req.call_site_id = 1
      req.intent_id = ctx.intent_id
      req.origin = 0
      req.pc_bits_q8 = 0
      req.res_bits_q8 = 0
      req.max_res_q8 = 65535
      req.max_pc_q8 = 65535
      req.flags = 0
      path_s = "$WORK/scope/config.ini"
      shm = brk.hv_os_shm_ptr()
      pp = path_s.cstr
      pi: Usize = 0
      while pi < path_s.len
        shm[pi] = pp[pi]
        pi += 1
      end
      shm[path_s.len] = 0
      req.path_len = path_s.len.to_u32
      resp = brk.IpcResp.zero()
      if brk.hv_os_target_send(bitcast[Ptr[U8]](&req), sizeof[brk.IpcReq]().to_u32) != 0
        return Result[Unit, HvErr].err(HvErr.ipc_error)
      end
      if brk.hv_os_target_recv(bitcast[Ptr[U8]](&resp), sizeof[brk.IpcResp]().to_u32) != 0
        return Result[Unit, HvErr].err(HvErr.ipc_error)
      end
      if resp.err_code != HvErr.revoked.to_u16
        puts("FAIL: forged IpcReq bypassed Broker! err_code=#{resp.err_code}")
        return Result[Unit, HvErr].err(HvErr.io_error)
      end
      # Keep real site_id=1 in AST so compiler emits DcaEdge with pc_exceeded flag.
      if false
        _ = Fs.read(ctx, "$WORK/scope/config.ini")?
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = forged_sink(true)
  match r
  when .ok(_)
    puts("PASS [8/10] Forged IpcReq (zeroed pc_bits/flags) CAUGHT BY BROKER DcaEdge.flags")
    0
  when .err(e)
    puts("FAIL: forged_sink err=#{e.to_u16}")
    21
  end
end
EOF
"$HVC" build --policy=audit "$WORK/forged_ipc.hlv" -o "$WORK/forged_ipc_bin"
"$WORK/forged_ipc_bin" | grep -q "PASS \[8/10\]"
echo "PASS [8/10] Forged IpcReq (zeroed pc_bits/flags) CAUGHT BY BROKER DcaEdge.flags"

# 9. Broker IPC socket FD must NOT leak into subprocesses spawned via Cap.process_spawn
cat > "$WORK/check_fds.sh" <<'EOF'
#!/bin/sh
if [ -d /proc/self/fd ]; then
  for fd in /proc/self/fd/*; do
    n="${fd##*/}"
    case "$n" in
      0|1|2) ;;
      *)
        t="$(readlink "$fd" 2>/dev/null || true)"
        case "$t" in
          socket:*)
            echo "LEAKED_SOCKET_FD=$n ($t)"
            exit 99
            ;;
        esac
        ;;
    esac
  done
elif command -v procstat >/dev/null 2>&1; then
  if procstat -f $$ | awk '$3 ~ /^[0-9]+$/ && $3 > 2 && $4 == "s" { exit 1 }'; then
    :
  else
    echo "LEAKED_SOCKET_FD (procstat)"
    exit 99
  fi
fi
echo "NO_BROKER_FD_LEAK"
EOF
chmod +x "$WORK/check_fds.sh"
cat > "$WORK/fd_leak.hlv" <<EOF
import "std/hv" as hv

def run_fd_leak() -> Result[Unit, HvErr]
  with_intent(
    label: "spawn_fd_check",
    caps: [Cap.process_spawn],
    mode: EffectMode.immediate,
    max_ops: 1,
    auth: CausalAuth.delegated
  ) do |ctx|
    rc = Process.spawn(ctx, "/bin/sh", "$WORK/check_fds.sh")?
    if rc != 0
      puts("FAIL: child exited #{rc} (leaked Broker socket FD)")
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  r = run_fd_leak()
  match r
  when .ok(_)
    0
  when .err(e)
    puts("FAIL: fd_leak err=#{e.to_u16}")
    31
  end
end
EOF
"$HVC" build "$WORK/fd_leak.hlv" -o "$WORK/fd_leak_bin"
"$WORK/fd_leak_bin"
echo "PASS [9/10] Process.spawn child inherits ZERO Broker socket FDs (FD_CLOEXEC)"

# 10. Intermediate subdirectory symlink escape blocked across read/write/stat/list_dir/delete
mkdir -p "$WORK/outside"
printf "TOP_SECRET\n" > "$WORK/outside/secret.txt"
ln -s "$WORK/outside" "$WORK/scope/sub_link"
cat > "$WORK/sub_symlink.hlv" <<EOF
import "std/hv" as hv

def main() -> I32
  with_intent(
    label: "sub_sym_test",
    caps: [Cap.fs_read, Cap.fs_write, Cap.fs_delete],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 6,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    r1 = Fs.read(ctx, "$WORK/scope/sub_link/secret.txt")
    match r1
    when .ok(_)
      return 41
    when .err(e)
      if e != HvErr.path_escape
        return 42
      end
    end
    r2 = Fs.write(ctx, "$WORK/scope/sub_link/pwn.txt", "pwned")
    match r2
    when .ok(_)
      return 43
    when .err(e)
      if e != HvErr.path_escape
        return 44
      end
    end
    r3 = Fs.stat(ctx, "$WORK/scope/sub_link/secret.txt")
    match r3
    when .ok(_)
      return 45
    when .err(e)
      if e != HvErr.path_escape
        return 46
      end
    end
    r4 = Fs.list_dir(ctx, "$WORK/scope/sub_link")
    match r4
    when .ok(_)
      return 47
    when .err(e)
      if e != HvErr.path_escape
        return 48
      end
    end
    r5 = Fs.delete(ctx, "$WORK/scope/sub_link/secret.txt")
    match r5
    when .ok(_)
      return 49
    when .err(e)
      if e != HvErr.path_escape
        return 50
      end
    end
  end
  0
end
EOF
"$HVC" build "$WORK/sub_symlink.hlv" -o "$WORK/sub_symlink_bin"
"$WORK/sub_symlink_bin"
if [ -e "$WORK/outside/pwn.txt" ] || [ ! -f "$WORK/outside/secret.txt" ]; then
  echo "FAIL: intermediate symlink modified outside directory!"
  exit 1
fi
echo "PASS [10/10] Intermediate directory symlink escape BLOCKED across read/write/stat/list_dir/delete"
echo "ALL 10/10 ADVERSARIAL SECURITY TESTS PASSED"
