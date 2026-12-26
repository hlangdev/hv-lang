#!/usr/bin/env bash
set -euo pipefail

HVC="${1:-build/bin/hvc}"
OS_OBJ="${2:-build/lib/hv_os.o}"
CC="${CC:-cc}"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "SKIP: adversarial_macos.sh requires macOS Seatbelt (host=$(uname -s))"
  exit 0
fi

# Canonicalize temp root because /tmp is a symlink to /private/tmp on macOS.
WORK="$(python3 -c 'import os, tempfile; print(os.path.realpath(tempfile.mkdtemp(prefix="hv_macos_redteam_")))')"
trap 'rm -rf "$WORK"' EXIT

echo "============================================================"
echo "  HV (hv-lang) macOS Seatbelt Adversarial Security Suite"
echo "============================================================"

# 1. Hostile C FFI inside locked-down Target (macOS Seatbelt default-deny)
cat > "$WORK/hostile_macos.c" <<'EOF'
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

extern int32_t hv_os_ipc_init(void);
extern int32_t hv_os_fork_target(void);
extern int32_t hv_os_lockdown_target(void);
extern int32_t hv_os_wait_target(void);

/* Standalone C test does not link the H runtime; stub unused TLS symbols referenced by hv_os.o. */
void *hl_tls_connect(int64_t fd, const char *host, int32_t insecure, char *err_buf, size_t err_cap) {
    (void)fd; (void)host; (void)insecure; (void)err_buf; (void)err_cap; return NULL;
}
int64_t hl_tls_write(void *conn, const uint8_t *buf, size_t len) { (void)conn; (void)buf; (void)len; return -1; }
int64_t hl_tls_read(void *conn, uint8_t *buf, size_t len) { (void)conn; (void)buf; (void)len; return -1; }
void hl_tls_close(void *conn) { (void)conn; }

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
            /* Seatbelt denies network-outbound/inbound even if socket() allocates an unconnected FD. */
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_port = htons(1);
            sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) escaped |= (1 << 1);
            sin.sin_port = 0;
            if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) escaped |= (1 << 1);
            close(s);
        }

        pid_t c = fork();
        if (c == 0) _exit(0);
        if (c > 0) { int st = 0; waitpid(c, &st, 0); escaped |= (1 << 2); }

        char *argv[] = { "/usr/bin/true", NULL };
        char *envp[] = { NULL };
        if (execve("/usr/bin/true", argv, envp) == 0) escaped |= (1 << 3);

        if (kill(getppid(), SIGKILL) == 0) escaped |= (1 << 4);

        if (escaped != 0) {
            fprintf(stderr, "FAIL: hostile C escaped macOS Seatbelt! mask=0x%x\n", escaped);
            _exit(50);
        }
        printf("PASS [1/9] Hostile C inside Target: Seatbelt (target self) blocked open, socket connect/bind, fork, execve, kill(ppid)\n");
        fflush(stdout);
        _exit(0);
    }
    return hv_os_wait_target();
}
EOF
"$CC" -std=c11 -O2 "$WORK/hostile_macos.c" "$OS_OBJ" -o "$WORK/hostile_macos"
"$WORK/hostile_macos"

# 2-4. Symlink escape, intermediate symlink escape, ransomware revocation, headless live_human
mkdir -p "$WORK/scope" "$WORK/outside"
printf "original=safe\n" > "$WORK/scope/config.ini"
printf "OUTSIDE_SECRET\n" > "$WORK/outside/secret.txt"
ln -s "$WORK/outside/secret.txt" "$WORK/scope/evil_symlink"
ln -s "$WORK/outside" "$WORK/scope/sub_link"

cat > "$WORK/redteam_macos.hlv" <<EOF
import "std/hv" as hv

meta MacWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "entropy spike")
  end
  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA violation")
  end
end

def make_cipher() -> String
  buf = Array[U8].new()
  i: Usize = 0
  while i < 256
    buf.push(((i * 97 + 13) & 0xFF).to_u8)
    i += 1
  end
  buf.as_slice.to_string
end

def test_symlinks() -> Result[Unit, HvErr]
  with_intent(
    label: "sym",
    caps: [Cap.fs_read, Cap.fs_write, Cap.fs_delete],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 6,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    match Fs.read(ctx, "$WORK/scope/evil_symlink")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    match Fs.read(ctx, "$WORK/scope/sub_link/secret.txt")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    match Fs.write(ctx, "$WORK/scope/sub_link/pwn.txt", "pwned")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_ransom() -> Result[Unit, HvErr]
  enc = make_cipher()
  with_intent(
    label: "ransom",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 2,
    max_entropy_delta: 1.4,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write(ctx, "$WORK/scope/config.ini", enc)?
    commit_intent(ctx)?
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def test_live_human() -> Result[Unit, HvErr]
  with_intent(
    label: "human",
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
  match test_symlinks()
  when .err(e)
    puts("FAIL_SYM: #{e.to_u16}")
    return 11
  when .ok(_)
    puts("PASS [2/9] Leaf & intermediate symlink escapes BLOCKED (HvErr.path_escape)")
  end

  match test_ransom()
  when .err(e)
    if e != HvErr.revoked
      puts("FAIL_RANSOM: #{e.to_u16}")
      return 12
    end
    puts("PASS [3/9] High-entropy staged write REVOKED in-flight (HvErr.revoked)")
  when .ok(_)
    puts("FAIL_RANSOM_OK")
    return 13
  end

  match test_live_human()
  when .err(e)
    if e != HvErr.auth_unavailable
      puts("FAIL_HUMAN: #{e.to_u16}")
      return 14
    end
    puts("PASS [4/9] Headless CausalAuth.live_human FAILED CLOSED (HvErr.auth_unavailable)")
  when .ok(_)
    puts("FAIL_HUMAN_OK")
    return 15
  end
  0
end
EOF

"$HVC" keygen -o "$WORK/signer_a.key" > "$WORK/ka.out"
PUB_A="$(awk '/ed25519_pubkey:/ {print $2}' "$WORK/ka.out")"
"$HVC" keygen -o "$WORK/signer_b.key" > "$WORK/kb.out"
PUB_B="$(awk '/ed25519_pubkey:/ {print $2}' "$WORK/kb.out")"

"$HVC" build --attest --attest-key "$WORK/signer_a.key" "$WORK/redteam_macos.hlv" -o "$WORK/redteam_bin"

# Run detached from controlling TTY (setsid via Python) with valid pinned pubkey
HV_TRUST_PUBKEY="$PUB_A" python3 - "$WORK/redteam_bin" <<'PY'
import os, sys, subprocess
p = subprocess.run([sys.argv[1]], stdin=subprocess.DEVNULL, start_new_session=True)
sys.exit(p.returncode)
PY

if [ "$(cat "$WORK/scope/config.ini")" != "original=safe" ]; then
  echo "FAIL: config.ini was modified after revocation!"
  exit 1
fi
if [ -e "$WORK/outside/pwn.txt" ]; then
  echo "FAIL: symlink write escaped scope!"
  exit 1
fi

# 5. Pinned HV_TRUST_PUBKEY mismatch & 1-bit HVBC tamper -> exit 126
set +e
HV_TRUST_PUBKEY="$PUB_B" "$WORK/redteam_bin" >/dev/null 2>&1
RC_PK=$?
set -e
if [ "$RC_PK" -ne 126 ]; then
  echo "FAIL: wrong HV_TRUST_PUBKEY exited with $RC_PK (expected 126)"
  exit 1
fi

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
# Re-sign ad-hoc on macOS arm64 so Mach-O code signature allows exec into _hv_entry,
# verifying _hv_entry catches the HVBC tamper with exit 126!
codesign -f -s - "$WORK/tampered_bin" >/dev/null 2>&1 || true
set +e
"$WORK/tampered_bin" >/dev/null 2>&1
RC_TAMP=$?
set -e
if [ "$RC_TAMP" -ne 126 ]; then
  echo "FAIL: tampered HVBC binary exited with $RC_TAMP (expected 126)"
  exit 1
fi
echo "PASS [5/9] Pinned HV_TRUST_PUBKEY mismatch & 1-bit HVBC tamper caught at boot (exit=126)"

# 6. Crash rollback
cat > "$WORK/crash_macos.hlv" <<EOF
import "std/hv" as hv
def main() -> I32
  with_intent(
    label: "crash",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 2,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    _ = Fs.write(ctx, "$WORK/scope/config.ini", "PARTIAL\n")
    brk.hv_os_exit(42)
  end
  0
end
EOF
"$HVC" build "$WORK/crash_macos.hlv" -o "$WORK/crash_bin"
set +e
"$WORK/crash_bin"
RC_CRASH=$?
set -e
if [ "$RC_CRASH" -ne 42 ] || [ "$(cat "$WORK/scope/config.ini")" != "original=safe" ]; then
  echo "FAIL: crash rollback failed (rc=$RC_CRASH)"
  exit 1
fi
echo "PASS [6/9] Target crash mid-staged-write AUTO-ROLLED BACK"

# 7. Chunked > 128 KiB streaming I/O + signed HVCP ledger checkpoint
cat > "$WORK/chunk_ledger_macos.hlv" <<EOF
import "std/hv" as hv
def run_cl() -> Result[Unit, HvErr]
  big = Array[U8].new()
  i: Usize = 0
  while i < 204800
    big.push((65 + (i % 4)).to_u8)
    i += 1
  end
  with_intent(
    label: "mac_chunk",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$WORK/scope/",
    max_ops: 4,
    max_entropy_delta: 3.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write_bytes(ctx, "$WORK/scope/big.bin", big.as_slice)?
    commit_intent(ctx)?
    got = Fs.read_bytes(ctx, "$WORK/scope/big.bin")?
    if got.len != 204800 or got[0] != 65 or got[204799] != 68
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
def main() -> I32
  match run_cl()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_CL: #{e.to_u16}")
    1
  end
end
EOF
"$HVC" build "$WORK/chunk_ledger_macos.hlv" -o "$WORK/chunk_ledger_bin"
HV_BROKER_KEY_FILE="$WORK/signer_a.key" HV_LEDGER_OUT="$WORK/audit.hvlg" HV_LEDGER_SIGN=1 "$WORK/chunk_ledger_bin"
"$HVC" inspect-ledger --verify --pubkey "$PUB_A" "$WORK/audit.hvlg" | grep -q "checkpoint    : VERIFIED"
echo "PASS [7/9] 200 KiB chunked streaming IPC & signed HVCP ledger checkpoint verified"

# 8. Multi-file .hlv import + hvc run + hvc test
mkdir -p "$WORK/mods"
cat > "$WORK/mods/util.hlv" <<'EOF'
import "std/hv" as hv
@[sanitizer]
def ok_str(s: String~ai_output) -> Result[String~trusted, HvErr]
  if s == "safe"
    return Result[String~trusted, HvErr].ok(s.declassify_trusted)
  end
  Result[String~trusted, HvErr].err(HvErr.sanitize_rejected)
end
EOF
cat > "$WORK/app_test.hlv" <<'EOF'
import "std/hv" as hv
import "mods/util" as u
def test_cross_mod() -> Result[Unit, HvErr]
  v = u.ok_str("safe")?
  if v != "safe"
    return Result[Unit, HvErr].err(HvErr.io_error)
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
EOF
"$HVC" test -I "$WORK" "$WORK/app_test.hlv" | grep -q "1 file(s) passed, 0 file(s) failed"
echo "PASS [8/9] Multi-file .hlv import & hvc test verified on macOS"

# 9. hvc build-guest + hvc inspect-guest
cat > "$WORK/plug.hlv" <<'EOF'
def main() -> I64
  x = 19
  y = 23
  x + y
end
EOF
"$HVC" build-guest "$WORK/plug.hlv" -o "$WORK/plug.hvgm"
"$HVC" inspect-guest "$WORK/plug.hvgm" | grep -q "VERIFIED OK"
echo "PASS [9/9] hvc build-guest & hvc inspect-guest verified on macOS"

echo "ALL 9/9 MACOS ADVERSARIAL SECURITY TESTS PASSED"
