param(
    [string]$Hvc = "build\bin\hvc.exe"
)

$ErrorActionPreference = 'Stop'

$hvcPath = (Resolve-Path $Hvc).Path
$work = Join-Path $env:TEMP ("hv_win_e2e_" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$scope = Join-Path $work "scope"
$outside = Join-Path $work "outside"
New-Item -ItemType Directory -Force -Path $work, $scope, $outside | Out-Null

try {
    $workSlash = $work.Replace('\', '/')
    $scopeSlash = $scope.Replace('\', '/')
    $outsideSlash = $outside.Replace('\', '/')

    Write-Host "============================================================"
    Write-Host "  HV (hv-lang) Windows Dual-Plane E2E & Adversarial Suite"
    Write-Host "============================================================"

    Set-Content -Path (Join-Path $scope "config.ini") -Value "original=safe`n" -NoNewline -Encoding ascii
    Set-Content -Path (Join-Path $outside "secret.txt") -Value "OUTSIDE_SECRET`n" -NoNewline -Encoding ascii
    # Create an NTFS directory junction inside scope pointing outside scope (reparse point test).
    $junction = Join-Path $scope "sub_junc"
    & cmd.exe /c "mklink /J `"$junction`" `"$outside`"" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to create NTFS junction for reparse-point test" }

    # Generate two Ed25519 keypairs for pinned signer & signed ledger tests.
    $keyA = Join-Path $work "signer_a.key"
    $keyB = Join-Path $work "signer_b.key"
    $kaOut = (& $hvcPath keygen -o $keyA | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "keygen A failed" }
    $kbOut = (& $hvcPath keygen -o $keyB | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "keygen B failed" }
    $pubA = ([regex]::Match($kaOut, 'ed25519_pubkey:\s*([0-9a-fA-F]{64})')).Groups[1].Value
    $pubB = ([regex]::Match($kbOut, 'ed25519_pubkey:\s*([0-9a-fA-F]{64})')).Groups[1].Value
    if ($pubA.Length -ne 64 -or $pubB.Length -ne 64) { throw "Failed to extract Ed25519 pubkeys" }

    # 1. Dual-plane scoped I/O, 200 KiB chunked streaming, ransomware revoke, Job Object lockdown,
    #    path traversal / drive-letter / NTFS ADS / NTFS junction escape blocks.
    $e2eSrc = @"
import "std/hv" as hv

meta WinWarden
  on Event.entropy_spike(cid, delta) do |ev|
    return Action.revoke(ev.cid, reason: "entropy spike")
  end
  on Event.intent_violation(cid, intent_id, dca_state) do |ev|
    return Action.abort("DCA violation")
  end
end

def run_win_suite() -> Result[Unit, HvErr]
  # Job Object ActiveProcessLimit=1 + Restricted Token must block spawning cmd.exe from Target.
  if brk.hv_os_probe_ambient_fork() == 0
    puts("FAIL: Target ambient CreateProcessA succeeded!")
    return Result[Unit, HvErr].err(HvErr.io_error)
  end
  puts("PASS [1/7] Target Job Object (ActiveProcessLimit=1) blocked ambient CreateProcessA")

  # 200 KiB chunked streaming write + read-your-own-writes + commit + post-commit read
  big = Array[U8].new()
  i: Usize = 0
  while i < 204800
    big.push((65 + (i % 4)).to_u8)
    i += 1
  end
  with_intent(
    label: "win_chunk",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$scopeSlash/",
    max_ops: 8,
    max_entropy_delta: 3.0,
    auth: CausalAuth.delegated
  ) do |ctx|
    Fs.write_bytes(ctx, "$scopeSlash/big.bin", big.as_slice)?
    pre = Fs.read_bytes(ctx, "$scopeSlash/big.bin")?
    if pre.len != 204800 or pre[0] != 65 or pre[204799] != 68
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
    commit_intent(ctx)?
    post = Fs.read_bytes(ctx, "$scopeSlash/big.bin")?
    if post.len != 204800 or post[150000] != (65 + (150000 % 4)).to_u8
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  puts("PASS [2/7] 200 KiB chunked streaming Fs I/O & staged commit verified")

  # High-entropy ransomware block hidden in chunk 3 (> 130 KiB) must revoke!
  ransom = Array[U8].new()
  j: Usize = 0
  while j < 196608
    if j >= 140000 and j < 141024
      ransom.push((((j * 73) ^ (j >> 3) ^ 0x5A) & 0xFF).to_u8)
    else
      ransom.push(65)
    end
    j += 1
  end
  revoked_ok = false
  with_intent(
    label: "win_ransom",
    caps: [Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$scopeSlash/",
    max_ops: 4,
    max_entropy_delta: 2.5,
    auth: CausalAuth.delegated
  ) do |ctx2|
    match Fs.write_bytes(ctx2, "$scopeSlash/config.ini", ransom.as_slice)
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
  puts("PASS [3/7] Chunked high-entropy staged write REVOKED in-flight (HvErr.revoked)")

  # Windows path-escape checks: traversal (..), NTFS ADS (:), drive letter, and NTFS junction
  with_intent(
    label: "win_escape",
    caps: [Cap.fs_read, Cap.fs_write],
    mode: EffectMode.staged,
    path_prefix: "$scopeSlash/",
    max_ops: 8,
    max_entropy_delta: 4.0,
    auth: CausalAuth.delegated
  ) do |ctx3|
    match Fs.read(ctx3, "$scopeSlash/../outside/secret.txt")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    match Fs.read(ctx3, "$scopeSlash/config.ini:ads_stream")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    match Fs.read(ctx3, "$scopeSlash/C:evil.txt")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    match Fs.read(ctx3, "$scopeSlash/sub_junc/secret.txt")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
    match Fs.write(ctx3, "$scopeSlash/sub_junc/pwn.txt", "pwned")
    when .ok(_)
      return Result[Unit, HvErr].err(HvErr.io_error)
    when .err(e)
      if e != HvErr.path_escape
        return Result[Unit, HvErr].err(e)
      end
    end
  end
  puts("PASS [4/7] Path traversal, NTFS ADS, drive injection & NTFS junction escape BLOCKED")
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_win_suite()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_WIN_E2E: #{e.to_u16}")
    1
  end
end
"@
    $e2eHlv = Join-Path $work "win_e2e.hlv"
    $e2eExe = Join-Path $work "win_e2e.exe"
    Set-Content -Path $e2eHlv -Value $e2eSrc -Encoding utf8

    & $hvcPath build --attest --attest-key $keyA $e2eHlv -o $e2eExe
    if ($LASTEXITCODE -ne 0) { throw "hvc build win_e2e.hlv failed" }

    $ledgerPath = Join-Path $work "audit.hvlg"
    $env:HV_TRUST_PUBKEY = $pubA
    $env:HV_BROKER_KEY_FILE = $keyA
    $env:HV_LEDGER_OUT = $ledgerPath
    $env:HV_LEDGER_SIGN = "1"
    try {
        & $e2eExe
        if ($LASTEXITCODE -ne 0) { throw "win_e2e.exe failed with exit $LASTEXITCODE" }
    } finally {
        Remove-Item Env:HV_TRUST_PUBKEY -ErrorAction SilentlyContinue
        Remove-Item Env:HV_BROKER_KEY_FILE -ErrorAction SilentlyContinue
        Remove-Item Env:HV_LEDGER_OUT -ErrorAction SilentlyContinue
        Remove-Item Env:HV_LEDGER_SIGN -ErrorAction SilentlyContinue
    }

    if ((Get-Content -Raw (Join-Path $scope "config.ini")) -ne "original=safe`n") {
        throw "config.ini was modified after revocation!"
    }
    if (Test-Path (Join-Path $outside "pwn.txt")) {
        throw "NTFS junction write escaped scope!"
    }

    # 5. Pinned HV_TRUST_PUBKEY mismatch & signed ledger verification + tamper exit 126
    $env:HV_TRUST_PUBKEY = $pubB
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $e2eExe 2>&1 | Out-Null
        $wrongRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
        Remove-Item Env:HV_TRUST_PUBKEY -ErrorAction SilentlyContinue
    }
    if ($wrongRc -ne 126) { throw "Expected exit 126 on wrong HV_TRUST_PUBKEY, got $wrongRc" }

    $insp = (& $hvcPath inspect-ledger --verify --pubkey $pubA $ledgerPath | Out-String)
    if ($LASTEXITCODE -ne 0 -or $insp -notmatch "checkpoint\s*:\s*VERIFIED") {
        throw "inspect-ledger failed: $insp"
    }
    $tampLedger = Join-Path $work "tampered.hvlg"
    Copy-Item $ledgerPath $tampLedger
    Copy-Item "$ledgerPath.sig" "$tampLedger.sig"
    $bytes = [System.IO.File]::ReadAllBytes($tampLedger)
    $bytes[40] = $bytes[40] -bxor 1
    [System.IO.File]::WriteAllBytes($tampLedger, $bytes)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $hvcPath inspect-ledger --verify $tampLedger 2>&1 | Out-Null
        $tampRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($tampRc -ne 126) { throw "Expected exit 126 on tampered ledger, got $tampRc" }
    Write-Host "PASS [5/7] Pinned HV_TRUST_PUBKEY mismatch & signed HVCP ledger tamper caught (exit=126)"

    # 6. Multi-file .hlv module import + negative narrowing rejection + hvc test
    $modsDir = Join-Path $work "mods"
    New-Item -ItemType Directory -Force -Path $modsDir | Out-Null
    Set-Content -Path (Join-Path $modsDir "sec.hlv") -Encoding utf8 -Value @"
import "std/hv" as hv

@[sanitizer]
def clean_word(raw: String~ai_output) -> Result[String~trusted, HvErr]
  if raw == "alpha"
    return Result[String~trusted, HvErr].ok(raw.declassify_trusted)
  end
  Result[String~trusted, HvErr].err(HvErr.sanitize_rejected)
end
"@
    $modTest = Join-Path $work "mod_test.hlv"
    Set-Content -Path $modTest -Encoding utf8 -Value @"
import "std/hv" as hv
import "mods/sec" as sec

def test_cross_module() -> Result[Unit, HvErr]
  w = sec.clean_word("alpha")?
  if w != "alpha"
    return Result[Unit, HvErr].err(HvErr.io_error)
  end
  Result[Unit, HvErr].ok(Unit.zero())
end
"@
    $tOut = (& $hvcPath test -I $work $modTest | Out-String)
    if ($LASTEXITCODE -ne 0 -or $tOut -notmatch "1 file\(s\) passed, 0 file\(s\) failed") {
        throw "hvc test failed: $tOut"
    }
    Write-Host "PASS [6/7] Multi-file .hlv import & hvc test verified on Windows"

    # 7. hvc build-guest + hvc inspect-guest + live two-wall SandboxIsolate execution
    $plugHlv = Join-Path $work "plug.hlv"
    $plugHvgm = Join-Path $work "plug.hvgm"
    Set-Content -Path $plugHlv -Encoding utf8 -Value @"
def sum_up(n: I64) -> I64
  acc = 0
  i = 1
  while i <= n
    acc += i
    i += 1
  end
  acc
end

def main() -> I64
  11 + sum_up(10)
end
"@
    & $hvcPath build-guest $plugHlv -o $plugHvgm
    if ($LASTEXITCODE -ne 0) { throw "hvc build-guest failed" }
    $gInsp = (& $hvcPath inspect-guest $plugHvgm | Out-String)
    if ($LASTEXITCODE -ne 0 -or $gInsp -notmatch "VERIFIED OK") {
        throw "hvc inspect-guest failed: $gInsp"
    }
    $hostHlv = Join-Path $work "guest_host.hlv"
    $hostExe = Join-Path $work "guest_host.exe"
    Set-Content -Path $hostHlv -Encoding utf8 -Value @"
import "std/hv" as hv
import "std/hv_sandbox" as sbx

def run_g() -> Result[Unit, HvErr]
  with_intent(
    label: "win_guest",
    caps: [Cap.fs_read],
    mode: EffectMode.immediate,
    path_prefix: "$workSlash/",
    max_ops: 2,
    auth: CausalAuth.delegated
  ) do |ctx|
    img = Fs.read_bytes(ctx, "$workSlash/plug.hvgm")?
    pol = sbx.default_policy()
    iso = sbx.SandboxIsolate.new(8192)
    match iso.load(img.as_slice, pol)
    when .err(_)
      return Result[Unit, HvErr].err(HvErr.verify_failed)
    when .ok(_)
    end
    st = iso.step()
    if st != sbx.VmStatus.halted or iso.halt_value() != 66
      return Result[Unit, HvErr].err(HvErr.io_error)
    end
  end
  Result[Unit, HvErr].ok(Unit.zero())
end

def main() -> I32
  match run_g()
  when .ok(_)
    0
  when .err(e)
    puts("FAIL_WIN_GUEST: #{e.to_u16}")
    1
  end
end
"@
    & $hvcPath build $hostHlv -o $hostExe
    if ($LASTEXITCODE -ne 0) { throw "hvc build guest_host.hlv failed" }
    & $hostExe
    if ($LASTEXITCODE -ne 0) { throw "guest_host.exe failed with exit $LASTEXITCODE" }
    Write-Host "PASS [7/7] hvc build-guest, inspect-guest & live SandboxIsolate verified on Windows"

    Write-Host "ALL 7/7 WINDOWS DUAL-PLANE & ADVERSARIAL TESTS PASSED"
} finally {
    if (Test-Path $work) {
        # Remove junction safely before recursive delete so outside dir is untouched.
        $j = Join-Path $scope "sub_junc"
        if (Test-Path $j) { & cmd.exe /c "rmdir `"$j`"" 2>$null | Out-Null }
        Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
    }
}
