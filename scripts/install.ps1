# Download, verify SHA-256, and install the prebuilt Windows x86_64 HV ("H Vigil") toolchain.
[CmdletBinding()]
param(
  [string]$Version = $env:HV_VERSION,
  [string]$Prefix = $env:HV_PREFIX,
  [switch]$NoPath
)

$ErrorActionPreference = 'Stop'
$Repo = 'hlangdev/hv-lang'
$Target = 'windows-x86_64'

if (-not [Environment]::Is64BitOperatingSystem) {
  throw "Unsupported Windows architecture: prebuilt releases target 64-bit Windows (x86_64)."
}

if ([string]::IsNullOrWhiteSpace($Prefix)) {
  $baseDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local' }
  $Prefix = Join-Path $baseDir 'hv'
}

function Resolve-LatestTag([string]$Repository) {
  $latestUrl = "https://github.com/$Repository/releases/latest"
  try {
    $req = [System.Net.HttpWebRequest]::Create($latestUrl)
    $req.Method = 'HEAD'
    $req.AllowAutoRedirect = $true
    $req.UserAgent = 'hv-install-ps1'
    $resp = $req.GetResponse()
    try {
      $finalUri = $resp.ResponseUri.AbsoluteUri
    } finally {
      $resp.Close()
    }
    $tag = ($finalUri.TrimEnd('/') -split '/')[-1]
    if ($tag -match '^v[0-9]') { return $tag }
  } catch {
  }

  $apiUrl = "https://api.github.com/repos/$Repository/releases/latest"
  $rel = Invoke-RestMethod -Uri $apiUrl -Headers @{ 'User-Agent' = 'hv-install-ps1' }
  if ($rel -and $rel.tag_name -match '^v[0-9]') {
    return [string]$rel.tag_name
  }
  throw "Failed to resolve latest HV release tag from GitHub."
}

$Tag = if ([string]::IsNullOrWhiteSpace($Version)) {
  Resolve-LatestTag $Repo
} elseif ($Version.StartsWith('v')) {
  $Version
} else {
  "v$Version"
}

$VerNum = $Tag.TrimStart('v')
$Asset = "hv-$VerNum-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("hv-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $TmpRoot | Out-Null

try {
  $ZipPath = Join-Path $TmpRoot $Asset
  $SumsPath = Join-Path $TmpRoot 'SHA256SUMS.txt'
  $ExtractDir = Join-Path $TmpRoot 'extract'

  Write-Host "Downloading HV $Tag ($Target)..."
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
  Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Asset" -OutFile $ZipPath
  Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

  $ExpectedSha = $null
  foreach ($line in (Get-Content -Path $SumsPath)) {
    if ($line -match '^\s*([0-9A-Fa-f]{64})\s+\*?(\./)?(.+?)\s*$') {
      if ($Matches[3] -eq $Asset) {
        $ExpectedSha = $Matches[1].ToLowerInvariant()
        break
      }
    }
  }
  if (-not $ExpectedSha) {
    throw "Checksum entry for '$Asset' not found in SHA256SUMS.txt."
  }

  $ActualSha = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
  if ($ActualSha -ne $ExpectedSha) {
    throw "SHA-256 mismatch for ${Asset}: expected $ExpectedSha, got $ActualSha"
  }

  Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
  $InnerDir = Join-Path $ExtractDir "hv-$VerNum-$Target"
  if (-not (Test-Path (Join-Path $InnerDir 'bin\hvc.exe'))) {
    throw "Unexpected archive layout in $Asset (missing bin\hvc.exe)."
  }

  $BinDir = Join-Path $Prefix 'bin'
  $ShareHv = Join-Path $Prefix 'share\hv-lang'
  if (Test-Path $ShareHv) { Remove-Item -Recurse -Force $ShareHv }
  New-Item -ItemType Directory -Force -Path $Prefix | Out-Null

  Copy-Item -Recurse -Force (Join-Path $InnerDir '*') $Prefix

  if (-not $NoPath) {
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Entries = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
      $Entries = $UserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $NormalizedBin = $BinDir.TrimEnd('\').ToLowerInvariant()
    $HasBin = $false
    foreach ($e in $Entries) {
      if ($e.Trim().TrimEnd('\').ToLowerInvariant() -eq $NormalizedBin) {
        $HasBin = $true
        break
      }
    }
    if (-not $HasBin) {
      $NewUserPath = if ($Entries.Count -gt 0) { ($Entries -join ';') + ';' + $BinDir } else { $BinDir }
      [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
    }
    if (($env:Path -split ';') -notcontains $BinDir) {
      $env:Path = "$BinDir;$env:Path"
    }
  }

  Write-Host "Installed HV $Tag to $Prefix"
  $HvcExe = Join-Path $BinDir 'hvc.exe'
  if (Test-Path $HvcExe) {
    & $HvcExe --version
  }
  Write-Host ""
  Write-Host "Note: 'hvc build' requires the H toolchain (hlc.exe) and Visual Studio Build Tools ('Desktop development with C++')."
  Write-Host "Install H via: irm https://h-lang.dev/install.ps1 | iex"
  if (-not $NoPath) {
    Write-Host "If 'hvc' is not recognized in another window, restart your terminal so the updated User PATH takes effect."
  }
} finally {
  if (Test-Path $TmpRoot) {
    Remove-Item -Recurse -Force $TmpRoot -ErrorAction SilentlyContinue
  }
}
