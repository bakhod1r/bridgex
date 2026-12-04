# bridgex client installer for Windows (PowerShell 5.1+).
#   irm https://bakhod1r.github.io/bridgex/install.ps1 | iex
# Env: BRIDGEX_VERSION=v0.1.0  BRIDGEX_DIR=C:\path  BRIDGEX_BASE_URL=<mirror>
$ErrorActionPreference = 'Stop'
# TODO(owner): paste the minisign PUBLIC key (base64 line starting with RW) after `minisign -G`; see README.
# Empty = signature check skipped. Windows has no minisign by default, so a configured key is only enforced
# when minisign.exe is on PATH.
$minisignPubKey = if ($env:BRIDGEX_MINISIGN_PUBKEY) { $env:BRIDGEX_MINISIGN_PUBKEY } else { '' }
$repo = 'bakhod1r/bridgex'
$version = if ($env:BRIDGEX_VERSION) { $env:BRIDGEX_VERSION } else { 'latest' }
$name = 'bridgex-x86_64-pc-windows-msvc.zip'
$base = if ($env:BRIDGEX_BASE_URL) { $env:BRIDGEX_BASE_URL }
        elseif ($version -eq 'latest') { "https://github.com/$repo/releases/latest/download" }
        else { "https://github.com/$repo/releases/download/$version" }
$dir = if ($env:BRIDGEX_DIR) { $env:BRIDGEX_DIR } else { Join-Path $env:LOCALAPPDATA 'bridgex\bin' }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("bridgex-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
Write-Host "downloading $name ($version)"
Invoke-WebRequest "$base/$name" -OutFile (Join-Path $tmp $name)
Invoke-WebRequest "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
if ($minisignPubKey -and (Get-Command minisign -ErrorAction SilentlyContinue)) {
  Invoke-WebRequest "$base/SHA256SUMS.minisig" -OutFile (Join-Path $tmp 'SHA256SUMS.minisig')
  & minisign -Vqm (Join-Path $tmp 'SHA256SUMS') -x (Join-Path $tmp 'SHA256SUMS.minisig') -P $minisignPubKey
  if ($LASTEXITCODE -ne 0) { throw 'SHA256SUMS signature INVALID, refusing to install' }
  Write-Host 'SHA256SUMS signature OK'
} else {
  Write-Host 'note: signature check skipped (no key configured or minisign not installed); checksum only'
}
$want = (Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { $_ -match [regex]::Escape($name) + '$' } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
if (-not $want) { throw "$name is not listed in SHA256SUMS" }
$got = (Get-FileHash (Join-Path $tmp $name) -Algorithm SHA256).Hash.ToLower()
if ($got -ne $want.ToLower()) { throw 'checksum mismatch, refusing to install' }

Expand-Archive (Join-Path $tmp $name) -DestinationPath $tmp -Force
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$src = Join-Path $tmp 'bridgex-x86_64-pc-windows-msvc'
Copy-Item (Join-Path $src 'bridgex.exe') $dir -Force
if (Test-Path (Join-Path $src 'bridgex-debug.exe')) { Copy-Item (Join-Path $src 'bridgex-debug.exe') $dir -Force }
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $dir) {
  [Environment]::SetEnvironmentVariable('Path', "$userPath;$dir", 'User')
  Write-Host "added $dir to your PATH (restart the terminal)"
}
Write-Host "installed: $dir\bridgex.exe"
Write-Host 'next:  bridgex auth <token> --server your.server:4321'
