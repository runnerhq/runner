#Requires -Version 5.1
<#
.SYNOPSIS
  Installs the runner Windows Tier-3 binary (no admin required).
.PARAMETER Version
  Release tag (`vX.Y.Z` or `X.Y.Z`). Empty installs the pinned v2.32.0 release.
.EXAMPLE
  .\install.ps1 -Version v2.32.0
#>
param([string]$Version = "2.32.0")
$ErrorActionPreference = 'Stop'
$repo = 'runnerhq/runner'
if ([string]::IsNullOrWhiteSpace($Version)) {
  $Version = "2.32.0"
}
$normalized = $Version.Trim()
if ($normalized -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+$') {
  throw "Version must look like vX.Y.Z (got $Version)"
}
if (-not $normalized.StartsWith('v')) { $normalized = "v$normalized" }
$tag = $normalized
$dir = Join-Path $env:LOCALAPPDATA 'runner'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$exe = Join-Path $dir 'runner.exe'
$stage = Join-Path $dir 'runner.exe.download'
Invoke-WebRequest "https://github.com/$repo/releases/download/$tag/runner-windows-x86_64.exe" -OutFile $stage
# Fetch the sidecar to a file: `.Content` is a byte array (not a
# string) when the response content-type isn't text, and `[byte]`
# has no `.Split` (PowerShell 7 member enumeration fails loudly).
$shaFile = Join-Path $dir 'runner.exe.sha256'
Invoke-WebRequest "https://github.com/$repo/releases/download/$tag/runner-windows-x86_64.exe.sha256" -OutFile $shaFile
$want = (Get-Content $shaFile -Raw).Split()[0]
$got = (Get-FileHash $stage -Algorithm SHA256).Hash.ToLower()
if ($got -ne $want.ToLower()) {
  Remove-Item -Force $stage
  throw "SHA-256 mismatch for runner.exe"
}
Move-Item -Force $stage $exe
$path = [Environment]::GetEnvironmentVariable('PATH', 'User')
if ([string]::IsNullOrEmpty($path)) {
  [Environment]::SetEnvironmentVariable('PATH', $dir, 'User')
} elseif ($path -notlike "*$dir*") {
  [Environment]::SetEnvironmentVariable('PATH', "$path;$dir", 'User')
}
Write-Output 'runner installed. Please restart your terminal.'
