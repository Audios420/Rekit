<#
.SYNOPSIS
  Build rekit and its Windows installer.

.DESCRIPTION
  1. cargo build --release --features disasm   (skip with -SkipBuild)
  2. checks that the new rekit.exe runs
  3. compiles installer\rekit.iss with Inno Setup 6, passing the version from Cargo.toml

  Output: installer\output\rekit-<version>-setup-x64.exe

  Needs: Rust (https://rustup.rs) and Inno Setup 6
  (https://jrsoftware.org/isinfo.php, or: winget install JRSoftware.InnoSetup).
  Works in Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File installer\build.ps1
#>
param(
    [switch]$SkipBuild,   # use the rekit.exe already in target\release
    [switch]$NoDisasm,    # build without the disassembler (no functions/disasm/cfg)
    [switch]$Test,        # run cargo test before building
    [switch]$NoDesktop,   # leave out the desktop window (desktop/, Tauri)
    [switch]$NoEngine     # leave out the built-in decompiler (engine/)
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$m = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $m) { throw 'Could not read the version from Cargo.toml' }
$version = $m.Matches[0].Groups[1].Value
Write-Host "rekit $version" -ForegroundColor Cyan

$features = @()
if (-not $NoDisasm) { $features = @('--features', 'disasm') }

if ($Test) {
    Write-Host '== cargo test' -ForegroundColor Cyan
    & cargo test --release @features
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
}
if (-not $SkipBuild) {
    Write-Host '== cargo build --release' -ForegroundColor Cyan
    & cargo build --release @features
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
}

if (-not $NoDesktop -and -not $SkipBuild) {
    # The window (Tauri). First build downloads its libraries: a few minutes.
    Write-Host '== cargo build --release (desktop window)' -ForegroundColor Cyan
    # Where the window looks for new releases: this clone's GitHub repo, unless
    # REKIT_UPDATE_REPO is already set. No GitHub remote: update checks are off.
    if (-not $env:REKIT_UPDATE_REPO) {
        $remote = try { (& git -C $root remote get-url origin 2>$null) } catch { $null }
        if ($remote -match 'github\.com[:/]([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(\.git)?/?$') {
            $env:REKIT_UPDATE_REPO = "$($Matches[1])/$($Matches[2])"
        }
    }
    if ($env:REKIT_UPDATE_REPO) { Write-Host "   update checks: github.com/$($env:REKIT_UPDATE_REPO)/releases" }
    else { Write-Host '   update checks: off (no GitHub remote; set REKIT_UPDATE_REPO=owner/name to turn them on)' }
    Push-Location (Join-Path $root 'desktop')
    & cargo build --release
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -ne 0) { throw 'desktop window build failed (use -NoDesktop to build without it)' }
}
if (-not $NoEngine -and -not $SkipBuild) {
    # Ghidra's C++ decompiler, compiled with MSVC. First build: a few minutes.
    Write-Host '== cargo build --release (built-in decompiler)' -ForegroundColor Cyan
    Push-Location (Join-Path $root 'engine')
    & cargo build --release
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -ne 0) { throw 'built-in decompiler build failed (use -NoEngine to build without it)' }
}
$engineExe = Join-Path $root 'engine\target\release\rekit-decomp.exe'
if (-not $NoEngine -and -not (Test-Path $engineExe)) { throw "Missing $engineExe. Build it, or pass -NoEngine." }
$desktopExe = Join-Path $root 'desktop\target\release\rekit-desktop.exe'
if (-not $NoDesktop -and -not (Test-Path $desktopExe)) { throw "Missing $desktopExe. Build it, or pass -NoDesktop." }
if ($NoDesktop -and (Test-Path $desktopExe)) { Write-Host 'note: an old desktop build exists and will be included; delete desktop\target to leave it out' }

$exe = Join-Path $root 'target\release\rekit.exe'
if (-not (Test-Path $exe)) { throw "Missing $exe. Build first, or drop -SkipBuild." }
$reported = & $exe version
if ($LASTEXITCODE -ne 0) { throw 'The built rekit.exe does not run' }
Write-Host "built: $reported"

# Find the Inno Setup compiler.
$iscc = $null
$cmd = Get-Command 'iscc.exe' -ErrorAction SilentlyContinue
if ($cmd) { $iscc = $cmd.Source }
if (-not $iscc) {
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    )
    foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { $iscc = $c; break } }
}
if (-not $iscc) {
    throw 'Inno Setup 6 not found. Install it with: winget install JRSoftware.InnoSetup'
}

Write-Host "== $iscc" -ForegroundColor Cyan
& $iscc "/DAppVersion=$version" (Join-Path $PSScriptRoot 'rekit.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }

$out = Join-Path $PSScriptRoot "output\rekit-$version-setup-x64.exe"
if (-not (Test-Path $out)) { throw "Installer was not produced at $out" }
$hash = (Get-FileHash -Algorithm SHA256 $out).Hash.ToLower()
"$hash  rekit-$version-setup-x64.exe" | Set-Content -Encoding ascii "$out.sha256"
Write-Host ''
Write-Host "Installer: $out" -ForegroundColor Green
Write-Host "SHA-256:   $hash"
