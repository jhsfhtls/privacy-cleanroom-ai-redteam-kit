Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$VenvDir = Join-Path $RepoRoot ".venv"

if (-not (Test-Path $VenvDir)) {
    python -m venv $VenvDir
}

$PythonExe = Join-Path $VenvDir "Scripts\python.exe"
& $PythonExe -m pip install --upgrade pip
& $PythonExe -m pip install -e "$RepoRoot[dev]"

$StateRoot = Join-Path $HOME ".pcr-kit"
New-Item -ItemType Directory -Force -Path (Join-Path $StateRoot "ledger") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $StateRoot "fixtures") | Out-Null

$PcrExe = Join-Path $VenvDir "Scripts\pcr.exe"
& $PcrExe --help | Out-Null
Write-Host "Bootstrap complete. State directory: $StateRoot"
