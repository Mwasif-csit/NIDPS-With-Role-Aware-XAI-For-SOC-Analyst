[CmdletBinding()]
param(
    [switch]$RunBackup,
    [switch]$VerifyRestore,
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
)

$ErrorActionPreference = "Stop"
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Python virtual environment not found at $PythonExe"
}

Push-Location $RepoRoot
try {
    if ($RunBackup) {
        Write-Host "Running SQLite online backup..." -ForegroundColor Cyan
        & $PythonExe -m nidps_pipeline.soc_dashboard.backup
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    if ($VerifyRestore) {
        Write-Host "Verifying backup restore in isolated temp directory..." -ForegroundColor Cyan
        & $PythonExe -m nidps_pipeline.soc_dashboard.restore_verify
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    Write-Host "Running Defense Guard production preflight..." -ForegroundColor Cyan
    & $PythonExe -m nidps_pipeline.soc_dashboard.preflight
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
