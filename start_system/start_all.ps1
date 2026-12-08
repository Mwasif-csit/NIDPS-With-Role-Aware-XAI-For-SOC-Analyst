param(
    [switch]$Check,
    [switch]$NoSuricata,
    [string]$Interface = "auto",
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$AppScript = Join-Path $PSScriptRoot "app.py"

if (-not (Test-Path $PythonExe)) {
    Write-Error "Project Python venv not found at $PythonExe"
    exit 1
}

$argsList = @($AppScript, "--interface", $Interface, "--port", $Port.ToString())
if ($Check) { $argsList += "--check" }
if ($NoSuricata) { $argsList += "--no-suricata" }

& $PythonExe @argsList
exit $LASTEXITCODE
