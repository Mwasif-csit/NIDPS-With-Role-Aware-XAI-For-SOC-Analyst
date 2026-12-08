param(
    [string]$Interface = "auto",
    [switch]$TestOnly,
    [int]$DurationSeconds = 0
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$SuricataExe = "C:\Program Files\Suricata\suricata.exe"

if (-not (Test-Path $SuricataExe)) {
    Write-Error "Suricata executable not found at $SuricataExe"
    exit 1
}

$npcapSvc = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
if (-not $npcapSvc -or $npcapSvc.Status -ne "Running") {
    Write-Warning "Npcap service is not running. Attempting to start 'npcap' service..."
    Start-Service -Name "npcap" -ErrorAction SilentlyContinue
}

if (-not (Test-Path $PythonExe)) {
    Write-Error "Project Python venv not found at $PythonExe"
    exit 1
}

$ScriptPath = Join-Path $RepoRoot "nidps_pipeline\suricata_layer.py"

if ($TestOnly) {
    & $PythonExe $ScriptPath --check
    exit $LASTEXITCODE
}

$argsList = @($ScriptPath, "--live", "--interface", $Interface)
if ($DurationSeconds -gt 0) {
    $argsList += @("--duration", $DurationSeconds.ToString())
}

& $PythonExe @argsList
exit $LASTEXITCODE
