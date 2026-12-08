[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$DataRoot = "C:\ProgramData\DefenseGuard",
    [string]$ServiceAccount = "NT AUTHORITY\NETWORK SERVICE",
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [string]$TaskName = "DefenseGuard-DailyBackup",
    [string]$BackupTime = "02:00"
)

$ErrorActionPreference = "Stop"

$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Python virtual environment not found at $PythonExe"
}

$subDirs = @(
    (Join-Path $DataRoot "data"),
    (Join-Path $DataRoot "backups"),
    (Join-Path $DataRoot "config")
)

foreach ($dir in @($DataRoot) + $subDirs) {
    if (-not (Test-Path $dir)) {
        if ($PSCmdlet.ShouldProcess($dir, "Create directory")) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
    if ($PSCmdlet.ShouldProcess($dir, "Apply restricted NTFS ACLs")) {
        $acl = Get-Acl -Path $dir
        $acl.SetAccessRuleProtection($true, $false)
        $acl.Access | ForEach-Object { [void]$acl.RemoveAccessRule($_) }

        $rules = @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule("BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")),
            (New-Object System.Security.AccessControl.FileSystemAccessRule("NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")),
            (New-Object System.Security.AccessControl.FileSystemAccessRule($ServiceAccount, "Modify", "ContainerInherit,ObjectInherit", "None", "Allow"))
        )
        foreach ($rule in $rules) {
            $acl.AddAccessRule($rule)
        }
        Set-Acl -Path $dir -AclObject $acl
    }
}

$action = New-ScheduledTaskAction `
    -Execute $PythonExe `
    -Argument "-m nidps_pipeline.soc_dashboard.backup" `
    -WorkingDirectory $RepoRoot
$trigger = New-ScheduledTaskTrigger -Daily -At $BackupTime
$principal = New-ScheduledTaskPrincipal -UserId $ServiceAccount -LogonType ServiceAccount -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

if ($PSCmdlet.ShouldProcess($TaskName, "Register daily SQLite backup scheduled task")) {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Force | Out-Null
}

Write-Output "Provisioned $DataRoot and scheduled task '$TaskName' at $BackupTime for $ServiceAccount."
