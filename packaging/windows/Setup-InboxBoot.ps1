#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$ProfilePath = (Join-Path $env:LOCALAPPDATA 'Aegis\profile.aegis'))

$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'aegis-gui.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Extract the complete Aegis Windows ZIP first.' }
if (!(Test-Path -LiteralPath ($ProfilePath + '.inbox\local'))) { throw 'Open Aegis with your PIN once using this Windows account.' }
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
$password = Read-Host "Windows password for $($user.Name) (used by Task Scheduler for pre-logon startup)" -AsSecureString
if (!$password.Length) { throw 'A Windows account password is required for pre-logon startup.' }
$credential = [PSCredential]::new($user.Name, $password)
$action = New-ScheduledTaskAction -Execute $exe -Argument ('--inbox-boot "{0}"' -f [IO.Path]::GetFullPath($ProfilePath))
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
try {
    Register-ScheduledTask -TaskName ('Aegis Inbox ' + $user.User.Value) -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -User $user.Name -Password $credential.GetNetworkCredential().Password -RunLevel Limited -Force | Out-Null
    Write-Output 'Installed. Aegis can receive sealed events before your next Windows sign-in.'
} finally { $password.Dispose(); Remove-Variable credential }
