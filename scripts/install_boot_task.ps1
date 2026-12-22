#Requires -RunAsAdministrator
<#
.SYNOPSIS
    注册开机锁屏前 SYSTEM 级保活任务（需管理员权限，适合无人值守实验室主机）。
.DESCRIPTION
    注意：若已使用 --protect-config 开启当前用户 DPAPI 加密，SYSTEM 账户无法解密当前用户凭据，
    此时请改用 scripts/install_user_task.ps1。
#>
param(
    [string]$PythonwPath = "",
    [int]$IntervalSeconds = 60
)

$ErrorActionPreference = "Stop"

$taskName = "SZU_Campus_Boot"
$repoRoot = Split-Path -Parent $PSScriptRoot
$script   = Join-Path $repoRoot "szu_keepalive.py"

if (-not (Test-Path -LiteralPath $script)) {
    throw "未找到脚本: $script"
}

$configPath = Join-Path $repoRoot "config.json"
if (Test-Path -LiteralPath $configPath) {
    $cfgJson = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction SilentlyContinue
    if ($cfgJson -and $cfgJson.password_dpapi -and -not $cfgJson.password) {
        throw "检测到 config.json 已使用当前用户 DPAPI 加密 (password_dpapi)，SYSTEM 账户无法解密！请改用 scripts/install_user_task.ps1。"
    }
}

if (-not $PythonwPath) {
    $cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and (Test-Path -LiteralPath $cmd.Source)) {
        $PythonwPath = $cmd.Source
    } else {
        throw "未找到 pythonw.exe，请通过 -PythonwPath 显式指定绝对路径"
    }
}
if (-not (Test-Path -LiteralPath $PythonwPath)) {
    throw "指定的 pythonw.exe 不存在: $PythonwPath"
}

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

$action = New-ScheduledTaskAction `
    -Execute $PythonwPath `
    -Argument "`"$script`" --boot-wait --interval $IntervalSeconds" `
    -WorkingDirectory $repoRoot

$triggerBoot = New-ScheduledTaskTrigger -AtStartup
$triggerBoot.Delay = "PT30S"

$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $taskName `
    -Action $action `
    -Trigger $triggerBoot `
    -Principal $principal `
    -Settings $settings `
    -Description "深圳大学校园网开机锁屏前自动连网保活 (SYSTEM)" `
    -Force | Out-Null

Write-Output "[OK] 已注册开机锁屏前 SYSTEM 任务: $taskName"
Write-Output "     Pythonw : $PythonwPath"
Write-Output "     Script  : $script"
