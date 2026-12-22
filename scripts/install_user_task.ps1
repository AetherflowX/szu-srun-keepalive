<#
.SYNOPSIS
    注册当前 Windows 用户级深大校园网静默保活计划任务（无需管理员权限）。
.DESCRIPTION
    自动定位本仓库根目录的 szu_keepalive.py 与本机 pythonw.exe；
    登录桌面时自动启动 + 每 5 分钟看门狗保活（内核文件锁防多开，已有实例时静默退出）。
#>
param(
    [string]$PythonwPath = "",
    [int]$IntervalSeconds = 60
)

$ErrorActionPreference = "Stop"

$taskName = "SZU_Campus_KeepAlive"
$repoRoot = Split-Path -Parent $PSScriptRoot
$script   = Join-Path $repoRoot "szu_keepalive.py"

if (-not (Test-Path -LiteralPath $script)) {
    throw "未找到脚本: $script"
}

function Resolve-Pythonw {
    param([string]$ExplicitPath)
    if ($ExplicitPath) {
        if (Test-Path -LiteralPath $ExplicitPath) { return (Resolve-Path -LiteralPath $ExplicitPath).Path }
        throw "指定的 pythonw.exe 不存在: $ExplicitPath"
    }
    $cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and (Test-Path -LiteralPath $cmd.Source)) { return $cmd.Source }

    $py = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($py) {
        $sibling = Join-Path (Split-Path -Parent $py.Source) "pythonw.exe"
        if (Test-Path -LiteralPath $sibling) { return $sibling }
    }

    $candidates = @(
        (Join-Path $env:USERPROFILE "anaconda3\pythonw.exe"),
        (Join-Path $env:USERPROFILE "miniconda3\pythonw.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\pythonw.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\pythonw.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python310\pythonw.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { return $c }
    }
    throw "未自动找到 pythonw.exe，请通过 -PythonwPath 参数显式指定路径"
}

$pythonw = Resolve-Pythonw -ExplicitPath $PythonwPath
$configPath = Join-Path $repoRoot "config.json"
if (-not (Test-Path -LiteralPath $configPath)) {
    Write-Warning "尚未检测到 $configPath，请先复制 config.example.json 为 config.json 并填入账号密码。"
}

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

$action = New-ScheduledTaskAction `
    -Execute $pythonw `
    -Argument "`"$script`" --daemon --interval $IntervalSeconds" `
    -WorkingDirectory $repoRoot

$triggerLogon = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$triggerWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes 5) `
    -RepetitionDuration (New-TimeSpan -Days 3650)

$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $taskName `
    -Action $action `
    -Trigger @($triggerLogon, $triggerWatchdog) `
    -Principal $principal `
    -Settings $settings `
    -Description "深圳大学校园网静默保活（零门户TLS探针，断线自动重连，无窗口）" `
    -Force | Out-Null

Start-ScheduledTask -TaskName $taskName
Write-Output "[OK] 已注册并启动用户级静默保活任务: $taskName"
Write-Output "     Pythonw : $pythonw"
Write-Output "     Script  : $script"
