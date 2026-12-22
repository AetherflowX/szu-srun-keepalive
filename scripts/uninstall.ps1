<#
.SYNOPSIS
    一键停止保活进程并卸载 Windows 计划任务。
#>
$ErrorActionPreference = "SilentlyContinue"

foreach ($name in @("SZU_Campus_KeepAlive", "SZU_Campus_Boot")) {
    Stop-ScheduledTask -TaskName $name
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
}

Get-CimInstance Win32_Process | Where-Object {
    $_.Name -match "^python" -and $_.CommandLine -match "szu_keepalive\.py"
} | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force
}

Write-Output "[OK] 已停止保活进程并卸载计划任务"
