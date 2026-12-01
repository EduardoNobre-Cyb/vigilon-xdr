$ErrorActionPreference = "Stop"
$TaskName = "Vigilon EDR Sensor"

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "Vigilon EDR Notifier" -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*desktop_notifier.py*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
# The current user's "Vigilon Sensor" toast identity (other accounts keep a harmless key).
Remove-Item "HKCU:\Software\Classes\AppUserModelId\Vigilon.Sensor" -Recurse -ErrorAction SilentlyContinue

Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*run-agent.ps1*" -or $_.CommandLine -like "*windows_agent.py*" } | Where-Object { $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Remove-Item -Recurse -Force "C:\Program Files\Vigilon EDR" -ErrorAction SilentlyContinue
Remove-Item -Force "C:\ProgramData\Vigilon EDR\agent.env" -ErrorAction SilentlyContinue
Write-Host "Vigilon EDR Sensor removed. Logs and any quarantined files kept in C:\ProgramData\Vigilon EDR"
Write-Host "To remove Sysmon: C:\Sysmon\Sysmon64.exe -u"