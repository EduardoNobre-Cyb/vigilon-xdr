param(
    [string]$SourceDir = (Resolve-Path "$PSScriptRoot\..\..\..").Path,
    [string]$BackendUrl = "http://192.168.56.1:5000",
    [string]$Python = "",
    [string]$SysmonDir = "C:\Sysmon",
    [string]$ApiKeyFile = "",
    [string]$Consent = ""
)
$ErrorActionPreference = "Stop"

if ($Consent -and $COnsent -notmatch '^v\d+@[0-9T:Z-]+$') { throw "Bad -Consent value: $Consent" }
# The desktop installer passes the key in a file, never on the command line
# (Sysmon logs every command line, so the key would end up in telemetry).
$ApiKey = ""
if ($ApiKeyFile) {
    if (-not (Test-Path $ApiKeyFile)) { throw "Can't read the API key file $ApiKeyFile" }
    $ApiKey = (Get-Content -Raw -Path $ApiKeyFile).Trim()
    if (-not $ApiKey.StartsWith("vxdr_")) { throw "The API key file doesn't contain a vxdr_ key." }
}

$VigilonSysmonConfig = "$PSScriptRoot\sysmonconfig-vigilon.xml"
if (-not (Test-Path $VigilonSysmonConfig)) {
    throw "Missing Vigilon Sysmon config at $VigilonSysmonConfig. Create it first."
}

$InstallDir = "C:\Program Files\Vigilon EDR"
$DataDir = "C:\ProgramData\Vigilon EDR"
$LogDir = "$DataDir\logs"
$EnvFile = "$DataDir\agent.env"
$TaskName = "Vigilon EDR Sensor"
$ModelSource = "$SourceDir\data\models\EDR\windows"

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this from an Administrator PowerShell session."
}
if (-not (Test-Path "$SourceDir\agents\endpoint_agent\windows_agent.py")) {
    throw "Can't find the Windows agent in $SourceDir\agents\endpoint_agent."
}
if (-not (Test-Path "$ModelSource\process_model.pkl")) {
    throw "Can't find the Windows models in $SourceDir\data\models\EDR\windows. Train them first"
}
trap {
    Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    break
}
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Write-Host "Stopping the installed sensor while it is updated..."
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*run-agent.ps1*" -or $_.CommandLine -like "*windows_agent.py*" } | Where-Object { $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
function Test-PythonVersion([string]$Exe) {
    $version = & $Exe -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null | Select-Object -First 1
    return ($version -in @("3.11", "3.12", "3.13"))
}
if (-not $Python) {
    $found = Get-Command python -ErrorAction SilentlyContinue
    if ($found -and $found.Source -notlike "*\WindowsApps\*" -and (Test-PythonVersion $found.Source)) {
        $Python = $found.Source
    } else {
        if ($found -and $found.Source -notlike "*\WindowsApps\*") {
            Write-Host "Not using $($found.Source): the sensor needs Python 3.11 to 3.13"
        }
        $Python = "C:\Program Files\Python312\python.exe"
        if (-not (Test-Path $Python)) {
            Write-Host "Python not found. Installing Python 3.12 for all users with winget..."
            winget install --exact --id Python.Python.3.12 --scope machine --silent --accept-package-agreements --accept-source-agreements
            if (-not (Test-Path $Python)) {
                throw "Python install failed. Install Python 3.12 from python.org (tick 'Install for all users') and run this again."
            }
        }
    }
}
if ($Python -like "*\WindowsApps\*") {
    throw "$Python is the Microsoft Store shortcut, which SYSTEM can't run. Install Python from python.org, or pass -Python C:\path\to\python.exe"
}
# Chocolatey (and scoop, pyenv-win) put a "shim" python.exe on PATH that starts the real one.
# A shim always opens a console window and has no pythonw.exe next to it, so the popup helper
# would run in a visible console. Ask Python for its real install folder and use the python.exe
# there. (sys.executable doesn't work: the Chocolatey shim passes its own path on, so Python
# reports the shim. sys.base_exec_prefix comes from where Python's own DLL is, e.g. C:\Python313.)
$realHome = & $Python -c "import sys; print(sys.base_exec_prefix)" 2>$null | Select-Object -First 1
if ($realHome) {
    $realPython = Join-Path $realHome.Trim() "python.exe"
    if (Test-Path $realPython) { $Python = $realPython }
}
if (-not (Test-PythonVersion $Python)) {
    throw "$Python is not Python 3.11 to 3.13. Install Python 3.12 for all users or pass -Python C:\path\to\python.exe"
}
Write-Host "Using Python: $Python"

$sysmon = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
$sysmonExe = "$SysmonDir\Sysmon64.exe"

if (-not $sysmon) {
    New-Item -ItemType Directory -Force -Path $SysmonDir | Out-Null
    try {
        if (-not (Test-Path $sysmonExe)) {
            Write-Host "Downloading Sysmon from Microsoft..."
            Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$SysmonDir\Sysmon.zip" -UseBasicParsing
            Expand-Archive -Path "$SysmonDir\Sysmon.zip" -DestinationPath $SysmonDir -Force
        }
    } catch {
        throw "Couldn't download Sysmon. Copy Sysmon64.exe to $SysmonDir andrun this again. Details: $_"
    }
    & $sysmonExe -accepteula -i $VigilonSysmonConfig | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed with code $LASTEXITCODE" }
    Write-Host "Sysmon installed with Vigilon config."
} else {
    Write-Host "Sysmon is already installed ($($sysmon.Name))."
    if ($sysmon.Status -ne "Running") { Start-Service -Name $sysmon.Name }

    if (-not (Test-Path $sysmonExe)) {
        $sysmonExe = (Get-Command Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    }
    if (-not $sysmonExe -or -not (Test-Path $sysmonExe)) {
        Write-Warning "Can't find Sysmon64.exe to update config. Copy it to $SysmonDir."
    } else {
        & $sysmonExe -c $VigilonSysmonConfig | Out-Null
        Write-Host "Applied Vigilon Sysmon config."
    }
}

$ErrorActionPreference = "Continue"
& $Python -c "import psutil, socketio, joblib, sklearn, numpy, pandas, win32evtlog, cryptography" 2>&1 | Out-Null
$importsOk = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = "Stop"
if (-not $importsOk) {
    Write-Host "Installing the sensor's Python packages (this can take a few minutes)..."
    & $Python -m pip install --quiet -r "$SourceDir\requirements-windows.txt"
    if ($LASTEXITCODE -ne 0) {
        throw "pip install failed. From an Administrator prompt run `"$Python`" -m pip install -r `"$SourceDir\requirements-windows.txt`" (no --user)"
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir, $LogDir | Out-Null
robocopy "$SourceDir\agents" "$InstallDir\agents" /MIR /XD __pycache__ /NFL /NDL /NJH /NJS | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy (agents) failed with code $LASTEXITCODE" }
robocopy $ModelSource "$InstallDir\data\models\EDR\windows" /MIR /NFL /NDL /NJH /NJS | Out-Null
if ($LASTEXITCODE -ge 8) { throw "robocopy (models) failed with code $LASTEXITCODE" }
Copy-Item "$PSScriptRoot\uninstall.ps1" "$InstallDir\uninstall.ps1" -Force
Copy-Item "$SourceDir\deploy\edr\apply_update.py" "$InstallDir\apply_update.py" -Force

if (-not (Test-Path $EnvFile)) {
    $settings = @"

# Vigilon EDR sensor settings. After editing, run install.ps1 again
BACKEND_URL=$BackendUrl
PROCESS_COLLECTOR=sysmon
EDR_MODEL_DIR=$InstallDir\data\models\EDR\windows
AUTO_RESPONSE_MODE=enforce
EDR_API_KEY=$ApiKey
CONSENT_ACCEPTED=$Consent
"@
    Set-Content -Path $EnvFile -Value $settings -Encoding ASCII
    Write-Host "Created $EnvFile"
} else {
    Write-Host "Keeping your existing $EnvFile"
    # A re-install with a new key or URL updates just those lines.
    $lines = @(Get-Content -Path $EnvFile)
    if ($ApiKey) {
        if ($lines -match '^EDR_API_KEY=') {
            $lines = $lines -replace '^EDR_API_KEY=.*', "EDR_API_KEY=$ApiKey"
        } else {
            $lines += "EDR_API_KEY=$ApiKey"
        }
        Write-Host "Updated EDR_API_KEY"
    }
    if ($PSBoundParameters.ContainsKey("BackendUrl")) {
        $lines = $lines -replace '^BACKEND_URL=.*', "BACKEND_URL=$BackendUrl"
        Write-Host "Updated BACKEND_URL"
    }
    if ($Consent) {
        foreach ($setting in @("AUTO_RESPONSE_MODE=enforce", "CONSENT_ACCEPTED=$Consent")) {
            $name = $setting.Split("=")[0]
            if ($lines -match "^$name=") {
                $lines = $lines -replace "$name=.*", $setting
            } else {
                $lines += $setting
            }
        }
        Write-Host "Auto-response set to enforce (notice $Consent)"
    }
    Set-Content -Path $EnvFile -Value $lines -Encoding ASCII
}

# agent.env holds the API key. ProgramData is readable by every user by default,
# so cut inheritance and allow only SYSTEM (the agent) and Administrators.
icacls "$EnvFile" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "Couldn't lock down permissions on $EnvFile" }

$QuarantineDir = "$DataDir\quarantine"
New-Item -ItemType Directory -Force -Path $QuarantineDir | Out-Null
icacls "$QuarantineDir" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "Couldn't lock down permissions on $QuarantineDir" }

$launcher = @"
# Written by install.ps1. Settings live in $EnvFile
`$ErrorActionPreference = "Continue"
Get-Content "$EnvFile" | Where-Object { `$_ -match '^\s*[^#\s][^=]*=' } | ForEach-Object {
    `$name, `$value = `$_ -split '=', 2
    [Environment]::SetEnvironmentVariable(`$name.Trim(), `$value.Trim(), "Process")
}
`$env:PYTHONPATH = "$installDir;$InstallDir\agents"
`$env:PYTHONUNBUFFERED = "1"
Set-Location "$InstallDir"
while (`$true) {
    # Keep one old log so agent.log can't fill the disk
    if ((Test-Path "$LogDir\agent.log") -and ((Get-Item "$LogDir\agent.log").Length -gt 10MB)) {
        Move-Item -Force "$LogDir\agent.log" "$LogDir\agent.log.1"
    }
    & "$Python" "$InstallDir\apply_update.py" *>> "$LogDir\agent.log"
    Add-Content -Path "$LogDir\agent.log" -Value "`$(Get-Date -Format s) launcher: starting agent"
    & "$Python" "$InstallDir\agents\endpoint_agent\windows_agent.py" *>> "$LogDir\agent.log"
    Add-Content -Path "$LogDir\agent.log" -Value "`$(Get-Date -Format s) launcher: agent exited (code `$LASTEXITCODE), restarting in 10s"
    Start-Sleep -Seconds 10
}
"@
Set-Content -Path "$InstallDir\run-agent.ps1" -Value $launcher -Encoding utf8

$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InstallDir\run-agent.ps1`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$taskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $taskSettings -Force | Out-Null

$NotifyDir = "$DataDir\notify"
New-Item -ItemType Directory -Force -Path $NotifyDir | Out-Null
# SYSTEM and Administrators may write; normal users (Users group) may only read,
# so nobody can plant a fake popup.
icacls "$NotifyDir" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "Couldn't set permissions on $NotifyDir" }

# pythonw.exe = Python without a console window.
$PythonW = Join-Path (Split-Path $Python) "pythonw.exe"
if (-not (Test-Path $PythonW)) { $PythonW = $Python }
$NotifierTask = "Vigilon EDR Notifier"
$notifierAction = New-ScheduledTaskAction -Execute $PythonW `
    -Argument "`"$InstallDir\agents\endpoint_agent\desktop_notifier.py`"" `
    -WorkingDirectory "$InstallDir\agents\endpoint_agent"
$notifierTrigger = New-ScheduledTaskTrigger -AtLogOn
# BUILTIN\Users: runs as whoever logs on, inside their own desktop session.
$notifierPrincipal = New-ScheduledTaskPrincipal -GroupId "S-1-5-32-545" -RunLevel Limited
$notifierSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel
Register-ScheduledTask -TaskName $NotifierTask -Action $notifierAction -Trigger $notifierTrigger `
    -Principal $notifierPrincipal -Settings $notifierSettings -Force | Out-Null
# Stop an old helper (from an earlier install) so the new code is used.
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*desktop_notifier.py*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*run-agent.ps1*" -or $_.CommandLine -like "*windows_agent.py*" } | Where-Object { $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Remove-Item -Recurse -Force "$InstallDir\updates" -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName $TaskName
Start-ScheduledTask -TaskName $NotifierTask -ErrorAction SilentlyContinue
Start-Sleep -Seconds 8
Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State | Format-Table
Write-Host "Installed. Log: $LogDir\agent.log"
Write-Host "Follow it with: Get-Content '$LogDir\agent.log' -Wait -Tail 20"