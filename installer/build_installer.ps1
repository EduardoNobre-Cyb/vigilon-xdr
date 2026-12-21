param(
    [string]$Python = "python"
)
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path "$PSScriptRoot\..").Path
Set-Location $Root
$Stage = "$Root\installer\payload"

Write-Host "Staging payload in $Stage"
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
if (Test-Path "$Root\installer\build") { Remove-Item -Recurse -Force "$Root\installer\build" }
New-Item -ItemType Directory -Force -Path "$Stage\agents\endpoint_agent", "$Stage\data\models\EDR", "$Stage\deploy\edr" | Out-Null

Copy-Item agents\__init__.py, agents\feature_extractor.py, agents\static_feature_extractor.py "$Stage\agents\"
Copy-Item agents\endpoint_agent\windows_agent.py, agents\endpoint_agent\windows_event_collector.py "$Stage\agents\endpoint_agent\"
Copy-Item agents\endpoint_agent\windows_agent.py, agents\endpoint_agent\windows_event_collector.py, `
    agents\endpoint_agent\desktop_notify.py, agents\endpoint_agent\desktop_notifier.py, `
    agents\endpoint_agent\notify_demo.py, agents\endpoint_agent\windows_toast.ps1, `
    agents\endpoint_agent\self_update.py "$Stage\agents\endpoint_agent\"
Copy-Item -Recurse agents\endpoint_agent\notify_assets "$Stage\agents\endpoint_agent\notify_assets"
Copy-Item -Recurse data\models\EDR\windows "$Stage\data\models\EDR\windows"
Copy-Item -Recurse deploy\edr\windows "$Stage\deploy\edr\windows"
Copy-Item deploy\edr\apply_update.py "$Stage\deploy\edr\"
Copy-Item requirements-windows.txt "$Stage\"
Get-ChildItem -Path $Stage -Recurse -Include *.bak, __pycache__ | Remove-Item -Recurse -Force

& $Python -m PyInstaller --noconfirm --clean --noupx --onefile --windowed --uac-admin `
    --name VigilonSensorInstaller `
    --icon "$Root\installer\vigilon-owl.ico" `
    --runtime-tmpdir "%ProgramFiles%\Vigilon Setup" `
    --add-data "$Stage;payload" `
    --distpath "$Root\installer\dist" `
    --workpath "$Root\installer\build" `
    --specpath "$Root\installer\build" `
    "$Root\installer\vigilon_installer.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with code $LASTEXITCODE" }

Write-Host ""
Write-Host "Built: $Root\installer\dist\VigilonSensorInstaller.exe"
Get-Item "$Root\installer\dist\VigilonSensorInstaller.exe" | Select-Object Name, Length