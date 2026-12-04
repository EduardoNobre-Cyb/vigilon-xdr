#!/usr/bin/env bash
# Builds the Linux sensor installer. Run from the project root:
#   ./installer/build_installer.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
PY="${PYTHON:-$ROOT/venv/bin/python3}"
STAGE="$ROOT/installer/payload"

echo "Staging payload in $STAGE"
rm -rf "$STAGE" "$ROOT/installer/build"
mkdir -p "$STAGE/agents/endpoint_agent" "$STAGE/data/models/EDR" "$STAGE/deploy/edr"
cp agents/__init__.py agents/feature_extractor.py agents/static_feature_extractor.py "$STAGE/agents/"
cp agents/endpoint_agent/linux_agent.py agents/endpoint_agent/linux_event_collector.py "$STAGE/agents/endpoint_agent/"
cp agents/endpoint_agent/linux_agent.py agents/endpoint_agent/linux_event_collector.py \
   agents/endpoint_agent/desktop_notify.py agents/endpoint_agent/desktop_notifier.py \
   agents/endpoint_agent/notify_demo.py agents/endpoint_agent/self_update.py "$STAGE/agents/endpoint_agent/"
cp -r agents/endpoint_agent/notify_assets "$STAGE/agents/endpoint_agent/notify_assets"
cp -r data/models/EDR/linux "$STAGE/data/models/EDR/linux"
cp -r deploy/edr/linux "$STAGE/deploy/edr/linux"
cp deploy/edr/apply_update.py "$STAGE/deploy/edr/"
find "$STAGE" \( -name "*.bak" -o -name "__pycache__" \) -prune -exec rm -rf {} +

"$PY" -m PyInstaller --noconfirm --onefile --windowed \
    --name vigilon-sensor-installer \
    --add-data "$STAGE:payload" \
    --distpath "$ROOT/installer/dist" \
    --workpath "$ROOT/installer/build" \
    --specpath "$ROOT/installer/build" \
    "$ROOT/installer/vigilon_installer.py"

echo
echo "Built: $ROOT/installer/dist/vigilon-sensor-installer"
ls -lh "$ROOT/installer/dist/vigilon-sensor-installer"