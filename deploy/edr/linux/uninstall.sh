#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run this with sudo." >&2
    exit 1
fi

systemctl disable --now vigilon-edr 2>/dev/null || true
rm -f /etc/systemd/system/vigilon-edr.service
systemctl daemon-reload
systemctl reset-failed vigilon-edr 2>/dev/null || true

if [[ -f /etc/audit/rules.d/vigilon-edr.rules ]]; then
    rm -f /etc/audit/rules.d/vigilon-edr.rules
    augenrules --load || true
fi

systemctl --global disable vigilon-notifier.service 2>/dev/null || true
rm -f /etc/systemd/user/vigilon-notifier.service /usr/share/applications/vigilon-sensor.desktop
pkill -f "endpoint_agent/desktop_notifier.py" 2>/dev/null || true
rm -rf /var/lib/vigilon-edr/notify
rm -rf /opt/vigilon-edr /etc/vigilon-edr

echo "Vigilon EDR service removed."
if [[ -d /var/vigilon-edr/quanratine ]] && [[ -n "$(ls -A /var/vigilon/quarantine)" ]];
then
    echo "Quarantined files were kept in /var/vigilon-edr/quarantine (root) only"
    echo "Delete them with: sudo rm -rf /var/vigilon-edr"
fi