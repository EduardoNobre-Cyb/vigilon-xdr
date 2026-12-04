#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run this with sudo." >&2
    exit 1
fi

SOURCE_DIR=""
BACKEND_URL=""
API_KEY_FILE=""
POSITIONAL_DIR=""
CONSENT=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --source)       SOURCE_DIR="$2"; shift 2 ;;
        --backend-url)  BACKEND_URL="$2"; shift 2 ;;
        --api-key-file) API_KEY_FILE="$2"; shift 2 ;;
        --consent)      CONSENT="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,9p' "$0"; exit 0 ;;
        *)              POSITIONAL_DIR="$1"; shift ;;
    esac
done

if [[ -n "$CONSENT" && ! "$CONSENT" =~ ^v[0-9]+@[0-9T:Z-]+$ ]]; then
    echo "Bad --consent value: $CONSENT" >&2
    exit 1
fi

API_KEY=""
if [[ -n "$API_KEY_FILE" ]]; then
    if [[ ! -r "$API_KEY_FILE" ]]; then
        echo "Can't read the API key file $API_KEY_FILE" >&2
        exit 1
    fi
    API_KEY="$(tr -d '[:space:]' < "$API_KEY_FILE")"
    if [[ "$API_KEY" != vxdr_* ]]; then
        echo "The API key file doesn't contain a vxdr_ key." >&2
        exit 1
    fi
fi

CONF_DIR=/etc/vigilon-edr
ENV_FILE="$CONF_DIR/agent.env"
UNIT_FILE=/etc/systemd/system/vigilon-edr.service
AUDIT_RULES=/etc/audit/rules.d/vigilon-edr.rules

if [[ -n "$SOURCE_DIR" ]]; then
    # ---- Installer mode: copy the bundled sensor somewhere permanent ----
    # The desktop installer unpacks its payload to a temp folder that is deleted
    # when it closes, so the service must never point at SOURCE_DIR.
    SOURCE_DIR="$(realpath "$SOURCE_DIR")"
    AGENT_DIR=/opt/vigilon-edr
    echo "Installing sensor files to $AGENT_DIR"

    if ! command -v python3 >/dev/null; then
        echo "python3 is missing. Installing it..."
        apt-get update -qq || true; apt-get install -y python3
    fi

    # The sensor needs scikit-learn 1.5.2 (the version the models were trained
    # with). It only has ready-made packages for Python 3.9-3.13. On a newer
    # Python (e.g. 3.14 on current Kali) pip tries to compile it from source,
    # which needs compilers and lots of temp space, and fails. So use the newest
    # supported Python that is installed, not just whatever "python3" is.
    supported_python() {
        "$1" -c 'import sys; sys.exit(0 if (3, 9) <= sys.version_info[:2] <= (3, 13) else 1)' 2>/dev/null
    }
    PY_BIN=""
    for cand in python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
        if command -v "$cand" >/dev/null && supported_python "$cand"; then
            PY_BIN="$(command -v "$cand")"
            break
        fi
    done
    if [[ -z "$PY_BIN" ]]; then
        echo "No supported Python found (need 3.9 to 3.13). Trying to install python3.13..."
        apt-get update -qq || true; apt-get install -y python3.13 python3.13-venv || true
        if command -v python3.13 >/dev/null && supported_python python3.13; then
            PY_BIN="$(command -v python3.13)"
        else
            echo "This system only has Python $(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')." >&2
            echo "Install Python 3.13 (or 3.9-3.12) and run the installer again." >&2
            exit 1
        fi
    fi
    PY_VER="$("$PY_BIN" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
    echo "Using Python $PY_VER ($PY_BIN)"

    if ! "$PY_BIN" -c "import venv, ensurepip" 2>/dev/null; then
        echo "python$PY_VER-venv is missing. Installing it..."
        apt-get update -qq || true; { apt-get install -y "python$PY_VER-venv" || apt-get install -y python3-venv python3-pip; }
    fi

    mkdir -p "$AGENT_DIR"
    rm -rf "$AGENT_DIR/agents" "$AGENT_DIR/data"
    cp -r "$SOURCE_DIR/agents" "$AGENT_DIR/agents"
    mkdir -p "$AGENT_DIR/data/models/EDR"
    cp -r "$SOURCE_DIR/data/models/EDR/linux" "$AGENT_DIR/data/models/EDR/linux"
    find "$AGENT_DIR" -name "__pycache__" -type d -prune -exec rm -rf {} +
    install -m 755 "$SOURCE_DIR/deploy/edr/linux/uninstall.sh" "$AGENT_DIR/uninstall.sh"
    install -m 644 "$SOURCE_DIR/deploy/edr/apply_update.py" "$AGENT_DIR/apply_update.py"
    rm -rf "$AGENT_DIR/updates"

    # A venv left over from an earlier install may use a different (unsupported)
    # Python. Packages can't be moved between versions, so start it again.
    if [[ -x "$AGENT_DIR/venv/bin/python3" ]]; then
        OLD_VER="$("$AGENT_DIR/venv/bin/python3" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")' 2>/dev/null || echo broken)"
        if [[ "$OLD_VER" != "$PY_VER" ]]; then
            echo "Existing virtual environment uses Python $OLD_VER; rebuilding it with $PY_VER..."
            rm -rf "$AGENT_DIR/venv"
        fi
    fi
    if [[ ! -x "$AGENT_DIR/venv/bin/python3" ]]; then
        echo "Creating Python virtual environment..."
        "$PY_BIN" -m venv "$AGENT_DIR/venv"
    fi

    echo "Installing Python packages (this can take a few minutes)..."
    # Some systems mount /tmp as a small separate partition. Unpack packages
    # under the install folder instead, and clean up afterwards.
    PIP_TMP="$AGENT_DIR/.pip-tmp"
    mkdir -p "$PIP_TMP"
    TMPDIR="$PIP_TMP" "$AGENT_DIR/venv/bin/python3" -m pip install --quiet --no-cache-dir --upgrade pip
    TMPDIR="$PIP_TMP" "$AGENT_DIR/venv/bin/python3" -m pip install --quiet --no-cache-dir --only-binary=:all: \
        -r "$SOURCE_DIR/deploy/edr/linux/requirements-linux.txt"
    rm -rf "$PIP_TMP"
    PYTHON="$AGENT_DIR/venv/bin/python3"
    chown -R root:root "$AGENT_DIR"
    chmod -R u=rwX,go=rX "$AGENT_DIR"
    UPDATE_LINE="ExecStartPre=-$PYTHON $AGENT_DIR/apply_update.py"
else
    # ---- Dev mode: run from the project folder (unchanged behaviour) ----
    AGENT_DIR="$(realpath "${POSITIONAL_DIR:-$(dirname "$0")/../../..}")"
    PYTHON="${PYTHON:-$AGENT_DIR/venv/bin/python3}"
    UPDATE_LINE=""
fi

AGENT_SCRIPT="$AGENT_DIR/agents/endpoint_agent/linux_agent.py"

if [[ ! -f "$AGENT_SCRIPT" ]]; then
    echo "Can't find $AGENT_SCRIPT. Pass the project folder as the first argument." >&2
    exit 1
fi
if [[ ! -x "$PYTHON" ]]; then
    echo "Can't find Python at $PYTHON. Run again with PYTHON=/path/to/python3 sudo -E ./install.sh" >&2
    exit 1
fi

mkdir -p "$CONF_DIR"
if [[ ! -f "$ENV_FILE" ]]; then
    cat > "$ENV_FILE" <<CONF
# Vigilon EDR agent settings. After editing: sudo systemctl restart vigilon-edr
BACKEND_URL=${BACKEND_URL:-http://xdr.vigilon.dev}
EDR_MODEL_DIR=$AGENT_DIR/data/models/EDR/linux
PROCESS_COLLECTOR=auditd
ML_FIRST_MODE=true
ML_EVENT_MIN_SCORE=0.70
TELEMETRY_POLL_INTERVAL=0.25
AUTO_RESPONSE_MODE=enforce
EDR_API_KEY=$API_KEY
CONSENT_ACCEPTED=$CONSENT
CONF
    echo "Created $ENV_FILE"
else
    echo "Keeping your existing $ENV_FILE"
    # A re-install with a new key or URL updates just those lines.
    if [[ -n "$API_KEY" ]]; then
        if grep -q '^EDR_API_KEY=' "$ENV_FILE"; then
            sed -i "s|^EDR_API_KEY=.*|EDR_API_KEY=$API_KEY|" "$ENV_FILE"
        else
            echo "EDR_API_KEY=$API_KEY" >> "$ENV_FILE"
        fi
        echo "Updated EDR_API_KEY"
    fi
    if [[ -n "$BACKEND_URL" ]]; then
        sed -i "s|^BACKEND_URL=.*|BACKEND_URL=$BACKEND_URL|" "$ENV_FILE"
        echo "Updated BACKEND_URL"
    fi
    if [[ -n "$SOURCE_DIR" ]]; then
        sed -i "s|^EDR_MODEL_DIR=.*|EDR_MODEL_DIR=$AGENT_DIR/data/models/EDR/linux|" "$ENV_FILE"
    fi
    if [[ -n "$CONSENT" ]]; then
        for setting in "AUTO_RESPONSE_MODE=enforce" "CONSENT_ACCEPTED=$CONSENT"; do name="${setting%%=*}"
            if grep -q "^$name=" "$ENV_FILE"; then
                sed -i "s|^$name=.*|$setting|" "$ENV_FILE"
            else
                echo "$setting" >> "$ENV_FILE"
            fi
        done
        echo "Auto-response set to enforce (notice $CONSENT)"
    fi
fi
# The file holds the API key: root only.
chown root:root "$ENV_FILE"
chmod 600 "$ENV_FILE"
install -d -m 700 -o root -g root /var/vigilon-edr/quarantine

cat > "$UNIT_FILE" <<UNIT
[Unit]
Description=Vigilon EDR Sensor
Wants=network-online.target auditd.service
After=network-online.target vboxadd-service.service auditd.service
# Never give up restarting (the default stops after 5 quick failures)
StartLimitIntervalSec=0

[Service]
Type=simple
EnvironmentFile=$ENV_FILE
Environment=PYTHONPATH=$AGENT_DIR
Environment=PYTHONUNBUFFERED=1
$UPDATE_LINE
# If the code isn't there yet check fails, and Restart= tries again 10s later.
ExecStartPre=/usr/bin/test -f $AGENT_SCRIPT
ExecStart=$PYTHON $AGENT_SCRIPT
Restart=always
RestartSec=10
KillSignal=SIGINT

[Install]
WantedBy=multi-user.target
UNIT
chmod 644 "$UNIT_FILE"
echo "Wrote $UNIT_FILE"

if grep -q '^PROCESS_COLLECTOR=auditd' "$ENV_FILE"; then
    if ! command -v augenrules >/dev/null; then
        echo "auditd is not installed. Installing it..."
        if ! (apt-get update -qq || true; apt-get install -y auditd); then
            echo "Failed to install auditd. Please install it manually (sudo apt install auditd)." >&2
            exit 1
        fi
    fi
    systemctl enable --now auditd
    echo "-a always,exit -F arch=b64 -S execve -k edr_process_exec" > "$AUDIT_RULES"
    augenrules --load
    echo "Installed audit rule $AUDIT_RULES"
    # Newer auditd (4.x, e.g. current Kali/Debian) loads rules.d at boot through a
    # separate audit-rules.service. If it is disabled, the rule above disappears
    # at the next reboot and the sensor stops seeing new processes.
    if systemctl list-unit-files audit-rules.service >/dev/null 2>&1 \
        && systemctl list-unit-files audit-rules.service | grep -q '^audit-rules.service'; then
        systemctl enable audit-rules.service
        echo "Enabled audit-rules.service so the rule is loaded at every boot"
    fi
else
    rm -f "$AUDIT_RULES"
fi

install -d -m 755 /var/lib/vigilon-edr/notify
if ! command -v notify-send >/dev/null; then
    echo "notify-send is missing. Installing libnotify-bin..."
    (apt-get update -qq || true; apt-get install -y libnotify-bin) \
        || echo "Couldn't install libnotify-bin: desktop popups won't show." >&2
fi

# GNOME takes the popup's header icon and its Settings -> Notifications entry from this file.
DASHBOARD_URL="$(grep -m1 '^BACKEND_URL=' "$ENV_FILE" | cut -d= -f2-)"
cat > /usr/share/applications/vigilon-sensor.desktop <<DESKTOP
[Desktop Entry]
Type=Application
Name=Vigilon Sensor
Comment=Vigilon EDR sensor alerts
Icon=$AGENT_DIR/agents/endpoint_agent/notify_assets/vigilon-owl.svg
Exec=xdg-open $DASHBOARD_URL
NoDisplay=true
X-GNOME-UsesNotifications=true
DESKTOP
chmod 644 /usr/share/applications/vigilon-sensor.desktop

NOTIFIER_UNIT=/etc/systemd/user/vigilon-notifier.service
cat > "$NOTIFIER_UNIT" <<UNIT
[Unit]
Description=Vigilon desktop notifications

[Service]
ExecStart=/usr/bin/python3 $AGENT_DIR/agents/endpoint_agent/desktop_notifier.py
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
UNIT
chmod 644 "$NOTIFIER_UNIT"
# --global = turn it on for every user account, at their next login.
systemctl --global enable vigilon-notifier.service

# Start it now for whoever is running the installer (sudo or the desktop installer's pkexec).
DESKTOP_USER="${SUDO_USER:-}"
if [[ -z "$DESKTOP_USER" && -n "${PKEXEC_UID:-}" ]]; then
    DESKTOP_USER="$(id -nu "$PKEXEC_UID")"
fi
if [[ -n "$DESKTOP_USER" && "$DESKTOP_USER" != "root" ]]; then
    if systemctl --user -M "$DESKTOP_USER@" daemon-reload 2>/dev/null \
        && systemctl --user -M "$DESKTOP_USER@" restart vigilon-notifier.service 2>/dev/null; then
        echo "Desktop notifications started for $DESKTOP_USER"
    else
        echo "Desktop notifications will start at $DESKTOP_USER's next login."
    fi
fi

systemctl daemon-reload
systemctl enable vigilon-edr
systemctl restart vigilon-edr
sleep 3
systemctl --no-pager --lines=5 status vigilon-edr || true
echo
echo "Installed. Live logs: sudo journalctl -u vigilon-edr -f"