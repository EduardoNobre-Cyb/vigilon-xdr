import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

sys.path.insert(0, os.path.join(HERE, "..", "..", "agents", "endpoint_agent"))
sys.path.insert(0, HERE)
from desktop_notify import register_windows_app, show_notification

if sys.platform == "win32":
    CONFIG_FILE = os.path.join(os.environ.get("APPDATA", ""), "Rampart", "notify.env")
else:
    CONFIG_FILE = os.path.expanduser("~/.config/rampart-notify.env")

RETRY_SECONDS = 15

def load_config() -> dict:
    config = {}
    with open(CONFIG_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                config[key.strip()] = value.strip()
    return config

def main() -> None:
    config = load_config()
    server = config.get("NTFY_URL", "https://ntfy.sh").rstrip("/")
    topic = config["NTFY_TOPIC"]
    rampart_url = config.get("RAMPART_URL") or None
    dashboard_url = config.get("DASHBOARD_URL") or None
    headers = {"Authorization": f"Bearer {config['NTFY_TOKEN']}"} if config.get("NTFY_TOKEN") else {}
    register_windows_app("rampart")
    last_id = None

    while True:
        url = f"{server}/{topic}/json" + (f"?since={last_id}" if last_id else "")
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=90) as response:
                for raw in response:
                    message = json.loads(raw)
                    if message.get("event") != "message":
                        continue
                    last_id = message.get("id", last_id)
                    title = message.get("title") or "Vigilon"
                    # EDR alerts from the VM (agent_manager.py) all start with one of these
                    is_edr = title.startswith(("EDR ", "New EDR", "SILENCE ALERT"))
                    show_notification(
                        title,
                        message.get("message", ""),
                        urgent=int(message.get("priority", 3)) >= 5,
                        kind="rampart",
                        open_url=dashboard_url if is_edr else rampart_url,
                        open_label="Open dashboard" if is_edr else "Open Rampart",
                        app="rampart",
                    )
        except (urllib.error.URLError, OSError, ValueError):
            time.sleep(RETRY_SECONDS)
    

if __name__ == "__main__":
    main()