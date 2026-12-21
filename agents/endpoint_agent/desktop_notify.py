import html
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

log = logging.getLogger("vigilon.desktop_notify")

IS_WINDOWS = sys.platform == "win32"
HERE = os.path.dirname(os.path.abspath(__file__))

ASSETS = os.path.join(HERE, "notify_assets")
OWL_SVG = os.path.join(ASSETS, "vigilon-owl.svg")
OWL_PNG = os.path.join(ASSETS, "vigilon-owl.png")

APPS = {
    "sensor": {"app_id": "Vigilon.Sensor", "name": "Vigilon Sensor", "desktop_entry": "vigilon-sensor"},
    # Shows both Rampart (WAF) and EDR alerts from the VM, so the header just says "Vigilon".
    # The key stays "rampart" so nothing else has to change.
    "rampart": {"app_id": "Vigilon.Rampart", "name": "Vigilon", "desktop_entry": "vigilon-rampart"},
}
POWERSHELL_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

if IS_WINDOWS:
    _DEFAULT_SPOOL_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Vigilon EDR", "notify")
else:
    _DEFAULT_SPOOL_DIR = "/var/lib/vigilon-edr/notify"
SPOOL_DIR = os.getenv("VIGILON_NOTIFY_DIR", _DEFAULT_SPOOL_DIR)
SPOOL_FILE = os.path.join(SPOOL_DIR, "notifications.jsonl")
SPOOL_MAX_BYTES = 256 * 1024

NOTIFY_ENABLED = os.getenv("DESKTOP_NOTIFY", "true").lower() == "true"
NOTIFY_MIN_SCORE = float(os.getenv("DESKTOP_NOTIFY_MIN_SCORE", "0.90"))
NOTIFY_MIN_GAP = int(os.getenv("DESKTOP_NOTIFY_MIN_GAP", "10"))
REPEAT_WINDOW = 600


def hero_path(kind):
    if not kind:
        return None
    path = os.path.join(ASSETS, f"hero-{kind}.png")
    return path if os.path.exists(path) else None

def register_windows_app(app: str = "sensor") -> None:
    if not IS_WINDOWS:
        return
    import winreg
    info = APPS[app]
    try:
        key_path = rf"Software\Classes\AppUserModelId\{info['app_id']}"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, info["name"])
            winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, OWL_PNG)
    except OSError as exc:
        log.warning("Could not register Windows app ID %s: %s", info["app_id"], exc)

def show_notification(title: str, body: str, urgent: bool = False, kind: str = None, open_url: str = None, open_label: str = "Open dashboard", app: str = "sensor") -> None:
    if open_url and not open_url.startswith(("https://", "http://")):
        open_url = None
    try:
        if IS_WINDOWS:
            _show_windows(title, body, urgent, kind, open_url, open_label, app)
        else:
            _show_linux(title, body, urgent, open_url, open_label, app)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Could not show notification %r: %s", title, exc)

def _show_linux(title, body, urgent, open_url, open_label, app) -> None:
    info = APPS[app]
    env = dict(os.environ)
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path=/run/user/{os.getuid()}/bus")
    command = [
        "notify-send",
        f"--app-name={info['name']}",
        f"--icon={OWL_PNG}",
        f"--hint=string:desktop-entry:{info['desktop_entry']}",
        f"--urgency={'critical' if urgent else 'normal'}",
    ]
    # notify-send unescapes backslashes (\n, \t, \v...), which mangles Windows paths. Doubling them keeps them as typed.
    text = [title.replace("\\", "\\\\"), html.escape(body, quote=False).replace("\\", "\\\\")]
    if open_url:
        threading.Thread(target=_linux_with_button, args=(command, text, open_url, open_label, env), daemon=True).start()
    else:
        subprocess.run(command + text, env=env, timeout=10, check=False)

def _linux_with_button(command, text, open_url, open_label, env) -> None:
    try:
        result = subprocess.run(
            command + ["--action=default=Open", f"--action=open={open_label}"] + text, env=env, capture_output=True, text=True, timeout=3600, check=False
        )
        if result.returncode != 0 and "action" in result.stderr.lower():
            # Old notify-send without --action: show it without buttons instead.
            subprocess.run(command + text, env=env, timeout=10, check=False)
        elif result.stdout.strip() in ("open", "default"):
            subprocess.Popen(["xdg-open", open_url], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Notification with button failed: %s", exc)

def _show_windows(title, body, urgent, kind, open_url, open_label, app) -> None:
    app_id = APPS[app]["app_id"]
    if os.getenv("VIGILON_TOAST_APP_ID", "").lower() == "powershell":
        app_id = POWERSHELL_APP_ID
    hero = hero_path(kind)
    env = dict(os.environ)
    env.update({
        "VIGILON_APP_ID": app_id,
        "VIGILON_TITLE": title,
        "VIGILON_BODY": body,
        "VIGILON_DURATION": "long" if urgent else "short",
        "VIGILON_LOGO": Path(OWL_PNG).as_uri() if os.path.exists(OWL_PNG) else "",
        "VIGILON_HERO": Path(hero).as_uri() if hero else "",
        "VIGILON_OPEN_URL": open_url or "",
        "VIGILON_OPEN_LABEL": open_label,
    })
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", os.path.join(HERE, "windows_toast.ps1")], env=env, timeout=30, check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

def write_spool(item: dict) -> None:
    try:
        os.makedirs(SPOOL_DIR, exist_ok=True)
        if os.path.exists(SPOOL_FILE) and os.path.getsize(SPOOL_FILE) > SPOOL_MAX_BYTES:
            open(SPOOL_FILE, "w").close()
        with open(SPOOL_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(item) + "\n")
        if not IS_WINDOWS:
            os.chmod(SPOOL_FILE, 0o644)
    except OSError as exc:
        log.warning("Could not write desktop notification: %s", exc)


class DesktopNotifier:
    def __init__(self, auto_response_mode: str, dashboard_url: str = ""):
        self.mode = auto_response_mode
        self.dashboard_url = dashboard_url.rstrip("/")
        self.lock = threading.Lock()
        self.last_sent = 0.0
        self.held_back = 0
        self.recent = {}
        if NOTIFY_ENABLED:
            log.info("Desktop notifications on (min score %.2f, spool %s)", NOTIFY_MIN_SCORE, SPOOL_FILE)

    def telemetry_event(self, event: dict) -> None:
        if not NOTIFY_ENABLED:
            return
        data = event.get("data") or {}
        if data.get("loopback_suppressed"):
            return
        kind = event.get("event_type", "event")
        score = float(event.get("malware_confidence") or event.get("network_risk_score") or 0)

        action = data.get("auto_response_action")
        if kind == "file" and action:
            name = data.get("file_name") or os.path.basename(data.get("auto_response_file_path", "")) or "a file"
            if action == "quarantine_failed":
                self._post("file", name, "Vigilon: dangerous file found", f"{name} looks like malware (score {score:.2f}) but couldn't be moved. Don't open it. Delete it or open the dashboard", hero="threat", urgent=True)
            elif self.mode == "enforce":
                self._post("file", name, "Vigilon: file quarantined", f"{name} was quarantined (score {score:.2f}), so it was moved somewhere safe. If you trust it, restore it from the dashboard.", hero="file", urgent=True)
            else:
                self._post("file", name, "Vigilon: would have quarantined a file", f"{name} (score {score:.2f}). Observe-only mode: the file was not touched.", hero="observe")
            return

        if event.get("severity") not in ("warning", "critical") or score < NOTIFY_MIN_SCORE:
            return
        if kind == "network":
            subject = data.get("process_name") or "a program"
            detail = f"{subject} connected to {data.get('dest_ip')}:{data.get('dest_port')}"
        elif kind == "memory":
            subject = data.get("process_name") or "a program"
            detail = f"suspicious code in the memory of {subject}"
        else:
            subject = data.get("name") or data.get("process_name") or data.get("file_name") or kind
            detail = subject
        self._post(kind, subject, "Vigilon: threat detected", f"{kind.title()}: {detail} (score {score:.2f})", hero="threat")

    def action_done(self, title: str, body: str) -> None:
        if NOTIFY_ENABLED:
            self._post("action", body, title, body, hero="admin", urgent=True, force=True)

    def updated(self, version: str) -> None:
        if NOTIFY_ENABLED:
            self._post("update", version, "Vigilon was updated", f"The sensor on this computer is now version {version}. See what's new under Updates on the dashboard.", hero="update", force=True)

    def tick(self) -> None:
        with self.lock:
            if not self.held_back or time.time() - self.last_sent < NOTIFY_MIN_GAP:
                return
            count, self.held_back = self.held_back, 0
            self.last_sent = time.time()
        write_spool(self._item("Vigilon: more alerts", f"{count} more alert(s) on this computer. Open dashboard for details.", "threat", False))
    def _item(self, title, body, hero, urgent) -> dict:
        return {"time": time.time(), "title": title, "body": body, "urgent": urgent, "kind": hero, "open_url": self.dashboard_url}

    def _post(self, kind, subject, title, body, hero="threat", urgent=False, force=False) -> None:
        now = time.time()
        with self.lock:
            key = (kind, subject)
            if not force and now - self.recent.get(key, 0) < REPEAT_WINDOW:
                return
            self.recent[key] = now
            if len(self.recent) > 500:
                self.recent = {k: t for k, t in self.recent.items() if now - t < REPEAT_WINDOW}
            if not force and now - self.last_sent < NOTIFY_MIN_GAP:
                self.held_back += 1
                return
            self.last_sent = now
        write_spool(self._item(title, body, hero, urgent))