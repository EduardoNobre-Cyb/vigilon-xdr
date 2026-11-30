import json
import logging
import os
import queue
import threading
import urllib.error
import urllib.request
from collections import deque

from waf.event_store import RULE_SEVERITY


log = logging.getLogger("waf.notifier")

SEVERITY_PRIORITY = {"low": 3, "medium": 4, "high": 5}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
BARK_LEVEL = {5: "timeSensitive", 4: "active", 3: "active"}

class Notifier:
    def __init__(self):
        self.server = os.environ.get("NTFY_URL", "https://ntfy.sh").rstrip("/")
        self.topic = os.environ.get("NTFY_TOPIC", "").strip()
        self.token = os.environ.get("NTFY_TOKEN", "").strip()
        self.bark_url = os.environ.get("BARK_URL", "https://api.day.app").rstrip("/")
        self.bark_key = os.environ.get("BARK_KEY", "").strip()
        self.icon_url = os.environ.get("NOTIFY_ICON_URL", "").strip()
        self.click_url = os.environ.get("NOTIFY_CLICK_URL", "").strip()
        self.min_severity = os.environ.get("NOTIFY_MIN_SEVERITY", "medium")
        self.cooldown = int(os.environ.get("NOTIFY_COOLDOWN_SECONDS", "600"))
        self.max_per_minute = int(os.environ.get("NOTIFY_MAX_PER_MINUTE", "6"))

        self._queue = queue.Queue(maxsize=100)
        self._lock = threading.Lock()
        self._last_sent = {}
        self._repeats = {}
        self._recent = deque()
        self._skipped = 0

        if self.enabled:
            threading.Thread(target=self._worker, daemon=True).start()


    @property
    def enabled(self) -> bool:
        return bool(self.topic or self.bark_key)


    def send(self, title: str, message: str, priority: int = 3, tags=None):
        if not self.enabled:
            return
        try:
            self._queue.put_nowait({"title": title, "message": message, "priority": priority, "tags": tags or []})
        except queue.Full:
            log.warning("Notification queue full, dropped: %s", title)

    def _worker(self):
        ntfy_headers = {"Content-Type": "application/json"}
        if self.token:
            ntfy_headers["Authorization"] = f"Bearer {self.token}"
        while True:
            item = self._queue.get()
            if self.topic:
                payload = {"topic": self.topic, **item}
                if self.icon_url:
                    payload["icon"] = self.icon_url
                if self.click_url:
                    payload["click"] = self.click_url
                self._post(self.server, payload, ntfy_headers, item["title"])
            if self.bark_key:
                payload = {
                    "device_key": self.bark_key,
                    "title": item["title"],
                    "body": item["message"],
                    "group": "Vigilon",
                    "level": BARK_LEVEL.get(item["priority"], "passive"),
                }
                if self.icon_url:
                    payload["icon"] = self.icon_url
                if self.click_url:
                    payload["url"] = self.click_url
                self._post(f"{self.bark_url}/push", payload, {"Content-Type": "application/json"}, item["title"])

    def _post(self, url: str, payload: dict, headers: dict, title: str):
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
        except (urllib.error.URLError, OSError) as exc:
            log.warning("Could not send notification '%s' to %s: %s", title, url, exc)

    def request_blocked(self, event: dict):
        severity = RULE_SEVERITY.get(event["rule_name"], "high")
        if SEVERITY_RANK[severity] < SEVERITY_RANK.get(self.min_severity, 1):
            return

        key = (event["ip"], event["rule_name"])
        now = event["timestamp"]
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and now - last < self.cooldown:
                self._repeats[key] = self._repeats.get(key, 0) + 1
                return

            while self._recent and now - self._recent[0] > 60:
                self._recent.popleft()
            if len(self._recent) >= self.max_per_minute:
                self._skipped += 1
                return

            self._recent.append(now)
            self._last_sent[key] = now
            repeats = self._repeats.pop(key, 0)
            skipped, self._skipped = self._skipped, 0
            if len(self._last_sent) > 1000:
                self._forget_old(now)

        blocked = event["action"] == "blocked"
        title = f"{'Blocked' if blocked else 'Seen (maintenance)'}: {event['rule_name']} from {event['ip']}"
        lines = [event["reason"], f"Path: {event['path'][:80]}"]
        if not blocked:
            lines.append("Maintenance mode is on, so this request was ALLOWED through.")
        if repeats:
            lines.append(f"{repeats} earlier hit(s) from this source weren't notified (cooldown).")
        if skipped:
            lines.append(f"{skipped} other alert(s) were skipped to avoid spamming you. Open Vigilon to see them.")
        tags = ["rotating_light" if severity == "high" else "no_entry" if blocked else "eyes"]
        self.send(title, "\n".join(lines), SEVERITY_PRIORITY[severity], tags)


    def _forget_old(self, now: float):
        for key in [k for k, t in self._last_sent.items() if now - t >= self.cooldown]:
            self._last_sent.pop(key, None)
            self._repeats.pop(key, None)

    def ip_auto_blocked(self, ip: str, reason: str):
        self.send(f"IP auto-blocked: {ip}", reason, 5, ["lock"])

    def mode_changed(self, old: str, new: str, user: str):
        if new == "maintenance":
            self.send("WAF switched to MAINTENANCE", f"By {user}, Attacks are now logged but NOT blocked.", 5, ["warning"])
        else:
            self.send("WAF back to ACTIVE", f"By {user} (was {old}). Blocking is on again.", 3, ["shield"])

    def waf_started(self, mode: str):
        self.send("Vigilon WAF started", f"Mode: {mode}. If you didnt restart it, it may have crashed.", 2, ["arrow_forward"])