import ipaddress
import json
import os
import re
import threading
import time
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

RULE_SEVERITY = {
    "suspicious_path": "high",
    "rate_limit": "medium",
    "suspicious_method": "medium",
    "malformed_headers": "low",
    "blocked_ip": "low",
}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

LOG_NAME = re.compile(r"^waf-(\d{4}-\d{2}-\d{2})(\.archived)?\.jsonl$")
DAY_FORMAT = re.compile(r"^\d{4}-\d{2}-\d{2}$")

def network_type(ip: str) -> str:
    """Bucket an IP for Statistics screen (no GeoIP database needed)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "Unknown"
    if addr.is_loopback:
        return "This machine"
    if addr.is_private:
        return "Private network"
    return "Internet"


class EventStore:
    def __init__(self, log_dir: str, retention_days: int = 30, max_events: int = 5000):
        self.log_dir = log_dir
        self.retention_days = retention_days
        self.events = deque(maxlen=max_events)
        self.acknowledged: Dict[str, float] = {}
        self._next_id = 1
        self._lock = threading.Lock()

        os.makedirs(self.log_dir, exist_ok=True)
        self.cleanup_old_logs()
        self._load_recent()

    def log_event(self, ip: str, path: str, rule_name: str, reason: str, action: str = "blocked") -> Dict:
        with self._lock:
            event = {
                "id": self._next_id,
                "ip": ip,
                "path": path,
                "rule_name": rule_name,
                "reason": reason,
                "action": action,
                "timestamp": time.time(),
            }
            self._next_id += 1
            self.events.append(event)
            self._append_to_file(event)
        return event

    def _file_for_day(self, day: str, archived: bool = False) -> str:
        suffix = ".archived.jsonl" if archived else ".jsonl"
        return os.path.join(self.log_dir, f"waf-{day}{suffix}")

    def _append_to_file(self, event: Dict):
        day = datetime.fromtimestamp(event["timestamp"], timezone.utc).strftime("%Y-%m-%d")
        path = self._file_for_day(day, archived=os.path.exists(self._file_for_day(day, archived=True)))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    def _load_recent(self):
        today = datetime.now(timezone.utc).date()
        for day in (today - timedelta(days=1), today):
            for archived in (False, True):
                path = self._file_for_day(day.isoformat(), archived)
                if not os.path.exists(path):
                    continue
                with open(path, encoding="utf-8") as fh:
                    for line in fh:
                        try:
                            self.events.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
        if self.events:
            self._next_id = max(e.get("id", 0) for e in self.events) + 1

    def get_recent_events(self, limit: int = 20, since_id: Optional[int] = None) -> List[Dict]:
        with self._lock:
            events = list(self.events)
        if since_id is not None:
            events = [e for e in events if e["id"] > since_id]
        return list(reversed(events[-limit:]))

    def count_recent(self, ip: str, window_seconds: int) -> int:
        cutoff = time.time() - window_seconds
        with self._lock:
            return sum(1 for e in self.events if e["ip"] == ip and e["timestamp"] >= cutoff and e["action"] == "blocked")

    def _last_24h(self) -> List[Dict]:
        cutoff = time.time() - 86400
        with self._lock:
            return [e for e in self.events if e["timestamp"] >= cutoff]

    def get_stats(self) -> Dict:
        events = self._last_24h()
        now = time.time()
        today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

        by_rule = Counter(e["rule_name"] for e in events)
        by_network = Counter(network_type(e["ip"]) for e in events)

        per_ip: Dict[str, Dict] = {}
        for e in events:
            info = per_ip.setdefault(e["ip"], {"ip": e["ip"], "hits": 0, "rules": Counter(), "last_seen": 0})
            info["hits"] += 1
            info["rules"][e["rule_name"]] += 1
            info["last_seen"] = max(info["last_seen"], e["timestamp"])
        top_ips = sorted(per_ip.values(), key=lambda i: i["hits"], reverse=True)[:20]
        for info in top_ips:
            info["top_rule"] = info.pop("rules").most_common(1)[0][0]

        timeline = [0] * 24
        for e in events:
            hours_ago = int((now - e["timestamp"]) // 3600)
            if 0 <= hours_ago < 24:
                timeline[23 - hours_ago] += 1

        return {
            "total_24h": len(events),
            "blocked_today": sum(1 for e in events if e["timestamp"] >= today_start and e["action"] == "blocked"),
            "by_rule":  [{"rule": r, "count": c} for r, c in by_rule.most_common()],
            "by_network": [{"network": n, "count": c} for n, c in by_network.most_common()],
            "top_ips": top_ips,
            "timeline": timeline,
        }

    def get_alerts(self) -> List[Dict]:
        groups: Dict[str, Dict] = {}
        for e in self._last_24h():
            alert_id = f"{e['ip']}|{e['rule_name']}"
            g = groups.setdefault(alert_id, {
                "id": alert_id,
                "ip": e["ip"],
                "rule": e["rule_name"],
                "reason": e["reason"],
                "severity": RULE_SEVERITY.get(e["rule_name"], "high"),
                "count": 0,
                "first_seen": e["timestamp"],
                "last_seen": e["timestamp"],
                "paths": [],
                "action": e["action"],
            })
            g["count"] += 1
            g["first_seen"] = min(g["first_seen"], e["timestamp"])
            g["last_seen"] = max(g["last_seen"], e["timestamp"])
            g["action"] = e["action"]
            if e["path"] not in g["paths"] and len(g["paths"]) < 5:
                g["paths"].append(e["path"])

        alerts = []
        for g in groups.values():
            acked_at = self.acknowledged.get(g["id"])
            g["acknowledged"] = acked_at is not None and g["last_seen"] <= acked_at
            alerts.append(g)
        alerts.sort(key=lambda a: (a["acknowledged"], SEVERITY_ORDER[a["severity"]], -a["last_seen"]))
        return alerts

    def acknowledge(self, alert_id: str) -> bool:
        match = next((a for a in self.get_alerts() if a["id"] == alert_id), None)
        if match is None:
            return False
        self.acknowledged[alert_id] = match["last_seen"]
        return True

    def list_log_files(self) -> List[Dict]:
        today = datetime.now(timezone.utc).date()
        files = []
        for name in os.listdir(self.log_dir):
            m = LOG_NAME.match(name)
            if not m:
                continue
            day = m.group(1)
            archived = bool(m.group(2))
            age = (today - datetime.strptime(day, "%Y-%m-%d").date()).days
            files.append({
                "day": day,
                "size_bytes": os.path.getsize(os.path.join(self.log_dir, name)),
                "archived": archived,
                "days_left": None if archived else max(self.retention_days - age, 0),
            })
        return sorted(files, key=lambda f: f["day"], reverse=True)

    def _existing_file(self, day: str) -> Optional[str]:
        if not DAY_FORMAT.match(day):
            return None
        for archived in (False, True):
            path = self._file_for_day(day, archived)
            if os.path.exists(path):
                return path
        return None

    def read_log_file(self, day: str, limit: int = 500) -> Optional[List[Dict]]:
        path = self._existing_file(day)
        if path is None:
            return None
        with open(path, encoding="utf-8") as fh:
            lines = deque(fh, maxlen=limit)
        entries = []
        for line in lines:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return list(reversed(entries))

    def archive_log_file(self, day: str) -> bool:
        path = self._existing_file(day)
        if path is None:
            return False
        if not path.endswith(".archived.jsonl"):
            with self._lock:
                os.rename(path, self._file_for_day(day, archived=True))
        return True

    def delete_log_file(self, day: str) -> bool:
        path = self._existing_file(day)
        if path is None: 
            return False
        with self._lock:
            os.remove(path)
        return True

    def cleanup_old_logs(self):
        today = datetime.now(timezone.utc).date()
        for name in os.listdir(self.log_dir):
            m = LOG_NAME.match(name)
            if not m or m.group(2):
                continue
            age = (today - datetime.strptime(m.group(1), "%Y-%m-%d").date()).days
            if age > self.retention_days:
                os.remove(os.path.join(self.log_dir, name))