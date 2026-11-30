from typing import Any, Dict, List, Optional
import time
from collections import defaultdict
from datetime import datetime, timezone


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

class WAFRule:
    def __init__(self, name: str, description: str, action: str = "block"):
        self.name = name
        self.description = description
        self.action = action
        self.enabled = True
        self.custom = False
        self.created_by = "built-in"
        self.created_at = None

    def matches(self, request) -> bool:
        return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "action": self.action,
            "enabled": self.enabled,
            "custom": self.custom,
            "created_by": self.created_by,
            "created_at": self.created_at,
        }

class WAFEngine:
    def __init__(self):
        self.rules: List[WAFRule] = []
        self.blocked_ips: Dict[str, Dict[str, str]] = {}
        self.auto_response = {"enabled": False, "threshold": 10, "window_seconds": 300}

    def add_rule(self, rule: WAFRule):
        self.rules.append(rule)

    def get_rule(self, name: str) -> Optional[WAFRule]:
        return next((r for r in self.rules if r.name == name), None)

    def remove_rule(self, name: str) -> bool:
        rule = self.get_rule(name)
        if rule is None:
            return False
        self.rules.remove(rule)
        return True

    def evaluate(self, request) -> Dict[str, Any]:
        for rule in self.rules:
            if not rule.enabled:
                continue
            if rule.matches(request):
                return {
                    "allowed": False,
                    "action": rule.action,
                    "rule": rule.name,
                    "description": rule.description,
                }

        return {
            "allowed": True,
            "action": "allow",
            "rule": None,
            "description": None,
        }

    def is_ip_blocked(self, ip: str) -> bool:
        return ip in self.blocked_ips

    def block_ip(self, ip: str, reason: str, by: str):
        self.blocked_ips[ip] = {"reason": reason, "by": by, "at": utc_now_iso()}

    def unblock_ip(self, ip: str) -> bool:
        return self.blocked_ips.pop(ip, None) is not None

class WAFStatus:

    MODES = {"active", "maintenance"}

    def __init__(self):
        self.mode = "active"
        self.started_at = time.time()
        self.updated_at = utc_now_iso()

    def set_mode(self, mode: str):
        self.mode = mode
        self.updated_at = utc_now_iso()

    @property
    def blocking(self) -> bool:
        return self.mode == "active"

    @property
    def uptime_seconds(self) -> float:
        return int(time.time() - self.started_at)

class RateLimiter:
    def __init__(self, limit: int = 60, window_seconds: int = 60):
        self.limit = limit
        self.window_seconds = window_seconds
        self.requests = defaultdict(list)

    def allow(self, key: str) -> bool:
        now = time.time()

        self.requests[key] = [
            ts for ts in self.requests[key] if now - ts < self.window_seconds
        ]

        if len(self.requests[key]) >= self.limit:
            return False

        self.requests[key].append(now)
        return True