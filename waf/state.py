import json
import os

from waf.event_store import EventStore
from waf.rules import (
    CustomPatternRule,
    MalformedHeaderRule,
    SuspiciousMethodRule,
    SuspiciousPathRule,
)
from waf.waf import RateLimiter, WAFEngine, WAFStatus
from waf.notifier import Notifier

DATA_DIR = os.environ.get("WAF_DATA_DIR", "waf_data")
API_TOKEN = os.environ.get("WAF_API_TOKEN", "")
CONFIG_FILE = os.environ.get(DATA_DIR, "config.json")

waf_status = WAFStatus()
waf_engine = WAFEngine()
waf_engine.add_rule(SuspiciousPathRule())
waf_engine.add_rule(MalformedHeaderRule())
waf_engine.add_rule(SuspiciousMethodRule())

rate_limiter = RateLimiter(limit=30, window_seconds=60)
block_store = EventStore(log_dir=os.path.join(DATA_DIR, "logs"), retention_days=30)
notifier = Notifier()


def save_config():
    config = {
        "mode": waf_status.mode,
        "disabled_rules": [r.name for r in waf_engine.rules if not r.enabled],
        "custom_rules": [r.to_dict() for r in waf_engine.rules if r.custom],
        "blocked_ips": waf_engine.blocked_ips,
        "auto_response": waf_engine.auto_response,
    }
    tmp_path = CONFIG_FILE + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)
    os.replace(tmp_path, CONFIG_FILE)


def load_config():
    if not os.path.exists(CONFIG_FILE):
        return
    with open(CONFIG_FILE, encoding="utf-8") as fh:
        config = json.load(fh)

    for rule in config.get("custom_rules", []):
        waf_engine.add_rule(CustomPatternRule(
            name=rule["name"],
            description=rule["description"],
            pattern=rule["patterns"],
            created_by=rule.get("created_by", "unknown"),
            created_at=rule.get("created_at"),
        ))
    for rule in waf_engine.rules:
        rule.enabled = rule.name not in config.get("disabled_rules", [])

    waf_engine.blocked_ips = config.get("blocked_ips", {})
    waf_engine.auto_response = config.get("auto_response", {})
    if config.get("mode") in WAFStatus.MODES:
        waf_status.set_mode(config["mode"])

os.makedirs(DATA_DIR, exist_ok=True)
load_config()
notifier.waf_started(waf_status.mode)