import hmac
import ipaddress
import re

from flask import Blueprint, jsonify, request

from waf.rules import CustomPatternRule
from waf.state import API_TOKEN, block_store, notifier, save_config, waf_engine, waf_status

status_bp = Blueprint("status_bp", __name__)

RULE_NAME = re.compile(r"^[a-z0-9_]{3,40}$")


def current_user() -> str:
    return request.headers.get("X-Vigilon-User", "unknown")[:80]


@status_bp.before_request
def require_token():
    if not API_TOKEN:
        return jsonify({"error": "WAF_API_TOKEN is not set on the WAF container"}), 503
    sent = request.headers.get("X-WAF-Token", "")
    if not hmac.compare_digest(sent, API_TOKEN):
        return jsonify({"error": "Unauthorized"}), 401
    return None

@status_bp.route("/api/waf/status", methods=["GET"])
def get_status():
    stats = block_store.get_stats()
    return jsonify({
        "name": "vigilon_rampart",
        "mode": waf_status.mode,
        "blocking": waf_status.blocking,
        "uptime_seconds": waf_status.uptime_seconds,
        "updated_at": waf_status.updated_at,
        "rules_loaded": len(waf_engine.rules),
        "rules_enabled": sum(1 for r in waf_engine.rules if r.enabled),
        "blocked_today": stats["blocked_today"],
        "events_24h": stats["total_24h"],
        "blocked_ips": len(waf_engine.blocked_ips),
        "auto_response": waf_engine.auto_response,
        "retention_days": block_store.retention_days,
    })

@status_bp.route("/api/waf/health", methods=["GET"])
def get_health():
    return jsonify({"status": "ok", "mode": waf_status.mode, "updated_at": waf_status.updated_at})

@status_bp.route("/api/waf/mode", methods=["POST"])
def set_mode():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode")
    if mode not in waf_status.MODES:
        return jsonify({"error": "Mode must be 'active' or 'maintenance'"}), 400
    old_mode = waf_status.mode
    waf_status.set_mode(mode)
    save_config()
    if mode != old_mode:
        notifier.mode_changed(old_mode, mode, current_user())
    return jsonify({"status": "ok", "mode": mode})

@status_bp.route("/api/waf/notify/test", methods=["POST"])
def notify_test():
    if not notifier.enabled:
        return jsonify({"error": "Notifications are off. Set NTFY_TOPIC or BARK_KEY in .env and rebuild the WAF."}), 503
    notifier.send("Vigilon test notification", f"Sent by {current_user()}. If you can read this, notifications work.", 3, ["white_check_mark"])
    return jsonify({"status": "sent", "topic_set": True})

@status_bp.route("/api/waf/events", methods=["GET"])
def get_events():
    limit = min(request.args.get("limit", 50, type=int), 500)
    since_id = request.args.get("since_id", type=int)
    return jsonify({"events": block_store.get_recent_events(limit, since_id)})

@status_bp.route("/api/waf/alerts", methods=["GET"])
def get_alerts():
    alerts = block_store.get_alerts()
    for alert in alerts:
        alert["ip_blocked"] = waf_engine.is_ip_blocked(alert["ip"])
    return jsonify({"alerts": alerts})

@status_bp.route("/api/waf/alerts/ack", methods=["POST"])
def ack_alert():
    data = request.get_json(silent=True) or {}
    if not block_store.acknowledge(str(data.get("id", ""))):
        return jsonify({"error": "Alert not found"}), 404
    return jsonify({"status": "ok"})

@status_bp.route("/api/waf/stats", methods=["GET"])
def get_stats():
    return jsonify(block_store.get_stats())

@status_bp.route("/api/waf/rules", methods=["GET"])
def get_rules():
    return jsonify({"rules": [r.to_dict() for r in waf_engine.rules]})

@status_bp.route("/api/waf/rules", methods=["POST"])
def create_rule():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip().lower()
    description = str(data.get("description", "")).strip()
    patterns = [str(p) for p in data.get("patterns", []) if str(p).strip()]

    if not RULE_NAME.match(name):
        return jsonify({"error": "Name must be 3-40 charaters: lowercase letters, numbers and _"}), 400
    if waf_engine.get_rule(name):
        return jsonify({"error": f"A rule called '{name}' already exists"}), 409
    if not description or not patterns:
        return jsonify({"error": "Add a description and at least one pattern"}), 400
    if any(len(p) < 3 for p in patterns):
        return jsonify({"error": "Each pattern needs at least 3 characters, or it would block normal traffic"}), 400

    rule = CustomPatternRule(name, description, patterns, created_by=current_user())
    waf_engine.add_rule(rule)
    save_config()
    return jsonify({"rule": rule.to_dict()}), 201

@status_bp.route("/api/waf/rules/<name>", methods=["PATCH"])
def update_rule(name):
    rule = waf_engine.get_rule(name)
    if rule is None:
        return jsonify({"error": "Rule not found"}), 404
    data = request.get_json(silent=True) or {}
    if not isinstance(data.get("enabled"), bool):
        return jsonify({"error": "Send {\"enabled\": true} or {\"enabled\": false}"}), 400
    rule.enabled = data["enabled"]
    save_config()
    return jsonify({"rule": rule.to_dict()})

@status_bp.route("/api/waf/rules/<name>", methods=["DELETE"])
def delete_rule(name):
    rule = waf_engine.get_rule(name)
    if rule is None:
        return jsonify({"error": "Rule not found"}), 404
    if not rule.custom:
        return jsonify({"error": "Built-in rules can be disabled but not deleted"}), 400
    waf_engine.remove_rule(name)
    save_config()
    return jsonify({"status": "deleted"})

@status_bp.route("/api/waf/blocklist", methods=["GET"])
def get_blocklist():
    return jsonify({"blocked_ips": [{"ip": ip, **info} for ip, info in waf_engine.blocked_ips.items()]})

@status_bp.route("/api/waf/blocklist", methods=["POST"])
def add_to_blocklist():
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return jsonify({"error": "That is not valid IP address"}), 400
    if ipaddress.ip_address(ip).is_loopback:
        return jsonify({"error": "Blocking this machine would lock NGINX out of the dashboard"}), 400
    reason = str(data.get("reason", "Blocked from the Vigilon app")).strip()[:200]
    waf_engine.block_ip(ip, reason=reason, by=current_user())
    save_config()
    return jsonify({"status": "blocked", "ip": ip}), 201

@status_bp.route("/api/waf/blocklist/<ip>", methods=["DELETE"])
def remove_from_blocklist(ip):
    if not waf_engine.unblock_ip(ip):
        return jsonify({"error": "ip is not on the blocklist"}), 404
    save_config()
    return jsonify({"status": "unblocked", "ip": ip})

@status_bp.route("/api/waf/auto-response", methods=["GET"])
def get_auto_response():
    return jsonify({"auto_response": waf_engine.auto_response})

@status_bp.route("/api/waf/auto-response", methods=["POST"])
def set_auto_response():
    data = request.get_json(silent=True) or {}
    settings = waf_engine.auto_response
    try:
        if "enabled" in data:
            settings["enabled"] = bool(data["enabled"])
        if "threshold" in data:
            settings["threshold"] = max(3, min(int(data["threshold"]), 1000))
        if "window_seconds" in data:
            settings["window_seconds"] = max(60, min(int(data["window_seconds"]), 86400))
    except (TypeError, ValueError):
        return jsonify({"error": "threshold and window_seconds must be numbers"}), 400
    save_config()
    return jsonify(settings)

@status_bp.route("/api/waf/logs", methods=["GET"])
def list_logs():
    block_store.cleanup_old_logs()
    return jsonify({"files": block_store.list_log_files(), "retention_days": block_store.retention_days})

@status_bp.route("/api/waf/logs/<day>", methods=["GET"])
def read_log(day):
    entries = block_store.read_log_file(day)
    if entries is None:
        return jsonify({"error": "No log file for that day"}), 404
    return jsonify({"day": day, "entries": entries})

@status_bp.route("/api/waf/logs/<day>/archive", methods=["POST"])
def archive_log(day):
    entries = block_store.read_log_file(day)
    if entries is None:
        return jsonify({"error": "No log file for that day"}), 404
    return jsonify({"status": "archived", "day": day})

@status_bp.route("/api/waf/logs/<day>", methods=["DELETE"])
def delete_log(day):
    if not block_store.delete_log_file(day):
        return jsonify({"error": "No log file for that day"}), 404
    return jsonify({"status": "deleted", "day": day})