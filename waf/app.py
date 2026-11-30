import hmac
import os
from types import SimpleNamespace
from urllib.parse import urlsplit

from flask import Flask, request, jsonify

from waf.state import API_TOKEN, block_store, notifier, rate_limiter, save_config, waf_engine, waf_status
from waf.status_api import status_bp

app = Flask(__name__)
app.register_blueprint(status_bp)

WAF_CHECK_PATH = "/_waf/check"

ALL_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"]


def get_client_ip() -> str:
    return request.headers.get("X-Real-IP") or request.remote_addr or "unknown"

def has_valid_token() -> bool:
    sent = request.headers.get("X-WAF-Token", "")
    return bool(API_TOKEN) and hmac.compare_digest(sent, API_TOKEN)

def maybe_auto_block(client_ip: str):
    settings = waf_engine.auto_response
    if not settings["enabled"] or waf_engine.is_ip_blocked(client_ip):
        return
    hits = block_store.count_recent(client_ip, settings["window_seconds"])
    if hits >= settings["threshold"]:
        minutes = settings["window_seconds"] // 60
        waf_engine.block_ip(client_ip, reason=f"Auto-response: {hits} blocked requests in {minutes} min", by="auto-response")
        save_config()
        notifier.ip_auto_blocked(client_ip, reason=f"Auto-response: {hits} blocked requests in {minutes} min")

def inspect_request(req, client_ip: str):
    verdict = None
    if waf_engine.is_ip_blocked(client_ip):
        verdict = {"rule": "blocked_ip", "reason": "IP is on the blocklist", "status": 403}
    elif not rate_limiter.allow(client_ip):
        verdict = {"rule": "rate_limit", "reason": "Too many requests from this IP", "status": 429}
    else:
        result = waf_engine.evaluate(req)
        if not result["allowed"]:
            verdict = {"rule": result["rule"], "reason": result["description"], "status": 403}

    if verdict is None:
        return None

    action = "blocked" if waf_status.blocking else "monitored"
    event = block_store.log_event(ip=client_ip, path=req.path, rule_name=verdict["rule"], reason=verdict["reason"], action=action)
    notifier.request_blocked(event)

    if not waf_status.blocking:
        return None
    if verdict["rule"] != "blocked_ip":
        maybe_auto_block(client_ip)
    return verdict

def build_original_request():
    uri = urlsplit(request.headers.get("X-Original-URI", "/"))
    return SimpleNamespace(
        path=uri.path,
        query_string=uri.query.encode("utf-8"),
        method=request.headers.get("X-Original-Method", "GET"),
        headers=request.headers,
        content_length=int(request.headers.get("X-Orignial-Length") or 0),
        get_data=lambda as_text=False: "" if as_text else b"",
    )


@app.before_request
def enforce_waf():
    if request.path in (WAF_CHECK_PATH, "/health"):
        return None

    if request.path.startswith("/api/waf/") and has_valid_token():
        return None

    blocked = inspect_request(request, get_client_ip())
    if blocked:
        if blocked["status"] == 429:
            return jsonify({"error": "Rate limit exceeded"}), 429
        return jsonify({"error": "Request blocked by protection layer"}), 403

    return None

@app.route(WAF_CHECK_PATH, methods=ALL_METHODS)
def waf_check():
    blocked = inspect_request(build_original_request(), get_client_ip())
    if blocked:
        return "", 403, {"X-WAF-Rule": blocked["rule"]}

    return "", 204

@app.route("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    host = os.environ.get("WAF_HOST", "127.0.0.1")
    port = int(os.environ.get("WAF_PORT", "5001"))
    app.run(host=host, port=port, debug=False)