import os
import time
import fcntl
import io
import struct
import threading
import socket
from collections import defaultdict, deque
from functools import wraps
from urllib.parse import urlparse

import requests
import segno
from flask import Flask, Response, abort, jsonify, request, send_from_directory, session
from werkzeug.middleware.proxy_fix import ProxyFix

WAF_URL = os.environ.get("WAF_URL", "http://waf:5001")
DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "http://app:5000")
WAF_API_TOKEN = os.environ.get("WAF_API_TOKEN", "")
PRIVILEGED_ROLES = {"admin", "manager"}
GUI_HOST = os.environ.get("GUI_HOST", "127.0.0.1")
GUI_PORT = int(os.environ.get("GUI_PORT", "8080"))
NTFY_URL = os.environ.get("NTFY_URL", "https://ntfy.sh").rstrip("/")
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "").strip()
NTFY_TOKEN = os.environ.get("NTFY_TOKEN", "").strip()
BARK_URL = os.environ.get("BARK_URL", "https://api.day.app").rstrip("/")
BARK_KEY = os.environ.get("BARK_KEY", "").strip()
NOTIFY_ICON_URL = os.environ.get("NOTIFY_ICON_URL", "").strip()
NOTIFY_CLICK_URL = os.environ.get("NOTIFY_CLICK_URL", "").strip()
BARK_LEVEL = {5: "timeSensitive", 4: "active", 3: "active"}
TRUSTED_PROXIES = int(os.environ.get("TRUSTED_PROXIES", "0"))
RAMPART_PUBLIC_URL = os.environ.get("RAMPART_PUBLIC_URL", "").strip().rstrip("/")
WATCHDOG_INTERVAL = int(os.environ.get("WATCHDOG_INTERVAL", "30"))
WATCHDOG_FAILURES = 2
SKIP_INTERFACES = ("lo", "docker", "br-", "veth", "tailscale")
SIOCGIFADDR = 0x8915
IPHONE_HOTSPOT = "172.20.10."

app = Flask(__name__, static_folder="static", static_url_path="")
if TRUSTED_PROXIES >  0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXIES, x_proto=TRUSTED_PROXIES)
app.config.update(
    SECRET_KEY=os.environ.get("GUI_SECRET_KEY") or os.urandom(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("GUI_COOKIE_SECURE", "false").lower() == "true",
    PERMANENT_SESSION_LIFETIME=12 * 3600
)

LOGIN_WINDOW = 300
LOGIN_MAX_FAILURES = 5
failed_logins = defaultdict(deque)


def too_many_failures(ip: str) -> bool:
    attempts = failed_logins[ip]
    while attempts and time.time() - attempts[0] > LOGIN_WINDOW:
        attempts.popleft()
    return len(attempts) >= LOGIN_MAX_FAILURES

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return jsonify({"error": "Sign in first"}), 401
        return f(*args, **kwargs)
    return wrapper

def is_privileged() -> bool:
    return session.get("user", {}).get("role") in PRIVILEGED_ROLES

def host_addresses():
    found = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            if name.startswith(SKIP_INTERFACES):
                continue
            try:
                packed = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", name[:15].encode()))
            except OSError:
                continue
            ip = socket.inet_ntoa(packed[20:24])
            found.append({"interface": name, "ip": ip, "url": f"http://{ip}:{GUI_PORT}/", "hotspot": ip.startswith(IPHONE_HOTSPOT)})
        found.sort(key=lambda a: not a["hotspot"])
        return found


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"})

@app.after_request
def security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; "
        "connect-src 'self'; frame-ancestors 'none'"
    )
    return response

@app.route("/api/login", methods=["POST"])
def login():
    ip = request.remote_addr or "unknown"
    if too_many_failures(ip):
        return jsonify({"error": "Too many failed sign-ins. Wait 5 minutes and try again."}), 429

    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip()
    password = str(data.get("password", ""))
    if not email or not password:
        return jsonify({"error": "Enter your email and password"}), 400

    try:
        resp = requests.post(
            f"{DASHBOARD_URL}/api/auth/login",
            json={"email": email, "password": password},
            headers={"X-Forwarded-For": ip},
            timeout=5,
        )
    except requests.RequestException:
        return jsonify({"error": "Can't reach the Vigilon dashboard to check your sign-in. Is the app container running?"}), 503

    if resp.status_code == 429:
        try:
            message = resp.json().get("error")
        except ValueError:
            message = None
        return jsonify({"error": message or "Too many failed sign-ins. Try again later."}), 429

    if resp.status_code != 200:
        failed_logins[ip].append(time.time())
        return jsonify({"error": "Invalid email or password"}), 401

    body = resp.json()
    if body.get("must_change_password"):
        return jsonify({"error": "Change your temporary password in the dashboard first, then sign in here"}), 403

    failed_logins.pop(ip, None)
    session.clear()
    session.permanent = True
    session["user"] = {"name": body.get("name") or email, "role": body.get("role", "analyst"), "email": email}
    return jsonify({**session["user"], "privileged": is_privileged()})

@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"status": "signed out"})

@app.route("/api/me")
@login_required
def me():
    return jsonify({**session["user"], "privileged": is_privileged()})

@app.route("/api/waf/<path:subpath>", methods=["GET", "POST", "PATCH", "DELETE"])
@login_required
def waf_proxy(subpath):
    if ".." in subpath:
        abort(400)
    if request.method != "GET" and subpath != "alerts/ack" and not is_privileged():
        return jsonify({"error": "Your role can view WAF data but not change it. Ask an admin or manager."}), 403

    try:
        resp = requests.request(
            request.method,
            f"{WAF_URL}/api/waf/{subpath}",
            params=request.args,
            json=request.get_json(silent=True) if request.method != "GET" else None,
            headers={"X-WAF-Token": WAF_API_TOKEN, "X-Vigilon-User": session["user"]["name"]},
            timeout=5,
        )
    except requests.RequestException:
        return jsonify({"error": "The WAF is not responding", "waf_down": True}), 502

    return resp.content, resp.status_code, {"Content-Type": resp.headers.get("Content-Type", "application/json")}

def link_addresses():
    if RAMPART_PUBLIC_URL:
        return [{"interface": "internet", "ip": urlparse(RAMPART_PUBLIC_URL).hostname, "url": f"{RAMPART_PUBLIC_URL}/", "hotspot": True}]
    return host_addresses()

@app.route("/api/phone-link")
@login_required
def phone_link():
    return jsonify({"phone_access": bool(RAMPART_PUBLIC_URL) or GUI_HOST != "127.0.0.1", "port": GUI_PORT, "addresses": link_addresses()})

@app.route("/api/phone-link/qr.svg")
@login_required
def phone_link_qr():
    ip = request.args.get("ip", "")
    match = next((a for a in link_addresses() if a["ip"] == ip), None)
    if match is None:
        abort(404)
    svg = io.BytesIO()
    segno.make(match["url"], error="m").save(svg, kind="svg", scale=8, border=2, dark="#0D0B18", light="#FFFFFF")
    return Response(svg.getvalue(), mimetype="image/svg+xml", headers={"Cache-Control": "no-store"})

def notify(title: str, message: str, priority: int = 3, tags=None):
    if NTFY_TOPIC:
        headers = {"Authorization": f"Bearer {NTFY_TOKEN}"} if NTFY_TOKEN else {}
        payload = {"topic": NTFY_TOPIC, "title": title, "message": message, "priority": priority, "tags": tags or []}
        if NOTIFY_ICON_URL:
            payload["icon"] = NOTIFY_ICON_URL
        if NOTIFY_CLICK_URL:
            payload["click"] = NOTIFY_CLICK_URL
        post_notification(NTFY_URL, payload, headers, title)
    if BARK_KEY:
        payload = {"device_key": BARK_KEY, "title": title, "body": message, "group": "Vigilon",
                   "level": BARK_LEVEL.get(priority, "passive")}
        if NOTIFY_ICON_URL:
            payload["icon"] = NOTIFY_ICON_URL
        if NOTIFY_CLICK_URL:
            payload["url"] = NOTIFY_CLICK_URL
        post_notification(f"{BARK_URL}/push", payload, {}, title)

def post_notification(url: str, payload: dict, headers: dict, title: str):
    try:
        requests.post(url, json=payload, headers=headers, timeout=10)
    except requests.RequestException as exc:
        app.logger.warning("Could not send notification '%s' to %s: %s", title, url, exc)

def waf_is_up() -> bool:
    try:
        return requests.get(f"{WAF_URL}/health", timeout=5).status_code == 200
    except requests.RequestException:
        return False

def waf_watchdog():
    failures = 0
    down_since = None
    while True:
        time.sleep(WATCHDOG_INTERVAL)
        if waf_is_up():
            if down_since is not None:
                minutes = max(1, round((time.time() - down_since) / 60))
                notify("Vigilon WAF is back online", f"It was unreachable for about {minutes} min.", 3, ["white_check_mark"])
            failures, down_since = 0, None
            continue
        failures += 1
        if failures == WATCHDOG_FAILURES:
            down_since = time.time() - WATCHDOG_INTERVAL * (WATCHDOG_FAILURES - 1)
            notify("Vigilon WAF is OFFLINE", "The app can't reach the WAF. While it's down, NGINX can't check requests, so the dashboard behind it answers with errors.", 5, ["rotating_light"])

if __name__ == "__main__":
    if NTFY_TOPIC or BARK_KEY:
        threading.Thread(target=waf_watchdog, daemon=True).start()
    app.run(host=GUI_HOST, port=GUI_PORT, debug=False)
