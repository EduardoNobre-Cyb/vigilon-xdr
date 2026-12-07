
import hashlib
import importlib.util
import json
import logging
import os
import random
import shutil
import subprocess
import sys
import threading
import time
import zipfile

import requests

logger = logging.getLogger(__name__)

UPDATE_PUBLIC_KEY = "1986de3475a72b8cf25cfb8cc484ccd5d68de7ff3360a95cf3d88ed52ea238e4"

INSTALL_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APPLY_SCRIPT = os.path.join(INSTALL_DIR, "apply_update.py")
UPDATE_DIR = os.path.join(INSTALL_DIR, "updates")
STAGED_DIR = os.path.join(UPDATE_DIR, "staged")
STAGE_FILE = os.path.join(UPDATE_DIR, "state.json")

AUTO_UPDATE = os.getenv("AUTO_UPDATE", "true").lower() == "true"
CHECK_SECONDS = int(os.getenv("UPDATE_CHECK_SECONDS", "1800"))
MAX_PACKAGE_BYTES = 100 * 1024 * 1024
TRIAL_GOOD_SECONDS = 120
TRIAL_MAX_SECONDS = 600

WHEELS_DIR = os.path.join(INSTALL_DIR, "data", "wheels")
UPDATE_PACKAGES = {
    "olefile": "olefile==0.47",
    "oletools": "oletools==0.60.2",
    "pypdf": "pypdf==7.1.0",
}


def version_tuple(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))

def read_state() -> dict:
    try:
        with open(STAGE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def write_state(state: dict) -> None:
    os.makedirs(UPDATE_DIR, exist_ok=True)
    with open(STAGE_FILE + ".new", "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(STAGE_FILE + ".new", STAGE_FILE)

def install_missing_packages() -> None:
    missing = [pin for name, pin in UPDATE_PACKAGES.items() if importlib.util.find_spec(name) is None]
    if not missing:
        return
    if not os.path.isdir(WHEELS_DIR):
        print(f"packages: {', '.join(missing)} missing and no {WHEELS_DIR}, document scoring is limited", flush=True)
        return
    print(f"packages: installing {', '.join(missing)} from the update", flush=True)
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-index", "--find-links", WHEELS_DIR, "--only-binary=:all:", "--disable-pip-version-check", "--quiet", *missing],
            capture_output=True, text=True, timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"packages: pip didn't run: {e}", flush=True)
        return
    importlib.invalidate_caches()
    if result.returncode == 0:
        print("packages: installed", flush=True)
    else:
        print(f"packages: install failed, document scoring is limited: {result.stderr.strip()[-500:]}", flush=True)

def verify_manifest(manifest: str, signature: str) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(UPDATE_PUBLIC_KEY))
    key.verify(bytes.fromhex(signature), manifest.encode("utf-8"))
    return json.loads(manifest)


class UpdateManager:
    def __init__(self, os_name, version, agent_id, backend_url, api_key, on_updated, restart):
        self.os_name = os_name
        self.version = version
        self.agent_id = agent_id
        self.backend_url = backend_url.rstrip("/")
        self.identity = {"api_key": api_key, "agent_id": agent_id, "os": os_name, "version": version}
        self.on_updated = on_updated
        self.restart = restart
        self.started = time.monotonic()
        self.is_registered = False
        self.last_loop = 0.0

    def start(self) -> None:
        if os.path.isfile(APPLY_SCRIPT):
            threading.Thread(target=self._run, daemon=True).start()

    def registered(self, data=None) -> None:
        self.is_registered = True

    def loop_ok(self) -> None:
        self.last_loop = time.monotonic()

    def _run(self) -> None:
        if read_state().get("status") == "trial" and not self._watch_trial():
            return
        if not AUTO_UPDATE or not self.identity["api_key"]:
            logger.info("Automatic updates are off")
            return
        time.sleep(min(CHECK_SECONDS, random.uniform(60, 180)))
        while True:
            try:
                if self.prepare_update():
                    self.restart()
                    return
            except Exception as e:
                logger.warning("Update check failed: %s: %s", type(e).__name__, e)
            time.sleep(CHECK_SECONDS + random.uniform(0, CHECK_SECONDS / 10))

    def _watch_trial(self) -> bool:
        state = read_state()
        logger.info("First start after the update to %s, checking that it works", self.version)
        while True:
            time.sleep(5)
            running = time.monotonic() - self.started
            working = time.monotonic() - self.last_loop < 60

            if running >= TRIAL_GOOD_SECONDS and working:
                if self.is_registered:
                    write_state({"status": "ok", "version": self.version})
                    logger.info("Update to %s works", self.version)
                    self.on_updated(self.version)
                    return True
                if state.get("starts"):
                    state["starts"] = 0
                    write_state(state)

            if running >= TRIAL_MAX_SECONDS and self._server_reachable():
                logger.error("Version %s doesn't work,  going back to the old version", self.version)
                state["status"] = "rolling_back"
                write_state(state)
                self.restart()
                return False

    def _server_reachable(self) -> bool:
        try:
            return requests.get(self.backend_url + "/login", timeout=15).status_code < 500
        except requests.RequestException:
            return False

    def prepare_update(self) -> bool:
        failed_version = read_state().get("failed_version")
        reply = requests.post(
            self.backend_url + "/api/agent/update/check", json={**self.identity, "failed_version": failed_version}, timeout=30,
        )
        reply.raise_for_status()
        offer = reply.json()
        if not offer.get("manifest"):
            return False

        manifest = verify_manifest(offer["manifest"], offer["signature"])
        if manifest["os"] != self.os_name or manifest["version"] == failed_version:
            return False
        if version_tuple(manifest["version"]) <= version_tuple(self.version):
            return False

        logger.info("Downloading update %s", manifest["version"])
        shutil.rmtree(STAGED_DIR, ignore_errors=True)
        os.makedirs(STAGED_DIR)
        package = os.path.join(UPDATE_DIR, "package.zip")
        try:
            self._download(package, manifest)
            self._unpack(package)
        finally:
            if os.path.exists(package):
                os.remove(package)

        write_state({"status": "staged", "version": manifest["version"], "from": self.version})
        logger.info("Update %s is ready to install", manifest["version"])
        return True

    def _download(self, package: str, manifest: dict) -> None:
        if manifest["size"] > MAX_PACKAGE_BYTES:
            raise ValueError("the package is too big")
        digest, size = hashlib.sha256(), 0
        with requests.post(
            self.backend_url + "/api/agent/update/download", json=self.identity, timeout=60, stream=True
        ) as reply:
            reply.raise_for_status()
            with open(package, "wb") as f:
                for chunk in reply.iter_content(65536):
                    size += len(chunk)
                    if size > manifest["size"]:
                        raise ValueError("the package is bigger than the manifest says")
                    digest.update(chunk)
                    f.write(chunk)
        if digest.hexdigest() != manifest["sha256"]:
            raise ValueError("the package doesn't match the signed manifest")
        

    def _unpack(self, package: str) -> None:
        with zipfile.ZipFile(package) as archive:
            for name in archive.namelist():
                if not name.startswith(("agents/", "data/")) or ".." in name:
                    raise ValueError(f"unexpected file in the package: {name}")
            archive.extractall(STAGED_DIR)
        for needed in (
            os.path.join("agents", "endpoint_agent", f"{self.os_name}_agent.py"),
            os.path.join("data", "models", "EDR", self.os_name, "process_model.pkl"),
        ):
            if not os.path.isfile(os.path.join(STAGED_DIR, needed)):
                raise ValueError(f"missing from the package: {needed}")
