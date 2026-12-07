import argparse
import getpass
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "installer" / "dist" / "updates"
KEY_FILE = Path.home() / ".vigilon" / "update_signing_key.pem"

COMMON = [
    "agents/__init__.py", "agents/feature_extractor.py", "agents/static_feature_extractor.py",
    "agents/endpoint_agent/self_update.py", "agents/endpoint_agent/desktop_notify.py",
    "agents/endpoint_agent/desktop_notifier.py", "agents/endpoint_agent/notify_demo.py",
    "agents/endpoint_agent/notify_assets", "data/wheels",
]

PER_OS = {
    "windows": [
        "agents/endpoint_agent/windows_agent.py", "agents/endpoint_agent/windows_event_collector.py",
        "agents/endpoint_agent/windows_toast.ps1", "data/models/EDR/windows",
    ],
    "linux": [
        "agents/endpoint_agent/linux_agent.py", "agents/endpoint_agent/linux_event_collector.py",
        "data/models/EDR/linux",
    ],
}

def public_hex(private_key) -> str:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()

def new_key() -> None:
    if KEY_FILE.exists():
        sys.exit(f"{KEY_FILE} already exists. Installed sensors trust it, dont replace it.")
    password = getpass.getpass("Password for the new signing key: ")
    if len(password) < 10 or password != getpass.getpass("Again: "):
        sys.exit("The passwords don't match, or are shorter than 10 characters.")
    key = Ed25519PrivateKey.generate()
    KEY_FILE.parent.mkdir(mode=0o700, exist_ok=True)
    with open(os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()),
        ))
    print(f"Private key: {KEY_FILE}\nPublick key for self_update.py:\n{public_hex(key)}")

def build(os_name: str, test_version: str, test_broken: bool) -> None:
    key = serialization.load_pem_private_key(
        KEY_FILE.read_bytes(), getpass.getpass("Signing key password: ").encode()
    )
    if public_hex(key) not in (ROOT / "agents/endpoint_agent/self_update.py").read_text():
        sys.exit("UPDATE_PUBLIC_KEY in self_update.py doesn't belong to this signing key.")

    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder)
        for item in COMMON + PER_OS[os_name]:
            source, target = ROOT / item, stage / item
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__", "*.bak"))
            else:
                shutil.copyfile(source, target)

        agent = stage / f"agents/endpoint_agent/{os_name}_agent.py"
        code = agent.read_text(encoding="utf-8")
        if test_version:
            code = re.sub(r'(?m)^AGENT_VERSION = ".*"', f'AGENT_VERSION = "{test_version}"', code)
        if test_broken:
            code = 'raise SystemExit("broken on purpose")\n' + code
        agent.write_text(code, encoding="utf-8")
        version = re.search(r'(?m)^AGENT_VERSION = "([\d.]+)"', code).group(1)

        for script in stage.rglob("*.py"):
            compile(script.read_text(encoding="utf-8"), str(script), "exec")

        OUT.mkdir(parents=True, exist_ok=True)
        package = OUT / f"{os_name}-{version}.zip"
        with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(stage.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(stage).as_posix())

    content = package.read_bytes()
    manifest = json.dumps({
        "os": os_name, "version": version, "file": package.name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
    })
    signature = key.sign(manifest.encode("utf-8")).hex()
    (OUT / f"{os_name}.json").write_text(json.dumps({"manifest": manifest, "signature": signature}))
    print(f"Built {package} ({len(content) / 1e6:.1f} MB) and {os_name}.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("os_name", nargs="?", choices=sorted(PER_OS))
    parser.add_argument("--new-key", action="store_true")
    parser.add_argument("--test-version", default="", help="pretend to be this version, eg. 2.0.2")
    parser.add_argument("--test-broken", action="store_true", help="build a sensor that can't start")
    args = parser.parse_args()
    if args.new_key:
        new_key()
    elif args.os_name:
        build(args.os_name, args.test_version, args.test_broken)
    else:
        parser.print_help()


        