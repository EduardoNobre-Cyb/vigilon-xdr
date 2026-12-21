import os
import re
import winreg
import sys
import json
import uuid
import time
import threading
import logging
import signal
import subprocess
import socket
import platform
import ipaddress
import shutil
import hashlib
import glob
import ctypes
import ctypes.wintypes as wt
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from collections import deque

import joblib
import socketio
import psutil
import requests
import numpy as np
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from feature_extractor import ProcessFeatureExtractor, NetworkFeatureExtractor
from agents.endpoint_agent.self_update import UpdateManager, install_missing_packages

install_missing_packages()

from static_feature_extractor import (
    StaticBinaryFeatureExtractor, get_feature_names,
    DocumentFeatureExtractor, get_doc_feature_names,
    office_has_active_content, DOC_PASSIVE_MAX_SCORE,
    verify_authenticode, AUTHENTICODE_ARGS,
)
from agents.endpoint_agent.windows_event_collector import SysmonProcessCollector
from agents.endpoint_agent.desktop_notify import DesktopNotifier

try:
    import win32file
    import win32con
    HAS_WIN32FILE = True
except ImportError:
    HAS_WIN32FILE = False

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:5000")
AGENT_VERSION = "2.0.4"
TELEMETRY_BATCH_SIZE = 50
TELEMETRY_BUFFER_MAX = 5000
TELEMETRY_BATCH_TIMEOUT = 5
CONFIDENCE_THRESHOLD_SEND = 0.0
CONFIDENCE_THRESHOLD_ALERT = 0.70
CONFIDENCE_THRESHOLD_AUTO_RESPONSE = 0.95
AUTO_RESPONSE_MODE = os.getenv("AUTO_RESPONSE_MODE", "dry_run").lower()
#AUTO_RESPONSE_KILL_THRESHOLD = 0.95
AUTO_RESPONSE_QUARANTINE_THRESHOLD = 0.75
QUARANTINE_DIR_WINDOWS = r"C:\ProgramData\Vigilon EDR\quarantine"
PROCESS_COLLECTOR = os.getenv("PROCESS_COLLECTOR", "polling").lower()
HEARTBEAT_INTERVAL = 30
CONNECT_WAIT_TIMEOUT = 10
ACK_TIMEOUT = 120
EDR_API_KEY = os.getenv("EDR_API_KEY", "").strip()

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
)
logger = logging.getLogger(__name__)


class MLModelManager:

    def __init__(self, model_dir: str = None):

        self.model_dir = model_dir or os.getenv("EDR_MODEL_DIR", "data/models/EDR/windows")
        self.process_model = None
        self.network_model = None
        self.process_scaler = None
        self.network_scaler = None
        self.process_feature_extractor = ProcessFeatureExtractor()
        self.network_feature_extractor = NetworkFeatureExtractor()
        self.doc_extractor = DocumentFeatureExtractor()
        self.static_extractor = StaticBinaryFeatureExtractor()

        self._load_models()

    def _load_models(self):
        logger.info(f"Model directory: {self.model_dir}")
        try:
            process_model_path = os.path.join(self.model_dir, "process_model.pkl")
            network_model_path = os.path.join(self.model_dir, "network_model.pkl")
            process_scaler_path = os.path.join(self.model_dir, "process_scaler.pkl")
            network_scaler_path = os.path.join(self.model_dir, "network_scaler.pkl")
            file_model_path = os.path.join(self.model_dir, "file_model.pkl")
            file_scaler_path = os.path.join(self.model_dir, "file_scaler.pkl")
            doc_model_path = os.path.join(self.model_dir, "doc_model.pkl")
            doc_scaler_path = os.path.join(self.model_dir, "doc_scaler.pkl")

            if os.path.exists(file_model_path):
                self.file_model = joblib.load(file_model_path)
                self.file_scaler = joblib.load(file_scaler_path)
                self.file_feature_names = get_feature_names()
                logger.info("✓ Loaded file_model.pkl and file_scaler.pkl (Static Binary Analysis)")
            else:
                self.file_model = None
                self.file_scaler = None
                self.file_feature_names = None
                logger.warning("⚠ file_model.pkl not found — static file scoring disabled")

            if os.path.exists(doc_model_path):
                self.doc_model = joblib.load(doc_model_path)
                self.doc_scaler = joblib.load(doc_scaler_path)
                self.doc_feature_names = get_doc_feature_names()
                logger.info("✓ Loaded doc_model.pkl and doc_scaler.pkl (Document Analysis)")
            else:
                self.doc_model = None
                self.doc_scaler = None
                self.doc_feature_names = None
                logger.warning("⚠ doc_model.pkl not found — document scoring disabled")

            if os.path.exists(process_model_path):
                self.process_model = joblib.load(process_model_path)
                logger.info("✓ Loaded process_model.pkl")
            else:
                logger.warning("⚠ process_model.pkl not found, falling back to heuristics")

            if os.path.exists(network_model_path):
                self.network_model = joblib.load(network_model_path)
                logger.info("✓ Loaded network_model.pkl")
            else:
                logger.warning("⚠ network_model.pkl not found, falling back to heuristics")

            if os.path.exists(process_scaler_path):
                self.process_scaler = joblib.load(process_scaler_path)

            if os.path.exists(network_scaler_path):
                self.network_scaler = joblib.load(network_scaler_path)

        except Exception as e:
            logger.error(f"Failed to load models: {e}")

    def score_process(self, event_data: Dict) -> float:

        if not self.process_model:
            logger.debug("Process model unavailable, returning 0.0")
            return 0.0

        try:
            features_dict = self.process_feature_extractor.extract_features(event_data)
            feature_values = list(features_dict.values())

            features_scaled = self.process_scaler.transform([feature_values])[0]

            confidence = self.process_model.predict_proba([features_scaled])[0][1]

            return float(confidence)
        
        except Exception as e:
            logger.error(f"Process scoring error: {e}")
            return 0.0

    def score_network(self, event_data: Dict) -> float:

        if not self.network_model:
            logger.debug("Network model unavailable, returning 0.0")
            return 0.0

        try:
            features_dict = self.network_feature_extractor.extract_features(event_data)
            feature_values = list(features_dict.values())

            features_scaled = self.network_scaler.transform([feature_values])[0]

            confidence = self.network_model.predict_proba([features_scaled])[0][1]

            return float(confidence)

        except Exception as e:
            logger.debug(f"Network scoring error: {e}")
            return 0.0

    def score_file(self, file_path: str):
        if self.file_model is None:
            return None, None

        features = self.static_extractor.extract_features(file_path)
        if features is None:
            return None, None

        values = np.array([[features.get(name, 0.0) for name in self.file_feature_names]])
        scaled = self.file_scaler.transform(values)
        probabilities = self.file_model.predict_proba(scaled)[0]
        classes = list(self.file_model.classes_)
        score = float(probabilities[classes.index(1)]) if 1 in classes else 0.0
        return score, features

    def score_document(self, file_path: str):
        if self.doc_model is None:
            return None, None

        features = self.doc_extractor.extract_features(file_path)
        if features is None:
            return None, None

        values = np.array([[features.get(name, 0.0) for name in self.doc_feature_names]])
        scaled = self.doc_scaler.transform(values)
        probabilities = self.doc_model.predict_proba(scaled)[0]
        classes = list(self.doc_model.classes_)
        score = float(probabilities[classes.index(1)]) if 1 in classes else 0.0
        return score, features

    def has_models(self) -> bool:
        return self.process_model is not None and self.network_model is not None

class ProcessMonitor:

    def __init__(self, ml_manager: MLModelManager):
        self.previous_pids = set(psutil.pids())
        self.ml_manager = ml_manager
        self.seen_executables = set()

    def poll(self) -> List[Dict]:
        events = []
        current_pids = set(psutil.pids())
        new_pids = current_pids - self.previous_pids

        for pid in new_pids:
            try:
                p = psutil.Process(pid)
                exe = p.exe()

                is_first_seen = exe not in self.seen_executables
                self.seen_executables.add(exe)

                event_data = {
                    "pid": pid,
                    "ppid": p.ppid(),
                    "name": os.path.basename(exe),
                    "path": exe,
                    "command_line": " ".join(p.cmdline()),
                    "parent_name": self._get_parent_name(p.ppid()),
                    "user": p.username(),
                    "create_time": p.create_time(),
                    "is_first_seen": is_first_seen,
                }

                confidence = self.ml_manager.score_process(event_data)

                event = {
                    "event_type": "process",
                    "event_subtype": "process_create",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "severity": "critical" if confidence > CONFIDENCE_THRESHOLD_AUTO_RESPONSE else ("warning" if confidence > CONFIDENCE_THRESHOLD_ALERT else "info"),
                    "malware_confidence": confidence,
                    "data": event_data,
                }
                events.append(event)

                if confidence > CONFIDENCE_THRESHOLD_ALERT:
                    logger.warning(f"Process alert: {event_data['name']} "
                                   f"confidence={confidence:.2f}")
            
            except (psutil.NoSuchProcess, psutil.AccessDenied, Exception) as e:
                continue

        self.previous_pids = current_pids
        return events
    
    def _get_parent_name(self, ppid: int) -> str:
        try:
            p = psutil.Process(ppid)
            return os.path.basename(p.exe())
        except:
            return "unknown"

LAN_TRUSTED_MAX_SCORE = 0.35

LAN_NEVER_TRUSTED = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "certutil.exe",
    "bitsadmin.exe", "curl.exe", "ssh.exe", "ftp.exe", "python.exe", "pythonw.exe", "node.exe",
    "java.exe", "javaw.exe", "perl.exe", "ruby.exe", "php.exe", "nc.exe", "ncat.exe", "dllhost.exe",
    "svchost.exe", "explorer.exe",
}

_LAN_NETWORKS = [ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10",
)]

def is_lan_address(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in _LAN_NETWORKS)


class NetworkMonitor:

    def __init__(self, ml_manager: MLModelManager):
        self.previous_connections = set()
        self.ml_manager = ml_manager
        self._signature_cache = {}

    @staticmethod
    def _is_loopback(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return False

        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return addr.is_loopback

    def _is_trusted_lan(self, process, event_data: Dict) -> bool:
        if not is_lan_address(event_data["dest_ip"]) or process.name().lower() in LAN_NEVER_TRUSTED:
            return False
        features = self.ml_manager.network_feature_extractor.extract_features(event_data)
        if features["is_c2_port"] == 1.0 or features["suspicious_process_connects"] == 1.0:
            return False
        try:
            path = process.exe()
            info = os.stat(path)
        except (OSError, psutil.Error):
            return False
        key = (path.lower(), info.st_mtime_ns, info.st_size)
        if key not in self._signature_cache:
            auth = verify_authenticode(path)
            if not auth["checked"]:
                return False
            self._signature_cache[key] = auth["valid"]
        return self._signature_cache[key]

    def _is_loopback_abuse(self, event_data: Dict) -> bool:
        features = self.ml_manager.network_feature_extractor.extract_features(event_data)
        return (features["is_c2_port"] == 1.0 and features["suspicious_process_connects"] == 1.0)

    def poll(self) -> List[Dict]:
        events = []
        try:
            current_connections = set()

            for conn in psutil.net_connections(kind="inet"):
                if conn.status == "ESTABLISHED":
                    current_connections.add((
                        conn.laddr[0], conn.laddr[1],
                        conn.raddr[0], conn.raddr[1], conn.pid
                    ))

            new_connections = current_connections - self.previous_connections

            for src_ip, src_port, dst_ip, dst_port, pid in new_connections:
                try:
                    process = psutil.Process(pid)

                    event_data = {
                        "source_ip": src_ip,
                        "source_port": src_port,
                        "dest_ip": dst_ip,
                        "dest_port": dst_port,
                        "process_name": process.name(),
                        "protocol": "tcp",
                        "bytes_sent": 0,
                        "bytes_received": 0,
                    }

                    ml_score = self.ml_manager.score_network(event_data)
                    confidence = ml_score

                    loopback = self._is_loopback(dst_ip)
                    loopback_suppressed = loopback and not self._is_loopback_abuse(event_data)
                    if loopback_suppressed:
                        confidence = 0.0
                        if ml_score > CONFIDENCE_THRESHOLD_ALERT:
                            logger.info(f"Loopback connection recorded, not alerted: "
                                        f"{process.name()} → {dst_ip}:{dst_port} "
                                        f"ml_score={ml_score:.2f}")

                    trusted_lan = False
                    if not loopback and confidence >= CONFIDENCE_THRESHOLD_ALERT:
                        trusted_lan = self._is_trusted_lan(process, event_data)
                        if trusted_lan:
                            confidence = LAN_TRUSTED_MAX_SCORE

                    event_data["trusted_lan"] = trusted_lan
                    event_data["ml_score"] = ml_score
                    event_data["loopback"] = loopback
                    event_data["loopback_suppressed"] = loopback_suppressed

                    event = {
                        "event_type": "network",
                        "event_subtype": "connection_established",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "severity": "warning" if confidence > CONFIDENCE_THRESHOLD_ALERT else "info",
                        "network_risk_score": confidence,
                        "data": event_data,
                    }
                    events.append(event)

                    if confidence > CONFIDENCE_THRESHOLD_ALERT:
                        logger.warning(f"Network alert: {process.name()} → "
                                       f"{dst_ip}:{dst_port} confidence={confidence:.2f}")

                except Exception as e:
                    continue

            self.previous_connections = current_connections

        except Exception as e:
            logger.warning(f"Network monitoring error: {e}")

        return events

def _build_watched_dirs_windows() -> list:
    dirs = [
        r"C:\Users\Public",
        r"C:\ProgramData",
        os.environ.get("TEMP", r"C:\Windows\Temp"),
        r"C:\Windows\Temp",
    ]
    per_user_subdirs = ["Downloads", "Desktop", "Documents", "Pictures", "Videos", "Music"]
    for profile in glob.glob(r"C:\Users\*"):
        basename = os.path.basename(profile)
        if basename in ("Public", "Default", "Default User", "All Users"):
            continue
        if not os.path.isdir(profile):
            continue
        dirs.append(profile)
        for sub in per_user_subdirs:
            candidate = os.path.join(profile, sub)
            if os.path.isdir(candidate):
                dirs.append(candidate)
    return dirs

WATCHED_DIRS_WINDOWS = _build_watched_dirs_windows()

FILE_SCAN_MIN_SIZE = 1024
FILE_SCAN_MAX_SIZE = 100_000_000
FILE_SCAN_MIN_SCORE = 0.0

FILE_SKIP_EXTENSIONS = {
    ".crdownload", ".part", ".partial", ".downloading", ".vdm"
}

FILE_SKIP_PATH_FRAGMENTS = {
    "\\Google\\Chrome\\User Data\\Default\\Cache\\",
    "\\Google\\Chrome\\User Data\\Default\\Code Cache\\",
    "\\Microsoft\\Edge\\User Data\\Default\\Cache\\",
}

AUTHENTICODE_DAMPEN_FACTOR = 0.4
RESOURCE_ONLY_MAX_SCORE = 0.5
SIGNATURE_CACHE_MAX = 5000

OWN_COMMAND_LINES = {
    subprocess.list2cmdline(AUTHENTICODE_ARGS).lower(),
    subprocess.list2cmdline([
        "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
        "-ExecutionPolicy", "Bypass", "-File",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "windows_toast.ps1"),
    ]).lower(),
}

FILE_ACTION_ADDED = 1
FILE_ACTION_RENAMED_NEW = 5

FILE_SETTLE_SECONDS = 2
FILE_SETTLE_MAX_WAIT = 30

def in_quarantine(file_path: str) -> bool:
    return file_path.lower().startswith(QUARANTINE_DIR_WINDOWS.lower() + os.sep)

def elf_type(file_path: str) -> int:
    try:
        with open(file_path, "rb") as fh:
            header = fh.read(18)
    except OSError:
        return 0
    if len(header) < 18 or header[:4] != b"\x7fELF":
        return 0
    return int.from_bytes(header[16:18], "big" if header[5] == 2 else "little")

_PYINSTALLER_LIBRARY = re.compile(r"\\_MEI\d+\\.+\.(?:pyd|dll)$", re.IGNORECASE)

def is_pyinstaller_library(file_path: str) -> bool:
    return _PYINSTALLER_LIBRARY.search(file_path) is not None

def original_name(entry: str) -> str:
    return re.sub(r"^(?:\d{10}_)+", "", entry)

def find_in_quarantine(folder: str, file_name: str) -> Optional[str]:
    if not file_name or not os.path.isdir(folder):
        return None

    entries = os.listdir(folder)
    matches = [e for e in entries if e == file_name]
    if not matches:
        matches = [e for e in entries if original_name(e) == original_name(file_name)]
    if not matches:
        return None
    return max((os.path.join(folder, e) for e in matches), key=os.path.getmtime)

def free_path(path: str) -> str:
    base, ext = os.path.splitext(path)
    candidate, number = path, 1
    while os.path.exists(candidate):
        candidate = f"{base} (restored {number}){ext}"
        number += 1
    return candidate

def sha256_of(file_path: str, tries: int = 3) -> Optional[str]:
    for attempt in range(tries):
        try:
            digest = hashlib.sha256()
            with open(file_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError:
            if attempt < tries - 1:
                time.sleep(0.2)
    return None

ALLOWLIST_KEY = r"SOFTWARE\ThreatDefense"
ALLOWLIST_VALUE = "AllowedHashes"
ALLOWLIST_RELOAD_SECONDS = 300
_SHA256_TEXT = re.compile(r"[0-9a-f]{64}")

class HashAllowList:
    def __init__(self):
        self._hashes = set()
        self._loaded_at = 0.0
        self._lock = threading.Lock()

    def _load(self) -> set:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ALLOWLIST_KEY, 0, winreg.KEY_READ) as key:
                values, _ = winreg.QueryValueEx(key, ALLOWLIST_VALUE)
        except FileNotFoundError:
            return set()
        except OSError as e:
            logger.warning("Can't read the hash allowlist: %s", e)
            return self._hashes
        if isinstance(values, str):
            values = values.split()
        hashes = {value.strip().lower() for value in values}
        return {value for value in hashes if _SHA256_TEXT.fullmatch(value)}

    def contains(self, sha256: Optional[str]) -> bool:
        if not sha256:
            return False
        with self._lock:
            if time.time() - self._loaded_at > ALLOWLIST_RELOAD_SECONDS:
                self._hashes = self._load()
                self._loaded_at = time.time()
            return sha256.lower() in self._hashes

    def change(self, sha256: str, allow: bool) -> bool:
        value = (sha256 or "").strip().lower()
        if not _SHA256_TEXT.fullmatch(value):
            raise ValueError(f"not a SHA-256 hash: {sha256!r}")
        with self._lock:
            hashes = self._load()
            if (value in hashes) == allow:
                self._hashes, self._loaded_at = hashes, time.time()
                return False
            hashes = (hashes | {value}) if allow else (hashes - {value})
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, ALLOWLIST_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, ALLOWLIST_VALUE, 0, winreg.REG_MULTI_SZ, sorted(hashes))
            self._hashes, self._loaded_at = hashes, time.time()
            return True

HASH_ALLOWLIST = HashAllowList()

DELETE_PROTECTED_DIRS = tuple(
    os.path.normcase(os.path.realpath(path)).rstrip("\\") + "\\"
    for path in [
        r"C:\ProgramData\Microsoft",
        r"C:\ProgramData\Vigilon EDR",
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    ]
)

def delete_refusal(file_path: str) -> Optional[str]:
    if not file_path:
        return "no file path was given"
    real = os.path.normcase(os.path.realpath(file_path))
    if not os.path.isfile(real):
        return "it isn't a file, or it's already gone"
    watched = tuple(os.path.normcase(os.path.realpath(d)).rstrip("\\") + "\\" for d in WATCHED_DIRS_WINDOWS)
    if not real.startswith(watched):
        return "it's outside the folders Vigilon watches"
    if real.startswith(DELETE_PROTECTED_DIRS):
        return "it's in a protected folder"
    return None

class FileMonitor:
    def __init__(self, ml_manager: MLModelManager):
        self.ml_manager = ml_manager
        self.scanned_paths = set()
        self.dir_handles = {}
        self.signature_cache = {}
        self.pending_events = deque()
        self.waiting = {}
        self._monitor_thread = None
        self._stop = threading.Event()

        if not HAS_WIN32FILE:
            logger.warning("win32file not available — file monitoring disabled")
            return

        for dir_path in WATCHED_DIRS_WINDOWS:
            if os.path.isdir(dir_path):
                try:
                    handle = win32file.CreateFile(
                        dir_path,
                        1,
                        win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
                        None,
                        win32con.OPEN_EXISTING,
                        win32con.FILE_FLAG_BACKUP_SEMANTICS,
                        None,
                    )
                    self.dir_handles[dir_path] = handle
                    logger.info("FileMonitor watching: %s", dir_path)
                except Exception as e:
                    logger.warning("FileMonitor: cannot watch %s: %s", dir_path, e)

        self._monitor_threads = []
        for dir_path, handle in self.dir_handles.items():
            t = threading.Thread(target=self._watch_dir, args=(dir_path, handle), daemon=True)
            t.start()
            self._monitor_threads.append(t)

    def _watch_dir(self, dir_path, handle):
        while not self._stop.is_set():
            results = []
            try:
                results = win32file.ReadDirectoryChangesW(
                    handle, 4096, True, 0x11, None, None,
                )
                for action, filename in results:
                    if action in (FILE_ACTION_ADDED, FILE_ACTION_RENAMED_NEW):
                        full_path = os.path.join(dir_path, filename)
                        self.pending_events.append(full_path)
            except Exception as e:
                break

    def _take_settled_paths(self) -> list:
        now = time.time()
        while self.pending_events:
            path = self.pending_events.popleft()
            if path not in self.scanned_paths and path not in self.waiting and not in_quarantine(path):
                self.waiting[path] = {"first": now, "changed": now, "state": None}

        ready = []
        for path, info in list(self.waiting.items()):
            try:
                stat = os.stat(path)
                if not os.path.isfile(path):
                    raise FileNotFoundError(path)
            except OSError:
                del self.waiting[path]
                continue

            state = (stat.st_size, stat.st_mtime_ns)
            if state != info["state"]:
                info["state"] = state
                info["changed"] = now

            settled = now - info["changed"] >= FILE_SETTLE_SECONDS
            if settled:
                try:
                    with open(path, "rb"):
                        pass
                except OSError:
                    settled = False

            if settled or now - info["first"] >= FILE_SETTLE_MAX_WAIT:
                del self.waiting[path]
                ready.append(path)
        return ready

    def _signature(self, file_path: str, file_hash: Optional[str]) -> dict:
        if file_hash and file_hash in self.signature_cache:
            return self.signature_cache[file_hash]
        auth = verify_authenticode(file_path)
        if not auth["checked"]:
            auth = verify_authenticode(file_path)
        if auth["checked"] and file_hash:
            if len(self.signature_cache) >= SIGNATURE_CACHE_MAX:
                self.signature_cache.clear()
            self.signature_cache[file_hash] = auth
        return auth

    def poll(self) -> list:
        events = []

        for file_path in self._take_settled_paths():
            self.scanned_paths.add(file_path)

            if not os.path.isfile(file_path):
                continue

            ext = os.path.splitext(file_path)[1].lower()
            if ext in FILE_SKIP_EXTENSIONS:
                continue

            if file_path.startswith(QUARANTINE_DIR_WINDOWS):
                continue

            if any(frag in file_path for frag in FILE_SKIP_PATH_FRAGMENTS):
                continue

            try:
                file_size = os.path.getsize(file_path)
            except OSError:
                continue
            if file_size < FILE_SCAN_MIN_SIZE or file_size > FILE_SCAN_MAX_SIZE:
                continue

            elf_kind = elf_type(file_path)
            if elf_kind == 1:
                continue

            file_hash = sha256_of(file_path)

            score, features = self.ml_manager.score_file(file_path)
            is_document = False
            if score is None:
                score, features = self.ml_manager.score_document(file_path)
                is_document = True
            if score is None:
                continue
            if is_document and score > DOC_PASSIVE_MAX_SCORE and not office_has_active_content(file_path):
                logger.info("Office file with nothing active inside: %s model=%.2f", file_path, score)
                score = DOC_PASSIVE_MAX_SCORE

            resource_only = (
                not is_document and features.get("code_size", 1) == 0 and features.get("total_imports", 1) == 0 and features.get("entry_point", 1) == 0
            )
            if resource_only and score > RESOURCE_ONLY_MAX_SCORE:
                logger.info("Resource-only PE (no code): %s model=%.2f", file_path, score)
                score = RESOURCE_ONLY_MAX_SCORE

            if HASH_ALLOWLIST.contains(file_hash):
                logger.info("File hash is on the allowlist: %s model=%.2f", file_path, score)
                score = 0.0

            auth_info = {"signed": False, "valid": False, "trusted": False, "publisher": "", "checked": True}
            if not is_document and score >= 0.3:
                auth_info = self._signature(file_path, file_hash)
                if auth_info["trusted"]:
                    original_score = score
                    score = score * AUTHENTICODE_DAMPEN_FACTOR
                    logger.info(
                        "Authenticode trust: %s signed by '%s' - score dampened %.2f → %.2f",
                        file_path, auth_info["publisher"], original_score, score
                    )

            logger.info(
                "File ML score: path=%s size=%d entropy=%.2f score=%.4f",
                file_path, file_size,
                features.get("whole_file_entropy", 0),
                score,
            )

            event_data = {
                "file_path": file_path,
                "file_name": os.path.basename(file_path),
                "file_size": file_size,
                "file_hash": f"sha256:{file_hash}" if file_hash else None,
                "entropy": round(features.get("whole_file_entropy", 0), 4),
                "num_sections": int(features.get("num_sections", 0)),
                "suspicious_imports": int(features.get("suspicious_import_count", 0)),
                "has_signature": bool(features.get("has_signature", 0)),
                "authenticode_signed": auth_info["signed"],
                "authenticode_valid": auth_info["valid"],
                "authenticode_trusted": auth_info["trusted"],
                "authenticode_publisher": auth_info["publisher"], 
                "is_pe": not is_document,
                "is_document": is_document,
                "writable_executable_sections": int(features.get("writable_executable_sections", 0)),
                "ml_score": score,
            }

            severity = "info"
            if score >= 0.95:
                severity = "critical"
            elif score >= 0.70:
                severity = "warning"

            response_action = None
            if AUTO_RESPONSE_MODE in ("dry_run", "enforce"):
                # A valid signature (any publisher) still alerts, but only a person decides to move the file.
                # The same when the signature check got no answer: it might be a signed file.
                can_quarantine = (
                    not is_document and elf_kind == 0 and not is_pyinstaller_library(file_path)
                    and auth_info["checked"] and not auth_info["valid"]
                )
                if can_quarantine and score >= AUTO_RESPONSE_QUARANTINE_THRESHOLD:
                    response_action = "quarantine_file"
                #elif score >= AUTO_RESPONSE_KILL_THRESHOLD:
                #    response_action = "delete_and_kill"

            if response_action and AUTO_RESPONSE_MODE == "enforce":
                try:
                    if response_action == "quarantine_file":
                        os.makedirs(QUARANTINE_DIR_WINDOWS, exist_ok=True)
                        quarantine_dest = os.path.join(
                            QUARANTINE_DIR_WINDOWS,
                            f"{int(time.time())}_{os.path.basename(file_path)}"
                        )
                        shutil.move(file_path, quarantine_dest)
                        logger.warning(
                            "AUTO-RESPONSE: quarantined %s → %s (score=%.2f)",
                            file_path, quarantine_dest, score,
                        )    
                    #elif response_action == "delete_and_kill":
                    #    os.remove(file_path)
                    #    logger.warning(
                    #        "AUTO-RESPONSE: deleted %s (score=%.2f)",
                    #        file_path, score,
                    #    )
                except OSError as e:
                    response_action = "quarantine_failed"
                    logger.error("AUTO-RESPONSE failed for %s: %s", file_path, e)
            elif response_action and AUTO_RESPONSE_MODE == "dry_run":
                logger.info(
                    "AUTO-RESPONSE (dry_run): would %s %s (score=%.2f)",
                    response_action, file_path, score,
                )

            telemetry_event = {
                "event_type": "file",
                "event_subtype": "file_write",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "severity": severity,
                "malware_confidence": score,
                "data": {
                    **event_data,
                    "auto_response_action": response_action,
                    "auto_response_mode": AUTO_RESPONSE_MODE,
                    "auto_response_file_path": file_path,
                },
            }
            events.append(telemetry_event)

            if score >= 0.70:
                logger.warning(
                    "FILE ALERT: %s score=%.2f entropy=%.2f",
                    file_path, score,
                    features.get("whole_file_entropy", 0),
                )

        if len(self.scanned_paths) > 10000:
            self.scanned_paths.clear()

        return events

    def stop(self):
        self._stop.set()
        for handle in self.dir_handles.values():
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass

_MEM_SCAN_PROCESS_QUERY = 0x0400
_MEM_SCAN_PROCESS_VM_READ = 0x0010
_MEM_SCAN_PAGE_EXECUTE_READWRITE = 0x40
_MEM_SCAN_MEM_COMMIT = 0x1000

_MEM_SCAN_EXECUTABLE_FLAGS = {0x10, 0x20, 0x40, 0x80}
_MEM_SCAN_RWX_FLAGS = {0x40}

MEMORY_SCAN_INTERVAL = 60

MEMORY_SKIP_PROCESSES = {"system", "registry", "idle", "smss.exe", "csrss.exe", "mem compression"}

MEMORY_KNOWN_JIT_PROCESSES = {
    "msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe",
    "msedgewebview2.exe", "microsoftedgeupdate.exe", "node.exe",
    "java.exe", "javaw.exe", "powershell.exe", "pwsh.exe", "dotnet.exe",
    "msbuild.exe", "devenv.exe", "code.exe", "sdxhelper.exe", "onenotem.exe",
    "searchhost.exe", "startmenuexperiencehost.exe", "searchfilterhost.exe",
    "textinputhost.exe", "widgetservice.exe", "dllhost.exe", "smartscreen.exe", 
    "windowsterminal.exe", "dwm.exe", "shellhost.exe", "crossdeviceresume.exe", 
    "sppextcomobj.exe", "searchprotocolhost.exe", "lockapp.exe", "audiodg.exe",
    "ngentask.exe", "ngen.exe", "mscorsvw.exe"
}

MEMORY_SCORE_ALERT = 0.95
MEMORY_SCORE_SIGNED = 0.35
RUNTIMEBROKER_SMALL_RWX = 65536
TASKHOSTW_SMALL_RWX = 262144
SIGNATURE_NO_ANSWER = "signature check got no answer"
SIGNATURE_MAX_MISSES = 3


_WINDOWS_DIR = os.environ.get("SystemRoot", r"C:\Windows").lower().rstrip("\\") + "\\"
_WINDOWS_TEMP = _WINDOWS_DIR + "temp\\"
_DRIVER_STORE = _WINDOWS_DIR + "system32\\driverstore\\filerepository\\"
_PROGRAM_DIRS = tuple(
    os.environ.get(var, default).lower().rstrip("\\") + "\\"
    for var, default in [
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]
)

SMALL_RWX_LIMITS = {
    _WINDOWS_DIR + "system32\\runtimebroker.exe": RUNTIMEBROKER_SMALL_RWX,
    _WINDOWS_DIR + "system32\\taskhostw.exe": TASKHOSTW_SMALL_RWX,
}

def judge_rwx_process(proc_name: str, image_path: str, check_signature) -> Tuple[Optional[float], str, str]:
    path = (image_path or "").lower()
    in_windows = path.startswith(_WINDOWS_DIR) and not path.startswith((_WINDOWS_TEMP, _DRIVER_STORE))
    in_program_files = path.startswith(_PROGRAM_DIRS)
    known_jit = proc_name.lower() in MEMORY_KNOWN_JIT_PROCESSES

    if known_jit and (in_windows or in_program_files):
        return None, "Known JIT program", ""

    if in_windows:
        return MEMORY_SCORE_ALERT, "Windows program that should not use RWX memory", ""

    auth = check_signature(image_path) if image_path else {"valid": False, "publisher": "", "checked": True}
    publisher = auth.get("publisher", "")
    if not auth.get("checked", True):
        return None, SIGNATURE_NO_ANSWER, ""
    if not auth.get("valid"):
        return MEMORY_SCORE_ALERT, "program has no valid signature", ""
    if publisher == "microsoft windows":
        return MEMORY_SCORE_ALERT, "Windows program running outside the Windows folder", publisher
    if known_jit:
        return None, "Known JIT program", publisher
    return MEMORY_SCORE_SIGNED, "signed program, RWX is probably JIT", publisher

class _MEM_BASIC_INFO(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]

_mem_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_mem_psapi = ctypes.WinDLL("psapi", use_last_error=True)

_mem_OpenProcess = _mem_kernel32.OpenProcess
_mem_OpenProcess.restype = wt.HANDLE
_mem_OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]

_mem_CloseHandle = _mem_kernel32.CloseHandle
_mem_VirtualQueryEx = _mem_kernel32.VirtualQueryEx

_mem_GetMappedFileNameW = _mem_psapi.GetMappedFileNameW
_mem_GetMappedFileNameW.restype = wt.DWORD
_mem_GetMappedFileNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_wchar_p, wt.DWORD]


class MemoryAnomalyMonitor:
    def __init__(self):
        self._stop = threading.Event()
        self._findings_queue = deque()
        self._reported = set()          # (pid, start time) of programs already reported
        self._signature_cache = {}      # (path, modified time, size) -> signature result
        self._signature_misses = {}     # (path, modified time, size) -> number of times signature check failed
        self._hash_cache = {}           # (path, modified time, size) -> sha256 hash
        self._thread = threading.Thread(target=self._scan_loop, daemon=True)
        self._thread.start()
        logger.info("MemoryAnomalyMonitor started (interval=%ds)", MEMORY_SCAN_INTERVAL)

    def _scan_loop(self):
        while not self._stop.is_set():
            try:
                self._run_full_scan()
            except Exception as e:
                logger.error("Memory anomaly scan error: %s", e)
            self._stop.wait(MEMORY_SCAN_INTERVAL)

    def _run_full_scan(self):
        running = set()
        for proc in psutil.process_iter(["pid", "name", "create_time"]):
            if self._stop.is_set():
                return
            pid = proc.info["pid"]
            name = proc.info["name"] or "unknown"
            # Windows reuses PIDs, so the start time is needed to identify one process.
            key = (pid, proc.info["create_time"])
            running.add(key)
            if name.lower() in MEMORY_SKIP_PROCESSES or key in self._reported:
                continue
            try:
                self._scan_process(proc, pid, name, key)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception as e:
                logger.debug("Memory scan error PID %s: %s", pid, e)
        # Forget programs that have closed, so this set can't grow forever.
        self._reported &= running

    def _scan_process(self, proc, pid: int, proc_name: str, key: tuple):
        regions = self._find_rwx_regions(pid)
        if not regions:
            return

        try:
            image_path = proc.exe() or ""
        except psutil.AccessDenied:
            image_path = ""

        total_size = sum(region[1] for region in regions)
        if total_size <= SMALL_RWX_LIMITS.get(image_path.lower(), -1):
            return

        score, reason, publisher = judge_rwx_process(proc_name, image_path, self._check_signature)
        if reason == SIGNATURE_NO_ANSWER:
            return
        self._reported.add(key)
        if score is None:
            return
        if score > CONFIDENCE_THRESHOLD_ALERT and HASH_ALLOWLIST.contains(self._image_hash(image_path)):
            logger.info("MEMORY skipped, hash is on the allowlist: %s PID=%d path=%s", proc_name, pid, image_path)
            return

        # One event for the whole process. The largest region represents it.
        base, size, backing = max(regions, key=lambda region: region[1])
        is_alert = score > CONFIDENCE_THRESHOLD_ALERT

        self._findings_queue.append({
            "event_type": "memory",
            "event_subtype": "rwx_region",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "critical" if is_alert else "info",
            "malware_confidence": score,
            "data": {
                "pid": pid,
                "process_name": proc_name,
                "image_path": image_path,
                "finding_type": "rwx_region",
                "region_base": hex(base),
                "region_size": size,
                "region_count": len(regions),
                "total_rwx_size": total_size,
                "protection": "EXECUTE_READWRITE",
                "backing_file": backing or "none (private)",
                "authenticode_publisher": publisher,
                "verdict_reason": reason,
                "image_sha256": self._image_hash(image_path) if is_alert else None,
            },
        })
        logger.log(
            logging.WARNING if is_alert else logging.INFO,
            "MEMORY %s: %s PID=%d regions=%d total=%d score=%.2f publisher=%r reason=%s path=%s",
            "ALERT" if is_alert else "INFO",
            proc_name, pid, len(regions), total_size, score, publisher, reason, image_path,
        )

    def _find_rwx_regions(self, pid: int) -> List[Tuple[int, int, str]]:
        """Walk the memory of one process and return (address, size, backing file) per RWX region."""
        regions = []
        handle = _mem_OpenProcess(_MEM_SCAN_PROCESS_QUERY | _MEM_SCAN_PROCESS_VM_READ, False, pid)
        if not handle:
            return regions

        try:
            address = 0
            mbi = _MEM_BASIC_INFO()
            while address < 0x7FFFFFFFFFFF:
                ret = _mem_VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
                if not ret:
                    break
                base = mbi.BaseAddress or address
                if mbi.State == _MEM_SCAN_MEM_COMMIT and (mbi.Protect & 0xFF) in _MEM_SCAN_RWX_FLAGS:
                    regions.append((base, mbi.RegionSize, self._get_backing(handle, base)))
                address = base + mbi.RegionSize
        finally:
            _mem_CloseHandle(handle)
        return regions

    def _check_signature(self, image_path: str) -> dict:
        try:
            info = os.stat(image_path)
        except OSError:
            return {"valid": False, "publisher": "", "checked": True}

        cache_key = (image_path.lower(), info.st_mtime_ns, info.st_size)
        if cache_key in self._signature_cache:
            return self._signature_cache[cache_key]

        auth = verify_authenticode(image_path)
        if not auth["checked"]:
            auth = verify_authenticode(image_path)
        if not auth["checked"]:
            misses = self._signature_misses.get(cache_key, 0) + 1
            self._signature_misses[cache_key] = misses
            if misses < SIGNATURE_MAX_MISSES:
                return auth
            auth = {**auth, "checked": True}

        self._signature_misses.pop(cache_key, None)
        self._signature_cache[cache_key] = auth
        return auth

    def _image_hash(self, image_path: str) -> Optional[str]:
        try:
            info = os.stat(image_path)
        except OSError:
            return None
        cache_key = (image_path.lower(), info.st_mtime_ns, info.st_size)
        if cache_key not in self._hash_cache:
            self._hash_cache[cache_key] = sha256_of(image_path)
        return self._hash_cache[cache_key]
    

    @staticmethod
    def _get_backing(handle, addr: int) -> str:
        buf = ctypes.create_unicode_buffer(512)
        length = _mem_GetMappedFileNameW(handle, ctypes.c_void_p(addr), buf, 512)
        return buf.value if length > 0 else ""

    def poll(self) -> list:
        events = []
        while self._findings_queue:
            events.append(self._findings_queue.popleft())
        return events

    def stop(self):
        self._stop.set()
            
    
class WindowsEndpointAgent:
    def __init__(self):
        self.agent_id = self._get_or_create_agent_id()
        # Only run() reconnects. With the library's own reconnect on as well, two threads called connect()
        # at the same time after a network drop, and the client got stuck for good.
        self.sio = socketio.Client(reconnection=False)
        self.telemetry_buffer = deque(maxlen=TELEMETRY_BUFFER_MAX)
        self.last_ack = time.time()
        self.buffer_full_logged = False
        self.running = False
        self.last_telemetry_send = time.time()
        self.desktop = DesktopNotifier(AUTO_RESPONSE_MODE, BACKEND_URL)
        self.updater = UpdateManager(
            "windows", AGENT_VERSION, self.agent_id, BACKEND_URL, EDR_API_KEY, on_updated=self.desktop.updated, restart=self.restart_for_update,
        )
        self.updater.start()

        logger.info("Loading ML models...")
        self.ml_manager = MLModelManager()

        self.process_monitor = ProcessMonitor(self.ml_manager)
        self.network_monitor = NetworkMonitor(self.ml_manager)

        self.sysmon_collector = SysmonProcessCollector() if PROCESS_COLLECTOR  == "sysmon" else None
        if self.sysmon_collector is not None:
            self.sysmon_collector.start()
            logger.info("Process collection: sysmon")
        else:
            logger.info("Process collection: polling")

        self.file_monitor = FileMonitor(self.ml_manager)
        self.memory_monitor = MemoryAnomalyMonitor()

        self.sio.on("connect", self.on_connect)
        self.sio.on("disconnect", self.on_disconnect)
        self.sio.on("action_dispatch", self.on_action_dispatch)
        self.sio.on("error", self.on_error)
        self.sio.on("registration_ack", self.updater.registered)
        self.sio.on("telemetry_ack", self.on_telemetry_ack)

    def _get_or_create_agent_id(self) -> str:
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\ThreatDefense', 0, winreg.KEY_READ)
            agent_id, _ = winreg.QueryValueEx(key, "AgentID")
            winreg.CloseKey(key)
            return agent_id
        except:
            agent_id = str(uuid.uuid4())
            try:
                key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\ThreatDefense')
                winreg.SetValueEx(key, "AgentID", 0, winreg.REG_SZ, agent_id)
                winreg.CloseKey(key)
            except Exception as e:
                logger.error(f"Could not store agent ID: {e}")
            return agent_id
        
    def on_connect(self):
        logger.info("Connected to backend")
        self.last_ack = time.time()
        self.register_agent()

    def on_telemetry_ack(self, data):
        self.last_ack = time.time()

    def on_disconnect(self):
        logger.warning("Disconnected from backend")

    def restart_for_update(self):
        logger.info("Stopping, so the service starts the sensor again with the update")
        deadline = threading.Timer(20, os._exit, args=(0,))
        deadline.daemon = True
        deadline.start()
        try:
            self.stop()
            time.sleep(2)
        except Exception as e:
            logger.error(f"Stopping before the update: {e}")

    def register_agent(self):
        payload = {
            "agent_id": self.agent_id,
            "hostname": socket.gethostname(),
            "os_type": "windows",
            "os_version": platform.platform(),
            "agent_version": AGENT_VERSION,
            "ip_address": socket.gethostbyname(socket.gethostname()),
            "ml_models_deployed": self.ml_manager.has_models(),
        }
        if EDR_API_KEY:
            payload["api_key"] = EDR_API_KEY
        self.sio.emit("agent_register", payload)
        logger.info(f"Registered agent {self.agent_id}")

    def on_action_dispatch(self, data):
        action_id = data.get("action_id")
        action_type = data.get("action_type")
        action_params = data.get("action_params", {})

        logger.info(f"Executing action: {action_type}")

        try:
            if action_type == "kill_process":
                pid = action_params.get("pid")
                p = psutil.Process(pid)
                p.terminate()
                result = f"Process {pid} terminated"
                self.desktop.action_done("Vigilon: a program was stopped", f"Process {pid} was stopped from the Vigilon dashboard.")

            elif action_type == "quarantine_file":
                file_path = action_params.get("file_path")

                quarantine_path = os.path.join(
                    QUARANTINE_DIR_WINDOWS,
                    f"{int(time.time())}_{os.path.basename(file_path)}"
                )
                os.makedirs(QUARANTINE_DIR_WINDOWS, exist_ok=True)
                shutil.move(file_path, quarantine_path)
                result = f"File quarantined to {quarantine_path}"
                self.desktop.action_done("Vigilon: a file was quarantined", f"{os.path.basename(file_path)} was moved to quarantine from the Vigilon dashboard.")

            elif action_type == "restore_quarantine":
                file_name = action_params.get("file_name", "")
                original_path = action_params.get("original_path", "")
                quarantine_match = find_in_quarantine(QUARANTINE_DIR_WINDOWS, file_name)
                if not quarantine_match:
                    result = f"File not found in quarantine: {file_name}"
                else:
                    restore_to = free_path(original_path or os.path.join(os.path.expandvars(r"%USERPROFILE%\Desktop"), original_name(file_name)))
                    self.file_monitor.scanned_paths.add(restore_to)
                    shutil.move(quarantine_match, restore_to)
                    result = f"File restored to {restore_to}" 

            elif action_type == "delete_file":
                file_path = action_params.get("file_path", "")
                refusal = delete_refusal(file_path)
                if refusal:
                    raise ValueError(f"Delete refused: {refusal}")
                os.remove(os.path.realpath(file_path))
                result = f"Deleted {file_path}"
                logger.warning("ACTION: %s was deleted from the dashboard", file_path)
                self.desktop.action_done("Vigilon: a file was deleted", f"{os.path.basename(file_path)} was deleted from the Vigilon dashboard.")

            elif action_type == "delete_quarantine":
                file_name = action_params.get("file_name", "")
                quarantine_match = find_in_quarantine(QUARANTINE_DIR_WINDOWS, file_name)
                if quarantine_match:
                    os.remove(quarantine_match)
                    result = f"Deleted {file_name}"
                else:
                    result = f"File not found: {file_name}"

            elif action_type in ("allow_hash", "unallow_hash"):
                sha256 = action_params.get("sha256", "")
                program = action_params.get("program") or "this program"
                allow = action_type == "allow_hash"
                changed = HASH_ALLOWLIST.change(sha256, allow)
                if allow:
                    result = f"Allowlisted {program}" if changed else f"{program} was already allowlisted"
                else:
                    result = f"Removed {program} from the allowlist" if changed else f"{program} wasn't on the allowlist"
                logger.warning("ACTION: hash %s %s from the dashboard (%s)", sha256, "allowed" if allow else "removed", program)

            else:
                result = f"Unknown action: {action_type}"
            
            self.sio.emit("action_result", {
                "agent_id": self.agent_id,
                "action_id": action_id,
                "status": "executed",
                "result_message": result
            })

        except Exception as e:
            logger.error(f"Action failed: {e}")
            self.sio.emit("action_result", {
                "agent_id": self.agent_id,
                "action_id": action_id,
                "status": "failed",
                "result_message": str(e)
            })

    def on_error(self, data):
        logger.error(f"Backend error: {data}")

    def score_process_event(self, event_data: Dict) -> Dict:
        cmd = (event_data.get("command_line") or "").lower()
        if cmd.strip() in OWN_COMMAND_LINES:
            return {
                "event_type": "process",
                "event_subtype": "process_create",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "severity": "info",
                "malware_confidence": 0.0,
                "data": event_data,
            }

        confidence = self.ml_manager.score_process(event_data)

        logger.info(
            "Sysmon process decision: name=%s pid=%s command=%r ml=%.4f",
            event_data.get("name"),
            event_data.get("pid"),
            event_data.get("command_line"),
            confidence,
        )

        if confidence > CONFIDENCE_THRESHOLD_ALERT:
            logger.warning(
                f"Process alert: {event_data.get('name')} confidence={confidence:.2f}"
            )

        return {
            "event_type": "process",
            "event_subtype": "process_create",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "critical" if confidence > CONFIDENCE_THRESHOLD_AUTO_RESPONSE else ("warning" if confidence > CONFIDENCE_THRESHOLD_ALERT else "info"),
            "malware_confidence": confidence,
            "data": event_data,
        }


    def collect_telemetry(self) -> List[Dict]:
        events = []

        if self.sysmon_collector is not None:
            for event_data in self.sysmon_collector.poll():
                events.append(self.score_process_event(event_data))
        else:
            events.extend(self.process_monitor.poll())

        events.extend(self.network_monitor.poll())
        events.extend(self.file_monitor.poll())
        events.extend(self.memory_monitor.poll())
        return events
    
    def telemetry_worker(self):
        while self.running:
            try:
                events = self.collect_telemetry()
                for event in events:
                    if len(self.telemetry_buffer) == TELEMETRY_BUFFER_MAX and not self.buffer_full_logged:
                        logger.warning("Telemetry buffer full (%d events): the oldest are dropped until the backend is back", TELEMETRY_BUFFER_MAX)
                        self.buffer_full_logged = True
                    self.telemetry_buffer.append(event)
                    self.desktop.telemetry_event(event)
                self.desktop.tick()
                self.updater.loop_ok()

                if len(self.telemetry_buffer) >= TELEMETRY_BATCH_SIZE:
                    self.send_telemetry()
                elif time.time() - self.last_telemetry_send > TELEMETRY_BATCH_TIMEOUT:
                    self.send_telemetry()

                if time.time() - self.last_telemetry_send >= HEARTBEAT_INTERVAL:
                    self._send_heartbeat()
                    self.last_telemetry_send = time.time()

                time.sleep(1)
            except Exception as e:
                logger.error(f"Telemetry error: {e}")
    
    def send_telemetry(self):
        if not self.telemetry_buffer or not self.sio.connected:
            return

        while self.telemetry_buffer:
            count = min(len(self.telemetry_buffer), TELEMETRY_BATCH_SIZE)
            events = [self.telemetry_buffer.popleft() for _ in range(count)]
            payload = {
                "agent_id": self.agent_id,
                "events": events,
            }
            if EDR_API_KEY:
                payload["api_key"] = EDR_API_KEY
            try:
                self.sio.emit("telemetry", payload)
                self.last_telemetry_send = time.time()
                logger.debug(f"Sent {len(events)} telemetry events")
            except Exception as e:
                logger.error(f"Telemetry send error: {e}")
                self.telemetry_buffer.extendleft(reversed(events))
                return
        self.buffer_full_logged = False

    def _send_heartbeat(self):
        if not self.sio.connected:
            return
        payload = {"agent_id": self.agent_id, "events": []}
        if EDR_API_KEY:
            payload["api_key"] = EDR_API_KEY
        try:
            self.sio.emit("telemetry", payload)
            logger.debug("Sent heartbeat (idle keepalive)")
        except Exception as e:
            logger.error(f"Heartbeat error: {e}")

    def _reset_connection(self):
        try:
            self.sio.eio.disconnect(abort=True)
        except Exception as e:
            logger.debug(f"Resetting the connection: {e}")

    def run(self):
        self.running = True
        logger.info(f"Starting Windows endpoint agent {self.agent_id}")

        telemetry_thread = threading.Thread(target=self.telemetry_worker, daemon=True)
        telemetry_thread.start()

        while self.running:
            try:
                if not self.sio.connected:
                    if self.sio.eio.state != "disconnected":
                        logger.warning(f"Connection stuck in state '{self.sio.eio.state}', resetting it")
                        self._reset_connection()
                    self.sio.connect(BACKEND_URL, transports=["polling"], wait_timeout=CONNECT_WAIT_TIMEOUT)
                elif time.time() - self.last_ack > ACK_TIMEOUT:
                    logger.warning(f"No answer from the backend for {ACK_TIMEOUT} s, reconnecting...")
                    self._reset_connection()
                    continue
                time.sleep(1)
            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f"Connection failed: {e}")
                self._reset_connection()
                logger.info("Reconnecting in 10 seconds...")
                for _ in range(10):
                    if not self.running:
                        break
                    time.sleep(1)

    def stop(self):
        logger.info("Stopping agent...")
        self.running = False
        if self.sysmon_collector is not None:
            self.sysmon_collector.stop()
        self.memory_monitor.stop()
        self.send_telemetry()
        if self.sio.connected:
            self.sio.disconnect()



if __name__ == "__main__":
    agent = WindowsEndpointAgent()

    def _handle_shutdown(signum, frame):
        logger.info("Shutdown signal received, stopping...")
        agent.stop()

    signal.signal(signal.SIGINT, _handle_shutdown)
    try:
        signal.signal(signal.SIGTERM, _handle_shutdown)
    except (AttributeError, ValueError, OSError):
        pass

    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()
    logger.info("Agent stopped")

