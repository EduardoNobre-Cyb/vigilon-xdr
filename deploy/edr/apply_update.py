import json
import os
import shutil
import time

INSTALL_DIR = os.path.dirname(os.path.abspath(__file__))
UPDATE_DIR = os.path.join(INSTALL_DIR, "updates")
STAGED_DIR = os.path.join(UPDATE_DIR, "staged")
PREVIOUS_DIR = os.path.join(UPDATE_DIR, "previous")
STATE_FILE = os.path.join(UPDATE_DIR, "state.json")
FOLDERS = ("agents", "data")
MAX_STARTS = 3


def read_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def write_state(state: dict) -> None:
    with open(STATE_FILE + ".new", "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(STATE_FILE + ".new", STATE_FILE)

def remove(path: str) -> None:
    if os.path.isdir(path):
        shutil.rmtree(path)
    else:
        os.remove(path)

def replace_file(source: str, target: str) -> None:
    shutil.copyfile(source, target + ".new")
    for attempt in range(10):
        try:
            os.replace(target + ".new", target)
            return
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(1)

def mirror(source: str, target: str) -> None:
    os.makedirs(target, exist_ok=True)
    names = [name for name in os.listdir(source) if name != "__pycache__"]
    for name in os.listdir(target):
        if name not in names:
            remove(os.path.join(target, name))
    for name in names:
        source_path, target_path = os.path.join(source, name), os.path.join(target, name)
        if os.path.isdir(source_path):
            mirror(source_path, target_path)
        else:
            replace_file(source_path, target_path)

def mirror_all(source: str, target: str) -> None:
    for folder in FOLDERS:
        mirror(os.path.join(source, folder), os.path.join(target, folder))

def main() -> None:
    state = read_state()

    if state.get("status") == "staged":
        try:
            mirror_all(INSTALL_DIR, PREVIOUS_DIR)
            state["status"] = "applying"
        except OSError as e:
            print(f"updater: backup failed, {state['version']} skipped: {e}", flush=True)
            state = {"status": "rolled_back", "failed_version": state["version"]}
        write_state(state)

    if state.get("status") == "applying":
        try:
            mirror_all(STAGED_DIR, INSTALL_DIR)
            state.update(status="trial", starts=1)
            print(f"updater: installed {state['version']}", flush=True)
        except OSError as e:
            print(f"updater: installing {state['version']} failed: {e}", flush=True)
            state["status"] = "rolling_back"
        write_state(state)
    elif state.get("status") == "trial":
        state["starts"] = state.get("starts", 0) + 1
        if state["starts"] > MAX_STARTS:
            print(f"updater: {state['version']} keeps stopping", flush=True)
            state["status"] = "rolling_back"
        write_state(state)

    if state.get("status") == "rolling_back":
        mirror_all(PREVIOUS_DIR, INSTALL_DIR)
        write_state({"status": "rolled_back", "failed_version": state["version"]})
        print(f"updater: went back to {state.get('from')}", flush=True)


if __name__ == "__main__":
    main()
