import json
import os
import time
from desktop_notify import SPOOL_FILE, register_windows_app, show_notification

POLL_SECONDS = 2

def main() -> None:
    register_windows_app("sensor")

    try:
        position = os.path.getsize(SPOOL_FILE)
    except OSError:
        position = 0

    while True:
        time.sleep(POLL_SECONDS)
        try:
            size = os.path.getsize(SPOOL_FILE)
        except OSError:
            continue
        if size < position:
            position = 0
        if size == position:
            continue
        try:
            with open(SPOOL_FILE, "rb") as f:
                f.seek(position)
                chunk = f.read()
        except OSError:
            continue
        end = chunk.rfind(b"\n")
        if end == -1:
            continue
        position += end + 1
        for raw in chunk[: end + 1].splitlines():
            try:
                item = json.loads(raw)
            except ValueError:
                continue
            show_notification(
                str(item.get("title", "Vigilon")),
                str(item.get("body", "")),
                urgent=bool(item.get("urgent")),
                kind=item.get("kind"),
                open_url=item.get("open_url") or None,
                open_label="Open dashboard",
                app="sensor",
            )

if __name__ == "__main__":
    main()
        