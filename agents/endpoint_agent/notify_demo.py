import sys
import time

from desktop_notify import register_windows_app, show_notification

DASHBOARD = sys.argv[1] if len(sys.argv) > 1 else "https://xdr.vigilon.dev"
RAMPART = "https://rampart.vigilon.dev"
GAP_SECONDS = 8

# (title, body, urgent, banner kind, app, button address, button label)
DEMO = [
    ("Vigilon: threat detected", "Process: invoice_update.exe (score 0.96)",
     False, "threat", "sensor", DASHBOARD, "Open dashboard"),
    ("Vigilon: threat detected", "Network: nc connected to 203.0.113.50:4444 (score 0.93)",
     False, "threat", "sensor", DASHBOARD, "Open dashboard"),
    ("Vigilon: would have quarantined a file",
     "invoice.pdf.exe (score 0.82). Observe-only mode: the file was not touched.",
     False, "observe", "sensor", DASHBOARD, "Open dashboard"),
    ("Vigilon: file quarantined", 'a&b<c> "odd".exe was quarantined (score 0.82).',
     True, "file", "sensor", DASHBOARD, "Open dashboard"),
    ("Vigilon: a program was stopped", "Process 4120 was stopped from the Vigilon dashboard.",
     True, "admin", "sensor", DASHBOARD, "Open dashboard"),
    ("WAF switched to MAINTENANCE", "By admin, Attacks are now logged but NOT blocked.",
     True, "rampart", "rampart", RAMPART, "Open Rampart"),
]


def main() -> None:
    register_windows_app("sensor")
    register_windows_app("rampart")
    for number, (title, body, urgent, kind, app, url, label) in enumerate(DEMO, 1):
        print(f"{number}/{len(DEMO)}  {title}")
        show_notification(title, body, urgent=urgent, kind=kind, open_url=url, open_label=label, app=app)
        time.sleep(GAP_SECONDS)
    # On Linux the buttons only work while this script is still running.
    print("Done. Buttons keep working for 60 s, then this exits.")
    time.sleep(60)


if __name__ == "__main__":
    main()