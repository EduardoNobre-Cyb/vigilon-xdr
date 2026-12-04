import json
import os
import platform
import queue
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from tkinter import font as tkfont
from tkinter import messagebox, ttk

# LAB DEFAULT for testing before the cloud is live. Change back to
# "https://vigilon-nobre.duckdns.org" before building the cloud installers.
DEFAULT_BACKEND_URL = "https://xdr.vigilon.dev"
VERIFY_PATH = "/api/agent/verify-key"

CONSENT_VERSION = "2"
CONSENT_TEXT = """\
Vigilon XDR Platform is a security test project. It runs in the background with administrator rights to protect this computer.

EARLY STAGE: PLEASE READ
Vigilon Sensors are at an early stage of development. Its detection machine-learning models are still being trained, so it will make mistakes: it can flag safe programs or files as threats, and it can miss real threats or be blind to some kinds of attack altogether. It is being improved all the time, and the sensor will receive regular updates as detection gets better. Your reports of mistakes help with that.

WHAT IT WATCHES
• Programs that start, including their command lines
• New or changed files in common folders (Downloads, Desktop, Documents, temp folders)
• Network connections that programs make

WHAT IT SENDS to the Vigilon server (xdr.vigilon.dev, Oracle Cloud, France)
• Program names, command lines and user names
• File names, folder paths, sizes and fingerprints (SHA-256)
• Network destinations (IP address and port)
• This computer's name and IP address
It never sends the contents of your files, passwords, keystrokes or screenshots. Command lines can include text typed after a program's name.

WHAT IT DOES TO PROTECT YOU
If a file looks like malware, Vigilon Sensor moves it to a locked quarantine folder and shows a popup. It never deletes your files. It can sometimes flag a safe file by mistake: you can restore it from your Vigilon dashboard (Agent Management → Quarantined).

AUTOMATIC UPDATES
The Sensor checks for a new version about every 30 minutes and installs it by itself. You get a small message when that happens. Updates contain only the Sensor's own program files and detection models, and are only accepted if they carry Vigilon's digital signature. To switch this off, ask the administrator.

WHO CAN SEE YOUR DATA
Only you and the Vigilon administrator. Other testers can't.

HOW YOUR DATA IS USED
• To detect threats on this computer and show them on your dashboard.
• To train and improve Vigilon Sensor's detection models. Before anything is used for training, this computer's name, your user name and IP addresses are removed or replaced, and file contents are never collected.
• How long it's kept: everyday activity is deleted from the server after 30 days. Alerts are kept for up to a year.

TESTING IT YOURSELF
You're welcome to test the Sensor with your own attack or malware tests, and to send what you find (what you ran, what Vigilon caught or missed) to security@vigilon.dev. Only test on computers you own, ideally a virtual machine, never on other people's devices. Only test your own computer's sensor, not the Vigilon server or website, unless the administrator has agreed to it first. Testing is at your own risk.

YOUR CHOICES
• Uninstall the Sensor at any time.
• Ask the administrator (by email or message) to delete your account and data at any time.
• Keep your normal antivirus switched on. This is a test project, not a replacement.
"""

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
PAYLOAD_DIR = BASE_DIR / "payload"

# Colours from the dashboard / installer mockup
WINDOW_BG = "#16132d"   # the "card" the whole window is drawn on
INPUT_BG = "#0e0c1d"    # darker wells for text inputs and the log
BORDER = "#2d2855"
FG = "#e0ddf0"
DIM = "#8b86ad"
FAINT = "#5e5882"
PRIMARY = "#7c6bf0"
PRIMARY_HOVER = "#6b5ad8"
BADGE_BG = "#211c45"
GOOD = "#34d399"
BAD = "#f87171"

# 64x64 Vigilon owl tile (white owl on the brand purple), embedded so the
# build scripts don't need to bundle an extra image file.
OWL_TILE_PNG = "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAKpUlEQVR42u1ba4xV1RX+1t7ndR8zKOX9UNCCCMyM8piqLVWxrUQrxqZj2zRtom1qa61pmpg0phan+qOJP7X2VxXaWisXpaI8RAQBi4iKVCltRUFQRGBwYObOvee19+qPc8/l3nnIyD1zRXQnk5nMvevkrG+t9a1v7XM2oZ/FzHT33aD2dtIAcNdthXlC8LVKB18F0wwiamRWDBDhtFjMRJKYuQvE/5bC3KQ1rbzngfRmAFi0iMXdd4OJiHtb9nFg0SIWseO/va37O0KaP1fK/4plZknrAKHywKxxOi4iAUPaEMKEH+RZSusFrYI//O6Bhsd6+9YvAEvbWN6YI3XHzfvGpbIj/mTK1AKA4fldYECBQUQkcBovZtYgMAHSthoBEAJVXFPMd/zovofOfT/2sQ8AbW0sczlSv/7ZkbmOmX3SMJyxRe+Yir5EEp/CxWAFACn7LBmG7kE3yF//+z+OfDn2FQBEnBq5HKk7b+lodczsM0RibNHtDAkkP63Ox4EjkCy6nSGRGOuY2WfuvKWjNZcjtWgRCwCg+A8c6RnFEv+SwhzlBz2KSHxqHe+/NLSyzIxUOjhMCi0YmTkMAGLXrhy1t5NWFCyxzMwoP+gJzzTnSwQp/aAntMzMKEXBkvZ20rt25aI29ptfdH3bNjM51+sOCTBwBi8GQsduMLygp+3e+xuXCQYTVHgHmDkizzN7EZjAzFDhHQwmuuunH84j016vVCCJcMYDEPEBWEpTceDNFyzEQtNIGaDTVN0MSRqwNo2UwUIsFABfpnUIcHLRJwKSlEtCJCy6GaR1CIAvE0xoDpWLpBQeEeB5DK/IERBUm+MAUCwwgoATA4GIRKhcMKFZCJLZpLQ9EeD7jCsXOGieY6FYYPg+f+wIEkXOu0VG4ANfvsrGxa0W3GJyIDBrCJJZI7GpjgClgIZGgfnX2rBsQtMcE8+vcvHuOwqWRTBMQOuTlA4BvsdQCpg6w8RV19qYPNXAgX0KO7b5CZOhYiOp6hIEuB7j4i9ZsGyCVkDzbBPTm01s2+xh01oPHYc1nBRByr5ACAGEIeC5jAnnSlx5jYOWuSaA6LtjJ0hMmGRg/54Qlk1gTiZnjeTQBKQEmueY5YzQGjBM4LL5NlrmWti8zsPW5z305BmpNJWhVxroyTOGjxBYcIODSy63YVrRNVFyVEhg5iwTe94MYTtICICEVB8REATAqHESk6fKKgKLI5hpICy4wcHsSy1sWO1ix7YAKmQwA06KcMUCG5df7aBhGJVthCjNqyVnZ84ysX6VizBIriskB4DPmN5iwjTpxM1XpDdz9DNyjMCNN6XROi/EuhUu7BTh6wsdjBkvqxyvtCeKbIePEDhvqoGd2wOk0vSRfFJXALQGbIfQPNvsf5upguDi1J30RQM//lW26hox+w9UYkRAy1wLO7cHyWmMRFqfx5g4WWLsRBndqDg508edN86Mk7VKUfps6kwDw0cKBAmVQSIAKAU0zTarIhxHtTKClXIjBqm3WBrQpkSqqRRh2kwTvsenBwBKAQ3DBGZcZJYdim8+Tuc4WiQ+mr0Ha9My14RpJtMJauIAISKZekGTibOGi3Kdxr93bAuwZb2HYg+j8WzC/GscnD/NKH/eX42/9pKPFzf4ZZvLr3YwdYZRBc455xsYN1HiwLsallUbEImQYEup98d9mwTwz/UeHl9ShGUDQhIOHWTs/k8eN9+ewbQms6pTsI5stm708dhDBdiVNrvyuOn2DC5sNsE66ohSAjNmmdi3x4VdoygStdR+EADDRwpMmWFUTYHFAmPjGg+pNMFOEQwDSGejzYbnVnplxo+3aKik+zescvvaCGDdUx6UinggtmuaZSGdiRTnJ8IBMftPazKRSlX35GNHNQo9DCEBraLM0AowTULXMV1FYHHwuo8xigWOZHLJRoWAZRE6Dikc79RV/DJyjMDkKQa80rBVdwCYI5lblr4VK5WJ9H5vwLRGeSjqvZx0FPVKfohtUhlCJktljRGnfPMcE7UOsuKUo+9HA8q55xtVmxbMwFnDBS5sMdF1XJdVHTNQ6NG4qNWCYZzImNimYRhh5mwL3V26ShB1H49sbKdkU1EG05pNnP0FgTAcQH0NJQBhwJhxkdnvZMcMLPxuCrMvteD7EScoBXztOgdXXmNHjN5PF/hmm4PWeTY8L7JhBr76DRvzY5sK7cAayGQJU6Yb8D3uc70h7wJCoKz8eoMDAOkM4Ye3ZnBgv0Jnh8bo8RIjR4s+TlfaWDbh+z9Jl23GjJcYMVoMtL0NMDCun3uoCwBaAx8e0X3UX2/nxp8jMf4cWdXr49/9KTnm/m0GysSjR3RNm5nGqRKgaRJe3eLjkiuimu59o5WMXeUwA2EALH24B8ePMbRiTJxkYOH3UlWccDKQiIDuLo03tgewnFPXAuJUAbBs4L19Ci9u8AfMgsr9vdgRzYBpAVOmm3hzZ4C9uxUuaKqeI3rbDATA+pUeOjt0uXvUvQ06KcL6lS6OHtZlph8MdzADrfMsnDfVQEuriWlNBlhjUP08VpDvvBVi60YP6Rr3BWoCQEqg0MN4ammxqu4Hu771gzSuvt7BgJsI/UUeQBAwVvy9GGmAGse5msy1BlJpws7tAbZt9iEEBhWNOLUnTJIYPU5W/e+kAIgo9ffvUbAd+mSEUH+lsGpZER2HBl8KlQQ5WLCFAPbuDvH8GhepTDJbYokAIGUkXJ74SwFKDd6pwT45iknPLTAe/3MxGqBOly2xODpOivDmrhAbVrmDLoWPAzIR8HSuiA8OqJra3pAAEIOQzhCee9rF2/8LEwMhTv3tW31s2+Qjk619BB4SACrTetmSAvLd/JH6YLCRFwI4fFBjxaPFBJ8IDREAzIBpEToOafzjkUJtAJR2l4KAkVtciPYKDJzeAFSWwo6XAmxe551yKehSy1vzhIu9u0M4CT0IGXIAyvogQ1j9uIt9b6moNeqPX/evvxJg87Ne4nU/5AAApe1szVi6uIBCPupbg0nfuO47Dmssf6QA00q+7usCAOtovj98UGH534qD5gMuTYu5hwvoyXNNg84nCkAlH7y21ccLz52cD+LUX7M8aqWpIar7ugFQOS+sXuZi39sD80Hs/BuvBti01k1ky3uQAAxlgp0YgbWO2lmhpy8fxHV/9IjG8r9GdV+fxSyIJNUjCyyHcOh9hRWP9uUD5ugZY25xAfk61P0J0SZJaFb5epyB0Crig1e2+Ni68cToHKf+s0+6eGtXfeo+cl5As8oLYrxuSCc6aVEPPkgRVuaKeH+/Kj8z+O8bATasdpHO1qfumVkb0gExXhcAbRHCAAhcj6oTMnqdZuniArQG8t3RiCuNOr6mTGAhDAC0xSCtVwRh8ZdgkvV4VVprwE4R3tursDJXRL6b0XlUR2qvXm8rM4kgLIak9QpiMN11a+dW226c6/ndGnU6IhO/WEUUPStkrlf4WdlWg/C8rpfvefDsSwSBGNK4D0TEoPrdRmlyrK/zAIMi1KVxH4FYtLUtlffe37jM87rWpuxhBrMO6wlCXZ1nHabsYYbnda299/7GZW1tS+Xnh6bik5TtD2Y/CH33OmbdaZkZWc9MqEfkSz51hr57XfuD2Q8AoL2d9Gf+4OTnR2d7X+AzfXi6AsXPzPH5/wPkcN8VA9w3mwAAAABJRU5ErkJggg=="


OS_LABELS = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}


def detect_os() -> str:
    # Only used to pick the right install script. Each OS gets its own installer
    # from the dashboard, so there's nothing for the user to choose here.
    system = platform.system()
    if system == "Windows":
        return "windows"
    if system == "Linux":
        return "linux"
    if system == "Darwin":
        return "macos"
    return "unknown"


def pick_font(candidates, fallback):
    """Return the first font family installed on this machine."""
    installed = set(tkfont.families())
    for name in candidates:
        if name in installed:
            return name
    return fallback


def verify_key(backend_url: str, api_key: str):
    url = backend_url.rstrip("/") + VERIFY_PATH
    body = json.dumps({"api_key": api_key}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return True, f"Key accepted. Sensors will appear under: {data.get('owner_name', 'your account')}"
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return False, "Invalid API key. Check it with your administrator."
        return False, f"Backend answered with HTTP {e.code}."
    except urllib.error.URLError as e:
        return False, f"Can't reach {url}: {e.reason}"
    except Exception as e:
        return False, f"Verification failed: {e}"


def build_install_command(os_name: str, backend_url: str, key_file: str, consent: str):
    if os_name == "windows":
        script = PAYLOAD_DIR / "deploy" / "edr" / "windows" / "install.ps1"
        return [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script), "-SourceDir", str(PAYLOAD_DIR), "-BackendUrl", backend_url, "-ApiKeyFile", key_file, "-Consent", consent,
        ]
    if os_name == "linux":
        script = PAYLOAD_DIR / "deploy" / "edr" / "linux" / "install.sh"
        cmd = ["bash", str(script), "--source", str(PAYLOAD_DIR), "--backend-url", backend_url, "--api-key-file", key_file, "--consent", consent]
        if os.geteuid() != 0:
            cmd = ["pkexec"] + cmd
        return cmd
    raise RuntimeError(f"No installer for {os_name} yet")


class InstallerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Vigilon Sensor Setup")
        self.geometry("540x690")
        self.resizable(False, False)
        self.configure(bg=WINDOW_BG)

        self.os_name = detect_os()
        self.api_key = tk.StringVar()
        self.backend_url = tk.StringVar(value=DEFAULT_BACKEND_URL)
        self.verified = False
        self.output_queue = queue.Queue()
        self.key_file = None
        self.consent = None

        sans = pick_font(["Inter", "Segoe UI", "Noto Sans", "Cantarell", "DejaVu Sans", "Helvetica"], "TkDefaultFont")
        mono = pick_font(["JetBrains Mono", "Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Courier New"], "TkFixedFont")
        self.f_title = (sans, 17, "bold")
        self.f_body = (sans, 10)
        self.f_label = (sans, 10)
        self.f_hint = (sans, 8)
        self.f_badge = (sans, 8, "bold")
        self.f_button = (sans, 11, "bold")
        self.f_mono = (mono, 10)
        self.f_log = (mono, 9)

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Vigilon.Horizontal.TProgressbar", troughcolor=INPUT_BG, background=PRIMARY,
                        bordercolor=BORDER, lightcolor=PRIMARY, darkcolor=PRIMARY)

        # Owl tile: window icon + header logo. Keep a reference or Tk drops the image.
        self.owl_img = tk.PhotoImage(data=OWL_TILE_PNG)
        self.iconphoto(True, self.owl_img)

        header = tk.Frame(self, bg=WINDOW_BG)
        header.pack(fill="x", pady=(28, 0))
        tk.Label(header, image=self.owl_img, bg=WINDOW_BG).pack()
        tk.Label(header, text="Vigilon Sensor", bg=WINDOW_BG, fg=FG, font=self.f_title).pack(pady=(14, 2))
        tk.Label(header, text="Endpoint protection powered by ML-based threat detection",
                 bg=WINDOW_BG, fg=DIM, font=self.f_body).pack()
        # Small pill naming the sensor this installer carries (each OS has its own download)
        os_text = f"{OS_LABELS.get(self.os_name, platform.system())} sensor".upper()
        tk.Label(header, text=os_text, bg=BADGE_BG, fg=PRIMARY, font=self.f_badge,
                 padx=10, pady=3).pack(pady=(14, 0))

        # Step indicator: (1)──(2)──(3)
        self.steps = tk.Canvas(self, width=200, height=40, bg=WINDOW_BG, highlightthickness=0)
        self.steps.pack(pady=(12, 6))

        self.body = tk.Frame(self, bg=WINDOW_BG)
        self.body.pack(fill="both", expand=True, padx=40, pady=(6, 28))

        self.show_consent()
        # Editing either field after a successful check means it has to be checked again
        self.api_key.trace_add("write", lambda *_: self.reset_verification())
        self.backend_url.trace_add("write", lambda *_: self.reset_verification())

    # ---------- helpers ----------
    def draw_steps(self, current, failed=False):
        """Step circles: done = filled purple with a tick, current = purple ring, later = grey ring."""
        c = self.steps
        c.delete("all")
        xs, y, r = (28, 100, 172), 20, 13
        for i in range(2):
            done = current > i + 1
            c.create_line(xs[i] + r + 4, y, xs[i + 1] - r - 4, y, fill=PRIMARY if done else BORDER, width=2)
        for i, x in enumerate(xs, start=1):
            if i < current:
                c.create_oval(x - r, y - r, x + r, y + r, fill=PRIMARY, outline=PRIMARY, width=2)
                c.create_text(x, y, text="✓", fill="white", font=(self.f_body[0], 10, "bold"))
            elif i == current:
                ring = BAD if failed else PRIMARY
                c.create_oval(x - r, y - r, x + r, y + r, fill="#211c45", outline=ring, width=2)
                c.create_text(x, y, text=str(i), fill=FG, font=(self.f_body[0], 9))
            else:
                c.create_oval(x - r, y - r, x + r, y + r, fill=WINDOW_BG, outline=BORDER, width=2)
                c.create_text(x, y, text=str(i), fill=FAINT, font=(self.f_body[0], 9))

    def draw_eye(self, canvas, hidden):
        """Outline eye (same shape as the dashboard icon); a slash through it while the key is visible."""
        canvas.delete("all")
        canvas.create_oval(2, 4, 20, 14, outline=DIM, width=1.5)   # eye outline
        canvas.create_oval(8, 6, 14, 12, outline=DIM, width=1.5)   # pupil
        if not hidden:
            canvas.create_line(3, 16, 19, 2, fill=DIM, width=1.5)

    def clear_body(self):
        for child in self.body.winfo_children():
            child.destroy()

    def primary_button(self, parent, text, command):
        """Full-width filled button like the mockup's 'Connect & Verify'."""
        btn = tk.Button(parent, text=text, command=command, bg=PRIMARY, fg="white",
                        activebackground=PRIMARY_HOVER, activeforeground="white",
                        disabledforeground="#c9c2f5", relief="flat", bd=0, highlightthickness=0,
                        font=self.f_button, cursor="hand2", pady=10)
        btn.bind("<Enter>", lambda e: btn.config(bg=PRIMARY_HOVER) if btn["state"] == "normal" else None)
        btn.bind("<Leave>", lambda e: btn.config(bg=PRIMARY) if btn["state"] == "normal" else None)
        return btn

    def secondary_button(self, parent, text, command):
        return tk.Button(parent, text=text, command=command, bg=WINDOW_BG, fg=FG,
                         activebackground=INPUT_BG, activeforeground=FG, relief="flat", bd=0,
                         highlightthickness=1, highlightbackground=BORDER, highlightcolor=BORDER,
                         font=self.f_body, cursor="hand2", pady=8)

    def field(self, label, variable, hint, secret=False):
        """Label, dark input with a 1px border (purple while focused), small hint under it."""
        tk.Label(self.body, text=label, bg=WINDOW_BG, fg=FG, font=self.f_label).pack(anchor="w")
        # The frame draws the border; the entry sits inside it with padding so text
        # doesn't touch the edge (tk.Entry has no inner text padding of its own).
        box = tk.Frame(self.body, bg=INPUT_BG, highlightthickness=1, highlightbackground=BORDER)
        box.pack(fill="x", pady=(6, 4))
        entry = tk.Entry(box, textvariable=variable, bg=INPUT_BG, fg=FG, insertbackground=FG,
                         font=self.f_mono, relief="flat", bd=0, highlightthickness=0,
                         show="•" if secret else "")
        if secret:
            # Eye toggle on the right, like the dashboard login page: eye = hidden, eye-off = visible
            eye = tk.Canvas(box, width=22, height=18, bg=INPUT_BG, highlightthickness=0, cursor="hand2")
            eye.pack(side="right", padx=(0, 10))
            self.draw_eye(eye, hidden=True)

            def toggle(_event=None):
                hidden = entry.cget("show") == ""
                entry.config(show="•" if hidden else "")
                self.draw_eye(eye, hidden=hidden)

            eye.bind("<Button-1>", toggle)
        entry.pack(side="left", fill="x", expand=True, padx=12, pady=10)
        entry.bind("<FocusIn>", lambda e: box.config(highlightbackground=PRIMARY))
        entry.bind("<FocusOut>", lambda e: box.config(highlightbackground=BORDER))
        tk.Label(self.body, text=hint, bg=WINDOW_BG, fg=FAINT, font=self.f_hint).pack(anchor="w", pady=(0, 14))
        return entry

    def set_primary_enabled(self, enabled):
        self.primary.config(state="normal" if enabled else "disabled",
                            bg=PRIMARY if enabled else "#4a4180", cursor="hand2" if enabled else "arrow")

    def show_consent(self):
        self.clear_body()
        self.steps.delete("all")

        tk.Label(self.body, text="Before you install", bg=WINDOW_BG, fg=FG, font=self.f_label).pack(anchor="w")
        tk.Label(self.body, text="Please read what the sensor does. Nothing is installed unless you accept.", bg=WINDOW_BG, fg=FAINT, font=self.f_hint).pack(anchor="w", pady=(2, 8))

        box = tk.Frame(self.body, bg=INPUT_BG, highlightthickness=1, highlightbackground=BORDER)
        box.pack(fill="both", expand=True)
        scroll = tk.Scrollbar(box, bg=WINDOW_BG, troughcolor=INPUT_BG, relief="flat", bd=0)
        scroll.pack(side="right", fill="y")
        notice = tk.Text(box, bg=INPUT_BG, fg=FG, font=self.f_hint, relief="flat", bd=0, height=8, wrap="word", padx=12, pady=10, highlightthickness=0, yscrollcommand=scroll.set)
        notice.pack(side="left", fill="both", expand=True)
        scroll.config(command=notice.yview)
        notice.insert("end", CONSENT_TEXT)
        notice.config(state="disabled")

        self.agree = tk.BooleanVar(value=False)
        tk.Checkbutton(self.body, text="I have read this and agree", variable=self.agree, command=lambda: self.set_primary_enabled(self.agree.get()), bg=WINDOW_BG, fg=FG, selectcolor=INPUT_BG, activebackground=WINDOW_BG, activeforeground=FG, highlightthickness=0, bd=0, font=self.f_body, cursor="hand2").pack(anchor="w", pady=(10, 8))

        buttons = tk.Frame(self.body, bg=WINDOW_BG)
        buttons.pack(fill="x")
        self.secondary_button(buttons, "Decline", self.on_decline).pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.primary = self.primary_button(buttons, "Accept and continue", self.on_accept)
        self.primary.pack(side="left", fill="x", expand=True, padx=(6, 0))
        self.set_primary_enabled(False)

    def on_accept(self):
        if not self.agree.get():
            return
        self.consent = f"v{CONSENT_VERSION}@{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
        self.show_connect()

    def on_decline(self):
        messagebox.showinfo("Vigilon", "Nothing was installed. You can delete this installer.")
        self.destroy()
# ---------- step 1: connect ----------
    def show_connect(self):
        self.clear_body()
        self.draw_steps(1)
        self.verified = False

        key_entry = self.field("API Key", self.api_key,
                               "Your admin gave you this key when they created your account.", secret=True)
        key_entry.focus_set()
        self.field("Backend Server", self.backend_url,
                   "Pre-configured. Only change this if your admin gave you a different address.")
        self.primary = self.primary_button(self.body, "Connect & Verify", self.on_primary)
        self.primary.pack(fill="x", pady=(4, 10))

        self.status = tk.Label(self.body, text="", bg=WINDOW_BG, fg=DIM, font=self.f_body,
                               wraplength=450, justify="center")
        self.status.pack(fill="x")


    def reset_verification(self):
        if self.verified:
            self.verified = False
            self.primary.config(text="Connect & Verify")
            self.status.config(text="", fg=DIM)

    def on_primary(self):
        # Same button: "Connect & Verify" first, then "Install sensor" once the key is accepted
        if self.verified:
            self.show_install()
        else:
            self.on_verify()

    def on_verify(self):
        key = self.api_key.get().strip()
        url = self.backend_url.get().strip()
        if not key.startswith("vxdr_"):
            self.status.config(text="API keys start with vxdr_. Paste the full key.", fg=BAD)
            return
        if not url.startswith(("https://", "http://")):
            self.status.config(text="The address must start with https:// (or http:// in a lab).", fg=BAD)
            return
        self.set_primary_enabled(False)
        self.primary.config(text="Checking…")
        self.status.config(text="Checking the key with the backend…", fg=DIM)

        def worker():
            ok, message = verify_key(url, key)
            self.after(0, self.verify_done, ok, message)

        threading.Thread(target=worker, daemon=True).start()

    def verify_done(self, ok, message):
        self.set_primary_enabled(True)
        self.status.config(text=("✓  " if ok else "") + message, fg=GOOD if ok else BAD)
        self.primary.config(text="Install sensor  →" if ok else "Connect & Verify")
        self.verified = ok

    # ---------- step 2: install ----------
    def show_install(self):
        if not self.verified or not self.consent:
            return
        self.clear_body()
        self.draw_steps(2)

        self.install_title = tk.Label(self.body, text="Installing the sensor…", bg=WINDOW_BG, fg=FG, font=self.f_label)
        self.install_title.pack(anchor="w")
        tk.Label(self.body, text="This can take a few minutes while Python packages download.",
                 bg=WINDOW_BG, fg=FAINT, font=self.f_hint).pack(anchor="w", pady=(2, 8))

        self.progress = ttk.Progressbar(self.body, mode="indeterminate", style="Vigilon.Horizontal.TProgressbar")
        self.progress.pack(fill="x", pady=(0, 10))
        self.progress.start(12)

        log_frame = tk.Frame(self.body, bg=INPUT_BG, highlightthickness=1, highlightbackground=BORDER)
        log_frame.pack(fill="both", expand=True)
        self.log = tk.Text(log_frame, bg=INPUT_BG, fg=DIM, font=self.f_log, relief="flat", bd=0,
                           height=12, wrap="word", padx=10, pady=8, highlightthickness=0)
        self.log.pack(fill="both", expand=True)
        self.log.insert("end", "Starting install...\n")
        self.log.config(state="disabled")

        self.done_row = tk.Frame(self.body, bg=WINDOW_BG)
        self.done_row.pack(fill="x", pady=(12, 0))

        fd, self.key_file = tempfile.mkstemp(prefix="vigilon-key-", suffix=".txt")
        with os.fdopen(fd, "w") as f:
            f.write(self.api_key.get().strip())

        try:
            cmd = build_install_command(self.os_name, self.backend_url.get().strip(), self.key_file, self.consent)
        except RuntimeError as e:
            self.append_log(str(e) + "\n")
            self.show_done(-1)
            return

        threading.Thread(target=self.run_install, args=(cmd,), daemon=True).start()
        self.after(100, self.drain_output)

    def run_install(self, cmd):
        creationflags = subprocess.CREATE_NO_WINDOW if self.os_name == "windows" else 0
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace", creationflags=creationflags)
            for line in proc.stdout:
                self.output_queue.put(line)
            code = proc.wait()
        except FileNotFoundError as e:
            self.output_queue.put(f"Couldn't start the install script: {e}\n")
            code = -1
        finally:
            if self.key_file and os.path.exists(self.key_file):
                os.remove(self.key_file)
        self.output_queue.put(("__DONE__", code))

    def append_log(self, text):
        self.log.config(state="normal")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.config(state="disabled")

    def drain_output(self):
        try:
            while True:
                item = self.output_queue.get_nowait()
                if isinstance(item, tuple) and item[0] == "__DONE__":
                    self.show_done(item[1])
                    return
                self.append_log(item)
        except queue.Empty:
            pass
        self.after(100, self.drain_output)

    # ---------- step 3: done ----------
    def show_done(self, exit_code):
        ok = exit_code == 0
        self.progress.stop()
        self.progress.config(mode="determinate", value=100 if ok else 0)
        self.install_title.config(text="Installation complete" if ok else "Installation failed")
        if ok:
            self.draw_steps(4)  # all three steps ticked
            tk.Label(self.done_row, text="✓  Sensor installed and running.\nIt will show up in your dashboard within a minute.",
                     bg=WINDOW_BG, fg=GOOD, font=self.f_body, justify="center").pack(fill="x", pady=(0, 10))
            self.primary = self.primary_button(self.done_row, "Open dashboard",
                                               lambda: webbrowser.open(self.backend_url.get().strip()))
            self.primary.pack(fill="x")
        else:
            self.draw_steps(2, failed=True)
            tk.Label(self.done_row, text=f"✖  The install stopped (code {exit_code}). Read the log above.",
                     bg=WINDOW_BG, fg=BAD, font=self.f_body, justify="center").pack(fill="x", pady=(0, 10))
            self.secondary_button(self.done_row, "Back", self.show_connect).pack(fill="x")


def main():
    if not PAYLOAD_DIR.is_dir():
        messagebox.showerror("Vigilon", f"Installer payload missing: {PAYLOAD_DIR}")
        return
    InstallerApp().mainloop()


if __name__ == "__main__":
    main()
