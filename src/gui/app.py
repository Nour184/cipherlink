"""Main window of the CipherLink GUI.

The GUI contains NO cryptography itself: every button calls a function from the
modules in src/ciphers, src/access and src/network. Slow work (RSA key generation,
hashing big files, networking) runs in a background thread, and the result comes
back to the Tk main thread through a queue, because Tk widgets may only be touched
from the main thread.
"""

from __future__ import annotations

import base64
import binascii
import importlib
import inspect
import queue
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, simpledialog, ttk

APP_TITLE = "CipherLink"
PAD = {"padx": 6, "pady": 4}

# (python module, file, what it provides) - shown in the "Modules" tab
MODULES = [
    ("src.ciphers.block_cipher", "src/ciphers/block_cipher.py", "Block cipher (AES)"),
    ("src.ciphers.public_key", "src/ciphers/public_key.py", "Public key cryptosystem (RSA)"),
    ("src.ciphers.hashing", "src/ciphers/hashing.py", "Hashing (SHA-256 / MD5)"),
    ("src.access.key_management", "src/access/key_management.py", "Key management"),
    ("src.access.auth", "src/access/auth/", "Authentication"),
    ("src.network.protocol", "src/network/protocol.py", "Packet protocol"),
    ("src.network.server", "src/network/server.py", "Secure server"),
    ("src.network.client", "src/network/client.py", "Secure client"),
]


def module_status(module_name: str) -> str:
    """'ready' if the module (or, for a package, one of its submodules) defines at least one
    public function or class, 'empty' if not, or 'error: ...' if importing it fails."""
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:                       # noqa: BLE001 - shown in the table
        return f"error: {exc}"
    for name, obj in vars(module).items():
        if (not name.startswith("_") and (inspect.isfunction(obj) or inspect.isclass(obj))
                and (obj.__module__ == module.__name__
                     or obj.__module__.startswith(module.__name__ + "."))):
            return "ready"
    return "empty"


# ====================================================================== helpers
def text_widget(parent, height: int = 6) -> scrolledtext.ScrolledText:
    return scrolledtext.ScrolledText(parent, height=height, wrap="word", font=("Consolas", 10))


def get_text(widget) -> str:
    return widget.get("1.0", "end-1c")


def set_text(widget, value: str) -> None:
    state = widget.cget("state")
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", value)
    widget.configure(state=state)


def from_b64(value: str, what: str) -> bytes:
    try:
        return base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"The {what} is not valid Base64 text.") from None


def ask_text(app, prompt: str, secret: bool = False) -> str | None:
    """Small input dialog. Returns None if the user pressed Cancel."""
    return simpledialog.askstring(APP_TITLE, prompt, show="*" if secret else None, parent=app.root)


def choose(app, title: str, options: list[str]) -> str | None:
    """Modal dialog with a drop-down list. Returns the chosen option or None."""
    if not options:
        return None
    win = tk.Toplevel(app.root)
    win.title(title)
    win.transient(app.root)
    win.resizable(False, False)
    value = tk.StringVar(value=options[0])
    result: list[str] = []
    ttk.Label(win, text=title).pack(anchor="w", padx=12, pady=(12, 4))
    ttk.Combobox(win, textvariable=value, values=options, state="readonly", width=40).pack(padx=12, pady=4)

    def ok(_event=None):
        result.append(value.get())
        win.destroy()

    bar = ttk.Frame(win)
    bar.pack(pady=(4, 12))
    ttk.Button(bar, text="OK", command=ok).pack(side="left", padx=4)
    ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="left", padx=4)
    win.bind("<Return>", ok)
    win.grab_set()
    app.root.wait_window(win)
    return result[0] if result else None


# ====================================================================== tabs
class ModulesTab:
    """Overview: which modules are implemented so far."""

    def __init__(self, app: "App"):
        self.app = app
        f = self.frame = ttk.Frame(app.notebook, padding=10)
        ttk.Label(f, text="CipherLink: secure communication suite", style="Title.TLabel").pack(anchor="w", **PAD)
        ttk.Label(f, text="Each tab uses one module of the project. Modules that are not "
                          "implemented yet are shown as 'empty'.").pack(anchor="w", **PAD)
        self.table = ttk.Treeview(f, columns=("module", "file", "status"), show="headings", height=len(MODULES))
        for col, title, width in (("module", "Module", 260), ("file", "File", 300), ("status", "Status", 200)):
            self.table.heading(col, text=title)
            self.table.column(col, width=width, anchor="w")
        self.table.tag_configure("ready", foreground="#1a7f37")
        self.table.tag_configure("empty", foreground="#808080")
        self.table.tag_configure("error", foreground="#cf222e")
        self.table.pack(fill="x", **PAD)
        ttk.Button(f, text="Refresh", command=self.refresh).pack(anchor="w", **PAD)
        self.refresh()

    def refresh(self) -> None:
        self.table.delete(*self.table.get_children())
        for module_name, path, title in MODULES:
            status = module_status(module_name)
            tag = "error" if status.startswith("error") else status
            self.table.insert("", "end", values=(title, path, status), tags=(tag,))


class PendingTab:
    """Placeholder for a module that a teammate has not implemented yet."""

    def __init__(self, app: "App", title: str, path: str):
        self.app = app
        f = self.frame = ttk.Frame(app.notebook, padding=20)
        ttk.Label(f, text=title, style="Title.TLabel").pack(anchor="w", **PAD)
        ttk.Label(f, text=f"This tab will be connected when {path} is implemented.").pack(anchor="w", **PAD)


# ====================================================================== main window
class App:
    """Main window: a notebook with one tab per module, and a status bar."""

    def __init__(self, root: tk.Tk):
        from .aes_tab import AesTab          # imported here to avoid circular imports
        from .hash_tab import HashTab
        from .keys_tab import KeysTab
        from .login_tab import LoginTab
        from .network_tab import NetworkTab
        from .rsa_tab import RsaTab

        self.root = root
        root.title(APP_TITLE)
        root.geometry("980x680")
        root.minsize(820, 560)
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Good.TLabel", foreground="#1a7f37")
        style.configure("Bad.TLabel", foreground="#cf222e")
        style.configure("Title.TLabel", font=("TkDefaultFont", 11, "bold"))

        self._ui_queue: queue.Queue = queue.Queue()
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        self.status = tk.StringVar(value="Ready")
        ttk.Label(root, textvariable=self.status, relief="sunken", anchor="w",
                  padding=(6, 2)).pack(fill="x", side="bottom", padx=8, pady=6)

        self.modules_tab = ModulesTab(self)
        self.aes_tab = AesTab(self)
        self.rsa_tab = RsaTab(self)
        self.hash_tab = HashTab(self)
        self.keys_tab = KeysTab(self)
        self.login_tab = LoginTab(self)
        self.network_tab = NetworkTab(self)
        tabs = [
            (self.modules_tab, "Modules"),
            (self.aes_tab, "AES"),
            (self.rsa_tab, "RSA"),
            (self.hash_tab, "Hashing"),
            (self.keys_tab, "Keys"),
            (self.login_tab, "Login"),
            (self.network_tab, "Network"),
        ]
        for tab, name in tabs:
            self.notebook.add(tab.frame, text=f"  {name}  ")
        root.after(50, self._poll_queue)

    # -- threads ---------------------------------------------------------------
    def call_in_ui(self, func, *args) -> None:
        """Schedule func(*args) on the Tk main thread (safe from any thread)."""
        self._ui_queue.put((func, args))

    def run_bg(self, work, on_done=None, busy: str = "Working...") -> None:
        """Run work() in a background thread, then on_done(result) on the UI thread."""
        self.set_status(busy)

        def runner():
            try:
                result = work()
            except Exception as exc:          # noqa: BLE001 - shown to the user
                self.call_in_ui(self.error, exc)
                return
            self.call_in_ui(self.set_status, "Ready")
            if on_done:
                self.call_in_ui(on_done, result)

        threading.Thread(target=runner, daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                func, args = self._ui_queue.get_nowait()
                func(*args)
        except queue.Empty:
            pass
        self.root.after(50, self._poll_queue)

    # -- feedback --------------------------------------------------------------
    def set_status(self, text: str) -> None:
        self.status.set(text)

    def error(self, exc) -> None:
        text = str(exc) or type(exc).__name__
        self.set_status(f"Error: {text.splitlines()[0]}")
        messagebox.showerror(APP_TITLE, text, parent=self.root)

    def info(self, text: str) -> None:
        self.set_status(text)
        messagebox.showinfo(APP_TITLE, text, parent=self.root)


def main() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()
