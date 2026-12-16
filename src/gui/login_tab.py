"""Login tab: user story "authenticate myself" (authentication module).

Top: password accounts in keystore/users.json (UserDB: salted hashes, never the password).
Bottom: certificate check, exactly what the client does with the server certificate.
"""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from src.access.auth import UserDB, verify_certificate
from src.constants import CERTS_DIR

from .app import PAD, set_text, text_widget

SERVER_SUBJECT = "cipherlink-server"


class LoginTab:
    def __init__(self, app):
        self.app = app
        self.db = UserDB()                       # tests replace this with a temporary database
        f = self.frame = ttk.Frame(app.notebook, padding=10)
        f.columnconfigure(1, weight=1)

        # ---- password accounts
        ttk.Label(f, text="Password login: only a salted hash of each password is stored",
                  style="Title.TLabel").grid(row=0, column=0, columnspan=4, sticky="w", **PAD)
        ttk.Label(f, text="Username:").grid(row=1, column=0, sticky="w", **PAD)
        self.username = tk.StringVar()
        ttk.Entry(f, textvariable=self.username).grid(row=1, column=1, sticky="ew", **PAD)
        ttk.Label(f, text="Password:").grid(row=2, column=0, sticky="w", **PAD)
        self.password = tk.StringVar()
        ttk.Entry(f, textvariable=self.password, show="*").grid(row=2, column=1, sticky="ew", **PAD)
        bar = ttk.Frame(f)
        bar.grid(row=3, column=1, sticky="w", **PAD)
        ttk.Button(bar, text="Register", command=self.register).pack(side="left", padx=2)
        ttk.Button(bar, text="Log in", command=self.login).pack(side="left", padx=2)
        self.login_result = ttk.Label(f, text="")
        self.login_result.grid(row=4, column=1, sticky="w", **PAD)

        ttk.Label(f, text="Registered users:").grid(row=1, column=2, sticky="nw", **PAD)
        self.users = tk.Listbox(f, height=5, width=24)
        self.users.grid(row=1, column=3, rowspan=4, sticky="nsew", **PAD)

        # ---- certificates
        ttk.Separator(f).grid(row=5, column=0, columnspan=4, sticky="ew", pady=10)
        ttk.Label(f, text="Certificate check: is this certificate really signed by our CA?",
                  style="Title.TLabel").grid(row=6, column=0, columnspan=4, sticky="w", **PAD)
        self.cert_path = tk.StringVar(value=str(Path(CERTS_DIR) / "server_cert.json"))
        self.ca_path = tk.StringVar(value=str(Path(CERTS_DIR) / "ca_public.pem"))
        self.subject = tk.StringVar(value=SERVER_SUBJECT)
        for row, (label, var, browse) in enumerate((
                ("Certificate (JSON):", self.cert_path, ("Certificate", "*.json")),
                ("CA public key (PEM):", self.ca_path, ("PEM key", "*.pem")),
                ("Expected subject:", self.subject, None)), start=7):
            ttk.Label(f, text=label).grid(row=row, column=0, sticky="w", **PAD)
            ttk.Entry(f, textvariable=var).grid(row=row, column=1, columnspan=2, sticky="ew", **PAD)
            if browse:
                ttk.Button(f, text="Browse...", command=lambda v=var, t=browse: self.browse(v, t)).grid(
                    row=row, column=3, sticky="w", **PAD)
        ttk.Button(f, text="Verify certificate", command=self.check_certificate).grid(
            row=10, column=1, sticky="w", **PAD)
        self.cert_result = ttk.Label(f, text="")
        self.cert_result.grid(row=11, column=0, columnspan=4, sticky="w", **PAD)
        self.cert_details = text_widget(f, 6)
        self.cert_details.configure(state="disabled")
        self.cert_details.grid(row=12, column=0, columnspan=4, sticky="nsew", **PAD)
        f.rowconfigure(12, weight=1)
        self.refresh_users()

    # -- password accounts -------------------------------------------------------------
    def refresh_users(self) -> None:
        self.users.delete(0, "end")
        for name in sorted(self.db.load_helper()):
            self.users.insert("end", name)

    def _show(self, ok: bool, text: str) -> None:
        self.login_result.configure(text=text, style="Good.TLabel" if ok else "Bad.TLabel")

    def register(self) -> None:
        try:
            self.db.register_user(self.username.get(), self.password.get())
        except ValueError as exc:
            return self.app.error(str(exc).removeprefix("Error: "))
        self.password.set("")
        self.refresh_users()
        self._show(True, f"User '{self.username.get().strip()}' registered")

    def login(self) -> None:
        ok = self.db.auth_user(self.username.get(), self.password.get())
        self.password.set("")
        self._show(ok, "Login OK: password is correct" if ok else "Login FAILED: wrong username or password")

    # -- certificates ------------------------------------------------------------------
    def browse(self, var: tk.StringVar, filetype: tuple[str, str]) -> None:
        path = filedialog.askopenfilename(title="Choose file", filetypes=[filetype, ("All files", "*")])
        if path:
            var.set(path)

    def check_certificate(self) -> None:
        cert_file, ca_file = Path(self.cert_path.get()), Path(self.ca_path.get())
        missing = [p.name for p in (cert_file, ca_file) if not p.is_file()]
        if missing:
            return self.app.error(f"File not found: {', '.join(missing)}\n\n"
                                  "Create the demo CA and server certificate first:\n"
                                  "python scripts/populate_certs.py")
        try:
            certificate = json.loads(cert_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self.app.error("The certificate file is not valid JSON.")
        ok, reason = verify_certificate(certificate, ca_file.read_bytes(), self.subject.get().strip() or None)
        self.cert_result.configure(text=("VALID: " if ok else "REJECTED: ") + reason,
                                   style="Good.TLabel" if ok else "Bad.TLabel")
        if isinstance(certificate, dict):
            details = {k: certificate.get(k) for k in ("subject", "issuer", "issued_at", "expires_at")}
            set_text(self.cert_details, json.dumps(details, indent=2))
