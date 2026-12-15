"""Hashing tab: user story "verify the integrity of my received messages".

Uses compute_hash / verify_hash from src/ciphers/hashing.py.
"""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, ttk

from src.ciphers.hashing import compute_hash, verify_hash

from .app import PAD, get_text, text_widget

MAX_FILE_SIZE = 200 * 1024 * 1024          # the hashing module reads the whole file into memory


class HashTab:
    def __init__(self, app):
        self.app = app
        self.data: bytes | None = None       # bytes that were hashed last (text or file)
        f = self.frame = ttk.Frame(app.notebook, padding=10)
        f.columnconfigure(1, weight=1)

        ttk.Label(f, text="SHA-256 integrity check (MD5 shown for comparison only: it is broken)",
                  style="Title.TLabel").grid(row=0, column=0, columnspan=3, sticky="w", **PAD)
        ttk.Label(f, text="Message:").grid(row=1, column=0, sticky="nw", **PAD)
        self.input = text_widget(f, 8)
        self.input.grid(row=1, column=1, columnspan=2, sticky="nsew", **PAD)

        bar = ttk.Frame(f)
        bar.grid(row=2, column=1, columnspan=2, sticky="w", **PAD)
        ttk.Button(bar, text="Hash text", command=self.hash_text).pack(side="left", padx=2)
        ttk.Button(bar, text="Hash file...", command=self.hash_file).pack(side="left", padx=2)
        self.source = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.source).pack(side="left", padx=8)

        self.sha = tk.StringVar()
        self.md5 = tk.StringVar()
        for row, (label, var) in enumerate((("SHA-256:", self.sha), ("MD5 (insecure):", self.md5)), start=3):
            ttk.Label(f, text=label).grid(row=row, column=0, sticky="w", **PAD)
            ttk.Entry(f, textvariable=var, font=("Consolas", 10), state="readonly").grid(
                row=row, column=1, columnspan=2, sticky="ew", **PAD)

        ttk.Separator(f).grid(row=5, column=0, columnspan=3, sticky="ew", pady=8)
        ttk.Label(f, text="Expected SHA-256:").grid(row=6, column=0, sticky="w", **PAD)
        self.expected = tk.StringVar()
        ttk.Entry(f, textvariable=self.expected, font=("Consolas", 10)).grid(row=6, column=1, sticky="ew", **PAD)
        ttk.Button(f, text="Compare", command=self.compare).grid(row=6, column=2, **PAD)
        self.result = ttk.Label(f, text="")
        self.result.grid(row=7, column=1, columnspan=2, sticky="w", **PAD)
        f.rowconfigure(1, weight=1)

    def _show(self, data: bytes, source: str) -> None:
        self.data = data
        self.sha.set(compute_hash(data, "SHA-256"))
        self.md5.set(compute_hash(data, "MD5"))
        self.source.set(source)
        self.result.configure(text="")

    def hash_text(self) -> None:
        self._show(get_text(self.input).encode("utf-8"), "(hashed: the text above)")
        self.app.set_status("Hashed the message")

    def hash_file(self) -> None:
        path = filedialog.askopenfilename(title="File to hash")
        if not path:
            return
        if os.path.getsize(path) > MAX_FILE_SIZE:
            return self.app.error("File is too large to hash here (limit 200 MB).")

        def work() -> bytes:
            with open(path, "rb") as fh:
                return fh.read()

        name = os.path.basename(path)
        self.app.run_bg(work, lambda data: (self._show(data, f"(hashed: {name})"),
                                            self.app.set_status(f"Hashed {name}")), "Hashing file...")

    def compare(self) -> None:
        if self.data is None:
            self.hash_text()
        ok = verify_hash(self.data, self.expected.get(), "SHA-256")
        self.result.configure(text="MATCH: data is intact" if ok else "MISMATCH: data was modified!",
                              style="Good.TLabel" if ok else "Bad.TLabel")
