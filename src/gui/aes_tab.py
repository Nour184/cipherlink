"""AES tab: user story "encrypt my messages" (block cipher module, AES-EAX).

Text is shown as Base64 of   nonce [16] | tag [16] | ciphertext.
Files are written as        b"CLK1" | nonce | tag | ciphertext.
Keys can be saved in / loaded from the keystore (KeyManager, passphrase-protected).
"""

from __future__ import annotations

import base64
import os
import tkinter as tk
from tkinter import filedialog, ttk

from src.access.key_management import KeyManager
from src.ciphers.block_cipher import VALID_KEY_SIZES, decrypt_aes, encrypt_aes

from .app import PAD, ask_text, choose, from_b64, get_text, set_text, text_widget

NONCE_SIZE = 16
TAG_SIZE = 16
FILE_MAGIC = b"CLK1"
MAX_FILE_SIZE = 100 * 1024 * 1024        # encrypt_aes works on bytes in memory


def seal(key: bytes, plaintext: bytes) -> bytes:
    """encrypt_aes() result packed into one blob: nonce | tag | ciphertext."""
    result = encrypt_aes(plaintext, key)
    return result["nonce"] + result["tag"] + result["ciphertext"]


def unseal(key: bytes, blob: bytes) -> bytes:
    """Reverse of seal(). Raises ValueError for a short blob, wrong key or modified data."""
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("The ciphertext is too short (was it copied completely?)")
    nonce, tag, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:NONCE_SIZE + TAG_SIZE], blob[NONCE_SIZE + TAG_SIZE:]
    try:
        return decrypt_aes(ciphertext, key, nonce, tag)
    except ValueError:
        raise ValueError("Decryption FAILED: wrong key, or the ciphertext was modified.") from None


def parse_hex_key(value: str) -> bytes:
    try:
        key = bytes.fromhex(value.strip())
    except ValueError:
        raise ValueError("The key must be written in hexadecimal (0-9, a-f).") from None
    if len(key) not in VALID_KEY_SIZES:
        raise ValueError("AES key must be 16, 24 or 32 bytes (32, 48 or 64 hex characters).")
    return key


class AesTab:
    def __init__(self, app):
        self.app = app
        f = self.frame = ttk.Frame(app.notebook, padding=10)
        f.columnconfigure(0, weight=1)
        f.columnconfigure(1, weight=1)

        ttk.Label(f, text="AES-EAX: authenticated symmetric encryption (block cipher module)",
                  style="Title.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", **PAD)

        keybar = ttk.Frame(f)
        keybar.grid(row=1, column=0, columnspan=2, sticky="ew", **PAD)
        keybar.columnconfigure(1, weight=1)
        ttk.Label(keybar, text="Key (hex):").grid(row=0, column=0, sticky="w")
        self.key_var = tk.StringVar()
        ttk.Entry(keybar, textvariable=self.key_var, font=("Consolas", 10)).grid(row=0, column=1, sticky="ew", padx=4)
        self.bits = tk.StringVar(value="256")
        ttk.Combobox(keybar, textvariable=self.bits, values=("128", "192", "256"), width=5,
                     state="readonly").grid(row=0, column=2, padx=2)
        ttk.Button(keybar, text="Generate", command=self.generate).grid(row=0, column=3, padx=2)
        ttk.Button(keybar, text="Save to keystore...", command=self.save_key).grid(row=0, column=4, padx=2)
        ttk.Button(keybar, text="Load from keystore...", command=self.load_key).grid(row=0, column=5, padx=2)

        ttk.Label(f, text="Input:").grid(row=2, column=0, sticky="w", **PAD)
        ttk.Label(f, text="Output:").grid(row=2, column=1, sticky="w", **PAD)
        self.input = text_widget(f, 10)
        self.input.grid(row=3, column=0, sticky="nsew", **PAD)
        self.output = text_widget(f, 10)
        self.output.grid(row=3, column=1, sticky="nsew", **PAD)

        bar = ttk.Frame(f)
        bar.grid(row=4, column=0, columnspan=2, sticky="w", **PAD)
        ttk.Button(bar, text="Encrypt text", command=self.encrypt).pack(side="left", padx=2)
        ttk.Button(bar, text="Decrypt text", command=self.decrypt).pack(side="left", padx=2)
        ttk.Button(bar, text="Output -> Input", command=self.swap).pack(side="left", padx=2)
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(bar, text="Encrypt file...", command=self.encrypt_file).pack(side="left", padx=2)
        ttk.Button(bar, text="Decrypt file...", command=self.decrypt_file).pack(side="left", padx=2)
        ttk.Label(f, text="A fresh random nonce is used for every encryption, and the tag detects "
                          "any change to the ciphertext.").grid(row=5, column=0, columnspan=2, sticky="w", **PAD)
        f.rowconfigure(3, weight=1)

    # -- key ----------------------------------------------------------------------
    def key(self) -> bytes:
        return parse_hex_key(self.key_var.get())

    def set_key(self, key: bytes) -> None:
        self.key_var.set(key.hex())

    def generate(self) -> None:
        self.set_key(KeyManager.generate_aes_key(int(self.bits.get())))
        self.app.set_status(f"Generated a random AES-{self.bits.get()} key")

    def save_key(self) -> None:
        try:
            key = self.key()
        except ValueError as exc:
            return self.app.error(exc)
        name = ask_text(self.app, "Name for this AES key (letters, digits, - and _):")
        if not name:
            return
        passphrase = ask_text(self.app, "Passphrase to protect the key file:", secret=True)
        if not passphrase:
            return self.app.error("A passphrase is required to save a key.")
        self.app.run_bg(lambda: KeyManager.save_aes_key(name.strip(), key, passphrase),
                        lambda path: (self.app.keys_tab.refresh(), self.app.info(f"Key saved to {path}")),
                        "Encrypting the key (PBKDF2, 600,000 rounds)...")

    def load_key(self) -> None:
        names = [k["name"] for k in KeyManager.list_keys(self.app.keys_tab.directory) if k["type"] == "symmetric"]
        if not names:
            return self.app.error("There are no AES keys in the keystore yet.")
        name = choose(self.app, "Choose an AES key", names)
        if name:
            self.load_named_key(name)

    def load_named_key(self, name: str) -> None:
        passphrase = ask_text(self.app, f"Passphrase for '{name}':", secret=True)
        if passphrase is None:
            return

        def work() -> bytes:
            try:
                return KeyManager.load_aes_key(name, passphrase, self.app.keys_tab.directory)
            except ValueError:
                raise ValueError("Wrong passphrase (or the key file was modified).") from None

        self.app.run_bg(work, lambda key: (self.set_key(key), self.app.set_status(f"Loaded AES key '{name}'")),
                        "Decrypting the key...")

    # -- text ---------------------------------------------------------------------
    def encrypt(self) -> None:
        try:
            blob = seal(self.key(), get_text(self.input).encode("utf-8"))
        except ValueError as exc:
            return self.app.error(exc)
        set_text(self.output, base64.b64encode(blob).decode())
        self.app.set_status("Encrypted with AES-EAX")

    def decrypt(self) -> None:
        try:
            plain = unseal(self.key(), from_b64(get_text(self.input), "ciphertext"))
        except ValueError as exc:
            return self.app.error(exc)
        set_text(self.output, plain.decode("utf-8", errors="replace"))
        self.app.set_status("Decrypted and verified: the message was not modified")

    def swap(self) -> None:
        set_text(self.input, get_text(self.output))
        set_text(self.output, "")

    # -- files --------------------------------------------------------------------
    def _file_job(self, encrypting: bool) -> None:
        try:
            key = self.key()
        except ValueError as exc:
            return self.app.error(exc)
        src = filedialog.askopenfilename(title="File to encrypt" if encrypting else "File to decrypt")
        if not src:
            return
        if os.path.getsize(src) > MAX_FILE_SIZE:
            return self.app.error("File is too large (limit 100 MB).")
        if encrypting:
            suggested = os.path.basename(src) + ".enc"
        else:
            suggested = os.path.basename(src)[:-4] if src.endswith(".enc") else os.path.basename(src) + ".dec"
        dst = filedialog.asksaveasfilename(title="Save as", initialfile=suggested)
        if not dst:
            return

        def work() -> str:
            with open(src, "rb") as fh:
                data = fh.read()
            if encrypting:
                out = FILE_MAGIC + seal(key, data)
            else:
                if not data.startswith(FILE_MAGIC):
                    raise ValueError("This file was not encrypted by CipherLink.")
                out = unseal(key, data[len(FILE_MAGIC):])     # nothing is written if this fails
            with open(dst, "wb") as fh:
                fh.write(out)
            return dst

        verb = "Encrypted" if encrypting else "Decrypted"
        self.app.run_bg(work, lambda path: self.app.set_status(f"{verb} file saved to {path}"),
                        "Encrypting file..." if encrypting else "Decrypting file...")

    def encrypt_file(self) -> None:
        self._file_job(True)

    def decrypt_file(self) -> None:
        self._file_job(False)
