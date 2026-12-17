"""RSA tab: user story "use public key cryptography to share keys with my partner"."""

from __future__ import annotations

import base64
import tkinter as tk
from tkinter import filedialog, simpledialog, ttk

from src.access.key_management import KeyManager
from src.ciphers import public_key
from src.constants import KEYS_DIR

from .app import APP_TITLE, PAD, from_b64, get_text, set_text, text_widget


class RsaTab:
    def __init__(self, app):
        self.app = app
        self.private_key = None
        self.public_key = None
        f = self.frame = ttk.Frame(app.notebook, padding=10)
        f.columnconfigure(0, weight=1)
        f.columnconfigure(1, weight=1)

        ttk.Label(f, text="RSA: OAEP encryption and PSS signatures (SHA-256)",
                  style="Title.TLabel").grid(row=0, column=0, columnspan=2, sticky="w", **PAD)

        keybar = ttk.Frame(f)
        keybar.grid(row=1, column=0, columnspan=2, sticky="w", **PAD)
        ttk.Label(keybar, text="Key size:").pack(side="left")
        self.bits = tk.StringVar(value="2048")
        ttk.Combobox(keybar, textvariable=self.bits, values=("2048", "3072", "4096"),
                     width=6, state="readonly").pack(side="left", padx=(2, 6))
        ttk.Button(keybar, text="Generate key pair", command=self.generate).pack(side="left", padx=2)
        ttk.Button(keybar, text="Load key (PEM)...", command=self.load).pack(side="left", padx=2)
        ttk.Button(keybar, text="Save to keystore...", command=self.save).pack(side="left", padx=2)
        ttk.Button(keybar, text="Export public key...", command=self.export_public).pack(side="left", padx=2)
        self.key_info = tk.StringVar(value="No key loaded")
        ttk.Label(f, textvariable=self.key_info).grid(row=2, column=0, columnspan=2, sticky="w", **PAD)

        ttk.Label(f, text="Public key (share this with your partner):").grid(
            row=3, column=0, columnspan=2, sticky="w", **PAD)
        self.pem = text_widget(f, 5)
        self.pem.grid(row=4, column=0, columnspan=2, sticky="nsew", **PAD)

        ttk.Label(f, text="Input:").grid(row=5, column=0, sticky="w", **PAD)
        ttk.Label(f, text="Output / signature:").grid(row=5, column=1, sticky="w", **PAD)
        self.input = text_widget(f, 6)
        self.input.grid(row=6, column=0, sticky="nsew", **PAD)
        self.output = text_widget(f, 6)
        self.output.grid(row=6, column=1, sticky="nsew", **PAD)

        bar = ttk.Frame(f)
        bar.grid(row=7, column=0, columnspan=2, sticky="w", **PAD)
        ttk.Button(bar, text="Encrypt with public key", command=self.encrypt).pack(side="left", padx=2)
        ttk.Button(bar, text="Decrypt with private key", command=self.decrypt).pack(side="left", padx=2)
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(bar, text="Sign input", command=self.sign).pack(side="left", padx=2)
        ttk.Button(bar, text="Verify input + signature", command=self.verify).pack(side="left", padx=2)
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(bar, text="Output -> Input", command=self.swap).pack(side="left", padx=2)
        self.verify_result = ttk.Label(f, text="")
        self.verify_result.grid(row=8, column=0, columnspan=2, sticky="w", **PAD)
        f.rowconfigure(4, weight=1)
        f.rowconfigure(6, weight=2)

    # -- keys -------------------------------------------------------------------
    def set_key(self, key) -> None:
        self.private_key = key if key.has_private() else None
        self.public_key = key.publickey()
        public_pem = public_key.export_public_key(key)
        set_text(self.pem, public_pem.decode())
        kind = "private + public" if self.private_key else "public only"
        fingerprint = KeyManager.get_key_fingerprint(public_pem)
        self.key_info.set(f"RSA-{key.size_in_bits()} key ({kind})   SHA-256 fingerprint: {fingerprint[:32]}...")

    _set_key = set_key       # old name, kept so existing code and tests keep working

    def generate(self) -> None:
        bits = int(self.bits.get())
        self.app.run_bg(lambda: public_key.generate_keypair(bits), self._set_key,
                        f"Generating RSA-{bits} key pair...")

    def load(self) -> None:
        path = filedialog.askopenfilename(title="Load RSA key", initialdir=KEYS_DIR,
                                          filetypes=[("PEM key", "*.pem"), ("All files", "*")])
        if not path:
            return
        with open(path, "rb") as fh:
            data = fh.read()
        passphrase = None
        if b"ENCRYPTED" in data:
            passphrase = simpledialog.askstring(APP_TITLE, "Passphrase for this private key:",
                                                show="*", parent=self.app.root)
            if passphrase is None:
                return
        try:
            self._set_key(public_key.import_key(data, passphrase))
        except ValueError:
            self.app.error("Could not load the key (not a PEM key, or wrong passphrase).")
            return
        self.app.set_status(f"Loaded {path}")

    def save(self) -> None:
        """Save the key pair in the keystore with KeyManager (private key encrypted)."""
        if not self.private_key:
            return self.app.error("Only a key pair with its private key can be saved in the keystore.\n"
                                  "To share a public key, use 'Export public key...'.")
        name = simpledialog.askstring(APP_TITLE, "Name for this key pair (letters, digits, - and _):",
                                      parent=self.app.root)
        if not name:
            return
        passphrase = simpledialog.askstring(
            APP_TITLE, "Passphrase to encrypt the private key file:", show="*", parent=self.app.root)
        if not passphrase:
            return self.app.error("A passphrase is required to save a private key.")
        key = self.private_key
        directory = self.app.keys_tab.directory

        def work():
            return KeyManager.save_rsa_keypair(name.strip(), public_key.export_private_key(key),
                                               public_key.export_public_key(key), passphrase, directory)

        def done(paths):
            self.app.keys_tab.refresh()
            self.app.info(f"Saved {paths[0].name} (encrypted) and {paths[1].name} in {paths[0].parent}")

        self.app.run_bg(work, done, "Saving the key pair...")

    def export_public(self) -> None:
        if not self.public_key:
            return self.app.error("Generate or load a key first.")
        path = filedialog.asksaveasfilename(title="Export public key", defaultextension=".pem",
                                            initialfile="public_key.pem")
        if path:
            with open(path, "wb") as fh:
                fh.write(public_key.export_public_key(self.public_key))
            self.app.set_status(f"Public key exported to {path}")

    # -- operations -------------------------------------------------------------
    def encrypt(self) -> None:
        if not self.public_key:
            return self.app.error("Load your partner's public key first.")
        blob = public_key.hybrid_encrypt(self.public_key, get_text(self.input).encode("utf-8"))
        set_text(self.output, base64.b64encode(blob).decode())
        self.app.set_status("Encrypted: RSA-OAEP wraps a random AES-256 key, AES-GCM encrypts the text")

    def swap(self) -> None:
        """Move the output into the input box (avoids copy-paste mistakes)."""
        set_text(self.input, get_text(self.output))
        set_text(self.output, "")

    def decrypt(self) -> None:
        if not self.private_key:
            return self.app.error("Decrypting needs your private key.")
        try:
            blob = from_b64(get_text(self.input), "ciphertext")
            plain = public_key.hybrid_decrypt(self.private_key, blob)
        except public_key.MalformedCiphertextError:
            return self.app.error(
                "This is not text produced by 'Encrypt with public key'.\n\n"
                "Did you paste a signature, or only part of the text?\n"
                "Tip: press 'Encrypt with public key', then 'Output -> Input', then Decrypt.")
        except public_key.WrongKeyError:
            return self.app.error(
                "Wrong private key: this text was encrypted for a DIFFERENT key pair.\n\n"
                "Did you generate a new key pair after encrypting?")
        except public_key.IntegrityError:
            return self.app.error(
                "The ciphertext was modified or copied incompletely.\n\n"
                "Tip: use the 'Output -> Input' button instead of copying by hand.")
        except ValueError as exc:
            return self.app.error(exc)
        set_text(self.output, plain.decode("utf-8", errors="replace"))
        self.app.set_status("Decrypted with the private key")

    def sign(self) -> None:
        if not self.private_key:
            return self.app.error("Signing needs your private key.")
        signature = public_key.sign(self.private_key, get_text(self.input).encode("utf-8"))
        set_text(self.output, base64.b64encode(signature).decode())
        self.app.set_status("Signed with RSA-PSS (SHA-256)")

    def verify(self) -> None:
        if not self.public_key:
            return self.app.error("Load the signer's public key first.")
        try:
            signature = from_b64(get_text(self.output), "signature")
        except ValueError as exc:
            return self.app.error(exc)
        ok = public_key.verify(self.public_key, get_text(self.input).encode("utf-8"), signature)
        self.verify_result.configure(
            text="VALID signature: the message is authentic and unchanged" if ok
            else "INVALID signature: the message was changed or signed by someone else",
            style="Good.TLabel" if ok else "Bad.TLabel")
