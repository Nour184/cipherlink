"""Keys tab: user story "manage my keys securely" (key management module, KeyManager).

Top: keys stored in keystore/keys/ (AES keys and RSA key pairs, passphrase-protected).
Bottom: trusted peers in known_hosts.json (public keys pinned by fingerprint).
"""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from src.access.key_management import KeyManager
from src.ciphers import public_key
from src.constants import KEYS_DIR, KNOWN_HOSTS_PATH

from .app import APP_TITLE, PAD, ask_text, choose


class KeysTab:
    def __init__(self, app):
        self.app = app
        self.directory = Path(KEYS_DIR)              # tests point these at a temporary folder
        self.known_hosts_path = Path(KNOWN_HOSTS_PATH)
        f = self.frame = ttk.Frame(app.notebook, padding=10)
        f.columnconfigure(0, weight=1)

        ttk.Label(f, text="Key store (keystore/keys/): every key file is protected by a passphrase",
                  style="Title.TLabel").grid(row=0, column=0, sticky="w", **PAD)
        self.keys = ttk.Treeview(f, columns=("name", "type", "encrypted", "file"), show="headings", height=8)
        for col, title, width in (("name", "Name", 180), ("type", "Type", 160),
                                  ("encrypted", "Protected", 100), ("file", "File", 360)):
            self.keys.heading(col, text=title)
            self.keys.column(col, width=width, anchor="w")
        self.keys.grid(row=1, column=0, sticky="nsew", **PAD)

        bar = ttk.Frame(f)
        bar.grid(row=2, column=0, sticky="w", **PAD)
        for text, command in (("New AES key...", self.new_aes_key),
                              ("New RSA key pair...", self.new_rsa_key),
                              ("Use selected key", self.use_selected),
                              ("Fingerprint", self.show_fingerprint),
                              ("Delete...", self.delete_selected),
                              ("Refresh", self.refresh)):
            ttk.Button(bar, text=text, command=command).pack(side="left", padx=2)

        ttk.Separator(f).grid(row=3, column=0, sticky="ew", pady=10)
        ttk.Label(f, text="Trusted peers (known_hosts.json): public keys pinned by SHA-256 fingerprint",
                  style="Title.TLabel").grid(row=4, column=0, sticky="w", **PAD)
        self.peers = ttk.Treeview(f, columns=("peer", "fingerprint", "since"), show="headings", height=5)
        for col, title, width in (("peer", "Peer", 180), ("fingerprint", "Fingerprint (SHA-256)", 440),
                                  ("since", "Trusted since", 180)):
            self.peers.heading(col, text=title)
            self.peers.column(col, width=width, anchor="w")
        self.peers.grid(row=5, column=0, sticky="nsew", **PAD)
        pbar = ttk.Frame(f)
        pbar.grid(row=6, column=0, sticky="w", **PAD)
        ttk.Button(pbar, text="Trust a public key (PEM)...", command=self.trust_peer).pack(side="left", padx=2)
        ttk.Button(pbar, text="Check a public key...", command=self.check_peer).pack(side="left", padx=2)
        ttk.Button(pbar, text="Remove", command=self.remove_peer).pack(side="left", padx=2)
        f.rowconfigure(1, weight=2)
        f.rowconfigure(5, weight=1)
        self.refresh()

    # -- listing --------------------------------------------------------------------
    def refresh(self) -> None:
        self.keys.delete(*self.keys.get_children())
        for entry in KeyManager.list_keys(self.directory):
            kind = "AES (symmetric)" if entry["type"] == "symmetric" else "RSA key pair"
            self.keys.insert("", "end", iid=f"{entry['type']}:{entry['name']}",
                             values=(entry["name"], kind, "yes" if entry["encrypted"] else "NO",
                                     Path(entry["path"]).name))
        self.peers.delete(*self.peers.get_children())
        for peer, entry in sorted(KeyManager.list_trusted_peers(self.known_hosts_path).items()):
            self.peers.insert("", "end", iid=peer,
                              values=(peer, entry.get("fingerprint_sha256", ""), entry.get("trusted_at", "")[:19]))

    def selected(self) -> tuple[str, str] | None:
        """(type, name) of the selected key, or None (and an error message)."""
        sel = self.keys.selection()
        if not sel:
            self.app.error("Select a key in the list first.")
            return None
        kind, name = sel[0].split(":", 1)
        return kind, name

    # -- creating keys --------------------------------------------------------------
    def create_aes_key(self, name: str, bits: int, passphrase: str) -> None:
        key = KeyManager.generate_aes_key(bits)
        self.app.run_bg(lambda: KeyManager.save_aes_key(name, key, passphrase, self.directory),
                        lambda _path: (self.refresh(), self.app.set_status(f"AES-{bits} key '{name}' saved")),
                        "Encrypting the key (PBKDF2, 600,000 rounds)...")

    def create_rsa_key(self, name: str, bits: int, passphrase: str) -> None:
        def work():
            private_pem, public_pem = KeyManager.generate_rsa_key(bits)
            return KeyManager.save_rsa_keypair(name, private_pem, public_pem, passphrase, self.directory)

        self.app.run_bg(work, lambda _paths: (self.refresh(), self.app.set_status(f"RSA-{bits} key pair '{name}' saved")),
                        f"Generating RSA-{bits} key pair...")

    def _ask_name_and_passphrase(self, what: str) -> tuple[str, str] | None:
        name = ask_text(self.app, f"Name for the new {what} (letters, digits, - and _):")
        if not name:
            return None
        passphrase = ask_text(self.app, "Passphrase to protect it:", secret=True)
        if not passphrase:
            self.app.error("A passphrase is required.")
            return None
        return name.strip(), passphrase

    def new_aes_key(self) -> None:
        bits = choose(self.app, "AES key size (bits)", ["256", "192", "128"])
        answer = bits and self._ask_name_and_passphrase(f"AES-{bits} key")
        if answer:
            self.create_aes_key(answer[0], int(bits), answer[1])

    def new_rsa_key(self) -> None:
        bits = choose(self.app, "RSA key size (bits)", ["2048", "3072", "4096"])
        answer = bits and self._ask_name_and_passphrase(f"RSA-{bits} key pair")
        if answer:
            self.create_rsa_key(answer[0], int(bits), answer[1])

    # -- using keys -----------------------------------------------------------------
    def use_selected(self) -> None:
        sel = self.selected()
        if not sel:
            return
        kind, name = sel
        if kind == "symmetric":
            self.app.aes_tab.load_named_key(name)
            self.app.notebook.select(self.app.aes_tab.frame)
            return
        passphrase = ask_text(self.app, f"Passphrase for '{name}' (leave empty to load only the public key):",
                              secret=True)
        if passphrase is None:
            return

        def work():
            if passphrase:
                try:
                    pem = KeyManager.load_rsa_private_key(name, passphrase, self.directory)
                except (ValueError, IndexError, TypeError):
                    raise ValueError("Wrong passphrase (or the key file was modified).") from None
            else:
                pem = KeyManager.load_rsa_public_key(name, self.directory)
            return public_key.import_key(pem)

        def done(key):
            self.app.rsa_tab.set_key(key)
            self.app.notebook.select(self.app.rsa_tab.frame)
            self.app.set_status(f"Loaded RSA key '{name}' into the RSA tab")

        self.app.run_bg(work, done, "Loading the key...")

    def show_fingerprint(self) -> None:
        sel = self.selected()
        if not sel:
            return
        kind, name = sel
        if kind != "asymmetric":
            return self.app.error("Fingerprints are for RSA public keys. Select an RSA key pair.")
        fingerprint = KeyManager.get_key_fingerprint(KeyManager.load_rsa_public_key(name, self.directory))
        self.app.info(f"SHA-256 fingerprint of '{name}':\n\n{fingerprint}\n\n"
                      "Compare it with your partner by phone or in person.")

    def delete_selected(self) -> None:
        sel = self.selected()
        if not sel:
            return
        _kind, name = sel
        if messagebox.askyesno(APP_TITLE, f"Delete key '{name}'? This cannot be undone.", parent=self.app.root):
            KeyManager.delete_key(name, self.directory)
            self.refresh()
            self.app.set_status(f"Deleted key '{name}'")

    # -- known hosts ----------------------------------------------------------------
    def _read_public_pem(self) -> bytes | None:
        path = filedialog.askopenfilename(title="Public key (PEM)",
                                          filetypes=[("PEM key", "*.pem"), ("All files", "*")])
        if not path:
            return None
        pem = Path(path).read_bytes()
        try:
            public_key.import_key(pem)
        except ValueError as exc:
            self.app.error(exc)
            return None
        return pem

    def trust_peer(self) -> None:
        peer = ask_text(self.app, "Name of the peer (e.g. cipherlink-server or a username):")
        pem = peer and self._read_public_pem()
        if pem:
            entry = KeyManager.trust_peer_key(peer.strip(), pem, self.known_hosts_path)
            self.refresh()
            self.app.info(f"'{peer}' is now trusted.\nFingerprint: {entry['fingerprint_sha256']}")

    def check_peer(self) -> None:
        peers = sorted(KeyManager.list_trusted_peers(self.known_hosts_path))
        if not peers:
            return self.app.error("No trusted peers yet.")
        peer = choose(self.app, "Check the key of which peer?", peers)
        pem = peer and self._read_public_pem()
        if pem:
            ok, status = KeyManager.verify_peer_key(peer, pem, self.known_hosts_path)
            message = {"trusted": "MATCH: this is the key you trusted.",
                       "mismatch": "WARNING: this key is DIFFERENT from the trusted one "
                                   "(possible man-in-the-middle)."}.get(status, status)
            (self.app.info if ok else self.app.error)(message)

    def remove_peer(self) -> None:
        sel = self.peers.selection()
        if not sel:
            return self.app.error("Select a trusted peer first.")
        KeyManager.remove_trusted_peer(sel[0], self.known_hosts_path)
        self.refresh()
        self.app.set_status(f"Removed trusted peer '{sel[0]}'")
