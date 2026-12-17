"""GUI smoke tests for launcher.py / src/gui. Skipped when Tkinter or a display is not available."""

import base64
import gc

import pytest

tk = pytest.importorskip("tkinter")

from src.ciphers import public_key  # noqa: E402
from src.gui import app as gui  # noqa: E402


@pytest.fixture(scope="module")
def root():
    try:
        r = tk.Tk()           # one root for the whole module (re-creating roots is flaky on Windows)
    except tk.TclError:
        pytest.skip("no display available")
    r.withdraw()
    yield r
    gc.collect()
    r.destroy()


@pytest.fixture
def app(root):
    application = gui.App(root)
    errors = []
    application.error = lambda exc: errors.append(str(exc))
    application.info = lambda text: None
    application.errors = errors

    def run_now(work, on_done=None, busy=""):      # run "background" work immediately in tests
        try:
            result = work()
        except Exception as exc:                    # same as App.run_bg: show the error
            application.error(exc)
            return
        if on_done:
            on_done(result)

    application.run_bg = run_now
    yield application
    for widget in root.winfo_children():
        widget.destroy()
    gc.collect()


def test_tabs_present(app):
    names = [app.notebook.tab(t, "text").strip() for t in app.notebook.tabs()]
    assert names == ["Modules", "AES", "RSA", "Hashing", "Keys", "Login", "Network"]


def test_modules_tab_reports_status(app):
    rows = {app.modules_tab.table.item(i, "values")[1]: app.modules_tab.table.item(i, "values")[2]
            for i in app.modules_tab.table.get_children()}
    assert rows["src/ciphers/public_key.py"] == "ready"
    assert rows["src/ciphers/hashing.py"] == "ready"


def test_rsa_tab_encrypt_decrypt_sign_verify(app):
    r = app.rsa_tab
    r._set_key(public_key.generate_keypair())
    gui.set_text(r.input, "Hello Bob")
    r.encrypt()
    ciphertext = gui.get_text(r.output)
    r.swap()
    r.decrypt()
    assert gui.get_text(r.output) == "Hello Bob"

    gui.set_text(r.input, ciphertext[:-8])                 # copied incompletely
    r.decrypt()
    assert "copied incompletely" in app.errors[-1] or "not text produced" in app.errors[-1]

    gui.set_text(r.input, "signed text")
    r.sign()
    r.verify()
    assert r.verify_result.cget("text").startswith("VALID")
    gui.set_text(r.input, "changed text")
    r.verify()
    assert r.verify_result.cget("text").startswith("INVALID")

    r._set_key(public_key.generate_keypair())              # different key pair
    gui.set_text(r.input, ciphertext)
    r.decrypt()
    assert "Wrong private key" in app.errors[-1]


def test_hash_tab_compare(app):
    h = app.hash_tab
    gui.set_text(h.input, "abc")
    h.hash_text()
    assert h.sha.get() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    h.expected.set(h.sha.get().upper())
    h.compare()
    assert h.result.cget("text").startswith("MATCH")
    gui.set_text(h.input, "abd")
    h.hash_text()
    h.compare()
    assert h.result.cget("text").startswith("MISMATCH")


# ---------------------------------------------------------------- AES tab

def test_aes_tab_roundtrip_tamper_and_bad_key(app):
    t = app.aes_tab
    t.generate()
    assert len(bytes.fromhex(t.key_var.get())) == 32
    gui.set_text(t.input, "secret message")
    t.encrypt()
    ciphertext = gui.get_text(t.output)
    t.swap()
    t.decrypt()
    assert gui.get_text(t.output) == "secret message"

    blob = bytearray(base64.b64decode(ciphertext))
    blob[-1] ^= 1                                          # flip one bit
    gui.set_text(t.input, base64.b64encode(bytes(blob)).decode())
    t.decrypt()
    assert "FAILED" in app.errors[-1]

    t.key_var.set("not-hex")
    t.encrypt()
    assert "hexadecimal" in app.errors[-1]


def test_aes_seal_unseal():
    from src.gui.aes_tab import seal, unseal
    key = bytes(32)
    blob = seal(key, b"file contents")
    assert unseal(key, blob) == b"file contents"
    with pytest.raises(ValueError):
        unseal(bytes(range(32)), blob)                      # wrong key


# ---------------------------------------------------------------- Keys tab

@pytest.fixture
def keystore(app, tmp_path):
    app.keys_tab.directory = tmp_path / "keys"
    app.keys_tab.known_hosts_path = tmp_path / "known_hosts.json"
    app.keys_tab.refresh()
    return app.keys_tab


def test_keys_tab_create_list_use_delete(app, keystore, monkeypatch):
    keystore.create_aes_key("chat-key", 256, "pass1234")
    keystore.create_rsa_key("alice", 2048, "pass1234")
    rows = {keystore.keys.item(i, "values")[0]: keystore.keys.item(i, "values") for i in keystore.keys.get_children()}
    assert rows["chat-key"][1] == "AES (symmetric)" and rows["chat-key"][2] == "yes"
    assert rows["alice"][1] == "RSA key pair" and rows["alice"][2] == "yes"

    monkeypatch.setattr("src.gui.aes_tab.ask_text", lambda *a, **k: "pass1234")
    monkeypatch.setattr("src.gui.keys_tab.ask_text", lambda *a, **k: "pass1234")
    keystore.keys.selection_set("symmetric:chat-key")
    keystore.use_selected()                                 # AES key goes to the AES tab
    assert len(bytes.fromhex(app.aes_tab.key_var.get())) == 32
    keystore.keys.selection_set("asymmetric:alice")
    keystore.use_selected()                                 # RSA key pair goes to the RSA tab
    assert app.rsa_tab.private_key is not None

    monkeypatch.setattr("src.gui.aes_tab.ask_text", lambda *a, **k: "wrong-pass")
    app.aes_tab.load_named_key("chat-key")
    assert "Wrong passphrase" in app.errors[-1]

    monkeypatch.setattr("src.gui.keys_tab.messagebox.askyesno", lambda *a, **k: True)
    keystore.delete_selected()
    assert "asymmetric:alice" not in keystore.keys.get_children()


def test_keys_tab_known_hosts(app, keystore):
    from src.access.key_management import KeyManager
    key = public_key.generate_keypair()
    KeyManager.trust_peer_key("cipherlink-server", public_key.export_public_key(key), keystore.known_hosts_path)
    keystore.refresh()
    assert keystore.peers.get_children() == ("cipherlink-server",)
    keystore.peers.selection_set("cipherlink-server")
    keystore.remove_peer()
    assert keystore.peers.get_children() == ()


def test_rsa_tab_saves_through_key_manager(app, keystore, monkeypatch):
    answers = iter(["bob", "pass1234"])
    monkeypatch.setattr("src.gui.rsa_tab.simpledialog.askstring", lambda *a, **k: next(answers))
    app.rsa_tab.set_key(public_key.generate_keypair())
    app.rsa_tab.save()
    private_file = keystore.directory / "bob_private.pem"
    assert b"ENCRYPTED" in private_file.read_bytes()       # private key never stored in clear
    assert "asymmetric:bob" in keystore.keys.get_children()


# ---------------------------------------------------------------- Login tab

def test_login_tab_register_and_login(app, tmp_path):
    from src.access.auth import UserDB
    t = app.login_tab
    t.db = UserDB(tmp_path / "users.json")
    t.username.set("alice")
    t.password.set("short")
    t.register()
    assert "8 characters" in app.errors[-1]
    t.password.set("Secret123")
    t.register()
    assert t.users.get(0, "end") == ("alice",)
    t.password.set("Secret123")
    t.login()
    assert t.login_result.cget("text").startswith("Login OK")
    t.password.set("wrong-password")
    t.login()
    assert t.login_result.cget("text").startswith("Login FAILED")


def test_login_tab_certificate_check(app, tmp_path):
    import json
    from datetime import datetime, timedelta, timezone

    from src.access.auth.certificate_auth import dict_to_standard_bytes, sign_bytes
    from src.access.key_management import KeyManager
    from src.network.protocol import encode_base64

    ca_private, ca_public = KeyManager.generate_rsa_key(2048)
    _server_private, server_public = KeyManager.generate_rsa_key(2048)
    now = datetime.now(timezone.utc)
    body = {"subject": "cipherlink-server", "issuer": "CipherLink-Local-CA",
            "public_key_pem": server_public.decode("ascii"),
            "issued_at": now.isoformat(), "expires_at": (now + timedelta(days=1)).isoformat()}
    cert = {**body, "ca_signature_b64": encode_base64(sign_bytes(dict_to_standard_bytes(body), ca_private))}
    (tmp_path / "cert.json").write_text(json.dumps(cert))
    (tmp_path / "ca.pem").write_bytes(ca_public)

    t = app.login_tab
    t.cert_path.set(str(tmp_path / "cert.json"))
    t.ca_path.set(str(tmp_path / "ca.pem"))
    t.check_certificate()
    assert t.cert_result.cget("text").startswith("VALID")

    t.subject.set("some-other-server")
    t.check_certificate()
    assert t.cert_result.cget("text").startswith("REJECTED")

    cert["subject"] = "evil-server"                        # edited certificate: CA signature breaks
    (tmp_path / "cert.json").write_text(json.dumps(cert))
    t.subject.set("evil-server")
    t.check_certificate()
    assert t.cert_result.cget("text").startswith("REJECTED")

    t.ca_path.set(str(tmp_path / "missing.pem"))
    t.check_certificate()
    assert "populate_certs.py" in app.errors[-1]


def test_module_status_sees_package_submodules():
    from src.gui.app import module_status

    assert module_status("src.access.auth") == "ready"      # package that re-exports its submodules
    assert module_status("src.ciphers.public_key") == "ready"
