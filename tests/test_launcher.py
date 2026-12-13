"""GUI smoke tests for launcher.py / src/gui. Skipped when Tkinter or a display is not available."""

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
