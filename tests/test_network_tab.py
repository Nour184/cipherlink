import functools
import gc
import socket
import threading
import time

import pytest

tk = pytest.importorskip("tkinter")

from test_auth_integration import PASSWORD, user_store

from src.access import auth
from src.ciphers.public_key import export_public_key, generate_keypair
from src.constants import MAX_PACKET_SIZE
from src.gui import app as gui
from src.gui import network_tab
from src.network import client, server

HOST = "127.0.0.1"
TEST_TIMEOUT = 8


@pytest.fixture(scope="module")
def root():
    try:
        window = tk.Tk()
    except tk.TclError:
        pytest.skip("no display available")
    window.withdraw()
    yield window
    gc.collect()
    window.destroy()


@pytest.fixture
def app(root):
    application = gui.App(root)
    application.errors = []
    application.error = lambda exc: application.errors.append(str(exc))
    yield application
    for widget in root.winfo_children():
        widget.destroy()
    server_thread = application.network_tab.server_thread
    assert server_thread is None or not server_thread.is_alive()
    gc.collect()


@pytest.fixture
def tab(app):
    return app.network_tab


@pytest.fixture(scope="module")
def key_pair():
    return generate_keypair()


@pytest.fixture
def ca_file(tmp_path, key_pair):
    path = tmp_path / "ca_public.pem"
    path.write_bytes(export_public_key(key_pair))
    return str(path)


@pytest.fixture
def trusted_server(monkeypatch, key_pair, user_store):
    certificate = {"public_key_pem": export_public_key(key_pair).decode()}
    monkeypatch.setattr(
        auth, "verify_certificate",
        lambda cert, ca_public_key_pem, expected_subject=None: (cert == certificate, "checked by test"),
        raising=False)
    monkeypatch.setattr(
        network_tab, "serve", functools.partial(server.serve, server_key=key_pair, server_cert=certificate))


def _free_port() -> str:
    with socket.create_server((HOST, 0)) as listener:
        return str(listener.getsockname()[1])


def _wait(tab, condition) -> None:
    deadline = time.monotonic() + TEST_TIMEOUT
    while not condition():
        assert time.monotonic() < deadline
        tab.app.root.update()
        time.sleep(0.01)


def _enabled(button) -> bool:
    return str(button["state"]) == "normal"


def _log(tab) -> str:
    return gui.get_text(tab.log)


def _start_server(tab) -> None:
    port = _free_port()
    tab.server_port.set(port)
    tab.client_port.set(port)
    tab.start_button.invoke()
    _wait(tab, lambda: tab.server_state.startswith("Running"))


def _submit(tab, ca_file, button, username="alice", password=PASSWORD) -> None:
    tab.ca_path.set(ca_file)
    tab.username.set(username)
    tab.password.set(password)
    button.invoke()
    assert tab.password.get() == ""
    _wait(tab, lambda: not tab.busy)


def _send(tab, text) -> None:
    tab.message.set(text)
    tab.send_button.invoke()
    _wait(tab, lambda: not tab.busy)


def _assert_not_connected(tab) -> None:
    assert tab.session is None
    assert not tab.busy
    assert tab.client_status.get() == "Status: Not connected"
    assert _enabled(tab.login_button) and _enabled(tab.register_button)
    assert not _enabled(tab.send_button) and not _enabled(tab.disconnect_button)


def test_network_tab_starts_disconnected(app, tab):
    assert app.notebook.tab(tab.frame, "text").strip() == "Network"
    assert tab.server_status.get() == "Status: Stopped"
    assert _enabled(tab.start_button) and not _enabled(tab.stop_button)
    _assert_not_connected(tab)


@pytest.mark.parametrize("host, port", [("", "5000"), (HOST, ""), (HOST, "abc"), (HOST, "0"), (HOST, "65536")])
def test_invalid_address_is_reported(app, tab, ca_file, host, port):
    tab.server_host.set(host)
    tab.server_port.set(port)
    tab.start_button.invoke()
    assert tab.server_thread is None

    tab.client_host.set(host)
    tab.client_port.set(port)
    tab.ca_path.set(ca_file)
    tab.username.set("alice")
    tab.password.set(PASSWORD)
    tab.login_button.invoke()
    assert len(app.errors) == 2
    _assert_not_connected(tab)


def test_server_starts_once_and_can_restart(app, tab):
    for _ in range(2):
        _start_server(tab)
        thread = tab.server_thread
        assert not _enabled(tab.start_button)
        assert "will be refused" in _log(tab)
        tab.start_server()
        assert tab.server_thread is thread

        tab.stop_button.invoke()
        assert tab.server_status.get() == "Status: Stopping..."
        assert not _enabled(tab.start_button) and not _enabled(tab.stop_button)
        _wait(tab, lambda: tab.server_state == "Stopped")
        assert _enabled(tab.start_button)
    assert app.errors == []


def test_port_in_use_is_reported(app, tab):
    with socket.create_server((HOST, 0)) as listener:
        tab.server_port.set(str(listener.getsockname()[1]))
        tab.start_button.invoke()
        _wait(tab, lambda: app.errors)
    assert "port" in app.errors[0]
    assert tab.server_state == "Stopped"
    assert "started" not in _log(tab)


@pytest.mark.parametrize("missing", ["ca", "username", "password"])
def test_missing_login_input_is_reported(app, tab, ca_file, missing):
    tab.ca_path.set("" if missing == "ca" else ca_file)
    tab.username.set(" " if missing == "username" else "alice")
    tab.password.set("" if missing == "password" else PASSWORD)
    tab.login_button.invoke()
    assert len(app.errors) == 1
    _assert_not_connected(tab)


def test_unusable_ca_file_is_reported(app, tab, tmp_path):
    bad_file = tmp_path / "bad.pem"
    bad_file.write_text("not a key")
    for path in (bad_file, tmp_path / "missing.pem"):
        _submit(tab, str(path), tab.login_button)
        assert "CA public key" in app.errors[-1]
        _assert_not_connected(tab)


def test_refused_connection_leaves_client_disconnected(app, tab, ca_file):
    tab.client_port.set(_free_port())
    _submit(tab, ca_file, tab.login_button)
    assert "Could not connect" in app.errors[-1]
    _assert_not_connected(tab)


def test_real_server_without_certificate_refuses_login(app, tab, ca_file):
    _start_server(tab)
    _submit(tab, ca_file, tab.login_button)
    assert "CERT_ERROR" in app.errors[-1]
    assert "accepted" not in _log(tab)
    _assert_not_connected(tab)


def test_missing_verification_function_refuses_login(monkeypatch, app, tab, ca_file, trusted_server):
    monkeypatch.delattr(auth, "verify_certificate")
    _start_server(tab)
    _submit(tab, ca_file, tab.login_button)
    assert "CERT_ERROR" in app.errors[-1]
    _assert_not_connected(tab)


def test_wrong_password_is_refused(app, tab, ca_file, trusted_server):
    _start_server(tab)
    _submit(tab, ca_file, tab.login_button, password="wrong password")
    assert "AUTH_ERROR" in app.errors[-1]
    assert "wrong password" not in app.errors[-1] + _log(tab)
    _assert_not_connected(tab)


def test_login_messages_and_disconnect(app, tab, ca_file, trusted_server):
    _start_server(tab)
    for button, username in [(tab.register_button, " bob "), (tab.login_button, "alice")]:
        _submit(tab, ca_file, button, username)
        assert tab.client_status.get() == f"Status: Logged in as {username.strip()}"
        assert _enabled(tab.send_button) and _enabled(tab.disconnect_button)
        assert not _enabled(tab.login_button) and not _enabled(tab.register_button)
        session_socket, session_key, _ = tab.session

        _send(tab, "Hello مرحبا")
        assert tab.message.get() == ""
        assert f"Server received from {username.strip()}: Hello مرحبا" in _log(tab)
        assert "Verified reply from server: Message received" in _log(tab)
        assert PASSWORD not in _log(tab) and session_key.hex() not in _log(tab)

        tab.disconnect_button.invoke()
        tab.disconnect()
        _wait(tab, lambda: not tab.busy)
        assert session_socket.fileno() == -1
        _assert_not_connected(tab)
    assert app.errors == []


def test_message_errors_keep_or_close_session(app, tab, ca_file, trusted_server):
    _start_server(tab)
    _submit(tab, ca_file, tab.login_button)
    session_socket = tab.session[0]

    _send(tab, " ")
    _send(tab, "x" * MAX_PACKET_SIZE)
    assert len(app.errors) == 2
    assert tab.session[0] is session_socket
    _send(tab, "still connected")
    assert "You sent: still connected" in _log(tab)

    tab.stop_button.invoke()
    _wait(tab, lambda: tab.server_state == "Stopped")
    _send(tab, "too late")
    assert len(app.errors) == 3
    assert tab.message.get() == "too late"
    assert "You sent: too late" not in _log(tab)
    assert session_socket.fileno() == -1
    _assert_not_connected(tab)


def test_closing_window_releases_resources(app, tab, ca_file, trusted_server):
    _start_server(tab)
    _submit(tab, ca_file, tab.login_button)
    session_socket = tab.session[0]
    tab.frame.destroy()
    assert tab.closed and tab.session is None
    assert session_socket.fileno() == -1
    assert not tab.server_thread.is_alive()
    tab.start_server()
    tab.connect("login")
    tab.send()
    tab.disconnect()
    tab.close()
    assert app.errors == []


def test_login_finishing_after_close_is_discarded(monkeypatch, app, tab, ca_file):
    started, proceed, finished = threading.Event(), threading.Event(), threading.Event()
    client_side, server_side = socket.socketpair()

    def slow_login(*_):
        started.set()
        proceed.wait(TEST_TIMEOUT)
        return client_side, b"k" * 16

    def close_and_report(session_socket):
        client.close_session(session_socket)
        finished.set()

    monkeypatch.setattr(network_tab, "open_user_session", slow_login)
    monkeypatch.setattr(network_tab, "close_session", close_and_report)
    with server_side:
        tab.ca_path.set(ca_file)
        tab.username.set("alice")
        tab.password.set(PASSWORD)
        tab.login_button.invoke()
        assert started.wait(TEST_TIMEOUT)
        tab.frame.destroy()
        proceed.set()
        assert finished.wait(TEST_TIMEOUT)
    assert client_side.fileno() == -1
    assert tab.session is None
    for _ in range(20):
        app.root.update()
        time.sleep(0.01)
    assert app.errors == []


def test_closing_during_send_interrupts_it(monkeypatch, tab):
    client_side, server_side = socket.socketpair()
    client_side.settimeout(TEST_TIMEOUT)
    finished = threading.Event()

    def observed_send(*arguments):
        try:
            return client.send_message(*arguments)
        finally:
            finished.set()

    monkeypatch.setattr(network_tab, "send_message", observed_send)
    with server_side:
        tab.session = (client_side, b"k" * 16, "alice")
        tab.update_controls()
        tab.message.set("Hello")
        tab.send_button.invoke()
        assert server_side.recv(4)
        tab.frame.destroy()
        assert finished.wait(2)
    assert client_side.fileno() == -1
