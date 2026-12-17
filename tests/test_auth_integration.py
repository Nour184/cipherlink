import json
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from src.access import auth
from src.ciphers.public_key import export_public_key, generate_keypair
from src.network import client, server
from src.network.protocol import decode_base64, encode_base64, receive_packet, send_packet
from src.network.secure_payload import decrypt_auth_payload, encrypt_auth_payload, encrypt_bytes

try:
    from src.access.auth.user_store import UserDB
except ImportError:
    UserDB = None

HOST = "127.0.0.1"
TEST_TIMEOUT = 5
SESSION_KEY = b"k" * 16
PASSWORD = "correct horse"


class MemoryUserStore:
    def __init__(self):
        self.passwords = {}

    def register_user(self, username, password):
        if username in self.passwords or len(password) < 8:
            raise ValueError("rejected")
        self.passwords[username] = password

    def auth_user(self, username, password):
        return username in self.passwords and self.passwords[username] == password


class BrokenUserStore:
    def __init__(self, error):
        self.error = error

    def register_user(self, username, password):
        raise self.error

    def auth_user(self, username, password):
        raise self.error


@pytest.fixture
def user_store(monkeypatch, tmp_path):
    store = UserDB(tmp_path / "users.json") if UserDB else MemoryUserStore()
    store.register_user("alice", PASSWORD)
    monkeypatch.setattr(server, "open_user_store", lambda: store)
    return store


@pytest.fixture
def sockets():
    client_side, server_side = socket.socketpair()
    with client_side, server_side:
        client_side.settimeout(TEST_TIMEOUT)
        server_side.settimeout(TEST_TIMEOUT)
        yield client_side, server_side


@pytest.fixture
def background(sockets):
    with ThreadPoolExecutor(max_workers=1) as executor:
        yield executor.submit


@pytest.fixture
def server_session(monkeypatch, sockets, background):
    monkeypatch.setattr(server, "perform_handshake", lambda *_: SESSION_KEY)
    client_side, server_side = sockets
    result = background(server.handle_client, server_side)
    yield client_side
    client_side.close()
    result.result(TEST_TIMEOUT)
    assert server_side.fileno() == -1


def _assert_rejected(client_side, code):
    packet = receive_packet(client_side)
    assert packet["type"] == "CODE_RED"
    assert packet["payload"]["code"] == code
    assert client_side.recv(1) == b""
    return packet["payload"]["error"]


@pytest.mark.parametrize("action, username", [("login", "alice"), ("login", " alice "), ("register", "bob")])
def test_accepted_user_reaches_authenticated_session(monkeypatch, user_store, server_session, action, username):
    sessions = []
    monkeypatch.setattr(server, "handle_authenticated_session", lambda *session: sessions.append(session[1:3]))

    client.authenticate(server_session, SESSION_KEY, action, username, PASSWORD)

    assert server_session.recv(1) == b""
    assert sessions == [(SESSION_KEY, username.strip())]
    assert user_store.auth_user(username.strip(), PASSWORD)


@pytest.mark.parametrize("action, username, password", [
    ("login", "alice", "wrong password"),
    ("login", "nobody", PASSWORD),
    ("register", "alice", "another password"),
    ("register", "bob", "short"),
])
def test_refused_user_is_disconnected(user_store, server_session, action, username, password):
    with pytest.raises(client.SessionError) as error:
        client.authenticate(server_session, SESSION_KEY, action, username, password)

    assert error.value.code == "AUTH_ERROR"
    assert error.value.reported_by_server
    assert password not in str(error.value)
    assert server_session.recv(1) == b""
    assert user_store.auth_user("alice", PASSWORD)
    assert not user_store.auth_user("bob", "short")


def test_missing_user_store_refuses_login(monkeypatch, server_session):
    monkeypatch.setitem(sys.modules, "src.access.auth.user_store", None)
    with pytest.raises(client.SessionError) as error:
        client.authenticate(server_session, SESSION_KEY, "login", "alice", PASSWORD)
    assert error.value.code == "AUTH_ERROR"
    assert server_session.recv(1) == b""


@pytest.mark.parametrize("action", ["login", "register"])
@pytest.mark.parametrize("failure", [
    OSError("C:/secret/users.json"),
    json.JSONDecodeError("secret", "secret", 0),
    KeyError("secret"),
], ids=["unreadable", "bad-json", "bad-entry"])
def test_storage_failure_is_reported_without_details(monkeypatch, server_session, action, failure):
    monkeypatch.setattr(server, "open_user_store", lambda: BrokenUserStore(failure))
    send_packet(server_session, "REQ_AUTH", encrypt_auth_payload(action, "alice", PASSWORD, SESSION_KEY))
    assert "secret" not in _assert_rejected(server_session, "AUTH_ERROR")


def _tampered_payload():
    payload = encrypt_auth_payload("login", "alice", PASSWORD, SESSION_KEY)
    ciphertext = bytearray(decode_base64(payload["ciphertext_b64"]))
    ciphertext[0] ^= 1
    return payload | {"ciphertext_b64": encode_base64(bytes(ciphertext))}


@pytest.mark.parametrize("payload", [
    {"username": "alice", "password": PASSWORD},
    _tampered_payload(),
    encrypt_auth_payload("login", "alice", PASSWORD, b"x" * 16),
    encrypt_bytes(json.dumps({"action": "delete", "username": "alice", "password": PASSWORD}).encode(), SESSION_KEY),
    encrypt_bytes(json.dumps({"action": "login", "username": "alice"}).encode(), SESSION_KEY),
], ids=["plaintext", "tampered", "wrong-key", "invalid-action", "missing-password"])
def test_invalid_authentication_request_is_rejected(user_store, server_session, payload):
    send_packet(server_session, "REQ_AUTH", payload)
    _assert_rejected(server_session, "AUTH_ERROR")


@pytest.mark.parametrize("msg_type", ["MSG", "CLIENT_MATE", "KEY_EXCHANGE"])
def test_only_authentication_is_accepted_after_key_exchange(user_store, server_session, msg_type):
    send_packet(server_session, msg_type, {})
    _assert_rejected(server_session, "INVALID_STATE")


@pytest.mark.parametrize("action", ["login", "register"])
def test_server_name_cannot_be_used_by_a_client(monkeypatch, server_session, action):
    store = MemoryUserStore()
    store.passwords["server"] = PASSWORD
    monkeypatch.setattr(server, "open_user_store", lambda: store)
    with pytest.raises(client.SessionError) as error:
        client.authenticate(server_session, SESSION_KEY, action, " server ", PASSWORD)
    assert error.value.code == "AUTH_ERROR"


def test_client_sends_only_encrypted_credentials(sockets, background):
    client_side, server_side = sockets
    result = background(client.authenticate, client_side, SESSION_KEY, "login", "alice", PASSWORD)
    packet = receive_packet(server_side)
    send_packet(server_side, "AUTH_STAT", {"status": "OK", "message": "Welcome"})
    result.result(TEST_TIMEOUT)

    assert packet["type"] == "REQ_AUTH"
    assert set(packet["payload"]) == {"nonce_b64", "ciphertext_b64", "tag_b64"}
    assert decrypt_auth_payload(packet["payload"], SESSION_KEY) == {
        "action": "login", "username": "alice", "password": PASSWORD}


@pytest.mark.parametrize("msg_type, payload, code", [
    ("AUTH_STAT", {}, "PROTOCOL_ERROR"),
    ("AUTH_STAT", {"status": "OK"}, "PROTOCOL_ERROR"),
    ("AUTH_STAT", {"status": ["OK"], "message": "Welcome"}, "PROTOCOL_ERROR"),
    ("AUTH_STAT", {"status": "ok", "message": "Welcome"}, "PROTOCOL_ERROR"),
    ("KEY_ACK", {"status": "OK", "message": "Welcome"}, "INVALID_STATE"),
])
def test_client_rejects_malformed_authentication_result(sockets, background, msg_type, payload, code):
    client_side, server_side = sockets
    result = background(client.authenticate, client_side, SESSION_KEY, "login", "alice", PASSWORD)
    assert receive_packet(server_side)["type"] == "REQ_AUTH"
    send_packet(server_side, msg_type, payload)

    with pytest.raises(client.SessionError) as error:
        result.result(TEST_TIMEOUT)
    assert error.value.code == code
    packet = receive_packet(server_side)
    assert packet["type"] == "CODE_RED"
    assert packet["payload"]["code"] == code


def test_full_session_over_tcp_with_test_certificate(monkeypatch, user_store):
    server_key = generate_keypair()
    server_cert = {"public_key_pem": export_public_key(server_key).decode()}
    monkeypatch.setattr(
        auth, "verify_certificate",
        lambda certificate, ca_public_key_pem, expected_subject=None: (certificate == server_cert, "checked by test"),
        raising=False)
    opened_sockets = []
    connect_to_server = client.connect_to_server

    def connect_and_remember(host, port):
        opened_sockets.append(connect_to_server(host, port))
        return opened_sockets[-1]

    monkeypatch.setattr(client, "connect_to_server", connect_and_remember)
    listener = server.create_server_socket(HOST, 0)
    address = listener.getsockname()
    stop_event = threading.Event()
    thread = threading.Thread(
        target=server.serve, args=(listener, stop_event, server_key, server_cert), daemon=True)
    thread.start()
    try:
        with pytest.raises(client.SessionError) as error:
            client.open_user_session(b"", "login", "alice", "wrong password", *address)
        assert error.value.code == "AUTH_ERROR"
        assert opened_sockets[0].fileno() == -1

        for action, username in [("register", "bob"), ("login", "bob")]:
            session_socket, session_key = client.open_user_session(b"", action, username, PASSWORD, *address)
            with session_socket:
                assert len(session_key) == 16
                send_packet(session_socket, "KILL_MATE", {"reason": "done"})
                assert session_socket.recv(1) == b""
    finally:
        stop_event.set()
        thread.join(TEST_TIMEOUT)
    assert not thread.is_alive()
