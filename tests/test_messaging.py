import threading
import time
from datetime import datetime, timedelta

import pytest
from test_auth_integration import PASSWORD, SESSION_KEY, background, sockets, user_store

from src.access import auth
from src.ciphers.hashing import compute_hash
from src.ciphers.public_key import export_public_key, generate_keypair
from src.constants import MAX_PACKET_SIZE
from src.network import client, server
from src.network.protocol import decode_base64, encode_base64, receive_packet, send_packet
from src.network.secure_payload import (
    PayloadFormatError,
    decrypt_message_payload,
    encrypt_auth_payload,
    encrypt_bytes,
    encrypt_message_payload,
)

HOST = "127.0.0.1"
TEST_TIMEOUT = 5
TIMESTAMP = "2026-12-14T12:05:30+00:00"


def _message(sender="alice", text="Hello", session_key=SESSION_KEY):
    return encrypt_message_payload(sender, text, TIMESTAMP, session_key)


def _change_first_byte(payload, field):
    changed = bytearray(decode_base64(payload[field]))
    changed[0] ^= 1
    return payload | {field: encode_base64(bytes(changed))}


def _assert_rejected(client_side, code):
    packet = receive_packet(client_side)
    assert packet["type"] == "CODE_RED"
    assert packet["payload"]["code"] == code
    assert client_side.recv(1) == b""


@pytest.fixture
def stop_event():
    return threading.Event()


@pytest.fixture
def logged_in(monkeypatch, user_store, sockets, background, stop_event):
    monkeypatch.setattr(server, "perform_handshake", lambda *_: SESSION_KEY)
    client_side, server_side = sockets
    result = background(server.handle_client, server_side, None, None, stop_event)
    client.authenticate(client_side, SESSION_KEY, "login", "alice", PASSWORD)
    yield client_side
    client_side.close()
    result.result(TEST_TIMEOUT)
    assert server_side.fileno() == -1


@pytest.mark.parametrize("text", ["Hello secure world!", "", "مرحبا بالعالم 🔐"])
def test_several_messages_are_confirmed_in_one_session(logged_in, text):
    for username in ("alice", " alice ", "alice"):
        reply = client.send_message(logged_in, SESSION_KEY, username, text)
        assert reply["sender"] == "server"
        assert reply["text"] == "Message received"
        assert datetime.fromisoformat(reply["timestamp"]).utcoffset() == timedelta(0)


def test_client_message_is_encrypted_on_the_wire(sockets, background):
    client_side, server_side = sockets
    result = background(client.send_message, client_side, SESSION_KEY, "alice", "private text")
    packet = receive_packet(server_side)
    send_packet(server_side, "MSG", _message("server", "Message received"))

    assert result.result(TEST_TIMEOUT)["text"] == "Message received"
    assert packet["type"] == "MSG"
    assert set(packet["payload"]) == {"nonce_b64", "ciphertext_b64", "tag_b64", "sha256_hex"}
    assert "private text" not in str(packet)
    message = decrypt_message_payload(packet["payload"], SESSION_KEY)
    assert message["sender"] == "alice"
    assert message["text"] == "private text"
    assert datetime.fromisoformat(message["timestamp"]).utcoffset() == timedelta(0)


@pytest.mark.parametrize("payload, code", [
    (_message(sender="bob"), "AUTH_ERROR"),
    (_change_first_byte(_message(), "ciphertext_b64"), "INTEGRITY_ERROR"),
    (_change_first_byte(_message(), "nonce_b64"), "INTEGRITY_ERROR"),
    (_change_first_byte(_message(), "tag_b64"), "INTEGRITY_ERROR"),
    (_message() | {"sha256_hex": compute_hash(b"other")}, "INTEGRITY_ERROR"),
    (_message(session_key=b"x" * 16), "INTEGRITY_ERROR"),
    ({"sender": "alice", "text": "plaintext", "timestamp": TIMESTAMP}, "PROTOCOL_ERROR"),
    (encrypt_bytes(b"[]", SESSION_KEY) | {"sha256_hex": compute_hash(b"[]")}, "PROTOCOL_ERROR"),
], ids=["impersonation", "ciphertext", "nonce", "tag", "digest", "wrong-key", "plaintext", "not-object"])
def test_server_rejects_invalid_message(logged_in, payload, code):
    send_packet(logged_in, "MSG", payload)
    _assert_rejected(logged_in, code)


def test_server_rejects_repeated_message(logged_in):
    payload = _message()
    send_packet(logged_in, "MSG", payload)
    assert receive_packet(logged_in)["type"] == "MSG"
    send_packet(logged_in, "MSG", payload)
    _assert_rejected(logged_in, "INTEGRITY_ERROR")


@pytest.mark.parametrize("msg_type, payload", [
    ("REQ_AUTH", encrypt_auth_payload("login", "alice", PASSWORD, SESSION_KEY)),
    ("CLIENT_MATE", {}),
    ("KEY_EXCHANGE", {}),
    ("AUTH_STAT", {}),
])
def test_server_accepts_only_messages_after_login(logged_in, msg_type, payload):
    send_packet(logged_in, msg_type, payload)
    _assert_rejected(logged_in, "INVALID_STATE")


def test_server_rejects_malformed_packet_after_login(logged_in):
    logged_in.sendall(b"\x00\x00\x00\x00")
    _assert_rejected(logged_in, "PROTOCOL_ERROR")


@pytest.mark.parametrize("msg_type, payload, code", [
    ("MSG", _message("alice"), "AUTH_ERROR"),
    ("MSG", _change_first_byte(_message("server"), "ciphertext_b64"), "INTEGRITY_ERROR"),
    ("MSG", _message("server", session_key=b"x" * 16), "INTEGRITY_ERROR"),
    ("MSG", _message("server") | {"sha256_hex": compute_hash(b"other")}, "INTEGRITY_ERROR"),
    ("MSG", {"text": "Message received"}, "PROTOCOL_ERROR"),
    ("AUTH_STAT", {"status": "OK", "message": "Welcome"}, "INVALID_STATE"),
    ("CODE_RED", {"code": "INTEGRITY_ERROR", "error": "no"}, "INTEGRITY_ERROR"),
], ids=["sender", "ciphertext", "wrong-key", "digest", "plaintext", "wrong-type", "server-error"])
def test_client_rejects_invalid_confirmation(sockets, background, msg_type, payload, code):
    client_side, server_side = sockets
    result = background(client.send_message, client_side, SESSION_KEY, "alice", "Hello")
    assert receive_packet(server_side)["type"] == "MSG"
    send_packet(server_side, msg_type, payload)

    with pytest.raises(client.SessionError) as error:
        result.result(TEST_TIMEOUT)
    assert error.value.code == code
    assert client_side.fileno() == -1
    if msg_type != "CODE_RED":
        assert receive_packet(server_side)["payload"]["code"] == code
    assert server_side.recv(1) == b""


def test_client_closes_connection_when_server_disappears(sockets):
    client_side, server_side = sockets
    server_side.close()
    with pytest.raises(ConnectionError):
        client.send_message(client_side, SESSION_KEY, "alice", "Hello")
    assert client_side.fileno() == -1


def test_client_closes_connection_after_timeout(sockets):
    client_side, _ = sockets
    client_side.settimeout(0.2)
    with pytest.raises(ConnectionError, match="No reply"):
        client.send_message(client_side, SESSION_KEY, "alice", "Hello")
    assert client_side.fileno() == -1


def test_oversized_message_keeps_session_open(logged_in):
    with pytest.raises(PayloadFormatError):
        client.send_message(logged_in, SESSION_KEY, "alice", "x" * MAX_PACKET_SIZE)
    assert client.send_message(logged_in, SESSION_KEY, "alice", "Hello")["text"] == "Message received"


def test_close_session_ends_politely(sockets):
    client_side, server_side = sockets
    client.close_session(client_side)
    client.close_session(client_side)
    packet = receive_packet(server_side)
    assert packet["type"] == "KILL_MATE"
    assert list(packet["payload"]) == ["reason"]
    assert server_side.recv(1) == b""
    assert client_side.fileno() == -1


def test_idle_session_outlives_packet_timeout(monkeypatch, user_store, sockets, background):
    monkeypatch.setattr(server, "perform_handshake", lambda *_: SESSION_KEY)
    monkeypatch.setattr(server, "SOCKET_TIMEOUT", 0.3)
    client_side, server_side = sockets
    result = background(server.handle_client, server_side)
    client.authenticate(client_side, SESSION_KEY, "login", "alice", PASSWORD)
    time.sleep(0.7)
    assert client.send_message(client_side, SESSION_KEY, "alice", "Hello")["text"] == "Message received"
    client.close_session(client_side)
    result.result(TEST_TIMEOUT)


def test_session_ends_when_idle_too_long(monkeypatch, user_store, sockets, background):
    monkeypatch.setattr(server, "perform_handshake", lambda *_: SESSION_KEY)
    monkeypatch.setattr(server, "SESSION_IDLE_TIMEOUT", 0.1)
    client_side, server_side = sockets
    result = background(server.handle_client, server_side)
    client.authenticate(client_side, SESSION_KEY, "login", "alice", PASSWORD)
    assert receive_packet(client_side)["type"] == "KILL_MATE"
    assert client_side.recv(1) == b""
    result.result(TEST_TIMEOUT)


def test_stopping_server_ends_active_session(logged_in, stop_event):
    stop_event.set()
    assert receive_packet(logged_in)["type"] == "KILL_MATE"
    assert logged_in.recv(1) == b""


@pytest.mark.parametrize("callback_fails", [False, True])
def test_message_callback_receives_only_validated_messages(sockets, background, callback_fails):
    received = []

    def on_message(message):
        received.append(message)
        if callback_fails:
            raise RuntimeError("display failed")

    client_side, server_side = sockets
    result = background(server.handle_authenticated_session, server_side, SESSION_KEY, "alice",
                        threading.Event(), on_message)
    assert client.send_message(client_side, SESSION_KEY, "alice", "Hello")["text"] == "Message received"
    send_packet(client_side, "MSG", _message(sender="bob"))
    with pytest.raises(server.ClientRejected):
        result.result(TEST_TIMEOUT)
    assert [(message["sender"], message["text"]) for message in received] == [("alice", "Hello")]


@pytest.mark.parametrize("field", ["ciphertext_b64", "tag_b64"])
def test_message_callback_ignores_tampered_messages(sockets, background, field):
    received = []
    client_side, server_side = sockets
    result = background(server.handle_authenticated_session, server_side, SESSION_KEY, "alice",
                        threading.Event(), received.append)
    send_packet(client_side, "MSG", _change_first_byte(_message(), field))
    with pytest.raises(server.ClientRejected):
        result.result(TEST_TIMEOUT)
    assert received == []


def test_complete_sessions_over_tcp(monkeypatch, user_store):
    server_key = generate_keypair()
    server_cert = {"public_key_pem": export_public_key(server_key).decode()}
    monkeypatch.setattr(
        auth, "verify_certificate",
        lambda certificate, ca_public_key_pem, expected_subject=None: (certificate == server_cert, "checked by test"),
        raising=False)
    listener = server.create_server_socket(HOST, 0)
    address = listener.getsockname()
    stop_event = threading.Event()
    thread = threading.Thread(
        target=server.serve, args=(listener, stop_event, server_key, server_cert), daemon=True)
    thread.start()
    session_keys = []
    try:
        for action, username in [("register", "bob"), ("login", "alice")]:
            session_socket, session_key = client.open_user_session(b"", action, username, PASSWORD, *address)
            session_keys.append(session_key)
            for text in ("Hello", "مرحبا", "Goodbye"):
                reply = client.send_message(session_socket, session_key, username, text)
                assert (reply["sender"], reply["text"]) == ("server", "Message received")
            client.close_session(session_socket)

            session_socket, session_key = client.open_user_session(b"", "login", username, PASSWORD, *address)
            with pytest.raises(client.SessionError) as error:
                client.send_message(session_socket, session_key, "mallory", "Hello")
            assert error.value.code == "AUTH_ERROR"
            assert session_socket.fileno() == -1

            session_socket, session_key = client.open_user_session(b"", "login", username, PASSWORD, *address)
            session_socket.close()
        assert session_keys[0] != session_keys[1]
    finally:
        stop_event.set()
        thread.join(TEST_TIMEOUT)
    assert not thread.is_alive()
    assert listener.fileno() == -1
