import json
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from Crypto.PublicKey import RSA

from src.access import auth
from src.ciphers.public_key import (
    export_public_key,
    generate_keypair,
    import_key,
    rsa_decrypt,
    rsa_encrypt,
    sign,
    verify,
)
from src.network import client, server
from src.network.protocol import decode_base64, encode_base64, receive_packet, send_packet

HOST = "127.0.0.1"
TEST_TIMEOUT = 5
VALID_NONCE = encode_base64(b"n" * 16)


def _certificate_bytes(certificate: dict) -> bytes:
    signed_fields = {name: value for name, value in certificate.items() if name != "ca_signature_b64"}
    return json.dumps(signed_fields, sort_keys=True).encode()


def _issue_certificate(signing_key, server_key, subject="cipherlink-server") -> dict:
    certificate = {
        "subject": subject,
        "issuer": "CipherLink-Local-CA",
        "public_key_pem": export_public_key(server_key).decode(),
        "issued_at": "2026-12-14T12:00:00+00:00",
        "expires_at": "2027-12-14T12:00:00+00:00",
    }
    certificate["ca_signature_b64"] = encode_base64(sign(signing_key, _certificate_bytes(certificate)))
    return certificate


def _check_test_certificate(certificate, ca_public_key_pem, expected_subject=None):
    signature = decode_base64(certificate["ca_signature_b64"])
    is_valid = (certificate["subject"] == expected_subject
                and verify(import_key(ca_public_key_pem), _certificate_bytes(certificate), signature))
    return is_valid, "checked by test"


@pytest.fixture(scope="module")
def ca_key():
    return generate_keypair()


@pytest.fixture(scope="module")
def server_key():
    return generate_keypair()


@pytest.fixture(scope="module")
def other_key():
    return generate_keypair()


@pytest.fixture(scope="module")
def ca_pem(ca_key):
    return export_public_key(ca_key)


@pytest.fixture(scope="module")
def server_cert(ca_key, server_key):
    return _issue_certificate(ca_key, server_key)


@pytest.fixture
def certificate_checker(monkeypatch):
    monkeypatch.setattr(auth, "verify_certificate", _check_test_certificate, raising=False)


@pytest.fixture
def no_certificate_checker(monkeypatch):
    monkeypatch.delattr(auth, "verify_certificate", raising=False)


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


def _server_mate(certificate: dict, signing_key, nonce: bytes) -> dict:
    return {"server_cert": certificate, "signature_b64": encode_base64(sign(signing_key, nonce))}


def _receive_nonce(server_side) -> bytes:
    packet = receive_packet(server_side)
    assert packet["type"] == "CLIENT_MATE"
    assert list(packet["payload"]) == ["nonce_b64"]
    return decode_base64(packet["payload"]["nonce_b64"])


def _assert_rejected(client_side, code: str) -> None:
    packet = receive_packet(client_side)
    assert packet["type"] == "CODE_RED"
    assert set(packet["payload"]) == {"code", "error"}
    assert packet["payload"]["code"] == code
    assert client_side.recv(1) == b""


def _assert_handshake_fails(result, code: str) -> None:
    with pytest.raises(client.SessionError) as error:
        result.result(TEST_TIMEOUT)
    assert error.value.code == code


def test_both_sides_agree_on_a_fresh_key(certificate_checker, ca_pem, server_key, server_cert):
    session_keys = []
    for _ in range(2):
        client_side, server_side = socket.socketpair()
        with client_side, server_side, ThreadPoolExecutor(max_workers=1) as executor:
            client_side.settimeout(TEST_TIMEOUT)
            server_side.settimeout(TEST_TIMEOUT)
            result = executor.submit(server.perform_handshake, server_side, server_key, server_cert)
            session_key = client.perform_handshake(client_side, ca_pem)
            assert result.result(TEST_TIMEOUT) == session_key
            session_keys.append(session_key)

    assert [len(key) for key in session_keys] == [16, 16]
    assert session_keys[0] != session_keys[1]


def test_client_packets_follow_specification(certificate_checker, sockets, background,
                                             ca_pem, server_key, server_cert):
    client_side, server_side = sockets
    result = background(client.perform_handshake, client_side, ca_pem)

    nonce = _receive_nonce(server_side)
    assert len(nonce) == 16
    send_packet(server_side, "SERVER_MATE", _server_mate(server_cert, server_key, nonce))

    packet = receive_packet(server_side)
    assert packet["type"] == "KEY_EXCHANGE"
    assert list(packet["payload"]) == ["enc_session_key_b64"]
    session_key = rsa_decrypt(server_key, decode_base64(packet["payload"]["enc_session_key_b64"]))
    send_packet(server_side, "KEY_ACK", {"status": "OK"})

    assert result.result(TEST_TIMEOUT) == session_key
    assert len(session_key) == 16


def test_client_uses_a_new_nonce_each_time(sockets, background, ca_pem):
    client_side, server_side = sockets
    nonces = []
    for _ in range(2):
        result = background(client.perform_handshake, client_side, ca_pem)
        nonces.append(_receive_nonce(server_side))
        send_packet(server_side, "CODE_RED", {"code": "PROTOCOL_ERROR", "error": "stop"})
        _assert_handshake_fails(result, "PROTOCOL_ERROR")
    assert nonces[0] != nonces[1]


@pytest.mark.parametrize("problem, code", [
    ("old nonce", "CERT_ERROR"),
    ("wrong signing key", "CERT_ERROR"),
    ("bad signature encoding", "CERT_ERROR"),
    ("untrusted issuer", "CERT_ERROR"),
    ("changed public key", "CERT_ERROR"),
    ("wrong subject", "CERT_ERROR"),
    ("incomplete certificate", "CERT_ERROR"),
    ("short server key", "CERT_ERROR"),
    ("missing certificate", "PROTOCOL_ERROR"),
])
def test_client_rejects_untrusted_server(certificate_checker, sockets, background, ca_pem, ca_key,
                                         server_key, other_key, server_cert, problem, code):
    client_side, server_side = sockets
    result = background(client.perform_handshake, client_side, ca_pem)
    nonce = _receive_nonce(server_side)

    payload = _server_mate(server_cert, server_key, nonce)
    if problem == "old nonce":
        payload = _server_mate(server_cert, server_key, b"x" * 16)
    elif problem == "wrong signing key":
        payload = _server_mate(server_cert, other_key, nonce)
    elif problem == "bad signature encoding":
        payload["signature_b64"] = "!!!"
    elif problem == "untrusted issuer":
        payload = _server_mate(_issue_certificate(other_key, server_key), server_key, nonce)
    elif problem == "changed public key":
        changed = dict(server_cert, public_key_pem=export_public_key(other_key).decode())
        payload = _server_mate(changed, other_key, nonce)
    elif problem == "wrong subject":
        payload = _server_mate(_issue_certificate(ca_key, server_key, "someone-else"), server_key, nonce)
    elif problem == "incomplete certificate":
        payload["server_cert"] = {}
    elif problem == "short server key":
        short_key = RSA.generate(1024)
        payload = _server_mate(_issue_certificate(ca_key, short_key), short_key, nonce)
    elif problem == "missing certificate":
        del payload["server_cert"]
    send_packet(server_side, "SERVER_MATE", payload)

    _assert_handshake_fails(result, code)
    packet = receive_packet(server_side)
    assert packet["type"] == "CODE_RED"
    assert packet["payload"]["code"] == code


def test_client_stops_when_certificate_verification_is_unavailable(no_certificate_checker, sockets, background,
                                                                   ca_pem, server_key, server_cert):
    client_side, server_side = sockets
    result = background(client.perform_handshake, client_side, ca_pem)
    send_packet(server_side, "SERVER_MATE", _server_mate(server_cert, server_key, _receive_nonce(server_side)))

    _assert_handshake_fails(result, "CERT_ERROR")
    packet = receive_packet(server_side)
    assert packet["type"] == "CODE_RED"
    assert packet["payload"]["code"] == "CERT_ERROR"


@pytest.mark.parametrize("msg_type, payload, code", [
    ("KEY_ACK", {}, "KEY_ERROR"),
    ("KEY_ACK", {"status": "FAIL"}, "KEY_ERROR"),
    ("KEY_ACK", {"status": ["OK"]}, "KEY_ERROR"),
    ("AUTH_STAT", {"status": "OK"}, "INVALID_STATE"),
    ("CODE_RED", {"code": "KEY_ERROR", "error": "no"}, "KEY_ERROR"),
    ("CODE_RED", {"code": ["unknown"]}, "PROTOCOL_ERROR"),
])
def test_client_rejects_bad_key_acknowledgement(certificate_checker, sockets, background, ca_pem,
                                                server_key, server_cert, msg_type, payload, code):
    client_side, server_side = sockets
    result = background(client.perform_handshake, client_side, ca_pem)
    send_packet(server_side, "SERVER_MATE", _server_mate(server_cert, server_key, _receive_nonce(server_side)))
    assert receive_packet(server_side)["type"] == "KEY_EXCHANGE"
    send_packet(server_side, msg_type, payload)
    _assert_handshake_fails(result, code)


@pytest.mark.parametrize("payload", [
    {},
    {"nonce_b64": 123},
    {"nonce_b64": "!!!"},
    {"nonce_b64": encode_base64(b"n" * 15)},
    {"nonce_b64": encode_base64(b"n" * 17)},
], ids=["missing", "not-text", "bad-base64", "too-short", "too-long"])
def test_server_rejects_invalid_nonce(sockets, background, server_key, server_cert, payload):
    client_side, server_side = sockets
    result = background(server.handle_client, server_side, server_key, server_cert)
    send_packet(client_side, "CLIENT_MATE", payload)
    _assert_rejected(client_side, "PROTOCOL_ERROR")
    result.result(TEST_TIMEOUT)
    assert server_side.fileno() == -1


def _start_server_side(sockets, background, server_key, server_cert):
    client_side, server_side = sockets
    result = background(server.handle_client, server_side, server_key, server_cert)
    send_packet(client_side, "CLIENT_MATE", {"nonce_b64": VALID_NONCE})
    packet = receive_packet(client_side)
    assert packet["type"] == "SERVER_MATE"
    assert set(packet["payload"]) == {"server_cert", "signature_b64"}
    assert packet["payload"]["server_cert"] == server_cert
    assert verify(server_key.publickey(), b"n" * 16, decode_base64(packet["payload"]["signature_b64"]))
    return client_side, result


@pytest.mark.parametrize("problem", ["missing", "bad base64", "random bytes", "wrong key", "short key", "long key"])
def test_server_rejects_invalid_session_key(sockets, background, server_key, other_key, server_cert, problem):
    client_side, result = _start_server_side(sockets, background, server_key, server_cert)
    payloads = {
        "missing": {},
        "bad base64": {"enc_session_key_b64": "!!!"},
        "random bytes": {"enc_session_key_b64": encode_base64(b"r" * 256)},
        "wrong key": {"enc_session_key_b64": encode_base64(rsa_encrypt(other_key, b"k" * 16))},
        "short key": {"enc_session_key_b64": encode_base64(rsa_encrypt(server_key, b"k" * 15))},
        "long key": {"enc_session_key_b64": encode_base64(rsa_encrypt(server_key, b"k" * 32))},
    }
    send_packet(client_side, "KEY_EXCHANGE", payloads[problem])
    _assert_rejected(client_side, "KEY_ERROR")
    result.result(TEST_TIMEOUT)


@pytest.mark.parametrize("msg_type", ["CLIENT_MATE", "REQ_AUTH", "MSG"])
def test_server_requires_key_exchange_after_identity(sockets, background, server_key, server_cert, msg_type):
    client_side, result = _start_server_side(sockets, background, server_key, server_cert)
    send_packet(client_side, msg_type, {"nonce_b64": VALID_NONCE})
    _assert_rejected(client_side, "INVALID_STATE")
    result.result(TEST_TIMEOUT)


@pytest.mark.parametrize("msg_type, code", [
    ("REQ_AUTH", "AUTH_ERROR"),
    ("MSG", "INVALID_STATE"),
    ("KEY_EXCHANGE", "INVALID_STATE"),
])
def test_server_accepts_nothing_after_key_exchange(sockets, background, server_key, server_cert, msg_type, code):
    client_side, result = _start_server_side(sockets, background, server_key, server_cert)
    encrypted_key = encode_base64(rsa_encrypt(server_key, b"k" * 16))
    send_packet(client_side, "KEY_EXCHANGE", {"enc_session_key_b64": encrypted_key})
    assert receive_packet(client_side) == {"type": "KEY_ACK", "payload": {"status": "OK"}}
    send_packet(client_side, msg_type, {})
    _assert_rejected(client_side, code)
    result.result(TEST_TIMEOUT)


def test_server_without_usable_identity_reports_certificate_error(sockets, background, server_key, server_cert):
    for key, certificate in [(None, None), (server_key, None), (server_key.publickey(), server_cert)]:
        client_side, server_side = socket.socketpair()
        with client_side, server_side:
            client_side.settimeout(TEST_TIMEOUT)
            result = background(server.handle_client, server_side, key, certificate)
            send_packet(client_side, "CLIENT_MATE", {"nonce_b64": VALID_NONCE})
            _assert_rejected(client_side, "CERT_ERROR")
            result.result(TEST_TIMEOUT)


def test_failed_session_is_closed_and_server_stays_available(monkeypatch, ca_pem, server_key, server_cert):
    opened_sockets = []
    connect_to_server = client.connect_to_server

    def connect_and_remember(host, port):
        opened_sockets.append(connect_to_server(host, port))
        return opened_sockets[-1]

    monkeypatch.setattr(client, "connect_to_server", connect_and_remember)
    monkeypatch.delattr(auth, "verify_certificate", raising=False)
    listener = server.create_server_socket(HOST, 0)
    address = listener.getsockname()
    stop_event = threading.Event()
    thread = threading.Thread(
        target=server.serve, args=(listener, stop_event, server_key, server_cert), daemon=True)
    thread.start()
    try:
        with pytest.raises(client.SessionError) as error:
            client.open_session(ca_pem, *address)
        assert error.value.code == "CERT_ERROR"
        assert opened_sockets[0].fileno() == -1

        monkeypatch.setattr(auth, "verify_certificate", _check_test_certificate, raising=False)
        session_socket, session_key = client.open_session(ca_pem, *address)
        with session_socket:
            assert len(session_key) == 16
            assert session_socket.fileno() != -1
    finally:
        stop_event.set()
        thread.join(TEST_TIMEOUT)
    assert not thread.is_alive()
    assert listener.fileno() == -1
