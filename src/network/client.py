import os
import socket
from typing import Any

from Crypto.PublicKey.RSA import RsaKey

from src.access.key_management import KeyManager
from src.ciphers.public_key import import_key, rsa_encrypt, verify
from src.constants import DEFAULT_HOST, DEFAULT_PORT, RSA_MIN_KEY_SIZE, SOCKET_TIMEOUT
from src.network.protocol import decode_base64, encode_base64, receive_packet, send_packet
from src.network.secure_payload import (
    SERVER_SENDER,
    SESSION_KEY_SIZE,
    PayloadFormatError,
    PayloadIntegrityError,
    current_timestamp,
    decrypt_message_payload,
    encrypt_auth_payload,
    encrypt_message_payload,
)

NONCE_SIZE = 16
SERVER_SUBJECT = "cipherlink-server"
ERROR_CODES = (
    "INVALID_STATE", "CERT_ERROR", "KEY_ERROR", "AUTH_ERROR", "INTEGRITY_ERROR", "PROTOCOL_ERROR",
)


class SessionError(Exception):
    def __init__(self, code: str, message: str, reported_by_server: bool = False):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.reported_by_server = reported_by_server


def connect_to_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> socket.socket:
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    try:
        return socket.create_connection((host, port), timeout=SOCKET_TIMEOUT)
    except (OSError, UnicodeError) as exc:
        raise ConnectionError(f"Could not connect to {host}:{port}: {exc}") from exc


def exchange_packet(server_socket: socket.socket, msg_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    send_packet(server_socket, msg_type, payload)
    try:
        return receive_packet(server_socket)
    except OSError as exc:
        raise ConnectionError(f"No reply from the server: {exc}") from exc
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Malformed reply from the server") from exc


def request_reply(server_socket: socket.socket, msg_type: str, payload: dict[str, Any],
                  expected_type: str) -> dict[str, Any]:
    try:
        reply = exchange_packet(server_socket, msg_type, payload)
    except ValueError as exc:
        raise SessionError("PROTOCOL_ERROR", "Malformed reply") from exc
    if reply["type"] == "CODE_RED":
        code = reply["payload"].get("code")
        if code not in ERROR_CODES:
            code = "PROTOCOL_ERROR"
        raise SessionError(code, "The server rejected the request", reported_by_server=True)
    if reply["type"] == "KILL_MATE":
        raise ConnectionError("The server ended the session")
    if reply["type"] != expected_type:
        raise SessionError("INVALID_STATE", f"Expected {expected_type}")
    return reply["payload"]


def verify_server_certificate(server_cert: dict[str, Any], ca_public_key_pem: bytes) -> None:
    try:
        from src.access.auth import verify_certificate
    except ImportError as exc:
        raise SessionError("CERT_ERROR", "Certificate verification is not available") from exc
    try:
        is_valid, _ = verify_certificate(server_cert, ca_public_key_pem, SERVER_SUBJECT)
    except (KeyError, ValueError) as exc:
        raise SessionError("CERT_ERROR", "Invalid server certificate") from exc
    if is_valid is not True:
        raise SessionError("CERT_ERROR", "Invalid server certificate")


def verify_server_identity(payload: dict[str, Any], client_nonce: bytes, ca_public_key_pem: bytes) -> RsaKey:
    server_cert = payload.get("server_cert")
    if not isinstance(server_cert, dict):
        raise SessionError("PROTOCOL_ERROR", "Missing server certificate")
    verify_server_certificate(server_cert, ca_public_key_pem)
    try:
        server_public_key = import_key(server_cert.get("public_key_pem"))
        signature = decode_base64(payload.get("signature_b64"))
    except ValueError as exc:
        raise SessionError("CERT_ERROR", "Invalid server key or signature") from exc
    if server_public_key.size_in_bits() < RSA_MIN_KEY_SIZE:
        raise SessionError("CERT_ERROR", "Server key is too short")
    if not verify(server_public_key, client_nonce, signature):
        raise SessionError("CERT_ERROR", "Invalid server signature")
    return server_public_key


def perform_handshake(server_socket: socket.socket, ca_public_key_pem: bytes) -> bytes:
    client_nonce = os.urandom(NONCE_SIZE)
    try:
        server_mate = request_reply(
            server_socket, "CLIENT_MATE", {"nonce_b64": encode_base64(client_nonce)}, "SERVER_MATE")
        server_public_key = verify_server_identity(server_mate, client_nonce, ca_public_key_pem)

        session_key = KeyManager.generate_aes_key(SESSION_KEY_SIZE * 8)
        encrypted_key = rsa_encrypt(server_public_key, session_key)
        key_ack = request_reply(
            server_socket, "KEY_EXCHANGE", {"enc_session_key_b64": encode_base64(encrypted_key)}, "KEY_ACK")
        if key_ack.get("status") != "OK":
            raise SessionError("KEY_ERROR", "The server did not accept the session key")
        return session_key
    except SessionError as exc:
        if not exc.reported_by_server:
            send_error(server_socket, exc)
        raise


def send_error(server_socket: socket.socket, error: SessionError) -> None:
    try:
        send_packet(server_socket, "CODE_RED", {"code": error.code, "error": error.message})
    except ConnectionError:
        pass


def open_session(ca_public_key_pem: bytes, host: str = DEFAULT_HOST,
                 port: int = DEFAULT_PORT) -> tuple[socket.socket, bytes]:
    server_socket = connect_to_server(host, port)
    try:
        return server_socket, perform_handshake(server_socket, ca_public_key_pem)
    except BaseException:
        server_socket.close()
        raise


def authenticate(server_socket: socket.socket, session_key: bytes, action: str,
                 username: str, password: str) -> None:
    credentials = encrypt_auth_payload(action, username, password, session_key)
    try:
        result = request_reply(server_socket, "REQ_AUTH", credentials, "AUTH_STAT")
        status, message = result.get("status"), result.get("message")
        if status not in ("OK", "FAIL") or not isinstance(message, str):
            raise SessionError("PROTOCOL_ERROR", "Malformed authentication result")
        if status == "FAIL":
            raise SessionError("AUTH_ERROR", message, reported_by_server=True)
    except SessionError as exc:
        if not exc.reported_by_server:
            send_error(server_socket, exc)
        raise


def open_user_session(ca_public_key_pem: bytes, action: str, username: str, password: str,
                      host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> tuple[socket.socket, bytes]:
    server_socket, session_key = open_session(ca_public_key_pem, host, port)
    try:
        authenticate(server_socket, session_key, action, username, password)
        return server_socket, session_key
    except BaseException:
        server_socket.close()
        raise


def read_server_message(payload: dict[str, Any], session_key: bytes) -> dict[str, str]:
    try:
        message = decrypt_message_payload(payload, session_key)
    except PayloadIntegrityError:
        raise SessionError("INTEGRITY_ERROR", "Message verification failed") from None
    except PayloadFormatError:
        raise SessionError("PROTOCOL_ERROR", "Invalid message") from None
    if message["sender"] != SERVER_SENDER:
        raise SessionError("AUTH_ERROR", "Invalid message sender")
    return message


def send_message(server_socket: socket.socket, session_key: bytes, username: str, text: str) -> dict[str, str]:
    payload = encrypt_message_payload(username.strip(), text, current_timestamp(), session_key)
    try:
        return read_server_message(request_reply(server_socket, "MSG", payload, "MSG"), session_key)
    except BaseException as exc:
        if isinstance(exc, SessionError) and not exc.reported_by_server:
            send_error(server_socket, exc)
        server_socket.close()
        raise


def close_session(server_socket: socket.socket) -> None:
    with server_socket:
        try:
            send_packet(server_socket, "KILL_MATE", {"reason": "Client closing session"})
        except ConnectionError:
            pass
