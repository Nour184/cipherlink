import json
import logging
import select
import socket
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from Crypto.PublicKey.RSA import RsaKey

from src.ciphers.public_key import rsa_decrypt, sign
from src.constants import DEFAULT_HOST, DEFAULT_PORT, MAX_CONNECTIONS, SOCKET_TIMEOUT
from src.network.protocol import decode_base64, encode_base64, receive_packet, send_packet
from src.network.secure_payload import (
    SERVER_SENDER,
    SESSION_KEY_SIZE,
    PayloadFormatError,
    PayloadIntegrityError,
    current_timestamp,
    decrypt_auth_payload,
    decrypt_message_payload,
    encrypt_message_payload,
)

logger = logging.getLogger(__name__)

STOP_CHECK_INTERVAL = 0.5
SESSION_IDLE_TIMEOUT = 300.0
REMEMBERED_NONCES = 1000
NONCE_SIZE = 16


class ClientRejected(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def create_server_socket(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> socket.socket:
    if not 0 <= port <= 65535:
        raise ValueError("Port must be between 0 and 65535")
    return socket.create_server((host, port), backlog=MAX_CONNECTIONS)


def receive_client_packet(client_socket: socket.socket) -> dict[str, Any]:
    try:
        packet = receive_packet(client_socket)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ClientRejected("PROTOCOL_ERROR", "Malformed packet") from exc
    if packet["type"] in ("KILL_MATE", "CODE_RED"):
        raise ConnectionError(f"Client sent {packet['type']}")
    return packet


def receive_expected_payload(client_socket: socket.socket, expected_type: str) -> dict[str, Any]:
    packet = receive_client_packet(client_socket)
    if packet["type"] != expected_type:
        raise ClientRejected("INVALID_STATE", f"Expected {expected_type}")
    return packet["payload"]


def read_client_nonce(payload: dict[str, Any]) -> bytes:
    try:
        client_nonce = decode_base64(payload.get("nonce_b64"))
    except ValueError as exc:
        raise ClientRejected("PROTOCOL_ERROR", "Invalid client nonce") from exc
    if len(client_nonce) != NONCE_SIZE:
        raise ClientRejected("PROTOCOL_ERROR", "Invalid client nonce")
    return client_nonce


def read_session_key(payload: dict[str, Any], server_key: RsaKey) -> bytes:
    try:
        session_key = rsa_decrypt(server_key, decode_base64(payload.get("enc_session_key_b64")))
    except ValueError as exc:
        raise ClientRejected("KEY_ERROR", "Invalid session key") from exc
    if len(session_key) != SESSION_KEY_SIZE:
        raise ClientRejected("KEY_ERROR", "Invalid session key")
    return session_key


def send_server_identity(client_socket: socket.socket, client_nonce: bytes,
                         server_key: RsaKey | None, server_cert: dict[str, Any] | None) -> None:
    if server_key is None or server_cert is None:
        raise ClientRejected("CERT_ERROR", "Server certificate is not available")
    try:
        signature = sign(server_key, client_nonce)
        send_packet(client_socket, "SERVER_MATE", {
            "server_cert": server_cert,
            "signature_b64": encode_base64(signature),
        })
    except ValueError as exc:
        raise ClientRejected("CERT_ERROR", "Server certificate is not usable") from exc


def perform_handshake(client_socket: socket.socket, server_key: RsaKey | None,
                      server_cert: dict[str, Any] | None) -> bytes:
    client_nonce = read_client_nonce(receive_expected_payload(client_socket, "CLIENT_MATE"))
    send_server_identity(client_socket, client_nonce, server_key, server_cert)
    session_key = read_session_key(receive_expected_payload(client_socket, "KEY_EXCHANGE"), server_key)
    send_packet(client_socket, "KEY_ACK", {"status": "OK"})
    return session_key


def open_user_store() -> Any:
    try:
        from src.access.auth.user_store import UserDB
    except ImportError as exc:
        raise ClientRejected("AUTH_ERROR", "User authentication is not available") from exc
    return UserDB()


def check_credentials(credentials: dict[str, str]) -> bool:
    user_store = open_user_store()
    try:
        if credentials["action"] == "register":
            user_store.register_user(credentials["username"], credentials["password"])
            return True
        return user_store.auth_user(credentials["username"], credentials["password"]) is True
    except (OSError, json.JSONDecodeError, KeyError, TypeError, AttributeError):
        raise ClientRejected("AUTH_ERROR", "User authentication failed") from None
    except ValueError:
        return False


def authenticate_client(client_socket: socket.socket, session_key: bytes) -> str | None:
    payload = receive_expected_payload(client_socket, "REQ_AUTH")
    try:
        credentials = decrypt_auth_payload(payload, session_key)
    except ValueError:
        raise ClientRejected("AUTH_ERROR", "Invalid authentication request") from None

    credentials["username"] = credentials["username"].strip()
    if credentials["username"] == SERVER_SENDER or not check_credentials(credentials):
        message = "Invalid username or password"
        if credentials["action"] == "register":
            message = "Registration failed. Choose another username or a longer password"
        send_packet(client_socket, "AUTH_STAT", {"status": "FAIL", "message": message})
        return None
    send_packet(client_socket, "AUTH_STAT", {"status": "OK", "message": "Welcome"})
    return credentials["username"]


def wait_for_packet(client_socket: socket.socket, stop_event: threading.Event) -> bool:
    deadline = time.monotonic() + SESSION_IDLE_TIMEOUT
    while not stop_event.is_set() and time.monotonic() < deadline:
        readable, _, _ = select.select([client_socket], [], [], STOP_CHECK_INTERVAL)
        if readable:
            return True
    return False


def read_client_message(payload: dict[str, Any], session_key: bytes, username: str,
                        seen_nonces: deque[bytes]) -> dict[str, str]:
    try:
        message = decrypt_message_payload(payload, session_key)
    except PayloadIntegrityError:
        raise ClientRejected("INTEGRITY_ERROR", "Message verification failed") from None
    except PayloadFormatError:
        raise ClientRejected("PROTOCOL_ERROR", "Invalid message") from None

    nonce = decode_base64(payload["nonce_b64"])
    if nonce in seen_nonces:
        raise ClientRejected("INTEGRITY_ERROR", "Repeated message")
    seen_nonces.append(nonce)
    if message["sender"] != username:
        raise ClientRejected("AUTH_ERROR", "Invalid message sender")
    return message


def report_message(message: dict[str, str], on_message: Callable[[dict[str, str]], None] | None) -> None:
    if on_message is None:
        return
    try:
        on_message(message)
    except Exception as exc:
        logger.warning("Message callback failed: %s", type(exc).__name__)


def handle_authenticated_session(client_socket: socket.socket, session_key: bytes, username: str,
                                 stop_event: threading.Event,
                                 on_message: Callable[[dict[str, str]], None] | None = None) -> None:
    seen_nonces = deque(maxlen=REMEMBERED_NONCES)
    while wait_for_packet(client_socket, stop_event):
        payload = receive_expected_payload(client_socket, "MSG")
        message = read_client_message(payload, session_key, username, seen_nonces)
        logger.info("Encrypted message received")
        report_message(message, on_message)
        confirmation = encrypt_message_payload(
            SERVER_SENDER, "Message received", current_timestamp(), session_key)
        send_packet(client_socket, "MSG", confirmation)
    send_packet(client_socket, "KILL_MATE", {"reason": "Server closing session"})


def handle_session(client_socket: socket.socket, session_key: bytes, stop_event: threading.Event,
                   on_message: Callable[[dict[str, str]], None] | None = None) -> None:
    username = authenticate_client(client_socket, session_key)
    if username is None:
        logger.info("Authentication failed")
        return
    logger.info("User authenticated")
    handle_authenticated_session(client_socket, session_key, username, stop_event, on_message)


def handle_client(client_socket: socket.socket, server_key: RsaKey | None = None,
                  server_cert: dict[str, Any] | None = None,
                  stop_event: threading.Event | None = None,
                  on_message: Callable[[dict[str, str]], None] | None = None) -> None:
    with client_socket:
        client_socket.settimeout(SOCKET_TIMEOUT)
        try:
            try:
                session_key = perform_handshake(client_socket, server_key, server_cert)
                logger.info("Session key established")
                handle_session(client_socket, session_key, stop_event or threading.Event(), on_message)
            except ClientRejected as exc:
                logger.warning("Client rejected: %s", exc.code)
                send_packet(client_socket, "CODE_RED", {"code": exc.code, "error": str(exc)})
        except TimeoutError:
            logger.warning("Client timed out")
        except OSError as exc:
            logger.info("Client disconnected: %s", exc)


def serve(server_socket: socket.socket, stop_event: threading.Event,
          server_key: RsaKey | None = None, server_cert: dict[str, Any] | None = None,
          on_message: Callable[[dict[str, str]], None] | None = None) -> None:
    with server_socket:
        server_socket.settimeout(STOP_CHECK_INTERVAL)
        while not stop_event.is_set():
            try:
                client_socket, address = server_socket.accept()
            except (TimeoutError, ConnectionError):
                continue
            logger.info("Client connected: %s", address)
            handle_client(client_socket, server_key, server_cert, stop_event, on_message)
    logger.info("Server stopped")


def run_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
               stop_event: threading.Event | None = None, server_key: RsaKey | None = None,
               server_cert: dict[str, Any] | None = None,
               on_message: Callable[[dict[str, str]], None] | None = None) -> None:
    server_socket = create_server_socket(host, port)
    logger.info("Server listening on %s", server_socket.getsockname())
    serve(server_socket, stop_event or threading.Event(), server_key, server_cert, on_message)
