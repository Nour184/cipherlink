import json
from datetime import datetime, timezone
from typing import Any

from src.ciphers.block_cipher import decrypt_aes, encrypt_aes
from src.ciphers.hashing import compute_hash, verify_hash
from src.constants import ENCODING
from src.network.protocol import create_packet, decode_base64, encode_base64

SESSION_KEY_SIZE = 16
AES_NONCE_SIZE = 16
AES_TAG_SIZE = 16
AUTH_ACTIONS = ("login", "register")
SERVER_SENDER = "server"


class PayloadFormatError(ValueError):
    pass


class PayloadIntegrityError(ValueError):
    pass


def current_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def check_session_key(session_key: bytes) -> None:
    if not isinstance(session_key, bytes) or len(session_key) != SESSION_KEY_SIZE:
        raise ValueError(f"Session key must be {SESSION_KEY_SIZE} bytes")


def check_packet_size(msg_type: str, payload: dict[str, Any]) -> None:
    try:
        create_packet(msg_type, payload)
    except ValueError:
        raise PayloadFormatError("Encrypted payload is too large") from None


def select_text_fields(data: dict[str, Any], names: tuple[str, ...]) -> dict[str, str]:
    for name in names:
        if not isinstance(data.get(name), str):
            raise PayloadFormatError(f"Missing or invalid field: {name}")
    return {name: data[name] for name in names}


def serialize_json(data: dict[str, Any]) -> bytes:
    try:
        return json.dumps(data, ensure_ascii=False).encode(ENCODING)
    except (TypeError, ValueError):
        raise PayloadFormatError("Data cannot be converted to JSON") from None


def deserialize_json(plaintext: bytes) -> dict[str, Any]:
    try:
        data = json.loads(plaintext.decode(ENCODING))
    except (ValueError, RecursionError):
        raise PayloadFormatError("Decrypted data is not valid JSON") from None
    if not isinstance(data, dict):
        raise PayloadFormatError("Decrypted data is not a JSON object")
    return data


def encrypt_bytes(plaintext: bytes, session_key: bytes) -> dict[str, str]:
    check_session_key(session_key)
    encrypted = encrypt_aes(plaintext, session_key)
    return {
        "nonce_b64": encode_base64(encrypted["nonce"]),
        "ciphertext_b64": encode_base64(encrypted["ciphertext"]),
        "tag_b64": encode_base64(encrypted["tag"]),
    }


def decrypt_bytes(payload: dict[str, Any], session_key: bytes) -> bytes:
    check_session_key(session_key)
    try:
        nonce = decode_base64(payload.get("nonce_b64"))
        ciphertext = decode_base64(payload.get("ciphertext_b64"))
        tag = decode_base64(payload.get("tag_b64"))
    except ValueError:
        raise PayloadFormatError("Missing or invalid encrypted field") from None
    if len(nonce) != AES_NONCE_SIZE or len(tag) != AES_TAG_SIZE:
        raise PayloadFormatError("Invalid nonce or tag length")
    try:
        return decrypt_aes(ciphertext, session_key, nonce, tag)
    except ValueError:
        raise PayloadIntegrityError("Encrypted data failed verification") from None


def encrypt_auth_payload(action: str, username: str, password: str, session_key: bytes) -> dict[str, str]:
    credentials = select_text_fields(
        {"action": action, "username": username, "password": password}, ("action", "username", "password"))
    if action not in AUTH_ACTIONS:
        raise PayloadFormatError("Invalid authentication action")
    payload = encrypt_bytes(serialize_json(credentials), session_key)
    check_packet_size("REQ_AUTH", payload)
    return payload


def decrypt_auth_payload(payload: dict[str, Any], session_key: bytes) -> dict[str, str]:
    data = deserialize_json(decrypt_bytes(payload, session_key))
    data.setdefault("action", "login")
    credentials = select_text_fields(data, ("action", "username", "password"))
    if credentials["action"] not in AUTH_ACTIONS:
        raise PayloadFormatError("Invalid authentication action")
    return credentials


def encrypt_message_payload(sender: str, text: str, timestamp: str, session_key: bytes) -> dict[str, str]:
    message = select_text_fields(
        {"sender": sender, "text": text, "timestamp": timestamp}, ("sender", "text", "timestamp"))
    plaintext = serialize_json(message)
    payload = encrypt_bytes(plaintext, session_key)
    payload["sha256_hex"] = compute_hash(plaintext)
    check_packet_size("MSG", payload)
    return payload


def decrypt_message_payload(payload: dict[str, Any], session_key: bytes) -> dict[str, str]:
    expected_digest = payload.get("sha256_hex")
    if not isinstance(expected_digest, str):
        raise PayloadFormatError("Missing or invalid field: sha256_hex")
    plaintext = decrypt_bytes(payload, session_key)
    if not verify_hash(plaintext, expected_digest):
        raise PayloadIntegrityError("Message digest does not match")
    return select_text_fields(deserialize_json(plaintext), ("sender", "text", "timestamp"))
