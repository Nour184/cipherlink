import json

import pytest

from src.ciphers.hashing import compute_hash
from src.constants import MAX_PACKET_SIZE
from src.network.protocol import decode_base64, encode_base64
from src.network.secure_payload import (
    PayloadFormatError,
    PayloadIntegrityError,
    decrypt_auth_payload,
    decrypt_message_payload,
    encrypt_auth_payload,
    encrypt_bytes,
    encrypt_message_payload,
)

SESSION_KEY = b"k" * 16
TIMESTAMP = "2026-12-14T12:05:30+00:00"


def _message_payload(text: str = "Hello secure world!") -> dict:
    return encrypt_message_payload("alice", text, TIMESTAMP, SESSION_KEY)


def _auth_payload() -> dict:
    return encrypt_auth_payload("login", "alice", "correct horse", SESSION_KEY)


def _payload_from_bytes(plaintext: bytes) -> dict:
    return encrypt_bytes(plaintext, SESSION_KEY) | {"sha256_hex": compute_hash(plaintext)}


def _change_first_byte(value: str) -> str:
    changed = bytearray(decode_base64(value))
    changed[0] ^= 1
    return encode_base64(bytes(changed))


@pytest.mark.parametrize("action", ["login", "register"])
def test_auth_round_trip_hides_credentials(action):
    payload = encrypt_auth_payload(action, "alice", "correct horse", SESSION_KEY)

    assert set(payload) == {"nonce_b64", "ciphertext_b64", "tag_b64"}
    assert b"correct horse" not in decode_base64(payload["ciphertext_b64"])
    assert decrypt_auth_payload(payload, SESSION_KEY) == {
        "action": action, "username": "alice", "password": "correct horse"}


def test_auth_action_defaults_to_login():
    payload = encrypt_bytes(b'{"username": "alice", "password": "secret"}', SESSION_KEY)
    assert decrypt_auth_payload(payload, SESSION_KEY)["action"] == "login"


@pytest.mark.parametrize("text", ["Hello secure world!", "", "مرحبا بالعالم 🔐 café"])
def test_message_round_trip(text):
    payload = _message_payload(text)

    assert set(payload) == {"nonce_b64", "ciphertext_b64", "tag_b64", "sha256_hex"}
    assert decrypt_message_payload(payload, SESSION_KEY) == {
        "sender": "alice", "text": text, "timestamp": TIMESTAMP}


def test_digest_is_checked_against_original_bytes():
    plaintext = b'{ "timestamp":"now",  "text":"caf\\u00e9", "sender":"bob" }'
    payload = _payload_from_bytes(plaintext)
    assert decrypt_message_payload(payload, SESSION_KEY) == {
        "sender": "bob", "text": "café", "timestamp": "now"}


def test_same_message_uses_fresh_nonce():
    first, second = _message_payload(), _message_payload()
    assert first["nonce_b64"] != second["nonce_b64"]
    assert first["ciphertext_b64"] != second["ciphertext_b64"]


@pytest.mark.parametrize("field", ["nonce_b64", "ciphertext_b64", "tag_b64"])
def test_modified_encrypted_field_is_rejected(field):
    for payload, decrypt in [(_auth_payload(), decrypt_auth_payload), (_message_payload(), decrypt_message_payload)]:
        payload[field] = _change_first_byte(payload[field])
        with pytest.raises(PayloadIntegrityError):
            decrypt(payload, SESSION_KEY)


def test_wrong_session_key_is_rejected():
    with pytest.raises(PayloadIntegrityError):
        decrypt_auth_payload(_auth_payload(), b"x" * 16)
    with pytest.raises(PayloadIntegrityError):
        decrypt_message_payload(_message_payload(), b"x" * 16)


@pytest.mark.parametrize("digest", ["", "0" * 64, compute_hash(b"another message")])
def test_incorrect_digest_is_rejected(digest):
    payload = _message_payload() | {"sha256_hex": digest}
    with pytest.raises(PayloadIntegrityError):
        decrypt_message_payload(payload, SESSION_KEY)


@pytest.mark.parametrize("field", ["nonce_b64", "ciphertext_b64", "tag_b64", "sha256_hex"])
@pytest.mark.parametrize("value", [None, 123, ["text"]])
def test_missing_or_non_text_field_is_rejected(field, value):
    payload = _message_payload()
    del payload[field]
    if value is not None:
        payload[field] = value
    with pytest.raises(PayloadFormatError):
        decrypt_message_payload(payload, SESSION_KEY)


@pytest.mark.parametrize("field, value", [
    ("nonce_b64", "!!!"),
    ("ciphertext_b64", "é"),
    ("tag_b64", "abc"),
    ("nonce_b64", ""),
    ("tag_b64", encode_base64(b"short")),
])
def test_invalid_base64_or_length_is_rejected(field, value):
    with pytest.raises(PayloadFormatError):
        decrypt_auth_payload(_auth_payload() | {field: value}, SESSION_KEY)


@pytest.mark.parametrize("plaintext", [
    b"\xff\xfe",
    b"{broken",
    b"[" * 100_000,
    b'["not", "an", "object"]',
    b"{}",
], ids=["bad-utf8", "bad-json", "deep-nesting", "not-object", "missing-fields"])
def test_invalid_decrypted_data_is_rejected(plaintext):
    payload = _payload_from_bytes(plaintext)
    with pytest.raises(PayloadFormatError):
        decrypt_auth_payload(payload, SESSION_KEY)
    with pytest.raises(PayloadFormatError):
        decrypt_message_payload(payload, SESSION_KEY)


@pytest.mark.parametrize("changes", [{"action": "delete"}, {"action": None}, {"username": 1}, {"password": ["x"]}])
def test_invalid_credential_fields_are_rejected(changes):
    credentials = {"action": "login", "username": "alice", "password": "secret"} | changes
    with pytest.raises(PayloadFormatError):
        encrypt_auth_payload(**credentials, session_key=SESSION_KEY)
    with pytest.raises(PayloadFormatError):
        decrypt_auth_payload(encrypt_bytes(json.dumps(credentials).encode(), SESSION_KEY), SESSION_KEY)


@pytest.mark.parametrize("session_key", [b"", b"k" * 15, b"k" * 32, "k" * 16, None])
def test_invalid_session_key_is_rejected(session_key):
    with pytest.raises(ValueError, match="Session key"):
        encrypt_message_payload("alice", "hi", TIMESTAMP, session_key)
    with pytest.raises(ValueError, match="Session key"):
        decrypt_message_payload(_message_payload(), session_key)


def test_message_that_cannot_be_sent_is_rejected():
    with pytest.raises(PayloadFormatError, match="too large"):
        _message_payload("x" * MAX_PACKET_SIZE)
    with pytest.raises(PayloadFormatError, match="JSON"):
        _message_payload("\ud800")
