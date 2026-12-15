"""Unit tests for src/access/auth (salted password auth, UserDB, and server certificate auth)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import os

import pytest

from src.access.auth import (
    UserDB,
    hash_password,
    sign_bytes,
    signature_verification,
    verify_certificate,
    verify_password,
)
from src.access.auth.certificate_auth import dict_to_standard_bytes
from src.access.key_management import KeyManager
from src.constants import SALT_SIZE
from src.network.protocol import encode_base64


# =====================================================================
# Shared RSA fixtures (module-scoped so 2048-bit keygen runs only once)
# =====================================================================

@pytest.fixture(scope="module")
def ca_keys() -> tuple[bytes, bytes]:
    return KeyManager.generate_rsa_key(2048)


@pytest.fixture(scope="module")
def server_keys() -> tuple[bytes, bytes]:
    return KeyManager.generate_rsa_key(2048)


@pytest.fixture(scope="module")
def rogue_keys() -> tuple[bytes, bytes]:
    return KeyManager.generate_rsa_key(2048)


def _make_certificate(
    ca_priv_pem: bytes,
    server_pub_pem: bytes,
    subject: str = "cipherlink-server",
    issuer: str = "CipherLink-Local-CA",
    issued_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, str]:
    now = datetime.now(timezone.utc)
    issued = issued_at if issued_at is not None else now - timedelta(minutes=5)
    expires = expires_at if expires_at is not None else now + timedelta(days=365)

    body = {
        "subject": subject,
        "issuer": issuer,
        "public_key_pem": server_pub_pem.decode("ascii"),
        "issued_at": issued.isoformat(),
        "expires_at": expires.isoformat(),
    }
    sig = sign_bytes(dict_to_standard_bytes(body), ca_priv_pem)
    return {
        **body,
        "ca_signature_b64": encode_base64(sig),
    }


# =====================================================================
# 1. Salted SHA-256 Password Hashing Tests (password_auth.py)
# =====================================================================

def test_hash_and_verify_password_roundtrip():
    salt_b16, hash_b16 = hash_password("CorrectHorseBatteryStaple!")
    assert len(salt_b16) == SALT_SIZE * 2
    assert len(hash_b16) == 64  # SHA-256 hex digest length
    assert verify_password("CorrectHorseBatteryStaple!", salt_b16, hash_b16) is True


def test_same_password_produces_distinct_random_salts_and_hashes():
    s1, h1 = hash_password("same_password_123")
    s2, h2 = hash_password("same_password_123")
    assert s1 != s2
    assert h1 != h2
    assert verify_password("same_password_123", s1, h1) is True
    assert verify_password("same_password_123", s2, h2) is True


def test_hash_password_rejects_empty_or_non_string():
    with pytest.raises(ValueError):
        hash_password("")
    with pytest.raises(ValueError):
        hash_password(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        hash_password(12345678)  # type: ignore[arg-type]


def test_verify_password_rejects_wrong_or_malformed_inputs():
    salt_b16, hash_b16 = hash_password("ValidPass123")

    assert verify_password("WrongPass123", salt_b16, hash_b16) is False
    assert verify_password("", salt_b16, hash_b16) is False
    assert verify_password(None, salt_b16, hash_b16) is False  # type: ignore[arg-type]
    assert verify_password("ValidPass123", "not-valid-hex!!", hash_b16) is False
    assert verify_password("ValidPass123", salt_b16, "0" * 64) is False


# =====================================================================
# 2. User Store / Account Authentication Tests (user_store.py)
# =====================================================================

def test_user_db_register_persist_and_authenticate(tmp_path: Path):
    db_file = tmp_path / "users.json"
    db = UserDB(db_path=db_file)

    assert db.user_exists("alice") is False
    assert db.auth_user("alice", "alice123") is False

    db.register_user("  alice  ", "alice123")
    assert db.user_exists("alice") is True
    assert db.user_exists("  alice  ") is True

    # Ensure plaintext password is never stored on disk
    raw_file = db_file.read_text(encoding="utf-8")
    assert "alice123" not in raw_file

    # Re-open from disk with a new UserDB instance to confirm persistence
    reloaded_db = UserDB(db_path=db_file)
    assert reloaded_db.auth_user("alice", "alice123") is True
    assert reloaded_db.auth_user("  alice  ", "alice123") is True
    assert reloaded_db.auth_user("alice", "wrongpassword") is False
    assert reloaded_db.auth_user("nonexistent", "alice123") is False


def test_user_db_validation_rules(tmp_path: Path):
    db = UserDB(db_path=tmp_path / "users.json")

    # Empty or whitespace-only username
    with pytest.raises(ValueError):
        db.register_user("", "validpass123")
    with pytest.raises(ValueError):
        db.register_user("   ", "validpass123")

    # Password shorter than 8 characters
    with pytest.raises(ValueError):
        db.register_user("bob", "short7")

    # Duplicate username registration
    db.register_user("bob", "bob12345")
    with pytest.raises(ValueError):
        db.register_user("bob", "anotherpass123")
    with pytest.raises(ValueError):
        db.register_user("  bob  ", "anotherpass123")


# =====================================================================
# 3. Server Signature & Certificate Authentication Tests (certificate_auth.py)
# =====================================================================

def test_dict_to_standard_bytes_is_key_order_independent():
    d1 = {"b": 2, "a": 1, "c": "hello"}
    d2 = {"c": "hello", "a": 1, "b": 2}
    assert dict_to_standard_bytes(d1) == dict_to_standard_bytes(d2)


def test_sign_bytes_and_signature_verification_variants(
    server_keys: tuple[bytes, bytes],
    rogue_keys: tuple[bytes, bytes],
    tmp_path: Path,
):
    server_priv_pem, server_pub_pem = server_keys
    _, rogue_pub_pem = rogue_keys
    challenge_nonce = os.urandom(32)

    # 1. PEM bytes & PEM strings
    sig = sign_bytes(challenge_nonce, server_priv_pem)
    assert signature_verification(challenge_nonce, sig, server_pub_pem) is True
    assert signature_verification(challenge_nonce, sig, server_pub_pem.decode("ascii")) is True

    # 2. Pre-imported RsaKey objects
    priv_obj = KeyManager.import_rsa_key(server_priv_pem)
    pub_obj = KeyManager.import_rsa_key(server_pub_pem)
    sig_from_obj = sign_bytes(challenge_nonce, priv_obj)
    assert signature_verification(challenge_nonce, sig_from_obj, pub_obj) is True

    # 3. Passphrase-encrypted private key PEM
    enc_priv_path, _ = KeyManager.save_rsa_keypair(
        "srv_enc", server_priv_pem, server_pub_pem, passphrase="SrvSecret!", directory=tmp_path
    )
    sig_enc = sign_bytes(challenge_nonce, enc_priv_path.read_bytes(), passphrase="SrvSecret!")
    assert signature_verification(challenge_nonce, sig_enc, server_pub_pem) is True

    # 4. Failures: modified nonce, tampered signature, wrong public key, invalid PEM
    assert signature_verification(challenge_nonce + b"\x00", sig, server_pub_pem) is False
    tampered_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    assert signature_verification(challenge_nonce, tampered_sig, server_pub_pem) is False
    assert signature_verification(challenge_nonce, sig, rogue_pub_pem) is False
    assert signature_verification(challenge_nonce, sig, "not-a-valid-pem") is False


def test_full_server_mate_certificate_and_nonce_handshake(
    ca_keys: tuple[bytes, bytes],
    server_keys: tuple[bytes, bytes],
):
    """Simulates CLIENT_MATE -> SERVER_MATE server authentication end-to-end."""
    ca_priv_pem, ca_pub_pem = ca_keys
    server_priv_pem, server_pub_pem = server_keys

    # CA issues server certificate
    server_cert = _make_certificate(ca_priv_pem, server_pub_pem, subject="cipherlink-server")

    # Client generates a fresh random nonce (CLIENT_MATE) and server signs it (SERVER_MATE)
    client_nonce = os.urandom(32)
    server_nonce_sig = sign_bytes(client_nonce, server_priv_pem)

    # Step 1: Client verifies server certificate using trusted Local CA public key
    ok, msg = verify_certificate(server_cert, ca_pub_pem, expected_subj="cipherlink-server")
    assert ok is True
    assert msg == "Valid Certificate."

    # Step 2: Client verifies server owns the private key matching certificate["public_key_pem"]
    assert signature_verification(
        client_nonce, server_nonce_sig, server_cert["public_key_pem"]
    ) is True


def test_verify_certificate_rejects_forged_or_tampered_certificates(
    ca_keys: tuple[bytes, bytes],
    server_keys: tuple[bytes, bytes],
    rogue_keys: tuple[bytes, bytes],
):
    ca_priv_pem, ca_pub_pem = ca_keys
    _, server_pub_pem = server_keys
    rogue_priv_pem, rogue_pub_pem = rogue_keys

    valid_cert = _make_certificate(ca_priv_pem, server_pub_pem)

    # 1. Signed by an untrusted / rogue CA
    forged_cert = _make_certificate(rogue_priv_pem, rogue_pub_pem)
    ok, msg = verify_certificate(forged_cert, ca_pub_pem)
    assert ok is False
    assert "Invalid CA signature" in msg

    # 2. MITM swaps public_key_pem inside a valid CA-signed certificate
    mitm_cert = {**valid_cert, "public_key_pem": rogue_pub_pem.decode("ascii")}
    ok, msg = verify_certificate(mitm_cert, ca_pub_pem)
    assert ok is False
    assert "Invalid CA signature" in msg

    # 3. Tampered subject or expiration date after CA signing
    tampered_exp = {
        **valid_cert,
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=9999)).isoformat(),
    }
    ok, msg = verify_certificate(tampered_exp, ca_pub_pem)
    assert ok is False
    assert "Invalid CA signature" in msg


def test_verify_certificate_rejects_subject_time_and_schema_errors(
    ca_keys: tuple[bytes, bytes],
    server_keys: tuple[bytes, bytes],
):
    ca_priv_pem, ca_pub_pem = ca_keys
    _, server_pub_pem = server_keys
    now = datetime.now(timezone.utc)

    valid_cert = _make_certificate(ca_priv_pem, server_pub_pem, subject="cipherlink-server")

    # Subject mismatch
    ok, msg = verify_certificate(valid_cert, ca_pub_pem, expected_subj="wrong-server")
    assert ok is False
    assert "Subject mismatch" in msg

    # Expired certificate
    expired_cert = _make_certificate(
        ca_priv_pem,
        server_pub_pem,
        issued_at=now - timedelta(days=10),
        expires_at=now - timedelta(days=1),
    )
    ok, msg = verify_certificate(expired_cert, ca_pub_pem)
    assert ok is False
    assert "expired" in msg.lower()

    # Not-yet-activated certificate (issued_at in the future)
    future_cert = _make_certificate(
        ca_priv_pem,
        server_pub_pem,
        issued_at=now + timedelta(days=1),
        expires_at=now + timedelta(days=30),
    )
    ok, msg = verify_certificate(future_cert, ca_pub_pem)
    assert ok is False
    assert "not been activated" in msg.lower()

    # Naive timestamps (missing timezone info)
    naive_now = datetime.now()
    naive_cert = _make_certificate(
        ca_priv_pem,
        server_pub_pem,
        issued_at=naive_now - timedelta(days=1),
        expires_at=naive_now + timedelta(days=30),
    )
    ok, msg = verify_certificate(naive_cert, ca_pub_pem)
    assert ok is False
    assert "time info" in msg.lower()

    # Missing required fields / non-dict
    incomplete = {k: v for k, v in valid_cert.items() if k != "ca_signature_b64"}
    ok, msg = verify_certificate(incomplete, ca_pub_pem)
    assert ok is False
    assert "missing required fields" in msg.lower()

    ok, _ = verify_certificate("not-a-dict", ca_pub_pem)  # type: ignore[arg-type]
    assert ok is False

    # Malformed metadata (bad base64 signature, bad public_key_pem, bad ISO date)
    bad_b64 = {**valid_cert, "ca_signature_b64": "!!!not-base64!!!"}
    ok, msg = verify_certificate(bad_b64, ca_pub_pem)
    assert ok is False
    assert "Incorrect Metadata" in msg

    bad_pem = {**valid_cert, "public_key_pem": "not-a-valid-rsa-key"}
    ok, msg = verify_certificate(bad_pem, ca_pub_pem)
    assert ok is False
    assert "Incorrect Metadata" in msg

    bad_date = {**valid_cert, "issued_at": "not-a-date"}
    ok, msg = verify_certificate(bad_date, ca_pub_pem)
    assert ok is False
    assert "Incorrect Metadata" in msg
