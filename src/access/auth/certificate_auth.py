import json
from typing import Any
from datetime import datetime, timedelta, timezone

from src.access.key_management import KeyManager
from src.ciphers.public_key import sign, verify 
from src.network.protocol import decode_base64

""" Used by the server to sign the client's random nonce during SERVER_MATE. """
def sign_bytes(data: bytes, priv_key: Any, passphrase: str |None = None) -> bytes:

    key = ( KeyManager.import_rsa_key(priv_key, passphrase=passphrase) if isinstance(priv_key, (bytes, str))
            else priv_key)
    return sign(key, data)

""" Checks whether signature was genuinely created over data by the private key matching public_key_pem. """
def signature_verification(data: bytes, signature: bytes, pub_key: Any) -> bool:
    try:
        k = KeyManager.import_rsa_key(pub_key) if isinstance(pub_key, (bytes, str)) else pub_key
    except(TypeError, ValueError):
        return False
    return verify(k, data, signature)

""" helper func """
def dict_to_standard_bytes(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


""" Called by the client when SERVER_MATE arrives to decide whether to trust the server's certificate. """
def verify_certificate(certificate: dict[str, Any], CA_pub_key: Any, expected_subj: str | None = None) -> tuple[bool, str]:
    
    expec_fields = (
        "subject", "issuer", "public_key_pem", "issued_at", "expires_at", "ca_signature_b64",
    )
    if not isinstance(certificate, dict) or any(field not in certificate for field in expec_fields):
        return False, "Certificate is missing required fields."
    if expected_subj is not None and certificate["subject"] != expected_subj:
        return False, f"Subject mismatch: expected '{expected_subj}'but found '{certificate['subject']}'."
    try:
        issued_at = datetime.fromisoformat(certificate["issued_at"])
        expires_at = datetime.fromisoformat(certificate["expires_at"])
        signature = decode_base64(certificate["ca_signature_b64"])
        KeyManager.import_rsa_key(certificate["public_key_pem"])
        if issued_at.tzinfo is None or expires_at.tzinfo is None:
            return False, "Certificate doesn't include time info"
    except (ValueError, TypeError) as exc:
        return False, "Incorrect Metadata of certificate."
    
    time = datetime.now(timezone.utc)
    if time < issued_at:
        return False, "Certificate has not been activated yet"
    if expires_at < time:
        return False, "Certificate is expired."
    
    certificate_temp = {
        "subject": certificate["subject"],
        "issuer": certificate["issuer"],
        "public_key_pem": certificate["public_key_pem"],
        "issued_at": certificate["issued_at"],
        "expires_at": certificate["expires_at"]
    }
    state = signature_verification(dict_to_standard_bytes(certificate_temp), signature, CA_pub_key)
    if not state: 
        return False, "Invalid CA signature (certificate may be forged or tampered)."
    
    return True, "Valid Certificate."
