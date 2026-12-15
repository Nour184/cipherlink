"""Generate static Local CA keys, server keys, and a CA-signed server certificate
in CERTS_DIR (keystore/certificates/).

Usage (from project root):
    python scripts/populate_certs.py
    python scripts/populate_certs.py --force
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.access.auth.certificate_auth import dict_to_standard_bytes, sign_bytes
from src.access.key_management import KeyManager
from src.constants import CERTS_DIR, RSA_KEY_SIZE
from src.network.protocol import encode_base64

SERVER_SUBJECT = "cipherlink-server"
CA_ISSUER = "CipherLink-Local-CA"
VALID_DAYS = 365


def populate_certs(force: bool = False) -> None:
    CERTS_DIR.mkdir(parents=True, exist_ok=True)

    output_files = {
        "ca_private": CERTS_DIR / "ca_private.pem",
        "ca_public": CERTS_DIR / "ca_public.pem",
        "server_private": CERTS_DIR / "server_private.pem",
        "server_public": CERTS_DIR / "server_public.pem",
        "server_cert": CERTS_DIR / "server_cert.json",
    }

    if not force and all(path.exists() for path in output_files.values()):
        print(f"[SKIP] Certificates already exist in {CERTS_DIR}. Use --force to regenerate.")
        return

    ca_priv_pem, ca_pub_pem = KeyManager.generate_rsa_key(RSA_KEY_SIZE)
    server_priv_pem, server_pub_pem = KeyManager.generate_rsa_key(RSA_KEY_SIZE)

    now = datetime.now(timezone.utc)
    cert_body = {
        "subject": SERVER_SUBJECT,
        "issuer": CA_ISSUER,
        "public_key_pem": server_pub_pem.decode("ascii"),
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=VALID_DAYS)).isoformat(),
    }

    canonical_bytes = dict_to_standard_bytes(cert_body)
    signature = sign_bytes(canonical_bytes, ca_priv_pem)

    server_cert = {
        **cert_body,
        "ca_signature_b64": encode_base64(signature),
    }

    KeyManager.save_rsa_keypair("ca", ca_priv_pem, ca_pub_pem, directory=CERTS_DIR)
    KeyManager.save_rsa_keypair("server", server_priv_pem, server_pub_pem, directory=CERTS_DIR)
    output_files["server_cert"].write_text(
        json.dumps(server_cert, indent=2), encoding="utf-8"
    )

    print(f"[OK] Generated CA & server certificates in {CERTS_DIR}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Populate static PKI certificates.")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing keys and certificates.",
    )
    args = parser.parse_args()
    populate_certs(force=args.force)


if __name__ == "__main__":
    main()