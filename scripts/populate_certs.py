"""Generate static Local CA keys, server keys, and a CA-signed server certificate
in CERTS_DIR (keystore/certificates/).

Usage (from project root):
    python scripts/populate_certs.py
    python scripts/populate_certs.py --force
"""

import argparse
import base64
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from src.constants import CERTS_DIR, RSA_KEY_SIZE

SERVER_SUBJECT = "cipherlink-server"
CA_ISSUER = "CipherLink-Local-CA"
VALID_DAYS = 365


def _write_private_key(path: Path, pem_bytes: bytes) -> None:
    path.write_bytes(pem_bytes)
    try:
        path.chmod(0o600)
    except OSError:
        pass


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

    ca_key = RSA.generate(RSA_KEY_SIZE)
    server_key = RSA.generate(RSA_KEY_SIZE)
    server_pub_pem = server_key.publickey().export_key(format="PEM")

    now = datetime.now(timezone.utc)
    cert_body = {
        "subject": SERVER_SUBJECT,
        "issuer": CA_ISSUER,
        "public_key_pem": server_pub_pem.decode("ascii"),
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=VALID_DAYS)).isoformat(),
    }

    canonical_bytes = json.dumps(
        cert_body, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    signature = pss.new(ca_key).sign(SHA256.new(canonical_bytes))

    server_cert = {
        **cert_body,
        "ca_signature_b64": base64.b64encode(signature).decode("ascii"),
    }

    _write_private_key(output_files["ca_private"], ca_key.export_key(format="PEM"))
    output_files["ca_public"].write_bytes(ca_key.publickey().export_key(format="PEM"))
    _write_private_key(output_files["server_private"], server_key.export_key(format="PEM"))
    output_files["server_public"].write_bytes(server_pub_pem)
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