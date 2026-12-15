from pathlib import Path
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
import os
import re

from src.constants import KEYS_DIR

_VALID_FILENAME = re.compile(r"^[a-zA-Z0-9_-]+$")
def _is_valid_filename(name: str) -> bool:
    return bool(re.fullmatch(_VALID_FILENAME, name))

class KeyManager:
    def __init__(self):
        ...
   
    # ------------------=== Key Generation ===------------------=
    @classmethod
    def generate_aes_key(cls, key_size: int = 128) -> bytes:
        """Generate a CSPRNG AES key. Valid Sizes: 128, 192, 256
        Raises ValueError for unsupported sizes
        """
        if key_size not in (128, 192, 256):
            raise ValueError("Invalid AES key size, AES key can only be (128, 192, 256)")
        key_size_bytes = (int)(key_size / 8)
        return get_random_bytes(key_size_bytes)
    
    @classmethod
    def generate_rsa_key(cls, key_size: int = 2048) -> tuple[bytes, bytes]:
        """Generate an RSA key (private_pem, public_pem). Minimum 2048 bits.
        Raises ValueError for keys < 2048.
        """
        if key_size < 2048:
            raise ValueError("Weak RSA Key, choose values >= 2048")
        key = RSA.generate(key_size)
        private_pem = key.export_key()
        public_pem  = key.public_key().export_key()

        return private_pem, public_pem

    # ------------------=== Storage Security ===------------------=
    @classmethod 
    def save_aes_key(cls, name: str, key: bytes, passphrase: str, directory: Path = KEYS_DIR) -> Path:
        """Encrypt a symmetric key using PBKDF2-HMAC-SHA256 + AES-256-EAX and save to `<name>.skey.json`.
        Raises ValueError if passphrase is empty or name/key is invalid.
        """
        if not passphrase:
            raise ValueError("No passphrase provided. keys must be password protected at the drive.")
        if not _is_valid_filename(name):
            raise ValueError("invalid key name")
        salt = get_random_bytes(16)
        kek = PBKDF2(
                passphrase.encode('utf-8'),
                salt,
                dkLen=32,
                count=600_000,
                hmac_hash_module=SHA256
            )
        cipher = AES.new(kek, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(key)
    
        directory.mkdir(parents=True, exist_ok=True)
        file_name = name+".skey.json"
        file_path = directory / file_name
        fd = os.open(file_path, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600)

        # Write [16B salt][16B nonce][16B tag][ciphertext] with 0600 permissions
        with os.fdopen(fd, "wb") as f:
            f.write(salt+cipher.nonce+tag+ciphertext)
        return directory/file_name
    
    @classmethod
    def load_aes_key(cls, name:str, passphrase: str, directory: Path = KEYS_DIR) -> bytes:
        if not _is_valid_filename(name):
            raise ValueError("invalid key name")

        file_name = name+".skey.json"
        file_path = directory/file_name
        with open(file_path, "rb") as f:
            blob = f.read()

        salt, nonce, tag, ciphertext = blob[:16], blob[16:32], blob[32:48], blob[48:]
        kek = PBKDF2(
                passphrase.encode('utf-8'),
                salt,
                dkLen=32,
                count=600_000,
                hmac_hash_module=SHA256
                )
    

        # decrypt and raises 
        cipher = AES.new(kek, AES.MODE_EAX, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    @classmethod
    def save_rsa_keypair(
        cls,
        name: str,
        private_pem: bytes,
        public_pem: bytes,
        passphrase: str | None = None,
        directory: Path = KEYS_DIR,
    ) -> tuple[Path, Path]:
        """Save `<name>_private.pem` (PKCS#8 scrypt+AES-256 encrypted if passphrase is provided)
        and `<name>_public.pem` inside `directory` with 0600 permissions on the private key.
        """
        if not _is_valid_filename(name):
            raise ValueError("invalid key name")
        if passphrase is not None and not passphrase:
            raise ValueError("Passphrase cannot be empty; pass None to save unencrypted.")

        priv_key = RSA.import_key(private_pem)
        if not priv_key.has_private():
            raise ValueError("Provided private_pem does not contain a private key.")
        pub_key = RSA.import_key(public_pem)

        if passphrase is not None:
            priv_bytes = priv_key.export_key(
                format="PEM",
                passphrase=passphrase,
                pkcs=8,
                protection="scryptAndAES256-CBC",
            )
        else:
            priv_bytes = priv_key.export_key(format="PEM")

        pub_bytes = pub_key.public_key().export_key(format="PEM")

        directory.mkdir(parents=True, exist_ok=True)
        private_path = directory / f"{name}_private.pem"
        public_path = directory / f"{name}_public.pem"

        fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(priv_bytes)

        public_path.write_bytes(pub_bytes)
        return private_path, public_path

    @classmethod
    def load_rsa_private_key(
        cls,
        name: str,
        passphrase: str | None = None,
        directory: Path = KEYS_DIR,
    ) -> bytes:
        """Load and return decrypted RSA private key PEM bytes from `<name>_private.pem`."""
        if not _is_valid_filename(name):
            raise ValueError("invalid key name")

        private_path = directory / f"{name}_private.pem"
        pem_bytes = private_path.read_bytes()
        priv_key = RSA.import_key(pem_bytes, passphrase=passphrase)
        if not priv_key.has_private():
            raise ValueError("Loaded key does not contain a private component.")
        return priv_key.export_key(format="PEM")

    @classmethod
    def load_rsa_public_key(cls, name: str, directory: Path = KEYS_DIR) -> bytes:
        """Load and return RSA public key PEM bytes from `<name>_public.pem`."""
        if not _is_valid_filename(name):
            raise ValueError("invalid key name")

        public_path = directory / f"{name}_public.pem"
        pem_bytes = public_path.read_bytes()
        pub_key = RSA.import_key(pem_bytes)
        return pub_key.public_key().export_key(format="PEM")

    @classmethod
    def list_keys(cls, directory: Path = KEYS_DIR) -> list[dict]:
        """List stored symmetric and asymmetric keys in `directory`.
        Returns entries: {"name": str, "type": "symmetric" | "asymmetric", "encrypted": bool, "path": str}.
        """
        if not directory.exists():
            return []

        results: list[dict] = []
        asymmetric_files: dict[str, dict[str, Path]] = {}

        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if not entry.is_file():
                continue
            fname = entry.name
            if fname.endswith(".skey.json"):
                key_name = fname.removesuffix(".skey.json")
                results.append({
                    "name": key_name,
                    "type": "symmetric",
                    "encrypted": True,
                    "path": str(entry),
                })
            elif fname.endswith("_private.pem"):
                key_name = fname.removesuffix("_private.pem")
                asymmetric_files.setdefault(key_name, {})["private"] = entry
            elif fname.endswith("_public.pem"):
                key_name = fname.removesuffix("_public.pem")
                asymmetric_files.setdefault(key_name, {})["public"] = entry

        for key_name in sorted(asymmetric_files):
            files = asymmetric_files[key_name]
            priv_path = files.get("private")
            pub_path = files.get("public")
            encrypted = False
            if priv_path is not None:
                encrypted = b"ENCRYPTED PRIVATE KEY" in priv_path.read_bytes()
            primary_path = priv_path if priv_path is not None else pub_path
            results.append({
                "name": key_name,
                "type": "asymmetric",
                "encrypted": encrypted,
                "path": str(primary_path),
            })

        return results

    @classmethod
    def delete_key(cls, name: str, directory: Path = KEYS_DIR) -> bool:
        """Delete key file(s) for `name` (`.skey.json`, `_private.pem`, `_public.pem`).
        Returns True if at least one file was deleted, False if none existed.
        """
        if not _is_valid_filename(name):
            raise ValueError("invalid key name")

        candidates = [
            directory / f"{name}.skey.json",
            directory / f"{name}_private.pem",
            directory / f"{name}_public.pem",
        ]
        deleted = False
        for path in candidates:
            if path.is_file():
                path.unlink()
                deleted = True
        return deleted

    # ------------------=== Key Distribution ===------------------=
    @classmethod
    def get_key_fingerprint(cls, public_key_pem: bytes | str) -> str:
        """Return the SHA-256 hex digest of the DER-encoded RSA public key."""
        key = RSA.import_key(public_key_pem)
        der = key.public_key().export_key(format="DER")
        return SHA256.new(der).hexdigest()

    @classmethod
    def wrap_session_key(cls, session_key: bytes, recipient_public_key_pem: bytes | str) -> bytes:
        """Encrypt an AES session key with the peer's RSA public key using RSA-OAEP (SHA-256).
        Used by `client.py` before sending `KEY_EXCHANGE`.
        """
        if not isinstance(session_key, bytes) or len(session_key) not in (16, 24, 32):
            raise ValueError("Invalid AES session key: must be 16, 24, or 32 bytes.")

        pub_key = RSA.import_key(recipient_public_key_pem).public_key()
        cipher = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)
        return cipher.encrypt(session_key)

    @classmethod
    def unwrap_session_key(
        cls,
        wrapped_key: bytes,
        private_key_pem: bytes | str,
        passphrase: str | None = None,
    ) -> bytes:
        """Decrypt an RSA-OAEP (SHA-256) wrapped AES session key using the local RSA private key.
        Used by `server.py` upon receiving `KEY_EXCHANGE`.
        """
        if not isinstance(wrapped_key, bytes) or not wrapped_key:
            raise ValueError("Wrapped key must be non-empty bytes.")

        priv_key = RSA.import_key(private_key_pem, passphrase=passphrase)
        if not priv_key.has_private():
            raise ValueError("Provided key does not contain a private component.")

        cipher = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256)
        session_key = cipher.decrypt(wrapped_key)
        if len(session_key) not in (16, 24, 32):
            raise ValueError("Unwrapped session key has invalid AES key length.")
        return session_key


