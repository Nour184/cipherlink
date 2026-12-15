"""Public Key Cryptosystem Module (RSA).

Every user owns a key PAIR:
  * public key  - shared with everyone; used to ENCRYPT data for you and to VERIFY your signatures
  * private key - kept secret; used to DECRYPT and to SIGN

We never use "textbook" RSA (m^e mod n): it is deterministic and malleable. Instead:
  * OAEP padding with SHA-256 for encryption   (PKCS #1 v2.2, RFC 8017)
  * PSS  padding with SHA-256 for signatures

RSA can only encrypt a few bytes (190 bytes for a 2048-bit key with OAEP-SHA256), so
`hybrid_encrypt` uses RSA to wrap a random AES-256 key and AES-GCM to encrypt the data.
This is how real protocols (TLS, PGP) use RSA.

Key files are PEM. Private keys can be saved encrypted with a passphrase
(PKCS#8, scrypt + AES-256) inside keystore/keys/ (git-ignored).
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

from src.constants import KEYS_DIR, RSA_KEY_SIZE, RSA_MIN_KEY_SIZE

_SESSION_KEY_SIZE = 32       # AES-256 key used by hybrid encryption
_NONCE_SIZE = 12             # 96-bit GCM nonce (NIST SP 800-38D)
_TAG_SIZE = 16               # 128-bit GCM tag
_LEN_FORMAT = ">H"           # 2-byte length of the RSA-wrapped key
_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class WrongKeyError(ValueError):
    """The data was encrypted for a different RSA key pair."""


class IntegrityError(ValueError):
    """The ciphertext was modified, truncated or corrupted."""


class MalformedCiphertextError(ValueError):
    """The input is not a ciphertext produced by `hybrid_encrypt` for this key size."""


# ------------------------------------------------------------------ keys
def generate_keypair(bits: int = RSA_KEY_SIZE) -> RsaKey:
    """Generate a new RSA private key. Its public half is `key.publickey()`."""
    if bits < RSA_MIN_KEY_SIZE:
        raise ValueError(f"RSA keys shorter than {RSA_MIN_KEY_SIZE} bits are not secure")
    return RSA.generate(bits)


def export_public_key(key: RsaKey) -> bytes:
    """Public key as PEM (safe to share)."""
    return key.publickey().export_key(format="PEM")


def export_private_key(key: RsaKey, passphrase: str | None = None) -> bytes:
    """Private key as PEM. With a passphrase the PEM is encrypted (PKCS#8, scrypt + AES-256-CBC)."""
    if not key.has_private():
        raise ValueError("This is a public key; there is no private key to export")
    if passphrase:
        return key.export_key(format="PEM", passphrase=passphrase, pkcs=8,
                              protection="scryptAndAES256-CBC")
    return key.export_key(format="PEM")


def import_key(pem: bytes | str, passphrase: str | None = None) -> RsaKey:
    """Load a public or private key from PEM text.

    Raises ValueError if the text is not a key or the passphrase is wrong.
    """
    try:
        return RSA.import_key(pem, passphrase=passphrase)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Not a valid RSA key, or wrong passphrase") from exc


def fingerprint(key: RsaKey) -> str:
    """SHA-256 fingerprint of the PUBLIC key, e.g. 'SHA256:3f:a1:...'.

    Two people can read it to each other (or store it in known_hosts.json) to check
    that a public key really belongs to who they think.
    """
    digest = SHA256.new(key.publickey().export_key(format="DER")).hexdigest()
    return "SHA256:" + ":".join(digest[i:i + 2] for i in range(0, 32, 2))


# ------------------------------------------------------------------ key files (keystore/keys/)
def _check_name(name: str) -> str:
    if not _NAME_PATTERN.fullmatch(name or ""):
        raise ValueError("Key name may only use letters, digits, '-' and '_' (max 64 characters)")
    return name


def save_keypair(name: str, key: RsaKey, passphrase: str | None = None,
                 directory: Path | str = KEYS_DIR) -> tuple[Path, Path | None]:
    """Save `<name>_public.pem` (and `<name>_private.pem` if `key` is private) in `directory`.

    Returns (public_path, private_path or None). The private file is encrypted when a
    passphrase is given; keystore/keys/ is git-ignored so keys are never committed.
    """
    _check_name(name)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    public_path = directory / f"{name}_public.pem"
    public_path.write_bytes(export_public_key(key))
    private_path = None
    if key.has_private():
        private_path = directory / f"{name}_private.pem"
        private_path.write_bytes(export_private_key(key, passphrase))
        try:
            private_path.chmod(0o600)            # owner-only on Linux/macOS; ignored on Windows
        except OSError:
            pass
    return public_path, private_path


def load_key(path: Path | str, passphrase: str | None = None) -> RsaKey:
    """Load a key from a PEM file."""
    return import_key(Path(path).read_bytes(), passphrase)


def is_encrypted_pem(pem: bytes | str) -> bool:
    """True if the PEM private key needs a passphrase."""
    if isinstance(pem, str):
        pem = pem.encode()
    return b"ENCRYPTED" in pem


def list_saved_keys(directory: Path | str = KEYS_DIR) -> list[str]:
    """Names of the key pairs saved in `directory` (from their *_public.pem files)."""
    directory = Path(directory)
    if not directory.is_dir():
        return []
    return sorted(p.name[: -len("_public.pem")] for p in directory.glob("*_public.pem"))


# ------------------------------------------------------------------ RSA-OAEP (short data)
def max_message_size(key: RsaKey) -> int:
    """Largest plaintext RSA-OAEP-SHA256 can encrypt with this key (190 bytes for RSA-2048)."""
    return key.size_in_bytes() - 2 * SHA256.digest_size - 2


def rsa_encrypt(public: RsaKey, data: bytes) -> bytes:
    """Encrypt SHORT data (e.g. a session key) with the recipient's PUBLIC key."""
    if len(data) > max_message_size(public):
        raise ValueError(f"Data too long for RSA (max {max_message_size(public)} bytes); "
                         "use hybrid_encrypt for longer data")
    return PKCS1_OAEP.new(public.publickey(), hashAlgo=SHA256).encrypt(data)


def rsa_decrypt(private: RsaKey, ciphertext: bytes) -> bytes:
    """Decrypt with your PRIVATE key. Raises WrongKeyError if it was encrypted for another key."""
    if not private.has_private():
        raise ValueError("Decryption needs the private key")
    try:
        return PKCS1_OAEP.new(private, hashAlgo=SHA256).decrypt(ciphertext)
    except (ValueError, TypeError) as exc:
        raise WrongKeyError("Decryption failed: wrong private key or corrupted data") from exc


# ------------------------------------------------------------------ signatures (RSA-PSS)
def sign(private: RsaKey, data: bytes) -> bytes:
    """Sign `data` with your PRIVATE key (RSA-PSS over SHA-256)."""
    if not private.has_private():
        raise ValueError("Signing needs the private key")
    return pss.new(private).sign(SHA256.new(data))


def verify(public: RsaKey, data: bytes, signature: bytes) -> bool:
    """True if `signature` over `data` was made by the owner of `public`."""
    try:
        pss.new(public.publickey()).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------------ hybrid encryption (any size)
def hybrid_encrypt(public: RsaKey, plaintext: bytes) -> bytes:
    """Encrypt data of any size for the owner of `public`.

    Format: len(wrapped) [2 bytes] | RSA-OAEP(AES key) | nonce [12] | tag [16] | AES-GCM ciphertext
    The header (length + wrapped key) is authenticated as GCM associated data.
    """
    session_key = get_random_bytes(_SESSION_KEY_SIZE)
    wrapped = rsa_encrypt(public, session_key)
    header = struct.pack(_LEN_FORMAT, len(wrapped)) + wrapped
    nonce = get_random_bytes(_NONCE_SIZE)
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce, mac_len=_TAG_SIZE)
    cipher.update(header)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return header + nonce + tag + ciphertext


def hybrid_decrypt(private: RsaKey, blob: bytes) -> bytes:
    """Reverse of `hybrid_encrypt`.

    Raises MalformedCiphertextError (not our format / wrong key size),
    WrongKeyError (encrypted for another key pair) or IntegrityError (modified data).
    """
    head = struct.calcsize(_LEN_FORMAT)
    key_len = private.size_in_bytes()
    if len(blob) < head + key_len + _NONCE_SIZE + _TAG_SIZE:
        raise MalformedCiphertextError("Ciphertext is too short (was it copied completely?)")
    (wrapped_len,) = struct.unpack(_LEN_FORMAT, blob[:head])
    if wrapped_len != key_len:
        raise MalformedCiphertextError("This is not hybrid ciphertext for this key size")
    header = blob[:head + wrapped_len]
    session_key = rsa_decrypt(private, blob[head:head + wrapped_len])
    rest = blob[head + wrapped_len:]
    nonce, tag, ciphertext = rest[:_NONCE_SIZE], rest[_NONCE_SIZE:_NONCE_SIZE + _TAG_SIZE], rest[_NONCE_SIZE + _TAG_SIZE:]
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce, mac_len=_TAG_SIZE)
    cipher.update(header)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise IntegrityError("The ciphertext was modified or is incomplete") from exc
