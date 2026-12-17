"""Public Key Cryptosystem Module (RSA).

Every user owns a key PAIR:
  * public key  - shared with everyone; used to ENCRYPT data for you and to VERIFY your signatures
  * private key - kept secret; used to DECRYPT and to SIGN

We never use "textbook" RSA (m^e mod n): it is deterministic and malleable. Instead:
  * OAEP padding with SHA-256 for encryption   (PKCS #1 v2.2, RFC 8017)
  * PSS  padding with SHA-256 for signatures

RSA can only encrypt a few bytes (190 bytes for a 2048-bit key with OAEP-SHA256), so
`hybrid_encrypt` uses RSA to wrap a random AES-256 key and the block cipher module
(AES-EAX) to encrypt the data. This is how real protocols (TLS, PGP) use RSA.

Saving, loading and listing key files, fingerprints and known_hosts belong to
src/access/key_management.py (KeyManager).
"""

from __future__ import annotations

import struct

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import RsaKey
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

from src.ciphers.block_cipher import decrypt_aes, encrypt_aes
from src.constants import RSA_KEY_SIZE, RSA_MIN_KEY_SIZE

_SESSION_KEY_SIZE = 32       # AES-256 key used by hybrid encryption
_NONCE_SIZE = 16             # AES-EAX nonce produced by block_cipher.encrypt_aes
_TAG_SIZE = 16               # AES-EAX authentication tag
_LEN_FORMAT = ">H"           # 2-byte length of the RSA-wrapped key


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

    Format: len(wrapped) [2 bytes] | RSA-OAEP(AES key) | nonce [16] | tag [16] | AES-EAX ciphertext
    """
    session_key = get_random_bytes(_SESSION_KEY_SIZE)
    wrapped = rsa_encrypt(public, session_key)
    sealed = encrypt_aes(plaintext, session_key)
    return (struct.pack(_LEN_FORMAT, len(wrapped)) + wrapped
            + sealed["nonce"] + sealed["tag"] + sealed["ciphertext"])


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
    session_key = rsa_decrypt(private, blob[head:head + wrapped_len])
    rest = blob[head + wrapped_len:]
    nonce, tag, ciphertext = rest[:_NONCE_SIZE], rest[_NONCE_SIZE:_NONCE_SIZE + _TAG_SIZE], rest[_NONCE_SIZE + _TAG_SIZE:]
    try:
        return decrypt_aes(ciphertext, session_key, nonce, tag)
    except ValueError as exc:
        raise IntegrityError("The ciphertext was modified or is incomplete") from exc
