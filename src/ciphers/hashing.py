"""Hashing helpers: SHA-256 / MD5 digests and integrity checks.

MD5 is only here for compatibility with older tools. It is broken against
deliberate tampering, so use SHA-256 for anything security related.
"""

import hashlib
import hmac
import os
from pathlib import Path

_ALGORITHMS = {
    "SHA-256": hashlib.sha256,
    "MD5": hashlib.md5,
}

DEFAULT_CHUNK_SIZE = 4096


def _get_hasher(algorithm: str):
    """Return the hashlib constructor for an algorithm name, or raise ValueError."""
    if not isinstance(algorithm, str):
        raise ValueError("algorithm must be a string")

    hasher = _ALGORITHMS.get(algorithm.strip().upper())
    if hasher is None:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    return hasher


def compute_hash(data: bytes, algorithm: str = "SHA-256") -> str:
    """Return the hex digest of data."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("data must be bytes")

    return _get_hasher(algorithm)(data).hexdigest()


def verify_hash(data: bytes, expected_digest: str, algorithm: str = "SHA-256") -> bool:
    """Return True if data hashes to expected_digest (constant-time compare)."""
    actual = compute_hash(data, algorithm)  # validates data and algorithm first

    if not isinstance(expected_digest, str):
        return False

    expected = expected_digest.strip().lower()
    if not expected.isascii():
        return False

    return hmac.compare_digest(actual, expected)


def compute_file_hash(
    file_path: str | os.PathLike,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    algorithm: str = "SHA-256",
) -> str:
    """Compute a file hash without loading the entire file into memory."""
    if not isinstance(file_path, (str, os.PathLike)):
        raise ValueError("file_path must be a str or Path")

    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    hash_obj = _get_hasher(algorithm)()

    with Path(file_path).open("rb") as file:
        while chunk := file.read(chunk_size):
            hash_obj.update(chunk)

    return hash_obj.hexdigest()
