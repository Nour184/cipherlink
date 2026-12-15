from pathlib import Path
import hashlib
import hmac

_ALGORITHMS = {
    "SHA-256": hashlib.sha256,
    "MD5": hashlib.md5,
}


def compute_hash(data: bytes, algorithm: str = "SHA-256") -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("data must be bytes")

    hasher = _ALGORITHMS.get(algorithm.upper())

    if hasher is None:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    return hasher(data).hexdigest()


def verify_hash(data: bytes, expected_digest: str, algorithm: str = "SHA-256") -> bool:
    if not isinstance(expected_digest, str):
        return False

    actual = compute_hash(data, algorithm)
    expected = expected_digest.strip().lower()

    if not expected.isascii():
        return False
    return hmac.compare_digest(actual, expected)


def compute_file_hash(
    file_path: Path,
    chunk_size: int = 4096,
    algorithm: str = "SHA-256"
) -> str:
    """Compute a file hash without loading the entire file into memory."""

    if chunk_size <= 0:
        raise ValueError("Chunk size must be positive")

    hasher = _ALGORITHMS.get(algorithm.upper())

    if hasher is None:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    hash_obj = hasher()

    with file_path.open("rb") as file:
        while chunk := file.read(chunk_size):
            hash_obj.update(chunk)

    return hash_obj.hexdigest()

