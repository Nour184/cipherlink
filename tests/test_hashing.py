import hashlib

import pytest

from src.ciphers.hashing import compute_file_hash, compute_hash, verify_hash

MESSAGE = b"Hello World"
SHA256_HELLO = hashlib.sha256(MESSAGE).hexdigest()
MD5_HELLO = hashlib.md5(MESSAGE).hexdigest()


# compute_hash

def test_compute_hash_sha256_default():
    assert compute_hash(MESSAGE) == SHA256_HELLO


def test_compute_hash_md5():
    assert compute_hash(MESSAGE, "MD5") == MD5_HELLO


def test_compute_hash_algorithm_name_is_case_insensitive():
    assert compute_hash(MESSAGE, "sha-256") == SHA256_HELLO


def test_compute_hash_accepts_bytearray():
    assert compute_hash(bytearray(MESSAGE)) == SHA256_HELLO


@pytest.mark.parametrize("bad_data", ["Hello World", 123, None])
def test_compute_hash_rejects_non_bytes(bad_data):
    with pytest.raises(ValueError):
        compute_hash(bad_data)


@pytest.mark.parametrize("bad_algorithm", ["SHA-1", "", None, 256])
def test_compute_hash_rejects_bad_algorithm(bad_algorithm):
    with pytest.raises(ValueError):
        compute_hash(MESSAGE, bad_algorithm)


# verify_hash

def test_verify_hash_accepts_correct_digest():
    assert verify_hash(MESSAGE, SHA256_HELLO) is True


def test_verify_hash_accepts_md5_digest():
    assert verify_hash(MESSAGE, MD5_HELLO, "MD5") is True


def test_verify_hash_ignores_case_and_whitespace():
    assert verify_hash(MESSAGE, "  " + SHA256_HELLO.upper() + "\n") is True


def test_verify_hash_rejects_modified_message():
    assert verify_hash(b"Hello Nour", SHA256_HELLO) is False


@pytest.mark.parametrize("bad_digest", ["", "abc", "é" * 64, None, 123])
def test_verify_hash_rejects_bad_digest(bad_digest):
    assert verify_hash(MESSAGE, bad_digest) is False


def test_verify_hash_rejects_non_bytes_data():
    with pytest.raises(ValueError):
        verify_hash("Hello World", SHA256_HELLO)


# compute_file_hash

@pytest.fixture
def sample_file(tmp_path):
    path = tmp_path / "sample.txt"
    path.write_bytes(MESSAGE)
    return path


def test_file_hash_matches_bytes_hash(sample_file):
    assert compute_file_hash(sample_file) == SHA256_HELLO


def test_file_hash_accepts_str_path(sample_file):
    assert compute_file_hash(str(sample_file)) == SHA256_HELLO


def test_file_hash_md5(sample_file):
    assert compute_file_hash(sample_file, algorithm="MD5") == MD5_HELLO


def test_file_hash_same_for_any_chunk_size(tmp_path):
    path = tmp_path / "big.bin"
    data = bytes(range(256)) * 1000  # 256 KB, spans many chunks
    path.write_bytes(data)

    expected = compute_hash(data)
    for size in (1, 7, 4096, 1024 * 1024):
        assert compute_file_hash(path, chunk_size=size) == expected


def test_file_hash_empty_file(tmp_path):
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    assert compute_file_hash(path) == hashlib.sha256(b"").hexdigest()


def test_file_hash_changes_when_file_changes(sample_file):
    original = compute_file_hash(sample_file)
    sample_file.write_bytes(b"Modified content")
    assert compute_file_hash(sample_file) != original


@pytest.mark.parametrize("bad_size", [0, -1, 1.5, True, "4096"])
def test_file_hash_rejects_bad_chunk_size(sample_file, bad_size):
    with pytest.raises(ValueError):
        compute_file_hash(sample_file, chunk_size=bad_size)


def test_file_hash_rejects_bad_algorithm(sample_file):
    with pytest.raises(ValueError):
        compute_file_hash(sample_file, algorithm="SHA-1")


def test_file_hash_rejects_bad_path_type():
    with pytest.raises(ValueError):
        compute_file_hash(123)


def test_file_hash_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        compute_file_hash(tmp_path / "does_not_exist.txt")
