import queue

import pytest
from Crypto.Random import get_random_bytes

from src.ciphers.block_cipher import EncryptionWorker, decrypt_aes, encrypt_aes

MESSAGE = b"hi nourhan"


@pytest.fixture
def key():
    return get_random_bytes(16)


def _decrypt(result, key):
    return decrypt_aes(result["ciphertext"], key, result["nonce"], result["tag"])


# encrypt_aes / decrypt_aes

@pytest.mark.parametrize("size", [16, 24, 32])
def test_round_trip_all_key_sizes(size):
    k = get_random_bytes(size)
    assert _decrypt(encrypt_aes(MESSAGE, k), k) == MESSAGE


def test_round_trip_empty_message(key):
    assert _decrypt(encrypt_aes(b"", key), key) == b""


def test_ciphertext_is_not_plaintext(key):
    assert encrypt_aes(MESSAGE, key)["ciphertext"] != MESSAGE


def test_fresh_nonce_each_time(key):
    first = encrypt_aes(MESSAGE, key)
    second = encrypt_aes(MESSAGE, key)
    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]


def test_wrong_key_rejected(key):
    result = encrypt_aes(MESSAGE, key)
    with pytest.raises(ValueError):
        _decrypt(result, get_random_bytes(16))


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "tag"])
def test_tampering_rejected(key, field):
    result = encrypt_aes(MESSAGE, key)
    tampered = bytearray(result[field])
    tampered[0] ^= 1
    result[field] = bytes(tampered)
    with pytest.raises(ValueError):
        _decrypt(result, key)


@pytest.mark.parametrize("bad_key", [None, "0123456789abcdef", b"123", b"x" * 17])
def test_encrypt_rejects_bad_key(bad_key):
    with pytest.raises(ValueError):
        encrypt_aes(MESSAGE, bad_key)


@pytest.mark.parametrize("bad_plaintext", ["text", None, 123])
def test_encrypt_rejects_non_bytes_plaintext(key, bad_plaintext):
    with pytest.raises(ValueError):
        encrypt_aes(bad_plaintext, key)


def test_decrypt_rejects_bad_key(key):
    result = encrypt_aes(MESSAGE, key)
    with pytest.raises(ValueError):
        _decrypt(result, b"short")


def test_decrypt_rejects_non_bytes_inputs(key):
    result = encrypt_aes(MESSAGE, key)
    with pytest.raises(ValueError):
        decrypt_aes("not bytes", key, result["nonce"], result["tag"])
    with pytest.raises(ValueError):
        decrypt_aes(result["ciphertext"], key, None, result["tag"])
    with pytest.raises(ValueError):
        decrypt_aes(result["ciphertext"], key, b"", result["tag"])


# EncryptionWorker

@pytest.fixture
def queues():
    return queue.Queue(), queue.Queue()


def test_worker_encrypts_in_order(key, queues):
    plaintext_queue, ciphertext_queue = queues
    worker = EncryptionWorker(plaintext_queue, ciphertext_queue, key)
    worker.start()

    messages = [b"Hello", b"How are you?", b"Bye"]
    for msg in messages:
        plaintext_queue.put(msg)
    worker.stop()

    worker.join(timeout=5)
    assert not worker.is_alive()

    nonces = set()
    for msg in messages:
        nonce, ciphertext, tag = ciphertext_queue.get(timeout=2)
        assert decrypt_aes(ciphertext, key, nonce, tag) == msg
        assert nonce not in nonces
        nonces.add(nonce)

    assert ciphertext_queue.empty()
    assert worker.errors == []


def test_worker_marks_items_done(key, queues):
    plaintext_queue, ciphertext_queue = queues
    worker = EncryptionWorker(plaintext_queue, ciphertext_queue, key)
    worker.start()

    plaintext_queue.put(b"one")
    plaintext_queue.put(b"two")
    plaintext_queue.join()  # would hang forever without task_done()

    worker.stop()
    worker.join(timeout=5)
    assert not worker.is_alive()


def test_worker_survives_bad_item(key, queues):
    plaintext_queue, ciphertext_queue = queues
    worker = EncryptionWorker(plaintext_queue, ciphertext_queue, key)
    worker.start()

    plaintext_queue.put("not bytes")
    plaintext_queue.put(b"still works")
    worker.stop()
    worker.join(timeout=5)

    assert not worker.is_alive()
    assert len(worker.errors) == 1
    assert isinstance(worker.errors[0], ValueError)

    nonce, ciphertext, tag = ciphertext_queue.get(timeout=2)
    assert decrypt_aes(ciphertext, key, nonce, tag) == b"still works"


def test_worker_is_daemon(key, queues):
    assert EncryptionWorker(*queues, key).daemon


def test_worker_accepts_bytearray_key(key, queues):
    EncryptionWorker(*queues, bytearray(key))


@pytest.mark.parametrize("bad_key", [None, "0123456789abcdef", b"123"])
def test_worker_rejects_bad_key(queues, bad_key):
    with pytest.raises(ValueError):
        EncryptionWorker(*queues, bad_key)


def test_worker_requires_key_argument(queues):
    with pytest.raises(ValueError):
        EncryptionWorker(queue.Queue(), queue.Queue())