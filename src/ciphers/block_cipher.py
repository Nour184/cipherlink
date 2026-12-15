"""AES-EAX authenticated encryption and a background encryption worker."""

import queue
import threading

from Crypto.Cipher import AES


VALID_KEY_SIZES = (16, 24, 32)  # AES-128, AES-192, AES-256


def _check_bytes(value, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError(f"{name} must be bytes")
    return bytes(value)


def _check_key(key) -> bytes:
    key = _check_bytes(key, "AES key")
    if len(key) not in VALID_KEY_SIZES:
        raise ValueError("AES key must be 16, 24 or 32 bytes long")
    return key


def encrypt_aes(plaintext: bytes, key: bytes) -> dict:
    """Encrypt plaintext using AES-EAX. A fresh random nonce is used every call."""
    plaintext = _check_bytes(plaintext, "plaintext")
    key = _check_key(key)

    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return {
        "nonce": cipher.nonce,
        "ciphertext": ciphertext,
        "tag": tag,
    }


def decrypt_aes(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
    """Decrypt ciphertext and verify its tag.

    Raises ValueError on bad input, a wrong key, or tampered data.
    """
    ciphertext = _check_bytes(ciphertext, "ciphertext")
    key = _check_key(key)
    nonce = _check_bytes(nonce, "nonce")
    tag = _check_bytes(tag, "tag")

    if not nonce:
        raise ValueError("nonce must not be empty")
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


class EncryptionWorker(threading.Thread):
    """Reads plaintexts from one queue and puts (nonce, ciphertext, tag) on another.

    Put None on plaintext_queue (or call stop()) to shut it down.
    An item that fails to encrypt is skipped and its error is kept in self.errors,
    so one bad item never kills the thread.
    """

    def __init__(self, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue, key: bytes | None = None):
        super().__init__(daemon=True)
        if key is None:
            raise ValueError("AES key is required")
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = _check_key(key)
        self.errors: list[Exception] = []

    def stop(self) -> None:
        self.plaintext_queue.put(None)

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            try:
                if plaintext is None:
                    break

                result = encrypt_aes(plaintext, self.key)
                self.ciphertext_queue.put(
                    (result["nonce"], result["ciphertext"], result["tag"])
                )
            except Exception as exc:  # keep the worker alive on a bad item
                self.errors.append(exc)
            finally:
                self.plaintext_queue.task_done()
