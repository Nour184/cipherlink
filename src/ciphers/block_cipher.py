import threading
import queue
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES


def encrypt_aes(plaintext: bytes, key: bytes) -> dict:
    """Encrypt plaintext using AES-EAX mode."""

    cipher = AES.new(key, AES.MODE_EAX)

    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    return {
        "nonce": cipher.nonce,
        "ciphertext": ciphertext,
        "tag": tag
    }



def decrypt_aes(
    ciphertext: bytes,
    key: bytes,
    nonce: bytes,
    tag: bytes
) -> bytes:
    """Decrypt ciphertext and verify its authentication tag."""

    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    return plaintext


class EncryptionWorker(threading.Thread):

    def __init__(
        self,
        plaintext_queue: queue.Queue,
        ciphertext_queue: queue.Queue,
        key: bytes | None = None
    ):
        super().__init__()

        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = get_random_bytes(16) if key is None else key

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()

            if plaintext is None:
                break

            result = encrypt_aes(plaintext, self.key)

            self.ciphertext_queue.put((
                result["nonce"],
                result["ciphertext"],
                result["tag"]
            ))
