import queue
from Crypto.Random import get_random_bytes
from src.ciphers.block_cipher import encrypt_aes, decrypt_aes, EncryptionWorker

key = get_random_bytes(16)
message = b"hi nourhan"

result = encrypt_aes(message, key)

print("Original message:", message)
print("Nonce:", result["nonce"].hex())
print("Ciphertext:", result["ciphertext"].hex())
print("Tag:", result["tag"].hex())

decrypted = decrypt_aes(
    result["ciphertext"],
    key,
    result["nonce"],
    result["tag"]
)

print("Decrypted message:", decrypted)

assert decrypted == message

print("Decryption test: Passed")


# Test decryption with a wrong key
wrong_key = get_random_bytes(16)

try:
    decrypt_aes(
        result["ciphertext"],
        wrong_key,
        result["nonce"],
        result["tag"]
    )
except ValueError:
    print("Wrong key test: Passed")
else:
    raise AssertionError("Wrong key was accepted")

# Test modified ciphertext
tampered = bytearray(result["ciphertext"])
tampered[0] ^= 1

try:
    decrypt_aes(
        bytes(tampered),
        key,
        result["nonce"],
        result["tag"]
    )
except ValueError:
    print("Tampering test: Passed")
else:
    raise AssertionError("Tampered ciphertext was accepted")


# Test encrypting the same message twice
result2 = encrypt_aes(message, key)

assert result["nonce"] != result2["nonce"]
assert result["ciphertext"] != result2["ciphertext"]

print("Fresh nonce test: Passed")



# Test threaded encryption
plaintext_queue = queue.Queue()
ciphertext_queue = queue.Queue()

worker = EncryptionWorker(
    plaintext_queue,
    ciphertext_queue,
    key
)

worker.start()

messages = [b"Hello", b"How are you?", b"Bye"]

for msg in messages:
    plaintext_queue.put(msg)

plaintext_queue.put(None)

worker.join(timeout=5)
assert not worker.is_alive()

nonces = set()

for msg in messages:
    nonce, ciphertext, tag = ciphertext_queue.get(timeout=2)

    decrypted = decrypt_aes(
        ciphertext, key, nonce, tag
    )

    assert decrypted == msg
    assert nonce not in nonces
    nonces.add(nonce)

    print("Threaded message:", decrypted)

print("EncryptionWorker test: Passed")


# Test missing key
try:
    EncryptionWorker(plaintext_queue, ciphertext_queue, None)
except ValueError:
    print("Missing key test: Passed")
else:
    raise AssertionError("Missing key was accepted")


# Test invalid key length
try:
    EncryptionWorker(plaintext_queue, ciphertext_queue, b"123")
except ValueError:
    print("Invalid key length test: Passed")
else:
    raise AssertionError("Invalid key length was accepted")


# Test omitted key argument
try:
    EncryptionWorker(plaintext_queue, ciphertext_queue)
except TypeError:
    print("Required key test: Passed")
else:
    raise AssertionError("Key argument was not required")