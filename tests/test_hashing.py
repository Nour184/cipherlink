from src.ciphers.hashing import compute_hash, verify_hash

message = b"Hello World"

digest = compute_hash(message)

print("Hash:", digest)

print("Original message:", verify_hash(message, digest))

print("Modified message:", verify_hash(b"Hello Nour", digest))
