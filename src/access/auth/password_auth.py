import json
import os
from datetime import datetime, timezone
from typing import Any
from pathlib import Path

from src.ciphers.hashing import compute_hash, verify_hash
from src.constants import USERS_DB_PATH, SALT_SIZE

"""Hash a password with a random salt using the suite's hashing module. Returns (salt_hex, hash_hex)."""
def hash_password(password: str) -> tuple[str, str]:

    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non empty string.")
    
    salt = os.urandom(SALT_SIZE) #pulls randomness from unpredictable hardware and OS events (like device interrupts, mouse movements,..etc)
    hash_b16 = compute_hash(salt + password.encode('utf-8'), algorithm="SHA-256")
    return salt.hex(), hash_b16


"""Verify a plaintext password against its stored salt and SHA-256 password."""
def verify_password(password: str, salt_b16: str, stored_hash_b16: str) -> bool:
    
    if not isinstance(password, str) or not password:
        return False
    try:
        salt = bytes.fromhex(salt_b16)
    except ValueError:
        return False

    state = verify_hash(salt + password.encode("utf-8"), stored_hash_b16, algorithm="SHA-256")
    return state


