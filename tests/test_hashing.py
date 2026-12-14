from pathlib import Path
from tempfile import TemporaryDirectory
from src.ciphers.hashing import compute_hash, verify_hash, compute_file_hash

with TemporaryDirectory() as folder:
    file_path = Path(folder) / "sample.txt"

    file_path.write_bytes(b"Hello World")

    original_hash = compute_file_hash(file_path)

    print("File hash:", original_hash)

    print("Original file:", 
          compute_file_hash(file_path) == original_hash)

    file_path.write_bytes(b"Modified content")

    print("Modified file:",
          compute_file_hash(file_path) == original_hash)

    assert original_hash == compute_hash(b"Hello World")
    assert compute_file_hash(file_path) != original_hash