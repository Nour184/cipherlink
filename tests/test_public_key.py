"""Tests for src/ciphers/public_key.py (RSA-OAEP, RSA-PSS, hybrid encryption, PEM files)."""

import pytest

from src.ciphers import public_key as pk


@pytest.fixture(scope="module")
def alice():
    return pk.generate_keypair()


@pytest.fixture(scope="module")
def bob():
    return pk.generate_keypair()


# --- key generation & PEM ---------------------------------------------------

def test_generate_keypair_default_size(alice):
    assert alice.size_in_bits() == 2048
    assert alice.has_private()
    assert not alice.publickey().has_private()


def test_short_keys_are_rejected():
    with pytest.raises(ValueError):
        pk.generate_keypair(1024)


def test_pem_roundtrip_public_and_private(alice):
    public_pem = pk.export_public_key(alice)
    assert b"PRIVATE" not in public_pem
    assert pk.import_key(public_pem) == alice.publickey()
    assert pk.import_key(pk.export_private_key(alice)) == alice


def test_encrypted_private_pem_needs_the_right_passphrase(alice):
    pem = pk.export_private_key(alice, "correct horse 42")
    assert pk.is_encrypted_pem(pem)
    assert pk.import_key(pem, "correct horse 42") == alice
    with pytest.raises(ValueError):
        pk.import_key(pem, "wrong passphrase")


def test_cannot_export_private_from_public_key(alice):
    with pytest.raises(ValueError):
        pk.export_private_key(alice.publickey())


def test_import_rejects_garbage():
    with pytest.raises(ValueError):
        pk.import_key(b"not a key")


def test_fingerprint_is_same_for_public_and_private_half(alice, bob):
    assert pk.fingerprint(alice) == pk.fingerprint(alice.publickey())
    assert pk.fingerprint(alice) != pk.fingerprint(bob)
    assert pk.fingerprint(alice).startswith("SHA256:")


# --- key files ----------------------------------------------------------------

def test_save_and_load_keypair(tmp_path, alice):
    pub_path, priv_path = pk.save_keypair("alice", alice, "pass1234", directory=tmp_path)
    assert pub_path.name == "alice_public.pem" and priv_path.name == "alice_private.pem"
    assert b"ENCRYPTED" in priv_path.read_bytes()            # private key never stored in clear
    assert pk.load_key(pub_path) == alice.publickey()
    assert pk.load_key(priv_path, "pass1234") == alice
    assert pk.list_saved_keys(tmp_path) == ["alice"]


def test_save_public_only(tmp_path, bob):
    pub_path, priv_path = pk.save_keypair("bob", bob.publickey(), directory=tmp_path)
    assert priv_path is None and pub_path.exists()


@pytest.mark.parametrize("name", ["", "../evil", "a/b", "x" * 65, "spa ce"])
def test_save_rejects_unsafe_names(tmp_path, alice, name):
    with pytest.raises(ValueError):
        pk.save_keypair(name, alice, "pass1234", directory=tmp_path)


# --- RSA-OAEP -------------------------------------------------------------------

def test_rsa_encrypt_decrypt(alice):
    secret = b"\x01" * 32
    ciphertext = pk.rsa_encrypt(alice.publickey(), secret)
    assert pk.rsa_decrypt(alice, ciphertext) == secret


def test_rsa_encryption_is_randomized(alice):
    assert pk.rsa_encrypt(alice, b"same") != pk.rsa_encrypt(alice, b"same")


def test_rsa_message_size_limit(alice):
    assert pk.max_message_size(alice) == 190
    pk.rsa_encrypt(alice, b"x" * 190)
    with pytest.raises(ValueError):
        pk.rsa_encrypt(alice, b"x" * 191)


def test_rsa_decrypt_with_wrong_key(alice, bob):
    ciphertext = pk.rsa_encrypt(alice, b"for alice only")
    with pytest.raises(pk.WrongKeyError):
        pk.rsa_decrypt(bob, ciphertext)


# --- signatures -------------------------------------------------------------------

def test_sign_and_verify(alice, bob):
    signature = pk.sign(alice, b"I owe Bob 10 EGP")
    assert pk.verify(alice.publickey(), b"I owe Bob 10 EGP", signature)
    assert not pk.verify(alice.publickey(), b"I owe Bob 1000 EGP", signature)   # changed message
    assert not pk.verify(bob.publickey(), b"I owe Bob 10 EGP", signature)       # other signer
    assert not pk.verify(alice.publickey(), b"I owe Bob 10 EGP", signature[:-1] + b"\x00")


def test_signing_needs_private_key(alice):
    with pytest.raises(ValueError):
        pk.sign(alice.publickey(), b"data")


# --- hybrid encryption ---------------------------------------------------------------

@pytest.mark.parametrize("size", [0, 1, 190, 191, 100_000])
def test_hybrid_roundtrip_any_size(alice, size):
    data = bytes(range(256)) * (size // 256) + bytes(size % 256)
    assert pk.hybrid_decrypt(alice, pk.hybrid_encrypt(alice.publickey(), data)) == data


def test_hybrid_detects_tampering(alice):
    blob = bytearray(pk.hybrid_encrypt(alice, b"transfer 100 EGP"))
    blob[-1] ^= 0x01
    with pytest.raises(pk.IntegrityError):
        pk.hybrid_decrypt(alice, bytes(blob))


def test_hybrid_detects_truncation_and_wrong_format(alice):
    blob = pk.hybrid_encrypt(alice, b"hello")
    with pytest.raises(pk.MalformedCiphertextError):
        pk.hybrid_decrypt(alice, blob[:100])
    with pytest.raises(pk.MalformedCiphertextError):
        pk.hybrid_decrypt(alice, pk.sign(alice, b"a signature is not ciphertext"))


def test_hybrid_wrong_private_key(alice, bob):
    blob = pk.hybrid_encrypt(alice, b"for alice")
    with pytest.raises(pk.WrongKeyError):
        pk.hybrid_decrypt(bob, blob)
