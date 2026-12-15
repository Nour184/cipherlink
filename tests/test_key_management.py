from src.access.key_management import KeyManager
import os
import stat
import pytest
from pathlib import Path

valid_AES_key_sizes = {128, 192, 256}  # Valid AES key sizes in bytes

class TestKeyManager:

    @pytest.mark.parametrize("key_size", valid_AES_key_sizes)
    def test_generate_aes_key_valid_size(self, key_size):
        key = KeyManager.generate_aes_key(key_size)
        assert isinstance(key, bytes)
        key_size_bytes = (int)(key_size / 8)
        assert len(key) == key_size_bytes
    
    @pytest.mark.parametrize("key_size", [0, 12])  # Invalid sizes
    def test_generate_aes_key_invalid_size(self, key_size):
        with pytest.raises(ValueError):
            key = KeyManager.generate_aes_key(key_size)  # Invalid size

    def test_generate_aes_key_uniqueness(self):
        keys = {KeyManager.generate_aes_key(128) for _ in range(100)}
        assert len(keys) == 100  # Ensure all generated keys are unique

    @pytest.mark.parametrize("key_size", [2048, 3072])
    def test_generate_assymetric_key_pair(self, key_size: int):
        private_key, public_key = KeyManager.generate_rsa_key(key_size)
        assert isinstance(private_key, bytes)
        assert isinstance(public_key, bytes)

        assert len(private_key) > 0
        assert len(public_key) > 0

    def test_generate_rsa_key_invalid_size(self):
        with pytest.raises(ValueError):
            KeyManager.generate_rsa_key(1024)

    # ============ Test Key Storage and retrieval ===============

    def test_save_and_load_aes_key(self, tmp_path: Path):
        passphrase = "TarekWasHere"
        key_name   = "Tarek"
        key        = "KeyRecovered".encode('utf-8')
        file_name  = key_name + ".skey.json"
        file_path  = tmp_path / file_name
        KeyManager.save_aes_key(key_name, key, passphrase, tmp_path)
        assert file_path.exists()
        with open(file_path, "rb") as f:
            blob = f.read()
        ciphertext = blob[48:]

        assert ciphertext != key
        recoverd_key = KeyManager.load_aes_key(key_name, passphrase, tmp_path)
        assert key == recoverd_key 

        with pytest.raises(ValueError):
            KeyManager.load_aes_key(key_name, "wrong_password", tmp_path)

    def test_save_and_load_rsa_keypair_with_passphrase(self, tmp_path: Path):
        private_pem, public_pem = KeyManager.generate_rsa_key(2048)
        passphrase = "StrongRsaPassword!"
        key_name = "server_key"

        priv_path, pub_path = KeyManager.save_rsa_keypair(
            key_name, private_pem, public_pem, passphrase=passphrase, directory=tmp_path
        )

        assert priv_path == tmp_path / f"{key_name}_private.pem"
        assert pub_path == tmp_path / f"{key_name}_public.pem"
        assert priv_path.exists()
        assert pub_path.exists()

        # Verify private key is encrypted on disk and has 0600 permissions on POSIX
        raw_priv_file = priv_path.read_bytes()
        assert b"ENCRYPTED PRIVATE KEY" in raw_priv_file
        assert raw_priv_file != private_pem
        if os.name == "posix":
            assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600

        # Round-trip recovery
        recovered_priv = KeyManager.load_rsa_private_key(key_name, passphrase=passphrase, directory=tmp_path)
        recovered_pub = KeyManager.load_rsa_public_key(key_name, directory=tmp_path)
        assert recovered_priv == private_pem
        assert recovered_pub == public_pem

        # Wrong or missing passphrase must fail
        with pytest.raises(ValueError):
            KeyManager.load_rsa_private_key(key_name, passphrase="wrong_password", directory=tmp_path)
        with pytest.raises(ValueError):
            KeyManager.load_rsa_private_key(key_name, passphrase=None, directory=tmp_path)

    def test_save_and_load_rsa_keypair_without_passphrase(self, tmp_path: Path):
        private_pem, public_pem = KeyManager.generate_rsa_key(2048)
        key_name = "unencrypted_key"

        priv_path, pub_path = KeyManager.save_rsa_keypair(
            key_name, private_pem, public_pem, passphrase=None, directory=tmp_path
        )

        assert priv_path.exists()
        assert pub_path.exists()
        assert KeyManager.load_rsa_private_key(key_name, passphrase=None, directory=tmp_path) == private_pem
        assert KeyManager.load_rsa_public_key(key_name, directory=tmp_path) == public_pem

    def test_import_rsa_key(self, tmp_path: Path):
        private_pem, public_pem = KeyManager.generate_rsa_key(2048)
        priv_obj = KeyManager.import_rsa_key(private_pem)
        pub_obj = KeyManager.import_rsa_key(public_pem)
        assert priv_obj.has_private()
        assert not pub_obj.has_private()

        priv_path, _ = KeyManager.save_rsa_keypair(
            "enc_import", private_pem, public_pem, passphrase="secret", directory=tmp_path
        )
        enc_obj = KeyManager.import_rsa_key(priv_path.read_bytes(), passphrase="secret")
        assert enc_obj.has_private()

        with pytest.raises(ValueError):
            KeyManager.import_rsa_key(b"not-a-valid-pem")
        with pytest.raises(ValueError):
            KeyManager.import_rsa_key(priv_path.read_bytes(), passphrase="wrong")

    def test_rsa_key_storage_validation_and_missing(self, tmp_path: Path):
        private_pem, public_pem = KeyManager.generate_rsa_key(2048)

        # Invalid key names (path traversal)
        with pytest.raises(ValueError):
            KeyManager.save_rsa_keypair("../evil", private_pem, public_pem, directory=tmp_path)
        with pytest.raises(ValueError):
            KeyManager.load_rsa_private_key("../evil", directory=tmp_path)
        with pytest.raises(ValueError):
            KeyManager.load_rsa_public_key("../evil", directory=tmp_path)

        # Empty string passphrase rejected
        with pytest.raises(ValueError):
            KeyManager.save_rsa_keypair("valid_name", private_pem, public_pem, passphrase="", directory=tmp_path)

        # Missing key files raise FileNotFoundError
        with pytest.raises(FileNotFoundError):
            KeyManager.load_rsa_private_key("does_not_exist", directory=tmp_path)
        with pytest.raises(FileNotFoundError):
            KeyManager.load_rsa_public_key("does_not_exist", directory=tmp_path)

    def test_list_keys(self, tmp_path: Path):
        # Empty / missing directory returns []
        assert KeyManager.list_keys(tmp_path / "nonexistent") == []
        assert KeyManager.list_keys(tmp_path) == []

        # Ignored unrelated file (e.g., .gitkeep)
        (tmp_path / ".gitkeep").write_text("")

        aes_key = KeyManager.generate_aes_key(128)
        KeyManager.save_aes_key("session_aes", aes_key, "pass123", tmp_path)

        priv1, pub1 = KeyManager.generate_rsa_key(2048)
        KeyManager.save_rsa_keypair("rsa_enc", priv1, pub1, passphrase="secret", directory=tmp_path)

        priv2, pub2 = KeyManager.generate_rsa_key(2048)
        KeyManager.save_rsa_keypair("rsa_plain", priv2, pub2, passphrase=None, directory=tmp_path)

        listed = KeyManager.list_keys(tmp_path)
        by_name = {item["name"]: item for item in listed}

        assert set(by_name.keys()) == {"session_aes", "rsa_enc", "rsa_plain"}
        assert by_name["session_aes"]["type"] == "symmetric"
        assert by_name["session_aes"]["encrypted"] is True
        assert by_name["rsa_enc"]["type"] == "asymmetric"
        assert by_name["rsa_enc"]["encrypted"] is True
        assert by_name["rsa_plain"]["type"] == "asymmetric"
        assert by_name["rsa_plain"]["encrypted"] is False

    def test_delete_key(self, tmp_path: Path):
        aes_key = KeyManager.generate_aes_key(128)
        aes_path = KeyManager.save_aes_key("temp_aes", aes_key, "pass123", tmp_path)

        priv, pub = KeyManager.generate_rsa_key(2048)
        priv_path, pub_path = KeyManager.save_rsa_keypair("temp_rsa", priv, pub, directory=tmp_path)

        assert KeyManager.delete_key("temp_aes", tmp_path) is True
        assert not aes_path.exists()
        assert KeyManager.delete_key("temp_aes", tmp_path) is False

        assert KeyManager.delete_key("temp_rsa", tmp_path) is True
        assert not priv_path.exists()
        assert not pub_path.exists()
        assert KeyManager.delete_key("temp_rsa", tmp_path) is False

        with pytest.raises(ValueError):
            KeyManager.delete_key("../evil", tmp_path)

    # ============ Test Key Distribution ===============

    def test_get_key_fingerprint(self):
        priv1, pub1 = KeyManager.generate_rsa_key(2048)
        _, pub2 = KeyManager.generate_rsa_key(2048)

        fp1 = KeyManager.get_key_fingerprint(pub1)
        fp1_from_priv = KeyManager.get_key_fingerprint(priv1)
        fp2 = KeyManager.get_key_fingerprint(pub2)

        assert len(fp1) == 64
        assert fp1 == fp1_from_priv
        assert fp1 != fp2

    @pytest.mark.parametrize("key_size", [128, 192, 256])
    def test_wrap_and_unwrap_session_key(self, key_size: int):
        priv_pem, pub_pem = KeyManager.generate_rsa_key(2048)
        session_key = KeyManager.generate_aes_key(key_size)

        wrapped = KeyManager.wrap_session_key(session_key, pub_pem)
        assert isinstance(wrapped, bytes)
        assert wrapped != session_key

        recovered = KeyManager.unwrap_session_key(wrapped, priv_pem)
        assert recovered == session_key

    def test_unwrap_session_key_with_encrypted_private_key(self, tmp_path: Path):
        priv_pem, pub_pem = KeyManager.generate_rsa_key(2048)
        passphrase = "ServerKeyPass!"
        priv_path, _ = KeyManager.save_rsa_keypair(
            "server", priv_pem, pub_pem, passphrase=passphrase, directory=tmp_path
        )
        encrypted_priv_pem = priv_path.read_bytes()

        session_key = KeyManager.generate_aes_key(128)
        wrapped = KeyManager.wrap_session_key(session_key, pub_pem)

        assert KeyManager.unwrap_session_key(wrapped, encrypted_priv_pem, passphrase=passphrase) == session_key
        with pytest.raises(ValueError):
            KeyManager.unwrap_session_key(wrapped, encrypted_priv_pem, passphrase="wrong")

    def test_wrap_and_unwrap_session_key_failures(self):
        priv1, pub1 = KeyManager.generate_rsa_key(2048)
        priv2, _ = KeyManager.generate_rsa_key(2048)
        session_key = KeyManager.generate_aes_key(128)

        # Invalid AES session key size
        with pytest.raises(ValueError):
            KeyManager.wrap_session_key(b"short", pub1)

        wrapped = KeyManager.wrap_session_key(session_key, pub1)

        # Wrong private key
        with pytest.raises(ValueError):
            KeyManager.unwrap_session_key(wrapped, priv2)

        # Tampered ciphertext
        tampered = bytes([wrapped[0] ^ 0xFF]) + wrapped[1:]
        with pytest.raises(ValueError):
            KeyManager.unwrap_session_key(tampered, priv1)

        # Public key passed instead of private key
        with pytest.raises(ValueError):
            KeyManager.unwrap_session_key(wrapped, pub1)

    # ============ Test Peer Trust Store (known_hosts) ===============

    def test_trust_and_verify_peer_key(self, tmp_path: Path):
        known_hosts = tmp_path / "known_hosts.json"
        _, pub1 = KeyManager.generate_rsa_key(2048)
        _, pub2 = KeyManager.generate_rsa_key(2048)
        peer_id = "127.0.0.1:5000"

        # Unknown peer before pinning
        assert KeyManager.verify_peer_key(peer_id, pub1, known_hosts) == (False, "unknown")

        # Trust peer key
        entry = KeyManager.trust_peer_key(peer_id, pub1, known_hosts)
        assert entry["fingerprint_sha256"] == KeyManager.get_key_fingerprint(pub1)
        assert known_hosts.exists()

        # Matching key is trusted
        assert KeyManager.verify_peer_key(peer_id, pub1, known_hosts) == (True, "trusted")

        # Different key for same peer triggers MITM mismatch
        assert KeyManager.verify_peer_key(peer_id, pub2, known_hosts) == (False, "mismatch")

    def test_list_and_remove_trusted_peers(self, tmp_path: Path):
        known_hosts = tmp_path / "known_hosts.json"
        _, pub1 = KeyManager.generate_rsa_key(2048)
        _, pub2 = KeyManager.generate_rsa_key(2048)

        assert KeyManager.list_trusted_peers(known_hosts) == {}

        KeyManager.trust_peer_key("server-a", pub1, known_hosts)
        KeyManager.trust_peer_key("server-b", pub2, known_hosts)

        peers = KeyManager.list_trusted_peers(known_hosts)
        assert set(peers.keys()) == {"server-a", "server-b"}

        assert KeyManager.remove_trusted_peer("server-a", known_hosts) is True
        assert KeyManager.remove_trusted_peer("server-a", known_hosts) is False
        assert set(KeyManager.list_trusted_peers(known_hosts).keys()) == {"server-b"}

    def test_peer_trust_validation(self, tmp_path: Path):
        known_hosts = tmp_path / "known_hosts.json"
        _, pub = KeyManager.generate_rsa_key(2048)

        with pytest.raises(ValueError):
            KeyManager.trust_peer_key("", pub, known_hosts)
        with pytest.raises(ValueError):
            KeyManager.verify_peer_key("   ", pub, known_hosts)
        with pytest.raises(ValueError):
            KeyManager.remove_trusted_peer("", known_hosts)




