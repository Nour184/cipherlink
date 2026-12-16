import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from scripts import populate_certs
from src.access import auth
from src.access.auth import UserDB, sign_bytes
from src.access.auth.certificate_auth import dict_to_standard_bytes
from src.access.key_management import KeyManager
from src.network import client, server
from src.network.protocol import encode_base64

HOST = "127.0.0.1"
PASSWORD = "correct horse"
TEST_TIMEOUT = 5


def _create_identity(directory):
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(populate_certs, "CERTS_DIR", directory)
        populate_certs.populate_certs()
    return directory


@pytest.fixture(scope="module")
def identity_dir(tmp_path_factory):
    return _create_identity(tmp_path_factory.mktemp("identity"))


@pytest.fixture(scope="module")
def other_identity_dir(tmp_path_factory):
    return _create_identity(tmp_path_factory.mktemp("other_identity"))


def _load_server_key(directory):
    return KeyManager.import_rsa_key(KeyManager.load_rsa_private_key("server", directory=directory))


def _load_certificate(directory):
    return json.loads((directory / "server_cert.json").read_text(encoding="utf-8"))


def _load_ca_key(directory):
    return KeyManager.load_rsa_public_key("ca", directory=directory)


def _sign_certificate(certificate, directory):
    body = {name: value for name, value in certificate.items() if name != "ca_signature_b64"}
    ca_private_key = KeyManager.load_rsa_private_key("ca", directory=directory)
    return body | {"ca_signature_b64": encode_base64(sign_bytes(dict_to_standard_bytes(body), ca_private_key))}


@pytest.fixture
def user_database(monkeypatch, tmp_path):
    path = tmp_path / "users.json"
    monkeypatch.setattr(UserDB.__init__, "__defaults__", (path,))
    return path


@pytest.fixture
def start_server(user_database):
    running = []

    def start(server_key, server_cert, on_message=None):
        listener = server.create_server_socket(HOST, 0)
        address = listener.getsockname()
        stop_event = threading.Event()
        thread = threading.Thread(
            target=server.serve, args=(listener, stop_event, server_key, server_cert, on_message), daemon=True)
        thread.start()
        running.append((listener, stop_event, thread))
        return address

    yield start
    for listener, stop_event, thread in running:
        stop_event.set()
        thread.join(TEST_TIMEOUT)
        assert not thread.is_alive()
        assert listener.fileno() == -1


def test_client_accepts_certificate_checked_by_real_verifier(identity_dir):
    client.verify_server_certificate(_load_certificate(identity_dir), _load_ca_key(identity_dir))


def test_verifier_interface_error_is_not_hidden(monkeypatch, identity_dir):
    monkeypatch.setattr(auth, "verify_certificate", lambda certificate: (True, "wrong interface"))
    with pytest.raises(TypeError):
        client.verify_server_certificate(_load_certificate(identity_dir), _load_ca_key(identity_dir))


def test_complete_real_session(monkeypatch, identity_dir, user_database, start_server):
    generated_keys = []
    generate_aes_key = KeyManager.generate_aes_key

    def generate_and_remember(key_size=128):
        generated_keys.append(generate_aes_key(key_size))
        return generated_keys[-1]

    monkeypatch.setattr(KeyManager, "generate_aes_key", generate_and_remember)
    received = []
    address = start_server(_load_server_key(identity_dir), _load_certificate(identity_dir), received.append)
    ca_key = _load_ca_key(identity_dir)

    session_socket, first_key = client.open_user_session(ca_key, "register", " alice ", PASSWORD, *address)
    for text in ("Hello", "مرحبا بالعالم 🔐"):
        reply = client.send_message(session_socket, first_key, "alice", text)
        assert (reply["sender"], reply["text"]) == ("server", "Message received")
    client.close_session(session_socket)

    session_socket, second_key = client.open_user_session(ca_key, "login", "alice", PASSWORD, *address)
    assert client.send_message(session_socket, second_key, "alice", "Back again")["text"] == "Message received"
    client.close_session(session_socket)

    assert generated_keys == [first_key, second_key]
    assert [len(key) for key in generated_keys] == [16, 16]
    assert first_key != second_key
    assert [(message["sender"], message["text"]) for message in received] == [
        ("alice", "Hello"), ("alice", "مرحبا بالعالم 🔐"), ("alice", "Back again")]
    assert list(json.loads(user_database.read_text(encoding="utf-8"))) == ["alice"]
    assert PASSWORD not in user_database.read_text(encoding="utf-8")


@pytest.mark.parametrize("problem", [
    "untrusted CA", "altered certificate", "replaced public key", "wrong subject", "expired", "mismatched server key",
])
def test_untrusted_server_never_receives_credentials(identity_dir, other_identity_dir, user_database,
                                                     start_server, problem):
    server_key = _load_server_key(identity_dir)
    certificate = _load_certificate(identity_dir)
    ca_key = _load_ca_key(identity_dir)
    if problem == "untrusted CA":
        ca_key = _load_ca_key(other_identity_dir)
    elif problem == "altered certificate":
        certificate["issuer"] = "Another-CA"
    elif problem == "replaced public key":
        server_key = _load_server_key(other_identity_dir)
        certificate["public_key_pem"] = _load_certificate(other_identity_dir)["public_key_pem"]
    elif problem == "wrong subject":
        certificate = _sign_certificate(certificate | {"subject": "another-server"}, identity_dir)
    elif problem == "expired":
        yesterday = datetime.now(timezone.utc) - timedelta(days=1)
        certificate = _sign_certificate(
            certificate | {"issued_at": (yesterday - timedelta(days=1)).isoformat(),
                           "expires_at": yesterday.isoformat()}, identity_dir)
    elif problem == "mismatched server key":
        server_key = _load_server_key(other_identity_dir)

    address = start_server(server_key, certificate)
    with pytest.raises(client.SessionError) as error:
        client.open_user_session(ca_key, "register", "alice", PASSWORD, *address)
    assert error.value.code == "CERT_ERROR"
    assert not error.value.reported_by_server
    assert not user_database.exists()


@pytest.mark.parametrize("action, username, password", [
    ("login", "alice", "wrong password"),
    ("login", "nobody", PASSWORD),
    ("register", " alice ", "another password"),
    ("register", "bob", "1234567"),
])
def test_real_user_database_refuses_invalid_credentials(identity_dir, user_database, start_server,
                                                        action, username, password):
    address = start_server(_load_server_key(identity_dir), _load_certificate(identity_dir))
    ca_key = _load_ca_key(identity_dir)
    session_socket, _ = client.open_user_session(ca_key, "register", "alice", PASSWORD, *address)
    client.close_session(session_socket)
    saved_users = user_database.read_bytes()

    with pytest.raises(client.SessionError) as error:
        client.open_user_session(ca_key, action, username, password, *address)
    assert error.value.code == "AUTH_ERROR"
    assert user_database.read_bytes() == saved_users
