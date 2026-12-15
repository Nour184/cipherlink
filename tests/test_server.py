import json
import socket
import struct
import subprocess
import sys
import threading

import pytest

from src.constants import BASE_DIR, HEADER_FORMAT, MAX_PACKET_SIZE, MSG_TYPES
from src.network import server
from src.network.protocol import receive_packet, send_packet

HOST = "127.0.0.1"
TEST_TIMEOUT = 5


def _frame(body: bytes) -> bytes:
    return struct.pack(HEADER_FORMAT, len(body)) + body


def _connect(address) -> socket.socket:
    return socket.create_connection(address, timeout=TEST_TIMEOUT)


def _assert_rejected(client, code: str) -> None:
    packet = receive_packet(client)
    assert packet["type"] == "CODE_RED"
    assert packet["payload"]["code"] == code
    assert client.recv(1) == b""


def _assert_server_still_works(address) -> None:
    with _connect(address) as client:
        send_packet(client, "MSG", {})
        _assert_rejected(client, "INVALID_STATE")


@pytest.fixture
def server_address():
    listener = server.create_server_socket(HOST, 0)
    address = listener.getsockname()
    stop_event = threading.Event()
    thread = threading.Thread(target=server.serve, args=(listener, stop_event), daemon=True)
    thread.start()
    try:
        yield address
    finally:
        stop_event.set()
        thread.join(TEST_TIMEOUT)
        listener_closed = listener.fileno() == -1
        listener.close()
    assert not thread.is_alive()
    assert listener_closed


def test_import_does_not_start_server():
    code = "import threading, src.network.server; assert threading.active_count() == 1"
    result = subprocess.run([sys.executable, "-B", "-c", code], cwd=BASE_DIR, timeout=30)
    assert result.returncode == 0


def test_create_server_socket_binds_and_listens():
    with server.create_server_socket(HOST, 0) as listener:
        host, port = listener.getsockname()
        assert host == HOST and port != 0
        with _connect((host, port)):
            pass


def test_run_server_returns_and_closes_socket_when_stopped(monkeypatch):
    listener = server.create_server_socket(HOST, 0)
    monkeypatch.setattr(server, "create_server_socket", lambda host, port: listener)
    stop_event = threading.Event()
    stop_event.set()

    server.run_server(HOST, 0, stop_event)

    assert listener.fileno() == -1


@pytest.mark.parametrize("port", [-1, 65536])
def test_invalid_port_is_rejected(port):
    with pytest.raises(ValueError, match="Port"):
        server.create_server_socket(HOST, port)


def test_packets_before_client_mate_are_refused(server_address):
    for msg_type in sorted(MSG_TYPES - {"CLIENT_MATE", "KILL_MATE", "CODE_RED"}):
        with _connect(server_address) as client:
            send_packet(client, msg_type, {})
            _assert_rejected(client, "INVALID_STATE")


def test_closing_packets_end_connection_without_reply(server_address):
    for msg_type in ("KILL_MATE", "CODE_RED"):
        with _connect(server_address) as client:
            send_packet(client, msg_type, {})
            assert client.recv(1) == b""
    _assert_server_still_works(server_address)


def test_client_disconnects_do_not_stop_server(server_address):
    with _connect(server_address):
        pass
    with _connect(server_address) as client:
        client.sendall(_frame(b"incomplete")[:6])
    _assert_server_still_works(server_address)


@pytest.mark.parametrize("raw", [
    struct.pack(HEADER_FORMAT, 0),
    struct.pack(HEADER_FORMAT, MAX_PACKET_SIZE + 1),
    _frame(b"{broken-json"),
    _frame(json.dumps({"type": "FAKE_TYPE", "payload": {}}).encode()),
    _frame(json.dumps({"type": ["MSG"], "payload": {}}).encode()),
    _frame(b"[" * 100_000),
], ids=["zero-length", "oversized", "bad-json", "unknown-type", "list-type", "deep-nesting"])
def test_malformed_packet_closes_client_but_not_server(server_address, raw):
    with _connect(server_address) as client:
        client.sendall(raw)
        _assert_rejected(client, "PROTOCOL_ERROR")
    _assert_server_still_works(server_address)


def test_silent_client_times_out(server_address, monkeypatch):
    monkeypatch.setattr(server, "SOCKET_TIMEOUT", 0.2)
    with _connect(server_address) as client:
        assert client.recv(1) == b""
    _assert_server_still_works(server_address)
