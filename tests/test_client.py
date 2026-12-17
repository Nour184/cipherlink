import json
import queue
import socket
import struct
import subprocess
import sys
import threading

import pytest

from src.constants import BASE_DIR, HEADER_FORMAT, MAX_PACKET_SIZE, SOCKET_TIMEOUT
from src.network import client, server
from src.network.protocol import receive_packet, send_packet

HOST = "127.0.0.1"
TEST_TIMEOUT = 5


def _frame(body: bytes) -> bytes:
    return struct.pack(HEADER_FORMAT, len(body)) + body


@pytest.fixture
def start_peer():
    threads = []

    def start(handler):
        listener = socket.create_server((HOST, 0))
        listener.settimeout(TEST_TIMEOUT)

        def run():
            with listener:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(TEST_TIMEOUT)
                    handler(connection)

        thread = threading.Thread(target=run, daemon=True)
        threads.append(thread)
        address = listener.getsockname()
        thread.start()
        return address

    yield start
    for thread in threads:
        thread.join(TEST_TIMEOUT * 2)
        assert not thread.is_alive()


def test_import_does_not_connect():
    code = ("import sys; events = []; sys.addaudithook(lambda event, args: events.append(event)); "
            "import src.network.client; assert 'socket.connect' not in events")
    result = subprocess.run([sys.executable, "-B", "-c", code], cwd=BASE_DIR, timeout=30)
    assert result.returncode == 0


def test_connect_applies_timeout_and_with_block_closes_connection(start_peer):
    received = queue.Queue()
    address = start_peer(lambda connection: received.put(connection.recv(1)))

    with client.connect_to_server(*address) as sock:
        assert sock.getpeername() == address
        assert sock.gettimeout() == SOCKET_TIMEOUT

    assert sock.fileno() == -1
    assert received.get(timeout=TEST_TIMEOUT) == b""


def test_connection_refused():
    with socket.socket() as unused:
        unused.bind((HOST, 0))
        with pytest.raises(ConnectionError, match="Could not connect") as error:
            client.connect_to_server(*unused.getsockname())
    assert isinstance(error.value.__cause__, ConnectionRefusedError)


def test_invalid_hostname_raises_connection_error():
    with pytest.raises(ConnectionError, match="Could not connect"):
        client.connect_to_server("a..b", 5000)


@pytest.mark.parametrize("port", [-1, 0, 65536])
def test_invalid_port_is_rejected(port):
    with pytest.raises(ValueError, match="Port"):
        client.connect_to_server(HOST, port)


def test_exchange_sends_packet_and_returns_reply(start_peer):
    received = []

    def reply(connection):
        received.append(receive_packet(connection))
        send_packet(connection, "SERVER_MATE", {"sample": "reply"})

    with client.connect_to_server(*start_peer(reply)) as sock:
        answer = client.exchange_packet(sock, "CLIENT_MATE", {"sample": "request"})

    assert received == [{"type": "CLIENT_MATE", "payload": {"sample": "request"}}]
    assert answer == {"type": "SERVER_MATE", "payload": {"sample": "reply"}}


def test_server_refuses_packets_before_handshake():
    listener = server.create_server_socket(HOST, 0)
    address = listener.getsockname()
    stop_event = threading.Event()
    thread = threading.Thread(target=server.serve, args=(listener, stop_event), daemon=True)
    thread.start()
    try:
        for msg_type in ("KEY_EXCHANGE", "REQ_AUTH", "MSG"):
            with client.connect_to_server(*address) as sock:
                reply = client.exchange_packet(sock, msg_type, {})
                assert reply["type"] == "CODE_RED"
                assert reply["payload"]["code"] == "INVALID_STATE"
                with pytest.raises(ConnectionError):
                    receive_packet(sock)
    finally:
        stop_event.set()
        thread.join(TEST_TIMEOUT)
    assert not thread.is_alive()


@pytest.mark.parametrize("partial_reply", [b"", _frame(b"incomplete")[:6]], ids=["no-reply", "mid-packet"])
def test_server_disconnect_raises_connection_error(start_peer, partial_reply):
    def disconnect(connection):
        receive_packet(connection)
        connection.sendall(partial_reply)

    with client.connect_to_server(*start_peer(disconnect)) as sock:
        with pytest.raises(ConnectionError, match="No reply"):
            client.exchange_packet(sock, "CLIENT_MATE", {})


def test_silent_server_times_out(start_peer, monkeypatch):
    def stay_silent(connection):
        while connection.recv(4096):
            pass

    monkeypatch.setattr(client, "SOCKET_TIMEOUT", 0.2)
    with client.connect_to_server(*start_peer(stay_silent)) as sock:
        with pytest.raises(ConnectionError, match="No reply") as error:
            client.exchange_packet(sock, "CLIENT_MATE", {})
    assert isinstance(error.value.__cause__, TimeoutError)


@pytest.mark.parametrize("raw", [
    struct.pack(HEADER_FORMAT, MAX_PACKET_SIZE + 1),
    _frame(b"{broken-json"),
    _frame(json.dumps({"type": ["MSG"], "payload": {}}).encode()),
    _frame(b"[" * 100_000),
], ids=["oversized", "bad-json", "list-type", "deep-nesting"])
def test_malformed_reply_raises_value_error(start_peer, raw):
    def send_malformed(connection):
        receive_packet(connection)
        connection.sendall(raw)

    with client.connect_to_server(*start_peer(send_malformed)) as sock:
        with pytest.raises(ValueError, match="Malformed reply"):
            client.exchange_packet(sock, "CLIENT_MATE", {})
