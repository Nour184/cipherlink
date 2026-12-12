import json
import socket
import struct
import pytest

from src.constants import (
    ENCODING,
    HEADER_FORMAT,
    MAX_PACKET_SIZE,
    MSG_TYPES,
)
from src.network.protocol import (
    create_packet,
    decode_base64,
    encode_base64,
    receive_loop,
    receive_packet,
    send_packet,
)


class _FragmentedSocket:
    """Fake socket that returns only a few bytes per recv() to test TCP fragmentation."""

    def __init__(self, data: bytes, chunk_size: int = 3):
        self._data = data
        self._pos = 0
        self._chunk_size = chunk_size

    def recv(self, num_bytes: int) -> bytes:
        if self._pos >= len(self._data):
            return b""
        step = min(num_bytes, self._chunk_size)
        chunk = self._data[self._pos : self._pos + step]
        self._pos += len(chunk)
        return chunk


# --- Base64 helper tests ---

def test_base64_roundtrip():
    raw = b"\x00\xff\x10cipherlink-key\xab\xcd"
    encoded = encode_base64(raw)
    assert isinstance(encoded, str)
    assert decode_base64(encoded) == raw
    assert decode_base64(encode_base64(bytearray(raw))) == raw


def test_base64_invalid_inputs():
    with pytest.raises(ValueError):
        encode_base64("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        decode_base64("!!!not-valid-base64!!!")
    with pytest.raises(ValueError):
        decode_base64(12345)  # type: ignore[arg-type]


# --- create_packet & send_packet validation tests ---

def test_create_packet_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        create_packet("UNKNOWN_TYPE", {"a": 1})
    with pytest.raises(ValueError):
        create_packet("MSG", ["not", "a", "dict"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        create_packet("MSG", {"blob": "x" * (MAX_PACKET_SIZE + 1)})


def test_send_packet_wraps_non_serializable_payload_as_value_error():
    s1, s2 = socket.socketpair()
    try:
        # Raw bytes inside payload triggers TypeError in json.dumps -> wrapped as ValueError
        with pytest.raises(ValueError):
            send_packet(s1, "MSG", {"raw_bytes": b"forgot-to-base64"})
    finally:
        s1.close()
        s2.close()


# --- Socket send/receive & receive_loop tests ---

def test_send_and_receive_all_msg_types():
    s1, s2 = socket.socketpair()
    try:
        for msg_type in MSG_TYPES:
            nonce = b"\x01\x02\x03\x04"
            send_packet(s1, msg_type, {"nonce_b64": encode_base64(nonce)})
            packet = receive_packet(s2)

            assert packet["type"] == msg_type
            assert decode_base64(packet["payload"]["nonce_b64"]) == nonce
    finally:
        s1.close()
        s2.close()


def test_back_to_back_packets_do_not_merge():
    s1, s2 = socket.socketpair()
    try:
        send_packet(s1, "CLIENT_MATE", {"nonce_b64": encode_base64(b"1234")})
        send_packet(s1, "MSG", {"text": "hello"})
        send_packet(s1, "KILL_MATE", {"reason": "done"})

        assert receive_packet(s2)["type"] == "CLIENT_MATE"
        assert receive_packet(s2)["payload"]["text"] == "hello"
        assert receive_packet(s2)["type"] == "KILL_MATE"
    finally:
        s1.close()
        s2.close()


def test_receive_loop_and_fragmented_tcp_stream():
    fake_raw = _FragmentedSocket(b"abcdefghij", chunk_size=3)
    assert receive_loop(fake_raw, 10) == b"abcdefghij"  # type: ignore[arg-type]

    raw_frame = create_packet("SERVER_MATE", {"status": "ready", "data": "fragment-test"})
    fake_sock = _FragmentedSocket(raw_frame, chunk_size=3)

    packet = receive_packet(fake_sock)  # type: ignore[arg-type]
    assert packet == {"type": "SERVER_MATE", "payload": {"status": "ready", "data": "fragment-test"}}


# --- Error & disconnect tests ---

def test_receive_packet_rejects_bad_headers_and_json():
    # Zero-length header
    with pytest.raises(ValueError):
        receive_packet(_FragmentedSocket(struct.pack(HEADER_FORMAT, 0)))  # type: ignore[arg-type]

    # Oversized header
    with pytest.raises(ValueError):
        receive_packet(_FragmentedSocket(struct.pack(HEADER_FORMAT, MAX_PACKET_SIZE + 1)))  # type: ignore[arg-type]

    # Broken JSON body
    bad_json = b"{broken-json"
    frame = struct.pack(HEADER_FORMAT, len(bad_json)) + bad_json
    with pytest.raises(ValueError):
        receive_packet(_FragmentedSocket(frame))  # type: ignore[arg-type]

    # Valid JSON, unknown msg_type
    bad_type = json.dumps({"type": "FAKE_TYPE", "payload": {}}).encode(ENCODING)
    frame = struct.pack(HEADER_FORMAT, len(bad_type)) + bad_type
    with pytest.raises(ValueError):
        receive_packet(_FragmentedSocket(frame))  # type: ignore[arg-type]

    # Valid JSON, payload is not a dict
    bad_payload = json.dumps({"type": "MSG", "payload": "not-a-dict"}).encode(ENCODING)
    frame = struct.pack(HEADER_FORMAT, len(bad_payload)) + bad_payload
    with pytest.raises(ValueError):
        receive_packet(_FragmentedSocket(frame))  # type: ignore[arg-type]


def test_disconnect_and_closed_socket_errors():
    s1, s2 = socket.socketpair()
    s1.close()
    try:
        with pytest.raises(ConnectionError):
            receive_packet(s2)
        with pytest.raises(ConnectionError):
            send_packet(s1, "CODE_RED", {"message": "socket already closed"})
    finally:
        s2.close()