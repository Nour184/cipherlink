import struct 
import socket
import json
import base64
from typing import Any

from src.constants import (
    ENCODING,
    HEADER_FORMAT,
    HEADER_SIZE,
    MAX_PACKET_SIZE,
    MSG_TYPES,
)

""" convert raw bytes (keys, nonces,....) into a JSON-safe ASCII string """
def encode_base64(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("Data must be bytes to encode it")
    
    return base64.b64encode(data).decode("ascii") # returns a string type


""" decode Base64 ASCII string from a json format into raw bytes """
def decode_base64(data: str) -> bytes:
    if not isinstance(data, str):
        raise ValueError("Data must be a string to be able to decode it")
    try: 
        return base64.b64decode(data.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Invalid base 64 input") 
 

""" create a full packet: length + json body bytes """
def create_packet(msg_type: str, payload: dict[str, Any]) -> bytes:
    if msg_type not in MSG_TYPES: 
        raise ValueError(f"Unknown msg_type: {msg_type}")
    if not isinstance(payload, dict):
        raise ValueError("Error: payload is not a dict")
    
    content = {"type": msg_type, "payload": payload}
    body = json.dumps(content).encode(ENCODING)

    if len(body) > MAX_PACKET_SIZE: #safty threshold
        raise ValueError(f"Packet size{len(body)} exceeds limit of {MAX_PACKET_SIZE} bytes")

    header = struct.pack(HEADER_FORMAT,len(body))
    return header + body


""" receiving loop: keeps reading from a TCP socket until it hits the required num of bytes"""
def receive_loop(sk: socket.socket, byte_limit: int ) -> bytes:
    buffer = bytearray()
    while(len(buffer) < byte_limit):
        data = sk.recv(byte_limit - len(buffer))
        if not data: 
            raise ConnectionError("Entity closed the Connection") #since recv() blocks until data is received and only returns 0 if the connection closed 
        buffer.extend(data) #append the recieved bytes into the buffer 

    return bytes(buffer)


""" Send the complete packet over the socket """
def send_packet(sk: socket.socket, msg_type: str, payload: dict[str, Any]) -> None:
    try: 
        raw_pkt = create_packet(msg_type, payload)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Failed to build '{msg_type}' packet: {exc}") from exc
    
    try: 
        sk.sendall(raw_pkt)
    except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError) as exc:
        raise ConnectionError(f"Failed to send '{msg_type}' packet: {exc}") from exc


""" receive/parse one packet from the socket"""
def receive_packet(sk: socket.socket) -> dict[str, Any]:
    header = receive_loop(sk, HEADER_SIZE)
    (body_len,) = struct.unpack(HEADER_FORMAT, header)
    
    if body_len == 0 or body_len > MAX_PACKET_SIZE:
        raise ValueError(f"Invalid packet length: {body_len}")

    body_raw = receive_loop(sk, body_len)
    try:
        pkt = json.loads(body_raw.decode(ENCODING))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed JSON packet") from exc
    
    if (not isinstance(pkt, dict) or pkt.get("type") not in MSG_TYPES or not isinstance(pkt.get("payload"), dict)):
        raise ValueError("Invalid Packet Schema")
    
    return pkt