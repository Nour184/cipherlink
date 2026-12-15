import socket
from typing import Any

from src.constants import DEFAULT_HOST, DEFAULT_PORT, SOCKET_TIMEOUT
from src.network.protocol import receive_packet, send_packet


def connect_to_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> socket.socket:
    try:
        return socket.create_connection((host, port), timeout=SOCKET_TIMEOUT)
    except OSError as exc:
        raise ConnectionError(f"Could not connect to {host}:{port}: {exc}") from exc


def exchange_packet(server_socket: socket.socket, msg_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    send_packet(server_socket, msg_type, payload)
    try:
        return receive_packet(server_socket)
    except OSError as exc:
        raise ConnectionError(f"No reply from the server: {exc}") from exc
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Malformed reply from the server") from exc
