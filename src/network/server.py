import logging
import socket
import threading

from src.constants import DEFAULT_HOST, DEFAULT_PORT, MAX_CONNECTIONS, SOCKET_TIMEOUT
from src.network.protocol import receive_packet, send_packet

logger = logging.getLogger(__name__)

STOP_CHECK_INTERVAL = 0.5


def create_server_socket(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> socket.socket:
    return socket.create_server((host, port), backlog=MAX_CONNECTIONS)


def handle_client(client_socket: socket.socket) -> None:
    with client_socket:
        client_socket.settimeout(SOCKET_TIMEOUT)
        try:
            packet = receive_packet(client_socket)

            logger.warning("Refused %s packet: secure session not implemented", packet["type"])
            send_packet(client_socket, "CODE_RED", {"message": "Secure session not available"})
        except TimeoutError:
            logger.warning("Client timed out")
        except OSError as exc:
            logger.info("Client disconnected: %s", exc)
        except (ValueError, TypeError, RecursionError) as exc:
            logger.warning("Malformed packet: %s", type(exc).__name__)


def serve(server_socket: socket.socket, stop_event: threading.Event) -> None:
    with server_socket:
        server_socket.settimeout(STOP_CHECK_INTERVAL)
        while not stop_event.is_set():
            try:
                client_socket, address = server_socket.accept()
            except (TimeoutError, ConnectionError):
                continue
            logger.info("Client connected: %s", address)
            handle_client(client_socket)
    logger.info("Server stopped")


def run_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
               stop_event: threading.Event | None = None) -> None:
    server_socket = create_server_socket(host, port)
    logger.info("Server listening on %s", server_socket.getsockname())
    serve(server_socket, stop_event or threading.Event())
