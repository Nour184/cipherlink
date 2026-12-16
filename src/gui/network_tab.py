import errno
import json
import socket
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk
from typing import Any

from Crypto.PublicKey.RSA import RsaKey

from src.access.auth import verify_certificate
from src.access.key_management import KeyManager
from src.ciphers.public_key import export_public_key, import_key
from src.constants import CERTS_DIR, DEFAULT_HOST, DEFAULT_PORT
from src.network.client import SERVER_SUBJECT, SessionError, close_session, open_user_session, send_message
from src.network.secure_payload import PayloadFormatError
from src.network.server import create_server_socket, serve

from .app import PAD, text_widget

MAX_LOG_LINE = 2000
CLOSE_WAIT_SECONDS = 1.0
ERROR_MESSAGES = {
    "CERT_ERROR": "The server could not be verified. No username or password was sent.",
    "KEY_ERROR": "The session key could not be exchanged.",
    "AUTH_ERROR": "Authentication was refused, or it is not available on the server.",
    "INVALID_STATE": "The client and server are at different steps. Connect again.",
    "INTEGRITY_ERROR": "A message failed its integrity check and was not accepted.",
    "PROTOCOL_ERROR": "Invalid data was received. Connect again.",
}


def read_address(host: str, port: str) -> tuple[str, int]:
    host = host.strip()
    if not host:
        raise ValueError("Enter a host address.")
    if not port.strip().isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("The port must be a number between 1 and 65535.")
    return host, int(port)


def load_server_identity() -> tuple[RsaKey, dict[str, Any]]:
    try:
        server_key = KeyManager.import_rsa_key(KeyManager.load_rsa_private_key("server", directory=CERTS_DIR))
        server_cert = json.loads((CERTS_DIR / "server_cert.json").read_text(encoding="utf-8"))
        ca_public_key = KeyManager.load_rsa_public_key("ca", directory=CERTS_DIR)
    except FileNotFoundError:
        raise ValueError("not available. Run: python scripts/populate_certs.py") from None
    except (OSError, ValueError, IndexError, TypeError):
        raise ValueError("not usable. A certificate or key file could not be read.") from None

    is_valid, reason = verify_certificate(server_cert, ca_public_key, SERVER_SUBJECT)
    if not is_valid:
        raise ValueError(f"not valid. {reason}")
    if import_key(server_cert["public_key_pem"]) != server_key.public_key():
        raise ValueError("not valid. It does not match the server private key.")
    return server_key, server_cert


def read_ca_public_key(path: str) -> bytes:
    try:
        return export_public_key(import_key(Path(path).read_bytes()))
    except OSError:
        raise ValueError("The CA public key file could not be read.") from None
    except ValueError:
        raise ValueError("The selected file is not a valid CA public key.") from None


def describe_client_error(error: Exception) -> str:
    if isinstance(error, SessionError):
        return f"{ERROR_MESSAGES[error.code]}\n\n{error.code}: {error.message[:200]}"
    if isinstance(error, PayloadFormatError):
        return "The text is too long or contains characters that cannot be sent."
    if isinstance(error, ConnectionError) and isinstance(error.__cause__, TimeoutError):
        return "The server did not answer in time. It may be busy with another client."
    if isinstance(error, (ConnectionError, ValueError)):
        return str(error)
    return "The operation failed unexpectedly."


def describe_server_error(error: Exception) -> str:
    if isinstance(error, OSError) and error.errno == errno.EADDRINUSE:
        return "The port is already in use. Choose another port."
    return "The server could not run. Check the host address or choose another port."


def clean_log_line(text: str) -> str:
    text = " ".join(text.split())
    if len(text) > MAX_LOG_LINE:
        text = text[:MAX_LOG_LINE] + "..."
    return text.encode("utf-8", "replace").decode("utf-8")


class NetworkTab:
    def __init__(self, app):
        self.app = app
        self.lock = threading.Lock()
        self.session = None
        self.busy = False
        self.closed = False
        self.server_state = "Stopped"
        self.server_thread = None
        self.stop_event = threading.Event()

        self.frame = ttk.Frame(app.notebook, padding=10)
        self.frame.columnconfigure(0, weight=1)
        self.frame.rowconfigure(3, weight=1)
        self.build_server_section()
        self.build_client_section()
        self.build_message_section()
        self.build_log_section()
        self.show_initial_identity()
        self.frame.bind("<Destroy>", self.close)
        self.update_controls()

    def build_server_section(self) -> None:
        section = ttk.LabelFrame(self.frame, text="Server")
        section.grid(row=0, column=0, sticky="ew", **PAD)
        section.columnconfigure(6, weight=1)
        self.server_host = tk.StringVar(value=DEFAULT_HOST)
        self.server_port = tk.StringVar(value=str(DEFAULT_PORT))
        self.server_status = tk.StringVar()
        self.add_address_fields(section, self.server_host, self.server_port)
        self.start_button = ttk.Button(section, text="Start Server", command=self.start_server)
        self.start_button.grid(row=0, column=4, **PAD)
        self.stop_button = ttk.Button(section, text="Stop Server", command=self.stop_server)
        self.stop_button.grid(row=0, column=5, **PAD)
        ttk.Label(section, textvariable=self.server_status).grid(row=0, column=6, sticky="w", **PAD)
        self.identity_label = ttk.Label(section)
        self.identity_label.grid(row=1, column=0, columnspan=7, sticky="w", **PAD)

    def build_client_section(self) -> None:
        section = ttk.LabelFrame(self.frame, text="Client and authentication")
        section.grid(row=1, column=0, sticky="ew", **PAD)
        section.columnconfigure(6, weight=1)
        self.client_host = tk.StringVar(value=DEFAULT_HOST)
        self.client_port = tk.StringVar(value=str(DEFAULT_PORT))
        self.ca_path = tk.StringVar()
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.client_status = tk.StringVar()
        self.add_address_fields(section, self.client_host, self.client_port)
        ttk.Label(section, textvariable=self.client_status).grid(
            row=0, column=4, columnspan=3, sticky="w", **PAD)

        ttk.Label(section, text="Trusted CA key:").grid(row=1, column=0, sticky="w", **PAD)
        ttk.Entry(section, textvariable=self.ca_path).grid(row=1, column=1, columnspan=3, sticky="ew", **PAD)
        ttk.Button(section, text="Browse...", command=self.choose_ca_key).grid(row=1, column=4, sticky="w", **PAD)

        ttk.Label(section, text="Username:").grid(row=2, column=0, sticky="w", **PAD)
        ttk.Entry(section, textvariable=self.username, width=20).grid(row=2, column=1, sticky="w", **PAD)
        ttk.Label(section, text="Password:").grid(row=2, column=2, sticky="w", **PAD)
        ttk.Entry(section, textvariable=self.password, width=20, show="*").grid(row=2, column=3, sticky="w", **PAD)
        buttons = ttk.Frame(section)
        buttons.grid(row=2, column=4, columnspan=3, sticky="w", **PAD)
        self.login_button = ttk.Button(buttons, text="Login", command=lambda: self.connect("login"))
        self.login_button.pack(side="left", padx=2)
        self.register_button = ttk.Button(buttons, text="Register", command=lambda: self.connect("register"))
        self.register_button.pack(side="left", padx=2)
        self.disconnect_button = ttk.Button(buttons, text="Disconnect", command=self.disconnect)
        self.disconnect_button.pack(side="left", padx=2)

    def build_message_section(self) -> None:
        section = ttk.LabelFrame(self.frame, text="Secure messaging")
        section.grid(row=2, column=0, sticky="ew", **PAD)
        section.columnconfigure(1, weight=1)
        self.message = tk.StringVar()
        ttk.Label(section, text="Message:").grid(row=0, column=0, sticky="w", **PAD)
        self.message_entry = ttk.Entry(section, textvariable=self.message)
        self.message_entry.grid(row=0, column=1, sticky="ew", **PAD)
        self.message_entry.bind("<Return>", lambda event: self.send())
        self.send_button = ttk.Button(section, text="Send", command=self.send)
        self.send_button.grid(row=0, column=2, **PAD)

    def build_log_section(self) -> None:
        section = ttk.LabelFrame(self.frame, text="Activity log")
        section.grid(row=3, column=0, sticky="nsew", **PAD)
        section.columnconfigure(0, weight=1)
        section.rowconfigure(0, weight=1)
        self.log = text_widget(section, 8)
        self.log.configure(state="disabled")
        self.log.grid(row=0, column=0, sticky="nsew", **PAD)

    def add_address_fields(self, section, host: tk.StringVar, port: tk.StringVar) -> None:
        ttk.Label(section, text="Host:").grid(row=0, column=0, sticky="w", **PAD)
        ttk.Entry(section, textvariable=host, width=20).grid(row=0, column=1, sticky="w", **PAD)
        ttk.Label(section, text="Port:").grid(row=0, column=2, sticky="w", **PAD)
        ttk.Entry(section, textvariable=port, width=8).grid(row=0, column=3, sticky="w", **PAD)

    def set_enabled(self, widget, enabled: bool) -> None:
        widget.configure(state="normal" if enabled else "disabled")

    def update_controls(self) -> None:
        connected = self.session is not None
        self.set_enabled(self.start_button, self.server_state == "Stopped")
        self.set_enabled(self.stop_button, self.server_state.startswith("Running"))
        self.set_enabled(self.login_button, not self.busy and not connected)
        self.set_enabled(self.register_button, not self.busy and not connected)
        self.set_enabled(self.disconnect_button, not self.busy and connected)
        self.set_enabled(self.send_button, not self.busy and connected)
        self.set_enabled(self.message_entry, not self.busy and connected)
        self.server_status.set(f"Status: {self.server_state}")
        if self.busy:
            self.client_status.set("Status: Working...")
        elif connected:
            self.client_status.set(f"Status: Logged in as {self.session[2]}")
        else:
            self.client_status.set("Status: Not connected")

    def add_log(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", clean_log_line(text) + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def call_if_open(self, func, *args) -> None:
        if not self.closed:
            func(*args)

    def refresh_server_identity(self) -> tuple[RsaKey, dict[str, Any]]:
        ca_path = CERTS_DIR / "ca_public.pem"
        if not self.ca_path.get().strip() and ca_path.is_file():
            self.ca_path.set(str(ca_path))
        try:
            identity = load_server_identity()
        except ValueError as exc:
            self.identity_label.configure(text=f"Server certificate: {exc}", style="Bad.TLabel")
            raise ValueError(f"The server certificate is {exc}") from None
        self.identity_label.configure(text="Server certificate: valid", style="Good.TLabel")
        return identity

    def show_initial_identity(self) -> None:
        try:
            self.refresh_server_identity()
        except ValueError:
            pass

    def start_server(self) -> None:
        if self.closed or self.server_state != "Stopped":
            return
        try:
            host, port = read_address(self.server_host.get(), self.server_port.get())
            server_key, server_cert = self.refresh_server_identity()
        except ValueError as exc:
            self.app.error(exc)
            return
        self.server_state = "Starting..."
        self.update_controls()
        self.stop_event = threading.Event()
        self.server_thread = threading.Thread(
            target=self.run_server, args=(host, port, self.stop_event, server_key, server_cert), daemon=True)
        self.server_thread.start()

    def run_server(self, host: str, port: int, stop_event: threading.Event, server_key: RsaKey,
                   server_cert: dict[str, Any]) -> None:
        error = None
        try:
            server_socket = create_server_socket(host, port)
            self.app.call_in_ui(self.call_if_open, self.show_server_running, host, port)
            serve(server_socket, stop_event, server_key, server_cert, self.receive_client_message)
        except Exception as exc:
            error = exc
        self.app.call_in_ui(self.call_if_open, self.show_server_stopped, error)

    def receive_client_message(self, message: dict[str, str]) -> None:
        text = f"Server received from {message['sender']}: {message['text']}"
        self.app.call_in_ui(self.call_if_open, self.add_log, text)

    def show_server_running(self, host: str, port: int) -> None:
        self.server_state = f"Running on {host}:{port}"
        self.update_controls()
        self.add_log(f"Server started on {host}:{port} with a verified certificate.")

    def show_server_stopped(self, error: Exception | None) -> None:
        self.server_state = "Stopped"
        self.update_controls()
        if error is None:
            self.add_log("Server stopped.")
            return
        description = describe_server_error(error)
        self.add_log(f"Failed: {description}")
        self.app.error(description)

    def stop_server(self) -> None:
        if not self.server_state.startswith("Running"):
            return
        self.server_state = "Stopping..."
        self.update_controls()
        self.stop_event.set()

    def choose_ca_key(self) -> None:
        path = filedialog.askopenfilename(title="Trusted CA public key", initialdir=CERTS_DIR,
                                          filetypes=[("PEM key", "*.pem"), ("All files", "*")])
        if path:
            self.ca_path.set(path)

    def run_client_operation(self, work, on_success, busy_text: str) -> None:
        self.busy = True
        self.update_controls()

        def safe_work():
            try:
                return work(), None
            except Exception as exc:
                return None, exc

        def finish(outcome) -> None:
            result, error = outcome
            self.busy = False
            if error is None:
                on_success(result)
            elif self.session is not None and self.session[0].fileno() == -1:
                self.session = None
                self.add_log("The session was closed.")
            self.update_controls()
            if error is not None:
                description = describe_client_error(error)
                self.add_log(f"Failed: {description}")
                self.app.error(description)

        self.app.run_bg(safe_work, lambda outcome: self.call_if_open(finish, outcome), busy_text)

    def connect(self, action: str) -> None:
        if self.closed or self.busy or self.session is not None:
            return
        ca_path = self.ca_path.get().strip()
        username = self.username.get().strip()
        password = self.password.get()
        try:
            host, port = read_address(self.client_host.get(), self.client_port.get())
            if not ca_path:
                raise ValueError("Choose the trusted CA public key first.")
            if not username or not password:
                raise ValueError("Enter a username and password.")
        except ValueError as exc:
            self.app.error(exc)
            return
        self.password.set("")

        def work() -> None:
            ca_public_key = read_ca_public_key(ca_path)
            session_socket, session_key = open_user_session(
                ca_public_key, action, username, password, host, port)
            with self.lock:
                if not self.closed:
                    self.session = (session_socket, session_key, username)
                    return
            close_session(session_socket)

        self.run_client_operation(
            work, lambda _: self.add_log(f"The server accepted {username}."), "Connecting...")

    def send(self) -> None:
        if self.closed or self.busy or self.session is None:
            return
        text = self.message.get()
        if not text.strip():
            self.app.error("Enter a message first.")
            return
        session_socket, session_key, username = self.session

        def show_confirmation(reply: dict[str, str]) -> None:
            self.message.set("")
            self.add_log(f"You sent: {text}")
            self.add_log(f"Verified reply from {reply['sender']}: {reply['text']}")

        self.run_client_operation(
            lambda: send_message(session_socket, session_key, username, text), show_confirmation, "Sending...")

    def disconnect(self) -> None:
        if self.closed or self.busy or self.session is None:
            return
        session_socket = self.session[0]
        self.session = None
        self.run_client_operation(
            lambda: close_session(session_socket), lambda _: self.add_log("Disconnected."), "Disconnecting...")

    def close(self, event=None) -> None:
        with self.lock:
            if self.closed:
                return
            self.closed = True
            session, self.session = self.session, None
        self.stop_event.set()
        if session is not None and self.busy:
            self.interrupt(session[0])
        elif session is not None:
            close_session(session[0])
        if self.server_thread is not None:
            self.server_thread.join(CLOSE_WAIT_SECONDS)

    def interrupt(self, session_socket: socket.socket) -> None:
        try:
            session_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        session_socket.close()
