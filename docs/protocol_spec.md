# CipherLink Protocol & Module Integration Specification

This document defines the wire format, message lifecycle, JSON payload schemas, and `auth.py` interface for **CipherLink** so `server.py`, `client.py`, `auth.py`, and `ciphers/` can be developed in parallel.

---

## 1. Wire Framing Format

Every message sent over TCP uses a **4-byte length prefix** followed by a **UTF-8 JSON body**:

```text
+-------------------------------+----------------------------------------+
|  4-byte Length Header ("!I")  |         UTF-8 JSON Envelope            |
|  Unsigned Big-Endian Integer  |  {"type": "...", "payload": { ... }}   |
+-------------------------------+----------------------------------------+
```

| Parameter | Value | Source |
| :--- | :--- | :--- |
| Header Format | `!I` (4 bytes, unsigned big-endian) | `src/constants.py` / `protocol.py` |
| Max Packet Size | `1,048,576` bytes (`1 MiB`) | `MAX_PACKET_SIZE` |
| Encoding | `utf-8` | `ENCODING` |
| Binary Field Encoding | Standard Base64 ASCII strings (`*_b64` suffix) | `encode_base64` / `decode_base64` |

> **Rule:** Never place raw `bytes` directly inside `payload`. Convert all binary values (nonces, ciphertexts, auth tags, signatures, encrypted keys) with `encode_base64()` before sending, and restore them with `decode_base64()` after receiving. Hex strings (such as `sha256_hex`) are already JSON-safe and do not need Base64.

---

## 2. `src/network/protocol.py` API Reference

Import these helpers in both `server.py` and `client.py`:

```python
from src.network.protocol import (
    MSG_TYPES,
    encode_base64,
    decode_base64,
    send_packet,
    receive_packet,
)
```

| Function | Signature | Behavior / Exceptions |
| :--- | :--- | :--- |
| `encode_base64` | `(data: bytes) -> str` | Converts raw bytes to Base64 ASCII string. Raises `ValueError` on non-bytes. |
| `decode_base64` | `(data: str) -> bytes` | Decodes Base64 string back to raw bytes. Raises `ValueError` on invalid input. |
| `send_packet` | `(sk: socket, msg_type: str, payload: dict) -> None` | Validates, frames, and sends the packet. Raises `ValueError` (bad data/type) or `ConnectionError` (network/socket failure). |
| `receive_packet` | `(sk: socket) -> dict` | Blocks until one complete packet arrives; returns `{"type": str, "payload": dict}`. Raises `ConnectionError` on disconnect or `ValueError` on malformed/oversized frames. |

---

## 3. Session Lifecycle (Handshake → Messaging → Teardown)

CipherLink uses **Hybrid Authentication** (mirroring HTTPS):
1. **Server authenticates to Client** via a Local CA-signed certificate + signed nonce (`SERVER_MATE`).
2. **Session Key is established** via RSA encryption of a random AES key (`KEY_EXCHANGE` / `KEY_ACK`).
3. **Client authenticates to Server** via username + password encrypted inside the AES tunnel (`REQ_AUTH` / `AUTH_STAT`).

```text
Client                                                Server
  |                                                     |
  |--- 1. CLIENT_MATE (client_nonce_b64) -------------->|
  |<-- 2. SERVER_MATE (server_cert, signature_b64) -----|  [Client verifies CA cert + nonce sig]
  |                                                     |
  |--- 3. KEY_EXCHANGE (enc_session_key_b64) ---------->|  [Server decrypts AES key w/ RSA privkey]
  |<-- 4. KEY_ACK (status: "OK") -----------------------|
  |                                                     |
  |--- 5. REQ_AUTH (AES-EAX encrypted creds) ---------->|  [Server decrypts & verifies password hash]
  |<-- 6. AUTH_STAT (status: "OK" | "FAIL") ------------|
  |                                                     |
  |<== 7. MSG (AES-EAX encrypted + SHA-256 hash) ======>|  [Repeats for session lifetime]
  |                                                     |
  |--- 8. KILL_MATE (reason) -------------------------->|  [Clean disconnect]
  |                                                     |
  |<-- *  CODE_RED (code, error) ---------------------->|  [Sent at any stage on fatal error]
```

---

## 4. Message Types & Payload Schemas

### 4.1 `CLIENT_MATE`
* **Direction:** Client → Server
* **Stage:** Handshake (Step 1)
* **Purpose:** Initiates the session and provides a fresh 16-byte random challenge (`os.urandom(16)`) to prevent replay attacks.

```json
{
  "type": "CLIENT_MATE",
  "payload": {
    "nonce_b64": "<Base64 16 bytes of random>"
  }
}
```

---

### 4.2 `SERVER_MATE`
* **Direction:** Server → Client
* **Stage:** Handshake (Step 2)
* **Purpose:** Proves server identity using a Local CA-signed certificate and an RSA-PSS signature over the raw `client_nonce` bytes.

```json
{
  "type": "SERVER_MATE",
  "payload": {
    "server_cert": {
      "subject": "cipherlink-server",
      "issuer": "CipherLink-Local-CA",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
      "issued_at": "2026-12-14T12:00:00+00:00",
      "expires_at": "2027-12-14T12:00:00+00:00",
      "ca_signature_b64": "<Base64 CA RSA-PSS of signature>"
    },
    "signature_b64": "<Base64 RSA-PSS client_nonce of over raw server signature>"
  }
}
```

* **Client Verification Steps:**
  1. Call `verify_certificate(server_cert, ca_public_key_pem, expected_subject="cipherlink-server")`.
  2. Extract `server_pub_pem = server_cert["public_key_pem"].encode("ascii")`.
  3. Call `verify_signature(client_nonce, decode_base64(signature_b64), server_pub_pem)`.
  4. If either check fails, send `CODE_RED` and close the connection immediately.

---

### 4.3 `KEY_EXCHANGE`
* **Direction:** Client → Server
* **Stage:** Key Exchange (Step 3)
* **Purpose:** Client generates a random 16-byte (AES-128) session key and encrypts it using the verified server RSA public key (RSA-OAEP).

```json
{
  "type": "KEY_EXCHANGE",
  "payload": {
    "enc_session_key_b64": "<Base64 16-byte AES RSA-OAEP encrypted key of session>"
  }
}
```

---

### 4.4 `KEY_ACK`
* **Direction:** Server → Client
* **Stage:** Key Exchange (Step 4)
* **Purpose:** Confirms the server decrypted the AES session key and is ready for encrypted traffic.

```json
{
  "type": "KEY_ACK",
  "payload": {
    "status": "OK"
  }
}
```

---

### 4.5 `REQ_AUTH`
* **Direction:** Client → Server
* **Stage:** User Authentication (Step 5)
* **Purpose:** Sends user credentials encrypted with **AES-EAX** using the negotiated `session_key` (fresh random nonce per packet).

**Outer Packet Payload (sent on the wire):**
```json
{
  "type": "REQ_AUTH",
  "payload": {
    "nonce_b64": "<Base64 AES-EAX nonce of>",
    "ciphertext_b64": "<Base64 JSON bytes encrypted inner of>",
    "tag_b64": "<Base64 AES-EAX authentication of tag>"
  }
}
```

**Inner Plaintext JSON (before encryption / after decryption):**
```json
{
  "action": "login",
  "username": "alice",
  "password": "user_password_here"
}
```
* `action`: `"login"` (default) or `"register"`.

---

### 4.6 `AUTH_STAT`
* **Direction:** Server → Client
* **Stage:** User Authentication (Step 6)
* **Purpose:** Reports whether login/registration succeeded. If `"FAIL"`, the server may either allow a retry or close the connection.

```json
{
  "type": "AUTH_STAT",
  "payload": {
    "status": "OK",
    "message": "Welcome, alice"
  }
}
```
* On failure: `{"status": "FAIL", "message": "Invalid username or password"}`

---

### 4.7 `MSG`
* **Direction:** Bidirectional (Client ↔ Server)
* **Stage:** Active Encrypted Session (Step 7 — **only valid after `AUTH_STAT` `"OK"`**)
* **Purpose:** Transmits encrypted application messages with confidentiality (AES-EAX) and integrity verification (AES-EAX tag + SHA-256 digest).

**Outer Packet Payload (sent on the wire):**
```json
{
  "type": "MSG",
  "payload": {
    "nonce_b64": "<Base64 AES-EAX fresh nonce of>",
    "ciphertext_b64": "<Base64 AES-EAX JSON bytes encrypted inner of>",
    "tag_b64": "<Base64 AES-EAX authentication of tag>",
    "sha256_hex": "<64-char hex SHA-256 digest of the plaintext inner JSON bytes>"
  }
}
```

**Inner Plaintext JSON (before encryption / after decryption):**
```json
{
  "sender": "alice",
  "text": "Hello secure world!",
  "timestamp": "2026-12-14T12:05:30+00:00"
}
```

* **Receiver Verification Steps:**
  1. Decrypt `(nonce, ciphertext, tag)` using `session_key` (fails immediately if tampered).
  2. Compute SHA-256 hex digest of decrypted bytes and confirm it equals `sha256_hex`.
  3. Parse UTF-8 JSON and display `text`. If decryption or hash check fails, reply with `CODE_RED`.

---

### 4.8 `KILL_MATE`
* **Direction:** Bidirectional (Client ↔ Server)
* **Stage:** Teardown (Step 8)
* **Purpose:** Requests a clean session shutdown before closing the TCP socket.

```json
{
  "type": "KILL_MATE",
  "payload": {
    "reason": "Client closing session"
  }
}
```

---

### 4.9 `CODE_RED`
* **Direction:** Bidirectional (Client ↔ Server)
* **Stage:** Any stage
* **Purpose:** Signals a protocol, authentication, or cryptographic integrity failure before closing the connection.

```json
{
  "type": "CODE_RED",
  "payload": {
    "code": "INTEGRITY_ERROR",
    "error": "AES tag or SHA-256 verification failed"
  }
}
```

**Standard `code` values:**
* `INVALID_STATE` — Packet received out of order (e.g., `MSG` before `AUTH_STAT`).
* `CERT_ERROR` — Server certificate or nonce signature failed verification.
* `KEY_ERROR` — Failed to decrypt or process `KEY_EXCHANGE`.
* `AUTH_ERROR` — Decryption or schema failure on `REQ_AUTH`.
* `INTEGRITY_ERROR` — Decryption tag or SHA-256 mismatch on `MSG`.
* `PROTOCOL_ERROR` — Malformed packet or unexpected `msg_type`.

---

## 5. `src/access/auth.py` Interface Contract (For Concurrent Development)

The server/client teammate can code against these exact signatures while `feat/auth-module` is in progress:

```python
from src.access.auth import (
    UserStore,
    bootstrap_local_pki,
    sign_bytes,
    verify_certificate,
    verify_signature,
)
```

| Function / Class | Used By | Signature & Return |
| :--- | :--- | :--- |
| `bootstrap_local_pki()` | Server startup | Returns `dict[str, Path]` with keys: `ca_private`, `ca_public`, `server_private`, `server_public`, `server_cert`. |
| `sign_bytes(data, private_key_pem)` | Server (`SERVER_MATE`) | Returns `bytes` (RSA-PSS SHA-256 signature). |
| `verify_certificate(cert, ca_public_key_pem, expected_subject=None)` | Client (`SERVER_MATE`) | Returns `tuple[bool, str]` → `(is_valid, reason)`. |
| `verify_signature(data, signature, public_key_pem)` | Client (`SERVER_MATE`) | Returns `bool`. |
| `UserStore().register_user(username, password)` | Server (`REQ_AUTH`) | Saves salted PBKDF2 hash to `keystore/users.json`. Raises `ValueError` if user exists or password < 6 chars. |
| `UserStore().authenticate_user(username, password)` | Server (`REQ_AUTH`) | Returns `bool` using constant-time comparison. |

---

## 6. Security & Implementation Rules

1. **Enforce Stage Order:** The server must reject `KEY_EXCHANGE` before `CLIENT_MATE`, `REQ_AUTH` before `KEY_ACK`, and `MSG` before `AUTH_STAT` `"OK"`.
2. **Never Reuse AES Nonces:** Create a new `AES.new(session_key, AES.MODE_EAX)` instance for every single `REQ_AUTH` and `MSG` packet so each packet gets a fresh nonce.
3. **Never Commit Secrets:** Keep `keystore/certs/*`, `keystore/keys/*`, and `keystore/users.json` ignored in `.gitignore`. Share only `ca_public.pem` with clients during testing.