# CipherLink Protocol & Module Integration Specification

This document defines the wire format, message lifecycle, JSON payload schemas, and module interfaces (`protocol.py`, `auth/`, `key_management.py`, and `ciphers/`) for **CipherLink** so `server.py` and `client.py` integrate cleanly with all implemented modules.

---

## 1. Wire Framing Format

Every message sent over TCP uses a **4-byte length prefix** followed by a **UTF-8 JSON body**:

```text
+-------------------------------+----------------------------------------+
|  4-byte Length Header ("!I")  |         UTF-8 JSON Envelope            |
|  Unsigned Big-Endian Integer  |  {"type": "...", "payload": { ... }}   |
+-------------------------------+----------------------------------------+
```

| Parameter | Value | Source (`src/constants.py`) |
| :--- | :--- | :--- |
| Header Format | `!I` (4 bytes, unsigned big-endian) | `HEADER_FORMAT` / `HEADER_SIZE` |
| Max Packet Size | `1,048,576` bytes (`1 MiB`) | `MAX_PACKET_SIZE` |
| Encoding | `utf-8` | `ENCODING` |
| Allowed Message Types | `CLIENT_MATE`, `SERVER_MATE`, `KEY_EXCHANGE`, `KEY_ACK`, `REQ_AUTH`, `AUTH_STAT`, `MSG`, `KILL_MATE`, `CODE_RED` | `MSG_TYPES` |
| Binary Field Encoding | Standard Base64 ASCII strings (`*_b64` suffix) | `encode_base64` / `decode_base64` |

> **Rule:** Never place raw `bytes` directly inside `payload`. Convert all binary values (nonces, ciphertexts, auth tags, signatures, encrypted keys) with `encode_base64()` before sending, and restore them with `decode_base64()` after receiving. Hex strings (such as `sha256_hex`) are already JSON-safe and do not need Base64.

---

## 2. `src/network/protocol.py` API Reference

Import protocol helpers from `src.network.protocol` and shared settings from `src.constants`:

```python
from src.constants import CERTS_DIR, DEFAULT_HOST, DEFAULT_PORT, ENCODING, MSG_TYPES
from src.network.protocol import (
    create_packet,
    decode_base64,
    encode_base64,
    recive_packet,
    send_packet,
)
```

| Function | Signature | Behavior / Exceptions |
| :--- | :--- | :--- |
| `encode_base64` | `(data: bytes) -> str` | Converts raw bytes to Base64 ASCII string. Raises `ValueError` on non-bytes. |
| `decode_base64` | `(data: str) -> bytes` | Decodes Base64 string back to raw bytes. Raises `ValueError` on invalid input. |
| `create_packet` | `(msg_type: str, payload: dict[str, Any]) -> bytes` | Builds `[4-byte length header] + [UTF-8 JSON body]`. Raises `ValueError` on unknown `msg_type`, non-dict payload, or oversized body. |
| `send_packet` | `(sk: socket, msg_type: str, payload: dict[str, Any]) -> None` | Validates, frames, and sends the packet via `sendall()`. Raises `ValueError` (bad data/type) or `ConnectionError` (network/socket failure). |
| `recive_packet` | `(sk: socket) -> dict[str, Any]` | Blocks until one complete packet arrives; returns `{"type": str, "payload": dict}`. Raises `ConnectionError` on disconnect or `ValueError` on malformed/oversized frames. *(Note spelling: `recive_packet`.)* |

---

## 3. Pre-Session Setup (Offline Seeding Scripts)

CipherLink does **not** generate CA certificates dynamically at server startup. Instead, static PKI certificates and demo user accounts are pre-populated once from the project root before launching the server and client:

```powershell
# 1. Generate Local CA keypair, server keypair, and CA-signed server_cert.json in keystore/certificates/
python scripts/populate_certs.py

# 2. Seed salted SHA-256 demo user accounts (alice, bob, admin) in keystore/users.json
python scripts/populate_users.py
```

| Generated Artifact | Path Constant (`src/constants.py`) | Loaded By |
| :--- | :--- | :--- |
| `keystore/certificates/ca_public.pem` | `CERTS_DIR / "ca_public.pem"` | Client (`KeyManager.load_rsa_public_key("ca", directory=CERTS_DIR)`) |
| `keystore/certificates/server_private.pem` | `CERTS_DIR / "server_private.pem"` | Server (`KeyManager.load_rsa_private_key("server", directory=CERTS_DIR)`) |
| `keystore/certificates/server_cert.json` | `CERTS_DIR / "server_cert.json"` | Server (`json.loads(...)`, sent in `SERVER_MATE`) |
| `keystore/users.json` | `USERS_DB_PATH` | Server (`UserDB()`) |
| `keystore/known_hosts.json` | `KNOWN_HOSTS_PATH` | Client (`KeyManager.verify_peer_key` / `trust_peer_key`) |

---

## 4. Session Lifecycle (Handshake → Messaging → Teardown)

CipherLink uses **Hybrid Authentication** (mirroring HTTPS):
1. **Server authenticates to Client** via its Local CA-signed certificate + RSA-PSS signed challenge nonce (`SERVER_MATE`).
2. **Session Key is established** via RSA-OAEP (SHA-256) wrapping of a random AES key (`KEY_EXCHANGE` / `KEY_ACK`).
3. **Client authenticates to Server** via username + password encrypted inside the AES-EAX tunnel (`REQ_AUTH` / `AUTH_STAT`).

```text
Client                                                Server
  |                                                     |
  |--- 1. CLIENT_MATE (nonce_b64) --------------------->|
  |<-- 2. SERVER_MATE (server_cert, signature_b64) -----|  [Client verifies CA cert + nonce sig]
  |                                                     |
  |--- 3. KEY_EXCHANGE (enc_session_key_b64) ---------->|  [Server unwraps AES key w/ KeyManager]
  |<-- 4. KEY_ACK (status: "OK") -----------------------|
  |                                                     |
  |--- 5. REQ_AUTH (AES-EAX encrypted creds) ---------->|  [Server decrypts & checks UserDB]
  |<-- 6. AUTH_STAT (status: "OK" | "FAIL") ------------|
  |                                                     |
  |<== 7. MSG (AES-EAX encrypted + SHA-256 hash) ======>|  [Repeats for session lifetime]
  |                                                     |
  |--- 8. KILL_MATE (reason) -------------------------->|  [Clean disconnect]
  |                                                     |
  |<-- *  CODE_RED (code, error) ---------------------->|  [Sent at any stage on fatal error]
```

---

## 5. Message Types & Payload Schemas

### 5.1 `CLIENT_MATE`
* **Direction:** Client → Server
* **Stage:** Handshake (Step 1)
* **Purpose:** Initiates the session and provides a fresh 16-byte random challenge (`os.urandom(16)`) to prevent replay attacks.

```json
{
  "type": "CLIENT_MATE",
  "payload": {
    "nonce_b64": "<Base64 of 16 random bytes>"
  }
}
```

---

### 5.2 `SERVER_MATE`
* **Direction:** Server → Client
* **Stage:** Handshake (Step 2)
* **Purpose:** Proves server identity using the pre-generated Local CA-signed certificate and an RSA-PSS signature (`sign_bytes(client_nonce, server_priv_pem)`) over the raw `client_nonce` bytes.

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
      "ca_signature_b64": "<Base64 of CA RSA-PSS signature>"
    },
    "signature_b64": "<Base64 of server RSA-PSS signature over raw client_nonce>"
  }
}
```

* **Client Verification Steps:**
  1. Load `ca_pub_pem = KeyManager.load_rsa_public_key("ca", directory=CERTS_DIR)`.
  2. Call `ok, reason = verify_certificate(server_cert, ca_pub_pem, expected_subj="cipherlink-server")`.
  3. Extract `server_pub_pem = server_cert["public_key_pem"]`.
  4. Call `signature_verification(client_nonce, decode_base64(signature_b64), server_pub_pem)`.
  5. *(Optional peer pinning)* Check `KeyManager.verify_peer_key(peer_id, server_pub_pem)` — reject on `"mismatch"` and pin on `"unknown"` with `KeyManager.trust_peer_key(peer_id, server_pub_pem)`.
  6. If any verification fails, send `CODE_RED` (`"CERT_ERROR"`) and close the connection immediately.

---

### 5.3 `KEY_EXCHANGE`
* **Direction:** Client → Server
* **Stage:** Key Exchange (Step 3)
* **Purpose:** Client generates a random AES session key via `KeyManager.generate_aes_key(128)` (16 bytes; 192/256 also supported) and wraps it with the verified server RSA public key via `KeyManager.wrap_session_key(session_key, server_pub_pem)` (RSA-OAEP SHA-256).

```json
{
  "type": "KEY_EXCHANGE",
  "payload": {
    "enc_session_key_b64": "<Base64 of RSA-OAEP wrapped AES session key>"
  }
}
```

* **Server Unwrapping Step:**
  * Call `session_key = KeyManager.unwrap_session_key(decode_base64(enc_session_key_b64), server_priv_pem)`. On `ValueError`, send `CODE_RED` (`"KEY_ERROR"`).

---

### 5.4 `KEY_ACK`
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

### 5.5 `REQ_AUTH`
* **Direction:** Client → Server
* **Stage:** User Authentication (Step 5)
* **Purpose:** Sends user credentials encrypted with **AES-EAX** via `encrypt_aes(inner_bytes, session_key)` (fresh random nonce per packet).

**Outer Packet Payload (sent on the wire):**
```json
{
  "type": "REQ_AUTH",
  "payload": {
    "nonce_b64": "<Base64 of AES-EAX nonce>",
    "ciphertext_b64": "<Base64 of encrypted inner JSON bytes>",
    "tag_b64": "<Base64 of AES-EAX authentication tag>"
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
* `action`: `"login"` (`UserDB().auth_user(username, password)`) or `"register"` (`UserDB().register_user(username, password)` — requires password length `>= 8`).

---

### 5.6 `AUTH_STAT`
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

### 5.7 `MSG`
* **Direction:** Bidirectional (Client ↔ Server)
* **Stage:** Active Encrypted Session (Step 7 — **only valid after `AUTH_STAT` `"OK"`**)
* **Purpose:** Transmits encrypted application messages with confidentiality (`encrypt_aes` / `decrypt_aes` in AES-EAX mode) and integrity verification (AES-EAX tag + SHA-256 digest via `compute_hash` / `verify_hash`).

**Outer Packet Payload (sent on the wire):**
```json
{
  "type": "MSG",
  "payload": {
    "nonce_b64": "<Base64 of fresh AES-EAX nonce>",
    "ciphertext_b64": "<Base64 of AES-EAX encrypted inner JSON bytes>",
    "tag_b64": "<Base64 of AES-EAX authentication tag>",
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
  1. Call `inner_bytes = decrypt_aes(ciphertext, session_key, nonce, tag)` (raises `ValueError` immediately if tampered).
  2. Call `verify_hash(inner_bytes, sha256_hex, algorithm="SHA-256")` and confirm it returns `True`.
  3. Parse UTF-8 JSON and display `text`. If decryption or hash check fails, reply with `CODE_RED` (`"INTEGRITY_ERROR"`).

---

### 5.8 `KILL_MATE`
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

### 5.9 `CODE_RED`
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

## 6. Module Interfaces (`auth`, `key_management`, and `ciphers`)

### 6.1 Authentication (`src/access/auth/`)

```python
from src.access.auth import (
    UserDB,
    hash_password,
    sign_bytes,
    signature_verification,
    verify_certificate,
    verify_password,
)
```

| Function / Method | Used By | Signature & Behavior |
| :--- | :--- | :--- |
| `sign_bytes(data, priv_key, passphrase=None)` | Server (`SERVER_MATE`) | Signs `data` (`bytes`) with `priv_key` (PEM `bytes`/`str` or `RsaKey`, decrypted with `passphrase` if encrypted). Returns RSA-PSS SHA-256 signature `bytes`. |
| `verify_certificate(certificate, CA_pub_key, expected_subj=None)` | Client (`SERVER_MATE`) | Validates schema, `expected_subj`, UTC validity window (`issued_at` / `expires_at`), public key PEM, and CA RSA-PSS signature (`ca_signature_b64`). Returns `(is_valid: bool, reason: str)`. |
| `signature_verification(data, signature, pub_key)` | Client (`SERVER_MATE`) | Verifies RSA-PSS SHA-256 `signature` over `data` against `pub_key` (PEM `bytes`/`str` or `RsaKey`). Returns `bool`. |
| `UserDB(db_path=USERS_DB_PATH).register_user(username, password)` | Server (`REQ_AUTH`) | Trims `username`, generates a 16-byte random salt (`SALT_SIZE`), and stores salted SHA-256 (`salt_b16`, `hash_b16`, `created_at`) in `keystore/users.json`. Raises `ValueError` if username is empty/duplicate or `len(password) < 8`. |
| `UserDB(db_path=USERS_DB_PATH).auth_user(username, password)` | Server (`REQ_AUTH`) | Verifies `password` against stored `salt_b16` and `hash_b16` using constant-time digest comparison. Returns `bool`. |
| `UserDB(db_path=USERS_DB_PATH).user_exists(username)` | Server / Scripts | Returns `True` if trimmed `username` exists in `keystore/users.json`. |

---

### 6.2 Key Management (`src/access/key_management.py`)

```python
from src.access.key_management import KeyManager
```

| Class Method | Used By | Signature & Behavior |
| :--- | :--- | :--- |
| `KeyManager.generate_aes_key(key_size=128)` | Client (`KEY_EXCHANGE`) | Generates a CSPRNG AES key (`128`, `192`, or `256` bits → `16`, `24`, or `32` bytes). |
| `KeyManager.wrap_session_key(session_key, recipient_public_key_pem)` | Client (`KEY_EXCHANGE`) | Encrypts the AES session key with the server's RSA public key using RSA-OAEP (SHA-256). Returns `bytes`. |
| `KeyManager.unwrap_session_key(wrapped_key, private_key_pem, passphrase=None)` | Server (`KEY_EXCHANGE`) | Decrypts the RSA-OAEP (SHA-256) wrapped session key with the server's RSA private key. Returns `bytes` (`16`, `24`, or `32` bytes) or raises `ValueError`. |
| `KeyManager.load_rsa_private_key(name, passphrase=None, directory=KEYS_DIR)` | Server startup | Loads `<name>_private.pem` (e.g., `name="server", directory=CERTS_DIR`) and returns decrypted PEM `bytes`. |
| `KeyManager.load_rsa_public_key(name, directory=KEYS_DIR)` | Client startup | Loads `<name>_public.pem` (e.g., `name="ca", directory=CERTS_DIR`) and returns PEM `bytes`. |
| `KeyManager.import_rsa_key(pem, passphrase=None)` | Auth / Internal | Parses PEM `bytes`/`str` into a PyCryptodome `RsaKey` object. Raises `ValueError` on invalid key/passphrase. |
| `KeyManager.verify_peer_key(peer_id, public_key_pem, known_hosts_path=KNOWN_HOSTS_PATH)` | Client (`SERVER_MATE`) | Checks peer's SHA-256 public-key fingerprint against `known_hosts.json`. Returns `(True, "trusted")`, `(False, "unknown")`, or `(False, "mismatch")`. |
| `KeyManager.trust_peer_key(peer_id, public_key_pem, known_hosts_path=KNOWN_HOSTS_PATH)` | Client (`SERVER_MATE`) | Pins peer's public key PEM and SHA-256 fingerprint in `known_hosts.json`. |

---

### 6.3 Symmetric Encryption & Hashing (`src/ciphers/`)

```python
from src.ciphers.block_cipher import decrypt_aes, encrypt_aes
from src.ciphers.hashing import compute_hash, verify_hash
```

| Function | Used By | Signature & Behavior |
| :--- | :--- | :--- |
| `encrypt_aes(plaintext, key)` | `REQ_AUTH`, `MSG` | Encrypts `plaintext` (`bytes`) with fresh random AES-EAX nonce. Returns `{"nonce": bytes, "ciphertext": bytes, "tag": bytes}`. |
| `decrypt_aes(ciphertext, key, nonce, tag)` | `REQ_AUTH`, `MSG` | Decrypts AES-EAX `ciphertext` and verifies `tag`. Returns plaintext `bytes` or raises `ValueError` if tampered. |
| `compute_hash(data, algorithm="SHA-256")` | `MSG` sender | Returns lowercase hex digest string (`64` chars for SHA-256). |
| `verify_hash(data, expected_digest, algorithm="SHA-256")` | `MSG` receiver | Constant-time (`hmac.compare_digest`) check of `data` against `expected_digest`. Returns `bool`. |

---

## 7. Security & Implementation Rules

1. **Enforce Stage Order:** The server must reject `KEY_EXCHANGE` before `CLIENT_MATE`, `REQ_AUTH` before `KEY_ACK`, and `MSG` before `AUTH_STAT` `"OK"`.
2. **Never Reuse AES Nonces:** Always call `encrypt_aes(plaintext, session_key)` for every `REQ_AUTH` and `MSG` packet so each packet gets a fresh random AES-EAX nonce.
3. **Never Commit Secrets:** Keep `keystore/certificates/*`, `keystore/keys/*`, `keystore/users.json`, and `keystore/known_hosts.json` out of version control. Share only `ca_public.pem` with clients during testing.
