# CipherLink

A modular Python security toolkit for protecting data in transit and at rest. CipherLink combines symmetric and asymmetric encryption, cryptographic hashing, key lifecycle management, user authentication, and encrypted client-server networking into a unified application.

---

## Core Capabilities

* **Symmetric Encryption (Block Ciphers):** High-speed data encryption and decryption using AES/DES, including a threaded worker pipeline for concurrent message processing.
* **Asymmetric Encryption (Public Key):** RSA/ECC key-pair operations for secure key exchange, asymmetric encryption, and digital verification.
* **Data Integrity (Hashing):** Cryptographic digest generation and verification using SHA-256/MD5 to detect message tampering.
* **Key Management:** Secure key generation, distribution, and local storage isolated in a dedicated keystore.
* **Authentication:** Password-based and/or certificate-based identity verification to restrict unauthorized access.
* **Secure Network Services:** Encrypted, integrity-checked client-server communication built on top of the core cryptographic and access modules.

---

## Project Structure

```text
cipherlink/
├── docs/
│   └── .gitkeep
├── keystore/
│   └── keys/
│       └── .gitkeep
├── src/
│   ├── __init__.py
│   ├── constants.py
│   ├── access/
│   │   ├── __init__.py
│   │   ├── auth.py
│   │   └── key_management.py
│   ├── ciphers/
│   │   ├── __init__.py
│   │   ├── block_cipher.py
│   │   ├── hashing.py
│   │   └── public_key.py
│   └── network/
│       ├── __init__.py
│       ├── client.py
│       ├── protocol.py
│       └── server.py
├── tests/
│   └── .gitkeep
├── .gitignore
├── launcher.py
├── README.md
└── requirements.txt
```

---

## Module & File Responsibilities

### Root & Configuration
| Path | Responsibility |
| :--- | :--- |
| `launcher.py` | Main entry point for running the application (CLI/GUI menu connecting all modules). |
| `src/constants.py` | Centralized configuration defaults (key sizes, default host/port, buffer sizes, and keystore paths). |
| `requirements.txt` | Python package dependencies required to run and test the project. |
| `keystore/keys/` | Runtime storage for generated cryptographic keys (`.pem`, `.key`). Tracked as an empty folder via `.gitkeep`; actual key files are gitignored. |
| `tests/` | Unit and integration test suites verifying each module and end-to-end encrypted communication. |
| `docs/` | Architecture diagrams, design notes, and project documentation. |

### `src/ciphers/` — Core Cryptographic Primitives
| File | Responsibility |
| :--- | :--- |
| `block_cipher.py` | Symmetric encryption and decryption (AES/DES), including the threaded `EncryptionWorker` for queue-based message processing. |
| `public_key.py` | Asymmetric cryptography (RSA/ECC) for key-pair generation, public-key encryption/decryption, and digital signatures. |
| `hashing.py` | Cryptographic hashing (SHA-256/MD5) for generating digests and verifying message/file integrity. |

### `src/access/` — Key Management & Identity
| File | Responsibility |
| :--- | :--- |
| `key_management.py` | End-to-end key lifecycle management: generating session/asymmetric keys, securely distributing keys across peers, and loading/saving keys inside `keystore/keys/`. |
| `auth.py` | User identity verification via salted password hashing or certificate-based authentication, plus credential validation and session checks. |

### `src/network/` — Encrypted Internet Services
| File | Responsibility |
| :--- | :--- |
| `protocol.py` | Shared wire-format specification for framing, serializing, and parsing encrypted packets, nonces, tags, and integrity hashes. |
| `server.py` | Network server handling incoming connections, authenticating clients, negotiating keys, and processing encrypted traffic. |
| `client.py` | Network client connecting to the server, performing authentication and key exchange, and sending/receiving protected payloads. |

---

## Getting Started

### Prerequisites
* Python 3.10 or higher
* `pip` and `git`

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd cipherlink
   ```

2. **Create and activate a virtual environment**
   * **Windows (PowerShell):**
     ```powershell
     python -m venv .venv
     .venv\Scripts\Activate.ps1
     ```
   * **macOS / Linux:**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

---

## Usage

### Run the Application
```bash
python launcher.py
```

### Run the Test Suite
Always invoke `pytest` as a Python module from the project root so imports under `src/` resolve cleanly:
```bash
python -m pytest -v
```

---

## Security & Contribution Guidelines

* **Never commit secrets:** Private keys (`.pem`, `.key`), certificates, environment files (`.env`), and local credential stores must remain untracked in Git.
* **Branching workflow:** Keep `main` stable. Create a dedicated feature branch for each module or fix (e.g., `feat/block-cipher`, `feat/auth`) and open a Pull Request before merging.
* **Shared interfaces:** Keep function signatures consistent with the stubs defined across `src/` so dependent modules integrate without breaking changes.