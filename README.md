# 🔐 Local Encrypted Password Manager (AES-256-GCM)

A secure, offline, command-line local password manager built in **Python 3** using standard, audited cryptographic primitives (**AES-256-GCM** and **PBKDF2-HMAC-SHA256**).

---
## 🚀 Key Features

* **Authenticated Symmetric Encryption:** Credentials are encrypted using **AES-256-GCM**, providing both confidentiality and data integrity verification (detects tampering/bit-flipping attacks via Auth Tags).
* **Robust Key Derivation (KDF):** Derives a 256-bit master key from the user's master password using **PBKDF2-HMAC-SHA256** with **600,000 iterations** and a unique 16-byte cryptographically secure salt (aligned with OWASP & NIST SP 800-63B standards).
* **Secure Storage Architecture:** Encrypted payloads, nonces (12 bytes), auth tags (16 bytes), and master salts are persisted locally in a **SQLite** database (`vault.db`).
* **RAM Key Hygiene:** Implements explicit key zeroing (`b"\x00" * 32`) in memory upon vault lock/session exit to minimize processing window exposure.
* **CLI Interface:** Interactive terminal interface built with `getpass` to prevent shoulder surfing and input logging during master password entry.

---

## 🛠️ Project Structure

```text
3_Local_Encrypted_Password_Manager/
├── main.py 				# Main CLI interactive interface & entry point
├── core/
│ ├── __init__.py
│ ├── crypto_engine.py 			# AES-256-GCM encryption & PBKDF2 key derivation
│ ├── database.py 			# SQLite persistence layer for encrypted blobs
│ └── vault_manager.py 			# Business logic orchestrator &a RAM key lifecycle
├── .gitignore 				# Exclusion rules for database files & virtualenv
└── README.md 				# Project documentation
```

## ⚙️ Installation & Setup

1. **Clone the repository:**
```bash
git clone Jhan-Torres/3_Local_Encrypted_Password_Manager
cd 3_Local_Encrypted_Password_Manager
```

2. **Create and activate the virtual environment:**
```bash
python3 -m venv venv
source venv/bin/activate
```

3. **Install dependencies:**
```bash
pip install cryptography python-dotenv
```

## 💻 Usage

**Run the main CLI script:**
```bash
python3 main.py
```

**Flow:**
1. **First Time Run:** Prompts to set up a new Master Password and generates the initial master salt.

2. **Subsequent Runs:** Requests the Master Password to unlock the vault and derive the asymmetric key in RAM.

3. **Menu:** Allows listing, adding, decrypting, and deleting credentials.


## 🎯 Security Perspective (Red Team vs. Blue Team)

### 🔴 Red Team (Offensive Analysis)

* **Offline Brute-Force Mitigation:** High PBKDF2 iteration count (600,000) significantly slows down offline dictionary and GPU cracking attempts against stolen `vault.db` files.
* **Memory Scraping Risks:** Demonstrates the risk of residual RAM strings when process buffers are not actively cleared before garbage collection.

### 🔵 Blue Team (Defensive &amp; Secure Coding)

* **"Don't Roll Your Own Crypto":** Built exclusively on top of standard, audited primitives from Python's `cryptography` library (`hazmat.primitives.ciphers.aead`).
* **Anti-Tampering Integrity Checks:** Any byte manipulation of the ciphertext or database blobs triggers an immediate `InvalidTag` exception, preventing ciphertext malleability attacks. EOF
