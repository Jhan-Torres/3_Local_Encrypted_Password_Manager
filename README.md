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
