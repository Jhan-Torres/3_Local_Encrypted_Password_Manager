import os
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# OWASP / NIST parameters recommended for PBKDF2-HMAC-SHA256
KDF_ITERATIONS = 600000
KEY_LENGTH = 32 # 256 bits

def generate_salt() -> bytes:
	"""
	Generates a random 16 bytes salt cryptographically secure.
	"""
	return os.urandom(16)

def derive_key(master_password: str, salt: bytes) -> bytes:
	"""
	Derive a 256-bit symmetric key from the master password and a salt using PBKDF2-HMAC-SHA256.
	"""
	kdf = PBKDF2HMAC(
		algorithm=hashes.SHA256(),
		length=KEY_LENGTH,
		salt=salt,
		iterations=KDF_ITERATIONS,
	)
	return kdf.derive(master_password.encode('utf-8'))

def encrypt_secret(key: bytes, plaintext: str) -> dict:
	"""
	Encrypts plaintext (password) using AES-256-GCM. Returns the nonce, the ciphertext, and the authentication tag.
	"""
	aesgcm = AESGCM(key)
	nonce = os.urandom(12) # 96 bits Nonce recommended for AES-GCM

	# aesgcm.encrypt returns ciphertext + Final 16 bytes of the Auth Tag
	encrypted_payload = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)

	ciphertext = encrypted_payload[:-16]
	tag = encrypted_payload[-16:]

	return {
		"nonce": nonce,
		"ciphertext": ciphertext,
		"tag": tag
	}

def decrypt_secret(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> str:
	"""
	Decrypt the password and verify its integrity. Throw an InvalidTag exception if the data has been tampered with or the key is incorrect.
	"""
	aesgcm = AESGCM(key)
	payload = ciphertext + tag
	decrypted_bytes = aesgcm.decrypt(nonce, payload, None)
	return decrypted_bytes.decode('utf-8')

if __name__ == "__main__":
	# Cryptographic engine fast unit test
	print("[*] Testing key derivation and AES-256-GCM encryption...")

	master_pass = "SuperSecretMasterKey123!"
	secret_data = "MyTopSecretPassword2026$"

	# 1. Generate salt and derive key
	salt = generate_salt()
	key = derive_key(master_pass, salt)
	print(f"[+] Key derived susccessfully ({len(key) * 8} bits)")

	# 2. Encrypt
	encrypted = encrypt_secret(key, secret_data)
	print(f"[+] Encrypted Text (hex): {encrypted['ciphertext'].hex()}")
	print(f"[+] Nonce (hex): {encrypted['nonce'].hex()}")
	print(f"[+] Auth Tag (hex): {encrypted['tag'].hex()}")

	# 3. Decrypt with the correct key
	decrypted = decrypt_secret(key, encrypted["nonce"], encrypted["ciphertext"], encrypted["tag"])
	print(f"[+] Decrypted Text: {decrypted}")
	assert decrypted == secret_data, "Error: Decrypted text does not match"

	# 4. Tampering Test (Demonstration of Authenticated Encryption)
	print("\n[*] Testing for tampering (Integrity)...")
	tampered_ciphertext = bytearray(encrypted["ciphertext"])
	tampered_ciphertext[0] ^= 0xFF # Modify a single bit

	try:
		decrypt_secret(key, encrypted["nonce"], bytes(tampered_ciphertext), encrypted["tag"])
		print("[-] ERROR: Altered information was decrypted without being detected.")
	except InvalidTag:
		print("[+] SUCCESS: AES-256-GCM detected tampering and prevented decryption (InvalidTag).")
