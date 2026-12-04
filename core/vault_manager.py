import os
from core.crypto_engine import generate_salt, derive_key, encrypt_secret, decrypt_secret
from core import database
from cryptography.exceptions import InvalidTag

class VaultManager:
	def __init__(self, db_path: str = "vault.db"):
		self.db_path = db_path
		self.master_key: bytes | None = None
		database.init_db(self.db_path)

	def is_initialized(self) -> bool:
		"""
		Verifies if Vault already has a master Salt configured.
		"""
		return database.get_master_salt(self.db_path) is not None

	def setup_vault(self, master_password: str):
		"""
		Initializes a new vault by generating a salt and deriving the master key.
		"""
		if self.is_initialized():
			raise ValueError("Vault already initialized.")

		salt = generate_salt()
		database.save_master_salt(salt, self.db_path)
		self.master_key = derive_key(master_password, salt)

	def unlock_vault(self, master_password: str) -> bool:
		"""
		Retrieves the stored salt and derives the master key for the current session.
		"""
		salt = database.get_master_salt(self.db_path)
		if not salt:
			raise ValueError("Vault has not been initialized.")

		derived_key = derive_key(master_password, salt)

		# If credentials exist, we attempt to decrypt the first one in order to validate the master password.
		credentials = database.get_all_credentials(self.db_path)
		if credentials:
			first_cred = credentials[0]
			try:
				decrypt_secret(
					derived_key,
					first_cred["nonce"],
					first_cred["encrypted_password"],
					first_cred["tag"]
				)
			except InvalidTag:
				return False # Incorrect master password

		self.master_key = derived_key
		return True

	def lock_vault(self):
		"""
		Overwrites the key in memory and removes it from the session.
		"""
		if self.master_key:
			# Overwrites the bytes in memory before deleting the reference
			self.master_key = b"\x00" * len(self.master_key)
			self.master_key = None

	def add_password(self, service: str, username: str, plaintext_password: str) -> int:
		"""
		Encrypt and stores a new credential.
		"""
		if not self.master_key:
			raise PermissionError("Vault blocked.")

		encrypted_payload = encrypt_secret(self.master_key, plaintext_password)
		cred_id = database.add_credential(
			service=service,
			username=username,
			encrypted_password=encrypted_payload["ciphertext"],
			nonce=encrypted_payload["nonce"],
			tag=encrypted_payload["tag"],
			db_path=self.db_path
		)
		return cred_id

	def list_services(self):
		"""
		Lists all credentials without decrypting the passwords.
		"""
		if not self.master_key:
			raise PermissionError("Vault is blocked.")

		raw_creds = database.get_all_credentials(self.db_path)
		return [{"id": c["id"], "service": c["service"], "username": c["username"], "created_at": c["created_at"]} for c in raw_creds]

	def get_decrypted_password(self, cred_id: int) -> str | None:
		"""
		Retrieve and decrypt the password for a specific record by its ID.
		"""
		if not self.master_key:
			raise PermissionError("Vault is blocked.")

		raw_creds = database.get_all_credentials(self.db_path)
		target = next((c for c in raw_creds if c["id"] == cred_id), None)

		if not target:
			return None

		return decrypt_secret(
			self.master_key,
			target["nonce"],
			target["encrypted_password"],
			target["tag"]
		)

	def delete_password(self, cred_id: int) -> bool:
		"""
		Removes a register by ID.
		"""
		if not self.master_key:
			raise PermissionError("Vault is blocked.")
		return database.delete_credential(cred_id, self.db_path)
