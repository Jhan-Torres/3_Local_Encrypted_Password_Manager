#!/usr/bin/env python3
import sys
import getpass
from core.vault_manager import VaultManager

def print_banner():
	print("""
	==================================================
	🔐 LOCAL ENCRYPTED PASSWORD MANAGER (AES-256-GCM)
	==================================================
	""")

def main():
	print_banner()
	vault = VaultManager()

	# 1. Vault initial verification
	if not vault.is_initialized():
		print("[!] No existing vault was detected. We will create a new one.")
		while True:
			pwd1 = getpass.getpass("[+] Eneter your new Master Password: ")
			pwd2 = getpass.getpass("[+] Confirm your Master Password: ")
			if pwd1 == pwd2 and len(pwd1) >= 8:
				vault.setup_vault(pwd1)
				print("[+] Vault created and successfully initialized.\n")
				break
			print("[-] The passwords do not match or do not meet the 8-character minimum.\n")
	else:
		print("[*] Vault detected. Login.")
		attempts = 3
		unlocked = False
		while attempts > 0:
			pwd = getpass.getpass("[+] Master Password: ")
			if vault.unlock_vault(pwd):
				unlocked = True
				print("[+] Vault unlocked successfully.\n")
				break
			attempts -= 1
			print(f"[-] Incorrect password. Attempts remaining: {attempts}\n")

		if not unlocked:
			print("[-] Too many failed attempts. Shuting down...")
			sys.exit(1)

	# 2. Interactive menu loop (CLI)
	try:
		while True:
			print("-" * 45)
			print(" 1. List all credentials")
			print(" 2. Add a new credential")
			print(" 3. See/Decrypt a password")
			print(" 4. Remove credential")
			print(" 5. Block and leave")
			print("-" * 45)

			choice = input("[?] Select an option (1-5): ").strip()

			if choice == "1":
				creds = vault.list_services()
				print(f"\n[+] Total of records: {len(creds)}")
				for c in creds:
					print(f" [{c['id']}] Servicio: {c['service']} | Usuario: {c['username']} | Creado: {c['created_at']}")
				print()

			elif choice == "2":
				service = input("[+] Service / Site name: ").strip()
				username = input("[+] Username / Email: ").strip()
				password = getpass.getpass("[+] Password: ")

				if service and username and password:
					cred_id = vault.add_password(service, username, password)
					print(f"[+] Credential successfully stored with ID #{cred_id}.\n")
				else:
					print("[-] All fields are required.\n")

			elif choice == "3":
				try:
					cred_id = int(input("[+] Enter credential ID: "))
					decrypted_pwd = vault.get_decrypted_password(cred_id)
					if decrypted_pwd:
						print(f"\n [🔑 PASSWORD DECRYPTED]: {decrypted_pwd}\n")
					else:
						print("[-] Credential ID not found.\n")
				except ValueError:
					print("[-] Invalid ID.\n")

			elif choice == "4":
				try:
					cred_id = int(input("[+] Enter credential ID to remove: "))
					if vault.delete_password(cred_id):
						print(f"[+] Credential #{cred_id} removed successfully.\n")
					else:
						print("[-] Credential ID not found.\n")
				except ValueError:
					print("[-] Invalid ID.\n")

			elif choice == "5":
				print("\n[*] BLocking Vault and removing memory credentials...")
				vault.lock_vault()
				print("[+] Done\n")
				break
			else:
				print("[-] Invalid Option. Try again.\n")

	except KeyboardInterrupt:
		print("\n\n[*] Interruption detected. Blocking Vault and exiting...")
		vault.lock_vault()
		sys.exit(0)

if __name__ == "__main__":
	main()
