import sqlite3
import os

DB_FILE = "vault.db"

def get_connection(db_path: str = DB_FILE):
	"""
	Establishes a connection to the SQLite database.
	"""
	conn = sqlite3.connect(db_path)
	conn.row_factory = sqlite3.Row # Acceso a columnas por nombre
	return conn

def init_db(db_path: str = DB_FILE):
	"""
	Initialize the table structure if it does not exist.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()

		# Master configuration table (Salts)
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS master_config (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				salt BLOB NOT NULL,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			)
		""")

		# Table for credential storage
		cursor.execute("""
			CREATE TABLE IF NOT EXISTS credentials (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				service TEXT NOT NULL,
				username TEXT NOT NULL,
				encrypted_password BLOB NOT NULL,
				nonce BLOB NOT NULL,
				tag BLOB NOT NULL,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			)
		""")
		conn.commit()

def save_master_salt(salt: bytes, db_path: str = DB_FILE):
	"""
	Store the initial master salt in the database.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()
		cursor.execute("INSERT OR REPLACE INTO master_config (id, salt) VALUES (1, ?)", (salt,))
		conn.commit()

def get_master_salt(db_path: str = DB_FILE) -> bytes | None:
	"""
	Retrieve the master salt from the database.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()
		cursor.execute("SELECT salt FROM master_config WHERE id = 1")
		row = cursor.fetchone()
		return row["salt"] if row else None

def add_credential(service: str, username: str, encrypted_password: bytes, nonce: bytes, tag: bytes, db_path: str = DB_FILE) -> int:
	"""
	Save a new encrypted credential record.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()
		cursor.execute("""
			INSERT INTO credentials (service, username, encrypted_password, nonce, tag)
			VALUES (?, ?, ?, ?, ?)
		""", (service, username, encrypted_password, nonce, tag))
		conn.commit()
		return cursor.lastrowid

def get_all_credentials(db_path: str = DB_FILE):
	"""
	Obtains all the credentials registered.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()
		cursor.execute("SELECT id, service, username, encrypted_password, nonce, tag, created_at FROM credentials ORDER BY service ASC")
		return cursor.fetchall()

def search_credentials(service_query: str, db_path: str = DB_FILE):
	"""
	Searchs for credentials by service name.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()
		cursor.execute("""
			SELECT id, service, username, encrypted_password, nonce, tag, created_at
			FROM credentials
			WHERE service LIKE ?
			ORDER BY service ASC
		""", (f"%{service_query}%",))
		return cursor.fetchall()

def delete_credential(cred_id: int, db_path: str = DB_FILE) -> bool:
	"""
	Deletes a credential by ID.
	"""
	with get_connection(db_path) as conn:
		cursor = conn.cursor()
		cursor.execute("DELETE FROM credentials WHERE id = ?", (cred_id,))
		conn.commit()
		return cursor.rowcount > 0

if __name__ == "__main__":
	# Database module test.
	test_db = "test_vault.db"

	if os.path.exists(test_db):
		os.remove(test_db)

	print("[*] Initializing Test Database...")
	init_db(test_db)

	# 1. Test saving and reading of Salt
	fake_salt = os.urandom(16)
	save_master_salt(fake_salt, test_db)
	loaded_salt = get_master_salt(test_db)
	assert fake_salt == loaded_salt, "Error: Salt loaded does not match"
	print("[+] Master Salt successfully saved and retrieved.")

	# 2. Test credential insertion
	cred_id = add_credential(
		service="github.com",
		username="dev_user",
		encrypted_password=b"encrypted_bytes_here",
		nonce=b"12bytesnonce",
		tag=b"16bytesauthtag",
		db_path=test_db
	)
	print(f"[+] Test credential insertion with ID: {cred_id}")

	# 3. Testing reading
	results = get_all_credentials(test_db)
	print(f"[+] Registers found: {len(results)}")
	assert len(results) == 1
	assert results[0]["service"] == "github.com"

	# Cleaning
	if os.path.exists(test_db):
		os.remove(test_db)
	print("[+] All tests for the database module passed successfully.")
