from getpass import getpass
import secrets
from security import generate_encryption_key, hash_password

password = getpass("Admin password: ")
confirm = getpass("Confirm admin password: ")
if not password or password != confirm:
    raise SystemExit("Passwords are empty or do not match")

print("\nAdd these values to your .env file:")
print("DOCUMENT_ENCRYPTION_KEY=" + generate_encryption_key())
print("JWT_SECRET=" + secrets.token_urlsafe(48))
print("ADMIN_PASSWORD_HASH=" + hash_password(password))
