"""Security helpers for the SIH document screening backend."""
import base64
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHash
import jwt

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/png", "image/webp"}
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_SECRET = os.getenv("JWT_SECRET", "")
JWT_ISSUER = os.getenv("JWT_ISSUER", "SIH-Document-Screening")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))

_password_hasher = PasswordHasher()


def _encryption_key() -> bytes:
    value = os.getenv("DOCUMENT_ENCRYPTION_KEY", "")
    if not value:
        raise RuntimeError("DOCUMENT_ENCRYPTION_KEY is not configured")
    try:
        key = base64.urlsafe_b64decode(value.encode())
    except Exception as exc:
        raise RuntimeError("DOCUMENT_ENCRYPTION_KEY must be URL-safe base64") from exc
    if len(key) != 32:
        raise RuntimeError("DOCUMENT_ENCRYPTION_KEY must decode to 32 bytes")
    return key


def generate_encryption_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def encrypt_json(value: Any) -> str:
    import json
    nonce = secrets.token_bytes(12)
    plaintext = json.dumps(value, default=str, ensure_ascii=False, sort_keys=True).encode()
    ciphertext = AESGCM(_encryption_key()).encrypt(nonce, plaintext, None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode()


def decrypt_json(token: str) -> Any:
    import json
    raw = base64.urlsafe_b64decode(token.encode())
    if len(raw) < 13:
        raise ValueError("Invalid encrypted payload")
    plaintext = AESGCM(_encryption_key()).decrypt(raw[:12], raw[12:], None)
    return json.loads(plaintext.decode())


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerificationError, InvalidHash, Exception):
        return False


def create_access_token(subject: str, role: str = "officer") -> str:
    if not JWT_SECRET:
        raise RuntimeError("JWT_SECRET is not configured")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRE_MINUTES),
        "jti": secrets.token_urlsafe(16),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    if not JWT_SECRET:
        raise RuntimeError("JWT_SECRET is not configured")
    return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM], issuer=JWT_ISSUER)


def validate_image_upload(content_type: str | None, data: bytes) -> None:
    if content_type not in ALLOWED_IMAGE_TYPES:
        raise ValueError("Only JPEG, PNG and WEBP images are supported")
    if not data:
        raise ValueError("Uploaded file is empty")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError(f"File exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit")
