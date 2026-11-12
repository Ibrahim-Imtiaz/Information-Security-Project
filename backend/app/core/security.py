import hashlib
import hmac
import re
import secrets
from datetime import datetime, timezone

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Configure Argon2id per OWASP recommendations for interactive local workloads
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

_COMMON_WEAK_PASSWORDS = {
    "password",
    "password123",
    "admin123",
    "admin123456",
    "123456789012",
    "qwerty123456",
    "incidentflow",
    "changeme1234",
}


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def validate_password_strength(password: str) -> None:
    """Enforce baseline password policy before hashing."""
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if len(password) > 128:
        raise ValueError("Password must not exceed 128 characters.")
    if password.lower() in _COMMON_WEAK_PASSWORDS:
        raise ValueError("Password is too common; choose a stronger passphrase.")
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))
    if sum([has_upper, has_lower, has_digit, has_special]) < 3:
        raise ValueError(
            "Password must include at least three of: uppercase, lowercase, digit, special character."
        )


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Return True if stored hash parameters should be upgraded."""
    return _password_hasher.check_needs_rehash(password_hash)


def generate_opaque_token() -> str:
    """Generate a cryptographically random URL-safe token (256 bits)."""
    return secrets.token_urlsafe(32)


def hash_token(raw_token: str) -> str:
    """Hash an opaque session token with SHA-256 for database lookup."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def constant_time_equals(val_a: str, val_b: str) -> bool:
    """Compare two strings using constant-time comparison to prevent timing leaks."""
    return hmac.compare_digest(val_a.encode("utf-8"), val_b.encode("utf-8"))
