"""Argon2 password and UPI PIN hashing utilities."""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
)


def hash_secret(plain: str) -> str:
    """Hash a password or UPI PIN using Argon2id."""
    return _hasher.hash(plain)


def verify_secret(hashed: str, plain: str) -> bool:
    """Verify a plain password or UPI PIN against an Argon2 hash."""
    try:
        return _hasher.verify(hashed, plain)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False

