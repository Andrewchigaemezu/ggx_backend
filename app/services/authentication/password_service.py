"""
Password hashing and verification service for GGX authentication.

Uses Werkzeug's scrypt key derivation utilities. Independent of Flask request
context, SQLAlchemy, and application configuration.
"""
from werkzeug.security import check_password_hash, generate_password_hash


def hash_password(password: str) -> str:
    """
    Generate a secure scrypt hash for the given plaintext password.

    Rejects non-string, empty, and whitespace-only inputs without altering
    valid password characters.
    """
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if not password or not password.strip():
        raise ValueError("Password cannot be empty or whitespace-only.")

    return generate_password_hash(password, method='scrypt')


def verify_password(password: str, password_hash: str) -> bool:
    """
    Verify a plaintext password against a stored Werkzeug password hash.

    Returns True for a valid match and False for an incorrect password or
    malformed stored hash, without exposing internal exceptions.
    """
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")
    if not isinstance(password_hash, str):
        raise TypeError("Password hash must be a string.")

    if not password or not password.strip() or not password_hash or not password_hash.strip():
        return False

    try:
        return bool(check_password_hash(password_hash, password))
    except (ValueError, TypeError):
        return False
