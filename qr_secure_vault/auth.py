"""
auth.py
-------
User Authentication Module.

Passwords are never stored in plain text. Each user gets a random salt and
their password is hashed with PBKDF2-HMAC-SHA256 (200,000 iterations) before
being stored in SQLite. This is the *login* password, used only to control
who may open the application -- it is separate from the secret "vault key"
that the user chooses per-QR-code for encrypting their confidential data.
"""

import hashlib
import os
import binascii
from datetime import datetime

from db import get_connection

PBKDF2_ITERATIONS = 200_000


def _hash_password(password: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return binascii.hexlify(dk).decode("utf-8")


def register_user(username: str, password: str) -> (bool, str):
    """
    Create a new user account.
    Returns (success, message).
    """
    username = username.strip()
    if not username or not password:
        return False, "Username and password cannot be empty."
    if len(password) < 4:
        return False, "Password must be at least 4 characters."

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = ?", (username,))
    if cur.fetchone():
        conn.close()
        return False, "That username is already taken."

    salt = os.urandom(16)
    pw_hash = _hash_password(password, salt)

    cur.execute(
        "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?)",
        (username, pw_hash, binascii.hexlify(salt).decode("utf-8"), datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()
    return True, "Account created successfully. You can now log in."


def login_user(username: str, password: str) -> (bool, str):
    """
    Verify username/password against the stored hash.
    Returns (success, message).
    """
    username = username.strip()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT password_hash, salt FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()

    if not row:
        return False, "No such user. Please register first."

    stored_hash, salt_hex = row
    salt = binascii.unhexlify(salt_hex)
    attempt_hash = _hash_password(password, salt)

    if attempt_hash == stored_hash:
        return True, "Login successful."
    return False, "Incorrect password."
