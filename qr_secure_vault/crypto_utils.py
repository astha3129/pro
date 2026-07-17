"""
crypto_utils.py
---------------
Data Encryption / Decryption Module.

Encryption scheme:
    * The user supplies a secret key/passphrase (separate from their login
      password) at the moment they generate a QR code.
    * A random 16-byte salt is generated and combined with that passphrase
      using PBKDF2-HMAC-SHA256 (390,000 iterations) to derive a 32-byte key.
    * The derived key is used with Fernet (AES-128-CBC + HMAC-SHA256, from
      the `cryptography` library) to encrypt the plaintext. Fernet also
      guarantees integrity/authenticity -- tampered data will fail to decrypt.
    * The salt is prepended to the Fernet token and the whole thing is
      base64-encoded into a single string. That string is what actually gets
      embedded in the QR code, so the QR image is fully self-contained and
      portable -- no separate salt file is needed to decrypt it later,
      only the correct secret key.

Payload layout (all base64 urlsafe, no padding characters exposed to caller):
    QR_PAYLOAD = base64( SALT (16 bytes) || FERNET_TOKEN )
"""

import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
KDF_ITERATIONS = 390_000


def _derive_key(secret_key: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible 32-byte urlsafe-base64 key from a passphrase."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    raw_key = kdf.derive(secret_key.encode("utf-8"))
    return base64.urlsafe_b64encode(raw_key)


def encrypt_text(plaintext: str, secret_key: str) -> str:
    """
    Encrypt plaintext with the given secret key.
    Returns a single base64 string safe to embed directly in a QR code.
    """
    if not plaintext:
        raise ValueError("There is no text to encrypt.")
    if not secret_key:
        raise ValueError("A secret key/passphrase is required to encrypt data.")

    salt = os.urandom(SALT_SIZE)
    key = _derive_key(secret_key, salt)
    token = Fernet(key).encrypt(plaintext.encode("utf-8"))

    combined = salt + token
    return base64.urlsafe_b64encode(combined).decode("utf-8")


def decrypt_text(payload: str, secret_key: str) -> str:
    """
    Decrypt a payload previously produced by encrypt_text().
    Raises ValueError with a human-readable message on any failure
    (wrong key, corrupted/tampered QR data, etc).
    """
    if not payload:
        raise ValueError("No data was found to decrypt.")
    if not secret_key:
        raise ValueError("A secret key/passphrase is required to decrypt data.")

    try:
        combined = base64.urlsafe_b64decode(payload.encode("utf-8"))
        salt, token = combined[:SALT_SIZE], combined[SALT_SIZE:]
        key = _derive_key(secret_key, salt)
        plaintext = Fernet(key).decrypt(token)
        return plaintext.decode("utf-8")
    except InvalidToken:
        raise ValueError("Decryption failed: wrong secret key or corrupted QR data.")
    except Exception as exc:
        raise ValueError(f"Decryption failed: this does not look like valid encrypted QR data ({exc}).")
