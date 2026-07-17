# QR Code Secure Data Storage

A Python desktop application (Tkinter) that encrypts confidential text and
stores it inside a QR code, and can later scan/upload that QR code and
decrypt it back — only for someone who has the correct secret key.

## Features

1. User login/registration (SQLite-backed, salted PBKDF2 password hashing)
2. Enter confidential text (passwords, notes, contact details, messages)
3. Encrypt the text with a user-chosen secret key (PBKDF2 + Fernet/AES)
4. Generate a QR code image containing the encrypted payload
5. Upload/scan a QR code image (webcam not required — file-based)
6. Decrypt using the correct secret key
7. View decrypted content only after successful decryption
8. Full activity log of every generate/scan action (success or failure)

## Project structure

```
qr_secure_vault/
├── main.py            # entry point
├── gui.py              # Tkinter UI (login, generate, scan, history)
├── auth.py             # User Authentication Module
├── crypto_utils.py     # Data Encryption / Decryption Module
├── qr_utils.py         # QR Code Generation / Scanning Module
├── db.py               # Activity Log Module + SQLite schema
├── requirements.txt
├── qr_codes/            # generated QR images are saved here
└── vault.db             # created automatically on first run
```

## Setup

1. Install Python 3.9+.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. `pyzbar` needs the native **ZBar** library installed on your system:
   - **Windows**: works out of the box (bundled DLLs), but if you hit a
     `libzbar` error, install the "Visual C++ Redistributable for
     Visual Studio 2013" from Microsoft.
   - **macOS**: `brew install zbar`
   - **Linux (Debian/Ubuntu)**: `sudo apt-get install libzbar0`

   If ZBar isn't available, the app automatically falls back to OpenCV's
   built-in QR decoder, so scanning still works either way.

4. Run the app:
   ```bash
   python main.py
   ```

## How it works

- **Register/Login** controls who can open the app at all (separate from
  the encryption itself).
- When you **Generate** a QR code, you type the confidential text and a
  **secret key**. The text is encrypted with a key derived from your
  secret key + a random salt (PBKDF2-HMAC-SHA256, 390,000 iterations) using
  Fernet (AES-128-CBC + HMAC-SHA256 for integrity). The salt travels with
  the encrypted data inside the QR code itself, so the QR image is fully
  self-contained.
- When you **Scan**, you choose the QR image file and re-enter the same
  secret key. If it matches, the original text is decrypted and shown;
  if not, decryption fails safely with no data leaked.
- Every action (success or failure) is written to `vault.db` and visible
  in the **Activity Log** tab, scoped to your own account.

## Security notes

- The secret key used to encrypt a QR code is never stored anywhere —
  losing it means the data cannot be recovered. This is by design.
- Treat the generated PNG files as sensitive: without the secret key they
  are unreadable, but back them up carefully regardless.
- This project is an educational/demo implementation. For production use,
  consider hardware-backed key storage, rate-limiting login attempts, and
  a stronger login-password policy.
