"""
main.py
-------
Entry point for the QR Code Secure Data Storage application.

Run with:
    python main.py
"""

import db
import gui

if __name__ == "__main__":
    db.init_db()
    gui.run_app()
