"""
db.py
-----
SQLite persistence layer for the QR Secure Vault application.

Tables:
    users        -> stores registered users (username, salted+hashed password)
    activity_log -> stores a history of every "generate" and "scan" action
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault.db")


def get_connection():
    """Return a new SQLite connection with foreign keys enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Create tables if they do not already exist. Safe to call every startup."""
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt          TEXT NOT NULL,
            created_at    TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS activity_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT NOT NULL,
            action     TEXT NOT NULL,      -- 'GENERATE' or 'SCAN'
            filename   TEXT,               -- QR image filename involved
            status     TEXT NOT NULL,      -- 'SUCCESS' or 'FAILED'
            details    TEXT,               -- extra info (e.g. failure reason)
            timestamp  TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def add_log(username, action, filename, status, details=""):
    """Insert one row into the activity log."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO activity_log (username, action, filename, status, details, timestamp)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (username, action, filename, status, details, datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


def get_logs(username=None, limit=200):
    """
    Return activity log rows, most recent first.
    If username is given, only that user's rows are returned.
    """
    conn = get_connection()
    cur = conn.cursor()
    if username:
        cur.execute(
            """SELECT username, action, filename, status, details, timestamp
               FROM activity_log WHERE username = ?
               ORDER BY id DESC LIMIT ?""",
            (username, limit),
        )
    else:
        cur.execute(
            """SELECT username, action, filename, status, details, timestamp
               FROM activity_log ORDER BY id DESC LIMIT ?""",
            (limit,),
        )
    rows = cur.fetchall()
    conn.close()
    return rows
