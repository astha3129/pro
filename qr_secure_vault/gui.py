"""
gui.py
------
Tkinter front-end tying together all modules:
    auth.py         -> User Authentication Module
    crypto_utils.py -> Data Encryption / Decryption Module
    qr_utils.py     -> QR Code Generation / Scanning Module
    db.py           -> Activity Log Module
"""

import os
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
from datetime import datetime

from PIL import Image, ImageTk

import auth
import db
import crypto_utils
import qr_utils

QR_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "qr_codes")
os.makedirs(QR_DIR, exist_ok=True)


# --------------------------------------------------------------------------
# Login / Registration window
# --------------------------------------------------------------------------
class LoginWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("QR Secure Vault - Login")
        self.geometry("360x300")
        self.resizable(False, False)
        self.logged_in_user = None

        container = ttk.Frame(self, padding=24)
        container.pack(expand=True, fill="both")

        ttk.Label(container, text="QR Secure Vault", font=("Segoe UI", 16, "bold")).pack(pady=(0, 16))

        ttk.Label(container, text="Username").pack(anchor="w")
        self.username_var = tk.StringVar()
        ttk.Entry(container, textvariable=self.username_var).pack(fill="x", pady=(0, 10))

        ttk.Label(container, text="Password").pack(anchor="w")
        self.password_var = tk.StringVar()
        ttk.Entry(container, textvariable=self.password_var, show="*").pack(fill="x", pady=(0, 16))

        btn_frame = ttk.Frame(container)
        btn_frame.pack(fill="x")
        ttk.Button(btn_frame, text="Login", command=self.handle_login).pack(side="left", expand=True, fill="x", padx=(0, 4))
        ttk.Button(btn_frame, text="Register", command=self.handle_register).pack(side="left", expand=True, fill="x", padx=(4, 0))

        ttk.Label(container, text="Your login password only protects this app.\nEach QR code additionally uses its own secret key.",
                  foreground="#666666", justify="center", font=("Segoe UI", 8)).pack(pady=(16, 0))

        self.bind("<Return>", lambda e: self.handle_login())

    def handle_login(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()
        ok, message = auth.login_user(username, password)
        if ok:
            self.logged_in_user = username
            self.destroy()
        else:
            messagebox.showerror("Login Failed", message)

    def handle_register(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()
        ok, message = auth.register_user(username, password)
        if ok:
            messagebox.showinfo("Registered", message)
        else:
            messagebox.showerror("Registration Failed", message)


# --------------------------------------------------------------------------
# Main application window (shown after successful login)
# --------------------------------------------------------------------------
class MainApp(tk.Tk):
    def __init__(self, username):
        super().__init__()
        self.username = username
        self.title(f"QR Secure Vault - Logged in as {username}")
        self.geometry("640x560")

        header = ttk.Frame(self, padding=(16, 12))
        header.pack(fill="x")
        ttk.Label(header, text=f"Welcome, {username}", font=("Segoe UI", 13, "bold")).pack(side="left")
        ttk.Button(header, text="Log out", command=self.logout).pack(side="right")

        notebook = ttk.Notebook(self)
        notebook.pack(expand=True, fill="both", padx=12, pady=12)

        self.generate_tab = GenerateTab(notebook, self.username)
        self.scan_tab = ScanTab(notebook, self.username)
        self.history_tab = HistoryTab(notebook, self.username)

        notebook.add(self.generate_tab, text="Generate QR")
        notebook.add(self.scan_tab, text="Scan / Decrypt")
        notebook.add(self.history_tab, text="Activity Log")

        # refresh history whenever the user switches to that tab
        notebook.bind("<<NotebookTabChanged>>", lambda e: self.history_tab.refresh())

    def logout(self):
        self.destroy()
        run_app()


# --------------------------------------------------------------------------
# Tab 1: Generate an encrypted QR code from user-entered text
# --------------------------------------------------------------------------
class GenerateTab(ttk.Frame):
    def __init__(self, parent, username):
        super().__init__(parent, padding=16)
        self.username = username

        ttk.Label(self, text="Confidential text to store:").pack(anchor="w")
        self.text_box = tk.Text(self, height=6, wrap="word")
        self.text_box.pack(fill="x", pady=(4, 12))

        ttk.Label(self, text="Secret key (needed later to decrypt this QR code):").pack(anchor="w")
        self.secret_var = tk.StringVar()
        ttk.Entry(self, textvariable=self.secret_var, show="*").pack(fill="x", pady=(4, 12))

        ttk.Label(self, text="File name for the QR image (optional):").pack(anchor="w")
        self.filename_var = tk.StringVar()
        ttk.Entry(self, textvariable=self.filename_var).pack(fill="x", pady=(4, 12))

        ttk.Button(self, text="Encrypt & Generate QR Code", command=self.generate).pack(pady=(0, 12))

        self.preview_label = ttk.Label(self)
        self.preview_label.pack()

        self.status_var = tk.StringVar()
        ttk.Label(self, textvariable=self.status_var, foreground="#2e7d32").pack(pady=(8, 0))

    def generate(self):
        plaintext = self.text_box.get("1.0", "end").strip()
        secret_key = self.secret_var.get()

        if not plaintext:
            messagebox.showwarning("Missing data", "Please enter the text you want to store.")
            return
        if not secret_key:
            messagebox.showwarning("Missing secret key", "Please enter a secret key to encrypt the data.")
            return

        filename = self.filename_var.get().strip()
        if not filename:
            filename = f"qr_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        if not filename.lower().endswith(".png"):
            filename += ".png"
        output_path = os.path.join(QR_DIR, filename)

        try:
            encrypted_payload = crypto_utils.encrypt_text(plaintext, secret_key)
            qr_utils.generate_qr_image(encrypted_payload, output_path)
        except Exception as exc:
            db.add_log(self.username, "GENERATE", filename, "FAILED", str(exc))
            messagebox.showerror("Error", f"Could not generate QR code:\n{exc}")
            return

        db.add_log(self.username, "GENERATE", filename, "SUCCESS", "Encrypted QR code created")
        self.status_var.set(f"Saved encrypted QR code to: {output_path}")

        # show a small preview
        img = Image.open(output_path).resize((180, 180))
        photo = ImageTk.PhotoImage(img)
        self.preview_label.configure(image=photo)
        self.preview_label.image = photo  # keep a reference

        messagebox.showinfo("Success", "Encrypted QR code generated successfully.\n"
                                        "Keep your secret key safe -- without it the data cannot be recovered.")


# --------------------------------------------------------------------------
# Tab 2: Upload/scan a QR image and decrypt its contents
# --------------------------------------------------------------------------
class ScanTab(ttk.Frame):
    def __init__(self, parent, username):
        super().__init__(parent, padding=16)
        self.username = username
        self.selected_path = None

        ttk.Button(self, text="Choose QR Code Image...", command=self.choose_file).pack(anchor="w")
        self.file_label = ttk.Label(self, text="No file selected", foreground="#666666")
        self.file_label.pack(anchor="w", pady=(4, 12))

        self.preview_label = ttk.Label(self)
        self.preview_label.pack(pady=(0, 12))

        ttk.Label(self, text="Secret key used when this QR code was generated:").pack(anchor="w")
        self.secret_var = tk.StringVar()
        ttk.Entry(self, textvariable=self.secret_var, show="*").pack(fill="x", pady=(4, 12))

        ttk.Button(self, text="Scan & Decrypt", command=self.scan_and_decrypt).pack(pady=(0, 12))

        ttk.Label(self, text="Decrypted content (only visible to you):").pack(anchor="w")
        self.result_box = tk.Text(self, height=6, wrap="word", state="disabled")
        self.result_box.pack(fill="x")

    def choose_file(self):
        path = filedialog.askopenfilename(
            title="Select QR code image",
            filetypes=[("Image files", "*.png *.jpg *.jpeg *.bmp"), ("All files", "*.*")],
        )
        if not path:
            return
        self.selected_path = path
        self.file_label.configure(text=os.path.basename(path))

        try:
            img = Image.open(path).resize((180, 180))
            photo = ImageTk.PhotoImage(img)
            self.preview_label.configure(image=photo)
            self.preview_label.image = photo
        except Exception:
            pass

    def _set_result(self, text):
        self.result_box.configure(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", text)
        self.result_box.configure(state="disabled")

    def scan_and_decrypt(self):
        if not self.selected_path:
            messagebox.showwarning("No file", "Please choose a QR code image first.")
            return
        secret_key = self.secret_var.get()
        if not secret_key:
            messagebox.showwarning("Missing secret key", "Please enter the secret key for this QR code.")
            return

        filename = os.path.basename(self.selected_path)
        try:
            payload = qr_utils.read_qr_image(self.selected_path)
        except Exception as exc:
            db.add_log(self.username, "SCAN", filename, "FAILED", f"QR read error: {exc}")
            messagebox.showerror("Scan failed", str(exc))
            return

        try:
            plaintext = crypto_utils.decrypt_text(payload, secret_key)
        except Exception as exc:
            db.add_log(self.username, "SCAN", filename, "FAILED", str(exc))
            messagebox.showerror("Decryption failed", str(exc))
            self._set_result("")
            return

        db.add_log(self.username, "SCAN", filename, "SUCCESS", "Decrypted successfully")
        self._set_result(plaintext)


# --------------------------------------------------------------------------
# Tab 3: Activity log history viewer
# --------------------------------------------------------------------------
class HistoryTab(ttk.Frame):
    def __init__(self, parent, username):
        super().__init__(parent, padding=16)
        self.username = username

        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Activity history (your account only)", font=("Segoe UI", 10, "bold")).pack(side="left")
        ttk.Button(top, text="Refresh", command=self.refresh).pack(side="right")

        columns = ("timestamp", "action", "filename", "status", "details")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=18)
        for col, width in zip(columns, (150, 80, 160, 80, 220)):
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(expand=True, fill="both")

        self.refresh()

    def refresh(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        for username, action, filename, status, details, timestamp in db.get_logs(self.username):
            self.tree.insert("", "end", values=(timestamp, action, filename, status, details))


def run_app():
    """Entry point used by main.py: show login, then main app on success."""
    login = LoginWindow()
    login.mainloop()

    if login.logged_in_user:
        app = MainApp(login.logged_in_user)
        app.mainloop()
