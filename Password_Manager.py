import os
import json
import base64
import secrets
import string
import customtkinter as ctk
from tkinter import messagebox
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

DATA_FILE = "passwords.dat"
INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000  # 5 minutes in milliseconds
SALT_FILE = "salt.bin"

def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def get_or_create_salt():
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            return f.read()
    else:
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)
        return salt

def load_encrypted_passwords(fernet: Fernet):
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, "rb") as f:
        try:
            decrypted = fernet.decrypt(f.read())
            data = json.loads(decrypted)
            return decrypt_dict(data, fernet)
        except Exception:
            raise ValueError("Incorrect master password or corrupted data file.")

def save_encrypted_passwords(passwords: dict, fernet: Fernet):
    encrypted = encrypt_dict(passwords, fernet)
    data = json.dumps(encrypted).encode()
    with open(DATA_FILE, "wb") as f:
        f.write(fernet.encrypt(data))

def encrypt_dict(data: dict, fernet: Fernet) -> dict:
    encrypted_data = {}
    for key, value in data.items():
        enc_key = base64.urlsafe_b64encode(fernet.encrypt(key.encode())).decode()
        enc_val = base64.urlsafe_b64encode(fernet.encrypt(value.encode())).decode()
        encrypted_data[enc_key] = enc_val
    return encrypted_data

def decrypt_dict(data: dict, fernet: Fernet) -> dict:
    decrypted_data = {}
    for enc_key, enc_val in data.items():
        try:
            key = fernet.decrypt(base64.urlsafe_b64decode(enc_key)).decode()
            val = fernet.decrypt(base64.urlsafe_b64decode(enc_val)).decode()
            decrypted_data[key] = val
        except Exception:
            raise ValueError("Decryption failed. Possibly corrupted file or wrong master password.")
    return decrypted_data

def get_strength_label(password: str) -> str:
    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)

    score = sum([has_upper, has_lower, has_digit, has_special])

    if length >= 12 and score >= 3:
        return "Strong ✅"
    elif length >= 8 and score >= 2:
        return "Moderate ⚠️"
    else:
        return "Weak ❌"

def generate_secure_password(length=16):
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(chars) for _ in range(length))

class PasswordManagerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("🔐 Secure Password Manager")
        self.geometry("480x540")
        self.resizable(False, False)
        self.inactivity_job = None

        self.passwords = {}
        self.fernet = None
        self.init_auth()

    def reset_inactivity_timer(self, event=None):
        if self.inactivity_job:
            self.after_cancel(self.inactivity_job)
        self.inactivity_job = self.after(INACTIVITY_TIMEOUT_MS, self.lock_app)

    def lock_app(self):
        self.inactivity_job = None
        messagebox.showinfo("Session Locked", "Due to inactivity, the app is locked.")
    
        master_password = ctk.CTkInputDialog(title="Unlock", text="Re-enter master password:").get_input()
        if not master_password:
            self.destroy()
            return

        try:
            key = derive_key(master_password, get_or_create_salt())
            test_fernet = Fernet(key)
            # Verify
            _ = load_encrypted_passwords(test_fernet)
            self.fernet = test_fernet
            self.passwords = load_encrypted_passwords(self.fernet)
            self.reset_inactivity_timer()  # Resume timer
        except Exception:
            messagebox.showerror("Access Denied", "Incorrect password. Closing app.")
            self.destroy()


    def export_encrypted_backup(self):
        export_password = ctk.CTkInputDialog(title="Export Password", text="Set export password:").get_input()
        if not export_password:
            return

        confirm_password = ctk.CTkInputDialog(title="Confirm", text="Re-enter export password:").get_input()
        if confirm_password != export_password:
            messagebox.showwarning("Mismatch", "Passwords do not match.")
            return

        salt = os.urandom(16)
        key = derive_key(export_password, salt)
        fernet = Fernet(key)

        data = json.dumps(self.passwords).encode()
        encrypted_data = fernet.encrypt(data)

        with open("backup.bak", "wb") as f:
            f.write(salt + encrypted_data)

        messagebox.showinfo("Success", "Backup exported to 'backup.bak'.")

    def import_encrypted_backup(self):
        if not os.path.exists("backup.bak"):
            messagebox.showerror("Error", "No backup.bak file found.")
            return

        password = ctk.CTkInputDialog(title="Import Password", text="Enter export password:").get_input()
        if not password:
            return

        with open("backup.bak", "rb") as f:
            data = f.read()
            salt, encrypted = data[:16], data[16:]
            try:
                key = derive_key(password, salt)
                fernet = Fernet(key)
                decrypted = fernet.decrypt(encrypted)
                imported = json.loads(decrypted)

                # Merge into current passwords
                self.passwords.update(imported)
                save_encrypted_passwords(self.passwords, self.fernet)
                messagebox.showinfo("Success", f"Imported {len(imported)} passwords.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to import: {str(e)}")

    def change_master_password(self):
    # Prompt current password again for security
        current_password = ctk.CTkInputDialog(title="Re-authenticate", text="Enter current master password:").get_input()
        if not current_password:
            return

    # Derive current key and verify
        try:
            current_key = derive_key(current_password, get_or_create_salt())
            test_fernet = Fernet(current_key)
            test_fernet.decrypt(open(DATA_FILE, "rb").read())  # Test decryption
        except Exception:
            messagebox.showerror("Error", "Incorrect master password.")
            return

    # Prompt new password
        new_password = ctk.CTkInputDialog(title="New Password", text="Enter new master password:").get_input()
        if not new_password:
            return

        confirm_password = ctk.CTkInputDialog(title="Confirm Password", text="Re-enter new master password:").get_input()
        if new_password != confirm_password:
            messagebox.showwarning("Mismatch", "Passwords do not match.")
            return

    # Generate new salt and derive new key
        new_salt = os.urandom(16)
        new_key = derive_key(new_password, new_salt)
        new_fernet = Fernet(new_key)

        try:
        # Encrypt with new key
            save_encrypted_passwords(self.passwords, new_fernet)

        # Save new salt
            with open(SALT_FILE, "wb") as f:
                f.write(new_salt)

        # Update current instance
            self.fernet = new_fernet
            messagebox.showinfo("Success", "Master password successfully changed.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to change password: {str(e)}")
    
    def toggle_password_visibility(self):
        self.show_password = not self.show_password
        self.password_entry.configure(show="" if self.show_password else "*")
        self.toggle_btn.configure(text="🙈 Hide" if self.show_password else "👁 Show")

    def init_auth(self):
        salt = get_or_create_salt()
        master_password = ctk.CTkInputDialog(title="Master Password", text="Enter master password:").get_input()
        if not master_password:
            self.destroy()
            return
        try:
            key = derive_key(master_password, salt)
            self.fernet = Fernet(key)
            self.passwords = load_encrypted_passwords(self.fernet)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            self.destroy()
            return

        self.create_widgets()
        self.show_password = False

    def create_widgets(self):
        ctk.CTkLabel(self, text="🔐 Password Manager", font=ctk.CTkFont(size=22, weight="bold")).pack(pady=15)

        # Create tabs
        tabview = ctk.CTkTabview(self, width=440, height=400)
        tabview.pack(padx=20, pady=10)

        vault_tab = tabview.add("🔐 Vault")
        accounts_tab = tabview.add("📋 Accounts")
        tools_tab = tabview.add("🧰 Tools")
        settings_tab = tabview.add("⚙️ Settings")

        # ===========================
        # 🔐 Vault Tab
        # ===========================
        self.account_entry = ctk.CTkEntry(vault_tab, placeholder_text="Account")
        self.account_entry.pack(pady=6, padx=10)

        self.password_entry = ctk.CTkEntry(vault_tab, placeholder_text="Password", show="*")
        self.password_entry.pack(pady=6, padx=10)
        self.password_entry.bind("<KeyRelease>", self.update_strength)

        self.strength_label = ctk.CTkLabel(vault_tab, text="Password Strength: ", text_color="gray")
        self.strength_label.pack(pady=4)

        ctk.CTkButton(vault_tab, text="👁 Show/Hide", command=self.toggle_password_visibility).pack(pady=4)
        ctk.CTkButton(vault_tab, text="Add / Update", command=self.add_or_update_password).pack(pady=4)
        ctk.CTkButton(vault_tab, text="Get Password", command=self.get_password).pack(pady=4)
        ctk.CTkButton(vault_tab, text="Delete Password", command=self.delete_password).pack(pady=4)

        # ===========================
        # 📋 Accounts Tab
        # ===========================
        ctk.CTkButton(accounts_tab, text="List / Search Accounts", command=self.list_accounts).pack(pady=12)

        # ===========================
        # 🧰 Tools Tab
        # ===========================
        ctk.CTkButton(tools_tab, text="Generate Password", command=self.generate_password).pack(pady=20)

        # ===========================
        # ⚙️ Settings Tab
        # ===========================
        ctk.CTkButton(settings_tab, text="Export Backup", command=self.export_encrypted_backup).pack(pady=6)
        ctk.CTkButton(settings_tab, text="Import Backup", command=self.import_encrypted_backup).pack(pady=6)
        ctk.CTkButton(settings_tab, text="Change Master Password", command=self.change_master_password).pack(pady=6)

        # ===========================
        # ⏲️ Session Management
        # ===========================
        for event_type in ("<KeyPress>", "<ButtonPress>", "<Motion>", "<FocusIn>"):
            self.bind_all(event_type, self.reset_inactivity_timer)
        self.reset_inactivity_timer()

        # Quit Button
        ctk.CTkButton(self, text="Quit", fg_color="red", command=self.quit).pack(pady=15)


    def update_strength(self, event=None):
        password = self.password_entry.get()
        label = get_strength_label(password)
        self.strength_label.configure(text=f"Password Strength: {label}")

    def generate_password(self):
        new_password = generate_secure_password()
        self.password_entry.delete(0, "end")
        self.password_entry.insert(0, new_password)
        self.update_strength()

    def add_or_update_password(self):
        account = self.account_entry.get().strip()
        password = self.password_entry.get().strip()
        if not account or not password:
            messagebox.showwarning("Warning", "Both account and password fields must be filled.")
            return

        self.passwords[account] = password
        save_encrypted_passwords(self.passwords, self.fernet)
        messagebox.showinfo("Success", f"Password for '{account}' saved or updated.")

    def get_password(self):
        account = self.account_entry.get().strip()
        if not account:
            messagebox.showwarning("Warning", "Enter an account name to retrieve.")
            return

        if account in self.passwords:
            password = self.passwords[account]
            self.clipboard_clear()
            self.clipboard_append(password)
            messagebox.showinfo("Password Retrieved", f"{password}\n(Copied to clipboard)")
        else:
            messagebox.showinfo("Not Found", f"No password found for '{account}'.")

    def delete_password(self):
        account = self.account_entry.get().strip()
        if not account:
            messagebox.showwarning("Warning", "Enter an account name to delete.")
            return

        if account in self.passwords:
            if messagebox.askyesno("Confirm Delete", f"Are you sure you want to delete '{account}'?"):
                del self.passwords[account]
                save_encrypted_passwords(self.passwords, self.fernet)
                messagebox.showinfo("Deleted", f"'{account}' deleted.")
        else:
            messagebox.showinfo("Not Found", f"No password found for '{account}'.")

    def list_accounts(self):
        win = ctk.CTkToplevel(self)
        win.title("Stored Accounts")
        win.geometry("360x420")

        search_var = ctk.StringVar()

        def update_display(*args):
            query = search_var.get().lower()
            filtered = [acct for acct in self.passwords if query in acct.lower()]
            text_area.configure(state="normal")
            text_area.delete("1.0", "end")
            text_area.insert("end", "\n".join(filtered))
            text_area.configure(state="disabled")

        search_var.trace_add("write", update_display)

        ctk.CTkEntry(win, textvariable=search_var, placeholder_text="Search accounts").pack(pady=10, padx=10, fill="x")
        text_area = ctk.CTkTextbox(win, height=340)
        text_area.pack(padx=10, pady=10, fill="both", expand=True)
        text_area.insert("end", "\n".join(self.passwords.keys()))
        text_area.configure(state="disabled")

if __name__ == "__main__":
    app = PasswordManagerApp()
    app.mainloop()
