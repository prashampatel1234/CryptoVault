"""
CryptoVault Lite: Hybrid Encryption System
Combines Classical (Playfair) + Modern (AES-256) Cryptography
"""

import os
import re
import secrets
import tkinter as tk
from tkinter import filedialog, messagebox

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

 
# =============================
# 1. CLASSICAL CIPHER - PLAYFAIR
# =============================

class PlayfairCipher:
    """Playfair Cipher - operates only on letters A-Z (J -> I)."""

    def __init__(self, key: str):
        self.matrix = self._create_matrix(key)

    def _create_matrix(self, key: str):
        key = key.upper().replace('J', 'I')
        seen = set()
        chars = []
        for c in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
            if c.isalpha() and c not in seen:
                seen.add(c)
                chars.append(c)
        return [chars[i:i + 5] for i in range(0, 25, 5)]

    def _find_pos(self, ch: str):
        for i, row in enumerate(self.matrix):
            if ch in row:
                return i, row.index(ch)
        return None

    def _clean_text(self, text: str):
        # Keep only letters A-Z, replace J->I
        text = text.upper().replace('J', 'I')
        text = re.sub(r'[^A-Z]', '', text)
        return text

    def encrypt(self, text: str) -> bytes:
        text = self._clean_text(text)
        # pad / pair formation
        pairs = []
        i = 0
        while i < len(text):
            a = text[i]
            b = text[i + 1] if i + 1 < len(text) else 'X'
            if a == b:
                pairs.append((a, 'X'))
                i += 1
            else:
                pairs.append((a, b))
                i += 2

        result = ""
        for a, b in pairs:
            p1 = self._find_pos(a)
            p2 = self._find_pos(b)
            if p1 is None or p2 is None:
                # shouldn't happen since we cleaned input, but safe guard
                continue
            r1, c1 = p1
            r2, c2 = p2
            if r1 == r2:
                result += self.matrix[r1][(c1 + 1) % 5] + self.matrix[r2][(c2 + 1) % 5]
            elif c1 == c2:
                result += self.matrix[(r1 + 1) % 5][c1] + self.matrix[(r2 + 1) % 5][c2]
            else:
                result += self.matrix[r1][c2] + self.matrix[r2][c1]
        return result.encode('utf-8')

    def decrypt(self, data: bytes) -> bytes:
        text = data.decode('utf-8')
        result = ""
        for i in range(0, len(text), 2):
            if i + 1 >= len(text):
                break
            a, b = text[i], text[i + 1]
            p1 = self._find_pos(a)
            p2 = self._find_pos(b)
            if p1 is None or p2 is None:
                continue
            r1, c1 = p1
            r2, c2 = p2
            if r1 == r2:
                result += self.matrix[r1][(c1 - 1) % 5] + self.matrix[r2][(c2 - 1) % 5]
            elif c1 == c2:
                result += self.matrix[(r1 - 1) % 5][c1] + self.matrix[(r2 - 1) % 5][c2]
            else:
                result += self.matrix[r1][c2] + self.matrix[r2][c1]
        return result.encode('utf-8')


# =============================
# 2. MODERN CRYPTO - AES + PBKDF2
# =============================

class ModernCrypto:
    """AES-256-GCM + PBKDF2 key derivation"""

    def derive_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=default_backend()
        )
        return kdf.derive(password.encode('utf-8'))

    def aes_encrypt(self, data: bytes, key: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(data) + encryptor.finalize()
        tag = encryptor.tag
        return nonce + tag + ciphertext

    def aes_decrypt(self, data: bytes, key: bytes) -> bytes:
        if len(data) < 28:
            raise ValueError("Encrypted data too short")
        nonce = data[:12]
        tag = data[12:28]
        ciphertext = data[28:]
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()


# =============================
# 3. MAIN SYSTEM - HYBRID PIPELINE
# =============================

class CryptoVaultLite:
    def __init__(self):
        self.modern = ModernCrypto()

    def encrypt_file(self, filepath: str, password: str) -> str:
        # read input file as text (demo expects plaintext)
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()

        salt = secrets.token_bytes(16)
        key = self.modern.derive_key(password, salt)

        pf = PlayfairCipher(password)
        classical_encrypted = pf.encrypt(text)

        aes_encrypted = self.modern.aes_encrypt(classical_encrypted, key)

        out_path = filepath + ".cvault"
        with open(out_path, 'wb') as f:
            f.write(b'CVAULT')       # header
            f.write(salt)            # 16-byte salt
            f.write(aes_encrypted)   # nonce(12)+tag(16)+ciphertext
        return out_path

    def decrypt_file(self, vault_path: str, password: str) -> str:
        with open(vault_path, 'rb') as f:
            header = f.read(6)
            if header != b'CVAULT':
                raise ValueError("Invalid vault file")
            salt = f.read(16)
            encrypted_blob = f.read()

        key = self.modern.derive_key(password, salt)
        classical_encrypted = self.modern.aes_decrypt(encrypted_blob, key)

        pf = PlayfairCipher(password)
        decrypted_text_bytes = pf.decrypt(classical_encrypted)

        out_path = vault_path.replace(".cvault", "_decrypted.txt")
        with open(out_path, 'wb') as f:
            f.write(decrypted_text_bytes)
        return out_path


# =============================
# 4. SIMPLE GUI
# =============================

class SimpleGUI:
    def __init__(self):
        self.vault = CryptoVaultLite()
        self.window = tk.Tk()
        self.window.title("CryptoVault Lite")
        self.window.geometry("420x320")
        self.setup_ui()

    def setup_ui(self):
        tk.Label(self.window, text="CryptoVault Lite", font=("Arial", 18, "bold")).pack(pady=10)
        tk.Label(self.window, text="Playfair + AES Hybrid Encryption").pack()

        self.file_label = tk.Label(self.window, text="No file selected", fg="gray")
        self.file_label.pack(pady=10)

        tk.Button(self.window, text="Select File", command=self.select_file).pack()
        tk.Label(self.window, text="Password:").pack(pady=6)
        self.pwd_entry = tk.Entry(self.window, show="*", width=30)
        self.pwd_entry.pack()

        tk.Button(self.window, text="Encrypt", command=self.encrypt).pack(pady=6)
        tk.Button(self.window, text="Decrypt", command=self.decrypt).pack(pady=6)

        self.status = tk.Label(self.window, text="", fg="blue")
        self.status.pack(pady=10)

    def select_file(self):
        self.path = filedialog.askopenfilename(filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if self.path:
            self.file_label.config(text=os.path.basename(self.path), fg="black")

    def encrypt(self):
        if not hasattr(self, 'path'):
            messagebox.showerror("Error", "Select a file first")
            return
        password = self.pwd_entry.get()
        if len(password) < 4:
            messagebox.showerror("Error", "Password too short (min 4 chars)")
            return
        self.status.config(text="Encrypting...")
        self.window.update()
        try:
            output = self.vault.encrypt_file(self.path, password)
            self.status.config(text="Encryption Successful!", fg="green")
            messagebox.showinfo("Done", f"Encrypted: {output}")
        except Exception as e:
            self.status.config(text="Failed", fg="red")
            messagebox.showerror("Error", str(e))

    def decrypt(self):
        if not hasattr(self, 'path'):
            messagebox.showerror("Error", "Select a vault file first")
            return
        password = self.pwd_entry.get()
        if not password:
            messagebox.showerror("Error", "Enter password")
            return
        self.status.config(text="Decrypting...")
        self.window.update()
        try:
            output = self.vault.decrypt_file(self.path, password)
            self.status.config(text="Decryption Successful!", fg="green")
            messagebox.showinfo("Done", f"Decrypted: {output}")
        except Exception as e:
            self.status.config(text="Failed", fg="red")
            messagebox.showerror("Error", str(e))

    def run(self):
        self.window.mainloop()


if __name__ == "__main__":
    app = SimpleGUI()
    app.run()
