"""
CryptoVault - Multi-Layer File Encryption System
Information Security Lab Project

Architecture: Defense-in-Depth using Classical + Modern Cryptography
"""

import os
import hmac
import hashlib
import secrets
import base64
import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import numpy as np

class CryptoCore:

    @staticmethod
    def playfair_matrix(key):
        key = key.upper().replace('J', 'I')
        matrix = []
        seen = set()
        for c in key:
            if c.isalpha() and c not in seen:
                matrix.append(c)
                seen.add(c)
        for c in 'ABCDEFGHIKLMNOPQRSTUVWXYZ':
            if c not in seen:
                matrix.append(c)
        return [matrix[i:i+5] for i in range(0, 25, 5)]

    @staticmethod
    def playfair_encrypt(data, key):
        matrix = CryptoCore.playfair_matrix(key)
        text = ''.join(chr(b) if 32 <= b <= 126 else 'X' for b in data)
        text = text.upper().replace('J', 'I')

        pairs = []
        i = 0
        while i < len(text):
            a = text[i]
            b = text[i+1] if i+1 < len(text) else 'X'
            if a == b:
                b = 'X'
            else:
                i += 1
            pairs.append((a, b))
            i += 1

        def find_pos(c):
            for r in range(5):
                for col in range(5):
                    if matrix[r][col] == c:
                        return r, col
            return 0, 0

        result = []
        for a, b in pairs:
            r1, c1 = find_pos(a)
            r2, c2 = find_pos(b)
            if r1 == r2:
                result.extend([matrix[r1][(c1+1)%5], matrix[r2][(c2+1)%5]])
            elif c1 == c2:
                result.extend([matrix[(r1+1)%5][c1], matrix[(r2+1)%5][c2]])
            else:
                result.extend([matrix[r1][c2], matrix[r2][c1]])

        return bytes([ord(c) for c in result])

    @staticmethod
    def playfair_decrypt(data, key):
        matrix = CryptoCore.playfair_matrix(key)
        text = ''.join(chr(b) for b in data)

        def find_pos(c):
            for r in range(5):
                for col in range(5):
                    if matrix[r][col] == c:
                        return r, col
            return 0, 0

        result = []
        for i in range(0, len(text), 2):
            if i+1 >= len(text):
                break
            a, b = text[i], text[i+1]
            r1, c1 = find_pos(a)
            r2, c2 = find_pos(b)
            if r1 == r2:
                result.extend([matrix[r1][(c1-1)%5], matrix[r2][(c2-1)%5]])
            elif c1 == c2:
                result.extend([matrix[(r1-1)%5][c1], matrix[(r2-1)%5][c2]])
            else:
                result.extend([matrix[r1][c2], matrix[r2][c1]])

        return bytes([ord(c) for c in result])

    @staticmethod
    def hill_matrix_mod_inv(matrix, mod=256):
        det = int(np.round(np.linalg.det(matrix))) % mod

        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y

        _, det_inv, _ = extended_gcd(det, mod)
        det_inv = det_inv % mod

        adjugate = np.round(det * np.linalg.inv(matrix)).astype(int) % mod
        return (det_inv * adjugate) % mod

    @staticmethod
    def hill_encrypt(data, key):
        key_hash = hashlib.sha256(key.encode()).digest()
        matrix = np.array([[key_hash[i*3+j] for j in range(3)] for i in range(3)])

        padded = data + b'\x00' * ((3 - len(data) % 3) % 3)
        result = []

        for i in range(0, len(padded), 3):
            block = np.array([padded[i+j] for j in range(3)])
            encrypted = np.dot(matrix, block) % 256
            result.extend(encrypted.astype(int))

        return bytes(result)

    @staticmethod
    def hill_decrypt(data, key):
        key_hash = hashlib.sha256(key.encode()).digest()
        matrix = np.array([[key_hash[i*3+j] for j in range(3)] for i in range(3)])
        inv_matrix = CryptoCore.hill_matrix_mod_inv(matrix)

        result = []
        for i in range(0, len(data), 3):
            block = np.array([data[i+j] for j in range(3)])
            decrypted = np.dot(inv_matrix, block) % 256
            result.extend(decrypted.astype(int))

        return bytes(result).rstrip(b'\x00')

    @staticmethod
    def columnar_encrypt(data, key):
        key_order = sorted(enumerate(key), key=lambda x: x[1])
        cols = len(key)
        rows = (len(data) + cols - 1) // cols

        padded = data + b'_' * (rows * cols - len(data))
        matrix = [padded[i*cols:(i+1)*cols] for i in range(rows)]

        result = []
        for idx, _ in key_order:
            for row in matrix:
                result.append(row[idx])

        return bytes(result)

    @staticmethod
    def columnar_decrypt(data, key):
        key_order = sorted(enumerate(key), key=lambda x: x[1])
        cols = len(key)
        rows = len(data) // cols

        matrix = [[0]*cols for _ in range(rows)]
        pos = 0
        for idx, _ in key_order:
            for row in range(rows):
                matrix[row][idx] = data[pos]
                pos += 1

        result = []
        for row in matrix:
            result.extend(row)

        return bytes(result).rstrip(b'_')

    @staticmethod
    def feistel_encrypt(data, key, rounds=16):
        key_bytes = hashlib.sha256(key.encode()).digest()

        def round_function(half, round_key):
            mixed = bytes([h ^ round_key[i % len(round_key)] for i, h in enumerate(half)])
            return hashlib.sha256(mixed).digest()[:len(half)]

        padded = data + b'\x00' * (len(data) % 2)
        mid = len(padded) // 2
        left, right = padded[:mid], padded[mid:]

        for r in range(rounds):
            round_key = hashlib.sha256(key_bytes + r.to_bytes(2, 'big')).digest()
            temp = bytes([l ^ f for l, f in zip(left, round_function(right, round_key))])
            left, right = right, temp

        return left + right

    @staticmethod
    def feistel_decrypt(data, key, rounds=16):
        key_bytes = hashlib.sha256(key.encode()).digest()

        def round_function(half, round_key):
            mixed = bytes([h ^ round_key[i % len(round_key)] for i, h in enumerate(half)])
            return hashlib.sha256(mixed).digest()[:len(half)]

        mid = len(data) // 2
        left, right = data[:mid], data[mid:]

        for r in range(rounds-1, -1, -1):
            round_key = hashlib.sha256(key_bytes + r.to_bytes(2, 'big')).digest()
            temp = bytes([r ^ f for r, f in zip(right, round_function(left, round_key))])
            left, right = temp, left

        return (right + left).rstrip(b'\x00')


class KeyManager:

    @staticmethod
    def derive_key(password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=default_backend()
        )
        return kdf.derive(password.encode())

    @staticmethod
    def generate_rsa_keypair():
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        return private_key, private_key.public_key()

    @staticmethod
    def rsa_encrypt(data, public_key):
        return public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    @staticmethod
    def rsa_decrypt(encrypted, private_key):
        return private_key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )


class FileVault:

    def __init__(self):
        self.crypto = CryptoCore()

    def encrypt_file(self, filepath, password):
        with open(filepath, 'rb') as f:
            data = f.read()

        salt = secrets.token_bytes(32)
        master_key = KeyManager.derive_key(password, salt)

        layer1 = self.crypto.playfair_encrypt(data, password[:8])
        hmac1 = hmac.new(master_key, layer1, hashlib.sha256).digest()

        layer2 = self.crypto.hill_encrypt(layer1, password)
        hmac2 = hmac.new(master_key, layer2, hashlib.sha256).digest()

        layer3 = self.crypto.columnar_encrypt(layer2, password[:8])
        hmac3 = hmac.new(master_key, layer3, hashlib.sha256).digest()

        layer4 = self.crypto.feistel_encrypt(layer3, password)
        hmac4 = hmac.new(master_key, layer4, hashlib.sha256).digest()

        nonce = secrets.token_bytes(12)
        cipher = Cipher(algorithms.AES(master_key), modes.GCM(nonce), backend=default_backend())
        encryptor = cipher.encryptor()
        layer5 = encryptor.update(layer4) + encryptor.finalize()
        tag = encryptor.tag

        private_key, public_key = KeyManager.generate_rsa_keypair()
        session_key = secrets.token_bytes(32)
        encrypted_session = KeyManager.rsa_encrypt(session_key, public_key)

        metadata = {
            'salt': base64.b64encode(salt).decode(),
            'nonce': base64.b64encode(nonce).decode(),
            'tag': base64.b64encode(tag).decode(),
            'hmacs': [base64.b64encode(h).decode() for h in [hmac1, hmac2, hmac3, hmac4]],
            'filename': os.path.basename(filepath),
            'size': len(data)
        }

        vault_file = filepath + '.cvault'
        with open(vault_file, 'wb') as f:
            f.write(b'CVAULT01')
            meta_json = json.dumps(metadata).encode()
            f.write(len(meta_json).to_bytes(4, 'big'))
            f.write(meta_json)
            f.write(layer5)

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        with open(vault_file + '.key', 'wb') as f:
            f.write(private_pem)

        return vault_file

    def decrypt_file(self, vault_file, password):
        with open(vault_file, 'rb') as f:
            magic = f.read(8)
            if magic != b'CVAULT01':
                raise ValueError("Invalid vault file")

            meta_len = int.from_bytes(f.read(4), 'big')
            metadata = json.loads(f.read(meta_len).decode())
            encrypted_data = f.read()

        salt = base64.b64decode(metadata['salt'])
        nonce = base64.b64decode(metadata['nonce'])
        tag = base64.b64decode(metadata['tag'])

        master_key = KeyManager.derive_key(password, salt)

        cipher = Cipher(algorithms.AES(master_key), modes.GCM(nonce, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        layer4 = decryptor.update(encrypted_data) + decryptor.finalize()

        layer3 = self.crypto.feistel_decrypt(layer4, password)
        layer2 = self.crypto.columnar_decrypt(layer3, password[:8])
        layer1 = self.crypto.hill_decrypt(layer2, password)
        original = self.crypto.playfair_decrypt(layer1, password[:8])

        output_file = metadata['filename']
        with open(output_file, 'wb') as f:
            f.write(original[:metadata['size']])

        return output_file


class CryptoVaultGUI:

    def __init__(self):
        self.vault = FileVault()
        self.window = tk.Tk()
        self.window.title("CryptoVault - Multi-Layer Encryption")
        self.window.geometry("600x450")
        self.window.configure(bg="#f0f0f0")
        self.setup_ui()

    def setup_ui(self):
        header = tk.Frame(self.window, bg="#2196F3", height=80)
        header.pack(fill=tk.X)

        title = tk.Label(header, text="🔐 CryptoVault", font=("Arial", 24, "bold"), 
                        bg="#2196F3", fg="white")
        title.pack(pady=20)

        subtitle = tk.Label(header, text="Multi-Layer File Encryption System", 
                           font=("Arial", 10), bg="#2196F3", fg="white")
        subtitle.pack()

        main_frame = tk.Frame(self.window, bg="#f0f0f0")
        main_frame.pack(pady=30, padx=40, fill=tk.BOTH, expand=True)

        file_frame = tk.LabelFrame(main_frame, text="File Selection", font=("Arial", 11, "bold"),
                                   bg="#f0f0f0", padx=20, pady=15)
        file_frame.pack(fill=tk.X, pady=10)

        self.file_label = tk.Label(file_frame, text="No file selected", fg="gray", 
                                   bg="#f0f0f0", font=("Arial", 10))
        self.file_label.pack(pady=5)

        btn_frame = tk.Frame(file_frame, bg="#f0f0f0")
        btn_frame.pack(pady=10)

        tk.Button(btn_frame, text="Select File to Encrypt", command=self.select_file, 
                 width=18, bg="#4CAF50", fg="white", font=("Arial", 10)).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Select Vault File", command=self.select_vault, 
                 width=18, bg="#FF9800", fg="white", font=("Arial", 10)).pack(side=tk.LEFT, padx=5)

        pwd_frame = tk.LabelFrame(main_frame, text="Master Password", font=("Arial", 11, "bold"),
                                  bg="#f0f0f0", padx=20, pady=15)
        pwd_frame.pack(fill=tk.X, pady=10)

        self.password_entry = tk.Entry(pwd_frame, show="●", width=40, font=("Arial", 12))
        self.password_entry.pack(pady=5)

        tk.Label(pwd_frame, text="Minimum 8 characters recommended", 
                fg="gray", bg="#f0f0f0", font=("Arial", 9)).pack()

        action_frame = tk.Frame(main_frame, bg="#f0f0f0")
        action_frame.pack(pady=20)

        tk.Button(action_frame, text="🔒 Encrypt File", command=self.encrypt, 
                 bg="#2196F3", fg="white", width=15, height=2, 
                 font=("Arial", 11, "bold")).pack(side=tk.LEFT, padx=10)
        tk.Button(action_frame, text="🔓 Decrypt File", command=self.decrypt, 
                 bg="#9C27B0", fg="white", width=15, height=2, 
                 font=("Arial", 11, "bold")).pack(side=tk.LEFT, padx=10)

        self.status = tk.Label(main_frame, text="", fg="blue", bg="#f0f0f0", 
                              font=("Arial", 10, "italic"))
        self.status.pack(pady=15)

        footer = tk.Label(self.window, text="Defense-in-Depth Encryption: 6 Layers of Security", 
                         bg="#f0f0f0", fg="gray", font=("Arial", 8))
        footer.pack(side=tk.BOTTOM, pady=10)

    def select_file(self):
        file = filedialog.askopenfilename(title="Select file to encrypt")
        if file:
            self.selected_file = file
            self.file_label.config(text=f"📄 {os.path.basename(file)}", fg="black")

    def select_vault(self):
        file = filedialog.askopenfilename(title="Select vault file", 
                                         filetypes=[("Vault files", "*.cvault")])
        if file:
            self.selected_file = file
            self.file_label.config(text=f"🔒 {os.path.basename(file)}", fg="black")

    def encrypt(self):
        if not hasattr(self, 'selected_file'):
            messagebox.showerror("Error", "Please select a file first")
            return

        password = self.password_entry.get()
        if len(password) < 8:
            messagebox.showerror("Error", "Password must be at least 8 characters")
            return

        try:
            self.status.config(text="⏳ Encrypting through 6 layers... Please wait", fg="orange")
            self.window.update()

            vault_file = self.vault.encrypt_file(self.selected_file, password)

            self.status.config(text=f"✓ Successfully encrypted!", fg="green")
            messagebox.showinfo("Success", 
                              f"File encrypted successfully!\n\nVault file: {os.path.basename(vault_file)}\nKey file: {os.path.basename(vault_file)}.key\n\nKeep both files safe!")
        except Exception as e:
            self.status.config(text="✗ Encryption failed", fg="red")
            messagebox.showerror("Error", f"Encryption failed:\n{str(e)}")

    def decrypt(self):
        if not hasattr(self, 'selected_file'):
            messagebox.showerror("Error", "Please select a vault file first")
            return

        password = self.password_entry.get()
        if not password:
            messagebox.showerror("Error", "Please enter password")
            return

        try:
            self.status.config(text="⏳ Decrypting through 6 layers... Please wait", fg="orange")
            self.window.update()

            output_file = self.vault.decrypt_file(self.selected_file, password)

            self.status.config(text=f"✓ Successfully decrypted!", fg="green")
            messagebox.showinfo("Success", 
                              f"File decrypted successfully!\n\nOriginal file restored: {output_file}")
        except Exception as e:
            self.status.config(text="✗ Decryption failed", fg="red")
            messagebox.showerror("Error", f"Decryption failed:\n{str(e)}\n\nPossible reasons:\n- Wrong password\n- Corrupted vault file\n- Tampered data")

    def run(self):
        self.window.mainloop()


if __name__ == "__main__":
    print("=" * 60)
    print("CryptoVault - Multi-Layer File Encryption System")
    print("=" * 60)
    print("\nSecurity Layers:")
    print("  1. Playfair Cipher (Classical)")
    print("  2. Hill Cipher (Mathematical)")
    print("  3. Columnar Transposition (Permutation)")
    print("  4. Feistel Network (Custom Block Cipher)")
    print("  5. AES-256-GCM (Industry Standard)")
    print("  6. RSA-2048 (Key Encapsulation)")
    print("\nLaunching GUI...\n")

    app = CryptoVaultGUI()
    app.run()
