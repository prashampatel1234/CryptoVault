"""CryptoVault: authenticated file encryption, plus a lab that breaks classical ciphers."""

from cryptovault.errors import (
    LimitError,
    NotAVaultError,
    TamperedError,
    UnsupportedVersionError,
    VaultError,
    WrongKeyError,
)
from cryptovault.kdf import KdfParams
from cryptovault.keys import Identity, Recipient, generate_identity
from cryptovault.vault import decrypt_file, encrypt_file, inspect_file, rekey_file, verify_file

__version__ = "2.0.0"

__all__ = [
    "Identity",
    "KdfParams",
    "LimitError",
    "NotAVaultError",
    "Recipient",
    "TamperedError",
    "UnsupportedVersionError",
    "VaultError",
    "WrongKeyError",
    "decrypt_file",
    "encrypt_file",
    "generate_identity",
    "inspect_file",
    "rekey_file",
    "verify_file",
]
