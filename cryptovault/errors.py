"""Errors raised while reading or writing vault files.

Every failure on untrusted input ends in a subclass of VaultError, so callers can catch one type.
"""


class VaultError(Exception):
    """Base class for all vault failures."""


class NotAVaultError(VaultError):
    """The file does not start with the CryptoVault signature."""


class UnsupportedVersionError(VaultError):
    """The file was written by a different format version."""


class LimitError(VaultError):
    """The header asks for more than this program allows (size, slots or KDF cost)."""


class WrongKeyError(VaultError):
    """No key slot opened with the password or private key given."""


class TamperedError(VaultError):
    """The file was modified, truncated or damaged after it was written."""
