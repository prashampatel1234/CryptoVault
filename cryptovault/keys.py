"""X25519 key pairs, so a file can be encrypted for someone without sharing a password.

The original project generated an RSA key pair for every file, encrypted a random session key
that was never used, and saved the private key unencrypted next to the vault. Here the public
key really protects the file key, and the private key is stored under a passphrase.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from cryptovault.errors import VaultError

PUBLIC_PREFIX = "cv-pub-"
_CHECKSUM_BYTES = 4


def _checksum(raw: bytes) -> bytes:
    return hashlib.sha256(b"cryptovault public key" + raw).digest()[:_CHECKSUM_BYTES]


@dataclass(frozen=True)
class Recipient:
    """A public key that files can be encrypted to."""

    public_key: X25519PublicKey

    @property
    def raw(self) -> bytes:
        return self.public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def encode(self) -> str:
        body = base64.urlsafe_b64encode(self.raw + _checksum(self.raw)).decode().rstrip("=")
        return PUBLIC_PREFIX + body

    @classmethod
    def parse(cls, text: str) -> Recipient:
        text = text.strip()
        if not text.startswith(PUBLIC_PREFIX):
            raise VaultError(f"a public key starts with {PUBLIC_PREFIX!r}")
        body = text[len(PUBLIC_PREFIX) :]
        try:
            data = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        except ValueError as exc:
            raise VaultError("public key is not valid base64") from exc
        if len(data) != 32 + _CHECKSUM_BYTES:
            raise VaultError("public key has the wrong length")
        raw, check = data[:32], data[32:]
        if _checksum(raw) != check:
            raise VaultError("public key checksum does not match: it was mistyped or cut short")
        return cls(X25519PublicKey.from_public_bytes(raw))

    @classmethod
    def load(cls, path: str | Path) -> Recipient:
        # Accepts a .pub file, or a private key file (its comment line names the public key).
        match = re.search(
            re.escape(PUBLIC_PREFIX) + r"[A-Za-z0-9_-]+", Path(path).read_text(encoding="utf-8")
        )
        if not match:
            raise VaultError(f"no public key found in {path}")
        return cls.parse(match.group(0))

    def fingerprint(self) -> str:
        digest = hashlib.sha256(self.raw).hexdigest()[:16]
        return ":".join(digest[i : i + 4] for i in range(0, 16, 4))


@dataclass(frozen=True)
class Identity:
    """A private key. It can open files encrypted to its Recipient."""

    private_key: X25519PrivateKey

    @property
    def recipient(self) -> Recipient:
        return Recipient(self.private_key.public_key())

    def to_pem(self, passphrase: str | None) -> bytes:
        if passphrase:
            encryption: serialization.KeySerializationEncryption = (
                serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
            )
        else:
            encryption = serialization.NoEncryption()
        pem = self.private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
        )
        comment = f"# CryptoVault private key\n# public key: {self.recipient.encode()}\n"
        return comment.encode() + pem

    def save(self, path: str | Path, passphrase: str | None) -> None:
        path = Path(path)
        # Exclusive create: never silently replace an existing private key.
        with open(path, "xb") as fh:
            fh.write(self.to_pem(passphrase))
        with contextlib.suppress(OSError):  # owner-only where the filesystem supports it
            path.chmod(0o600)

    @classmethod
    def from_pem(cls, data: bytes, passphrase: str | None) -> Identity:
        start = data.find(b"-----BEGIN")
        if start < 0:
            raise VaultError("not a PEM private key file")
        pem = data[start:]
        try:
            key = serialization.load_pem_private_key(
                pem, password=passphrase.encode("utf-8") if passphrase else None
            )
        except TypeError as exc:
            # Raised when a passphrase is missing or given for an unencrypted key.
            raise VaultError(str(exc)) from exc
        except ValueError as exc:
            raise VaultError("could not open the private key: wrong passphrase?") from exc
        if not isinstance(key, X25519PrivateKey):
            raise VaultError("the key file does not hold an X25519 key")
        return cls(key)

    @classmethod
    def load(cls, path: str | Path, passphrase: str | None) -> Identity:
        return cls.from_pem(Path(path).read_bytes(), passphrase)

    @staticmethod
    def is_encrypted(path: str | Path) -> bool:
        return b"ENCRYPTED PRIVATE KEY" in Path(path).read_bytes()


def generate_identity() -> Identity:
    return Identity(X25519PrivateKey.generate())
