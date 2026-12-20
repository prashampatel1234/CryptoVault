"""Password-based key derivation with Argon2id (RFC 9106).

Argon2id is memory-hard: each guess an attacker makes costs the same memory as a legitimate
unlock, which takes away most of the advantage of GPUs and custom hardware. PBKDF2, which the
original project used, costs almost nothing in memory.
"""

from __future__ import annotations

import secrets
import unicodedata
from dataclasses import dataclass

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from cryptovault.errors import LimitError

SALT_BYTES = 16
KEY_BYTES = 32

# Upper bounds enforced when reading a file. The header is untrusted, and without limits a
# crafted file could ask for terabytes of memory before any authentication happens.
MAX_MEMORY_KIB = 1024 * 1024  # 1 GiB
MAX_ITERATIONS = 16
MAX_LANES = 16
MIN_MEMORY_KIB = 8 * 1024  # 8 MiB


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost settings. memory_kib is in KiB, as in RFC 9106."""

    iterations: int = 3
    memory_kib: int = 64 * 1024
    lanes: int = 4

    def validate(self) -> None:
        if not 1 <= self.iterations <= MAX_ITERATIONS:
            raise LimitError(f"Argon2 iterations {self.iterations} outside 1..{MAX_ITERATIONS}")
        if not 1 <= self.lanes <= MAX_LANES:
            raise LimitError(f"Argon2 lanes {self.lanes} outside 1..{MAX_LANES}")
        if not MIN_MEMORY_KIB <= self.memory_kib <= MAX_MEMORY_KIB:
            raise LimitError(
                f"Argon2 memory {self.memory_kib} KiB outside {MIN_MEMORY_KIB}..{MAX_MEMORY_KIB}"
            )
        if self.memory_kib < 8 * self.lanes:
            raise LimitError("Argon2 memory must be at least 8 KiB per lane")


# RFC 9106 section 4, second recommended option (for systems that cannot spare 2 GiB).
DEFAULT = KdfParams(iterations=3, memory_kib=64 * 1024, lanes=4)
# Stronger option for files that are rarely opened.
STRONG = KdfParams(iterations=4, memory_kib=256 * 1024, lanes=4)
# Cheapest setting the reader accepts. Only for tests and demos.
FAST_INSECURE = KdfParams(iterations=1, memory_kib=MIN_MEMORY_KIB, lanes=1)

PRESETS = {"default": DEFAULT, "strong": STRONG, "test": FAST_INSECURE}


def normalize_password(password: str) -> bytes:
    """NFC-normalise so the same visible password always gives the same bytes."""
    if not isinstance(password, str):
        raise TypeError("password must be a str")
    if password == "":
        raise ValueError("password must not be empty")
    return unicodedata.normalize("NFC", password).encode("utf-8")


def new_salt() -> bytes:
    return secrets.token_bytes(SALT_BYTES)


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    params.validate()
    if len(salt) != SALT_BYTES:
        raise LimitError("salt has the wrong length")
    kdf = Argon2id(
        salt=salt,
        length=KEY_BYTES,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_kib,
    )
    return kdf.derive(normalize_password(password))
