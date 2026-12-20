"""A toy Feistel block cipher (64-bit blocks), to show the structure DES and others use.

Each round swaps the halves and mixes one into the other through a keyed round function F:
    L(i+1) = R(i),  R(i+1) = L(i) XOR F(R(i), K(i))
Decryption runs the same rounds with the keys in reverse order, whatever F is.

The original project's version applied one Feistel network to the whole file, with a round
function that returned at most 32 bytes, so everything past byte 64 was silently cut off.
This one works on fixed 8-byte blocks. It is still a toy: there is no security analysis behind
it, and ECB mode (each block on its own) leaks repeated blocks, as ecb_blocks shows.
"""

from __future__ import annotations

import hashlib
import random

BLOCK_BYTES = 8
MASK32 = 0xFFFFFFFF


def round_keys(key: bytes, rounds: int) -> list[bytes]:
    return [hashlib.sha256(key + i.to_bytes(2, "big")).digest()[:8] for i in range(rounds)]


def _f(half: int, round_key: bytes) -> int:
    digest = hashlib.sha256(round_key + half.to_bytes(4, "big")).digest()
    return int.from_bytes(digest[:4], "big")


def encrypt_block(block: int, keys: list[bytes]) -> int:
    left, right = block >> 32, block & MASK32
    for k in keys:
        left, right = right, left ^ _f(right, k)
    return (right << 32) | left  # final swap undone, as in DES


def decrypt_block(block: int, keys: list[bytes]) -> int:
    return encrypt_block(block, list(reversed(keys)))


def _pad(data: bytes) -> bytes:
    n = BLOCK_BYTES - len(data) % BLOCK_BYTES
    return data + bytes([n]) * n


def _unpad(data: bytes) -> bytes:
    if (
        not data
        or data[-1] < 1
        or data[-1] > BLOCK_BYTES
        or data[-data[-1] :] != bytes([data[-1]]) * data[-1]
    ):
        raise ValueError("bad padding (wrong key or damaged data)")
    return data[: -data[-1]]


def encrypt_ecb(data: bytes, key: bytes, rounds: int = 16) -> bytes:
    keys = round_keys(key, rounds)
    padded = _pad(data)
    out = bytearray()
    for i in range(0, len(padded), BLOCK_BYTES):
        block = int.from_bytes(padded[i : i + BLOCK_BYTES], "big")
        out += encrypt_block(block, keys).to_bytes(BLOCK_BYTES, "big")
    return bytes(out)


def decrypt_ecb(data: bytes, key: bytes, rounds: int = 16) -> bytes:
    if len(data) % BLOCK_BYTES:
        raise ValueError("ciphertext is not a whole number of blocks")
    keys = round_keys(key, rounds)
    out = bytearray()
    for i in range(0, len(data), BLOCK_BYTES):
        block = int.from_bytes(data[i : i + BLOCK_BYTES], "big")
        out += decrypt_block(block, keys).to_bytes(BLOCK_BYTES, "big")
    return _unpad(bytes(out))


def ecb_blocks(data: bytes, key: bytes, rounds: int = 16) -> list[str]:
    """Ciphertext blocks as hex. Equal plaintext blocks give equal ciphertext blocks."""
    ct = encrypt_ecb(data, key, rounds)
    return [ct[i : i + BLOCK_BYTES].hex() for i in range(0, len(ct), BLOCK_BYTES)]


def avalanche(rounds: int, trials: int = 2000, seed: int = 1) -> float:
    """Average share of the 64 output bits that change when one input bit is flipped.

    A good block cipher reaches about 0.5: each output bit flips with even odds.
    """
    rng = random.Random(seed)
    flipped = 0
    for _ in range(trials):
        keys = round_keys(rng.randbytes(16), rounds)
        block = rng.getrandbits(64)
        bit = 1 << rng.randrange(64)
        diff = encrypt_block(block, keys) ^ encrypt_block(block ^ bit, keys)
        flipped += diff.bit_count()
    return flipped / (trials * 64)
