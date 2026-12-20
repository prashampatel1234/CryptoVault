"""Vigenere cipher (1553): a repeating key of Caesar shifts.

Called "le chiffre indechiffrable" for three centuries; Kasiski (1863) and Friedman's index of
coincidence (1920s) find the key length, after which each column is a Caesar cipher.
"""

from __future__ import annotations

from cryptovault.classical.text import clean, to_nums, to_text


def _shift(text: str, key: str, sign: int) -> str:
    k = to_nums(clean(key))
    if not k:
        raise ValueError("key needs at least one letter")
    nums = to_nums(clean(text))
    return to_text([(x + sign * k[i % len(k)]) % 26 for i, x in enumerate(nums)])


def encrypt(plaintext: str, key: str) -> str:
    return _shift(plaintext, key, 1)


def decrypt(ciphertext: str, key: str) -> str:
    return _shift(ciphertext, key, -1)
