"""Hill cipher (1929): each block of n letters is multiplied by an n x n key matrix mod 26.

It is linear, so a few known plaintext letters reveal the key by solving equations
(see attacks.hill_known_plaintext), and small keys fall to a ciphertext-only search.
"""

from __future__ import annotations

import random

from cryptovault.classical import modmath
from cryptovault.classical.text import clean, to_nums, to_text

Matrix = list[list[int]]


def key_from_text(keyword: str, n: int) -> Matrix:
    """The textbook way: the first n*n letters of the keyword, row by row."""
    letters = clean(keyword)
    if len(letters) < n * n:
        raise ValueError(f"a {n}x{n} key needs {n * n} letters")
    nums = to_nums(letters[: n * n])
    key = [nums[i * n : (i + 1) * n] for i in range(n)]
    if not modmath.is_invertible(key, 26):
        raise ValueError("this key has no inverse mod 26 (its determinant shares a factor with 26)")
    return key


def random_key(n: int, rng: random.Random | None = None) -> Matrix:
    rng = rng or random.Random()
    while True:
        key = [[rng.randrange(26) for _ in range(n)] for _ in range(n)]
        if modmath.is_invertible(key, 26):
            return key


def pad(letters: str, n: int) -> str:
    return letters + "X" * (-len(letters) % n)


def _apply(letters: str, key: Matrix) -> str:
    n = len(key)
    nums = to_nums(letters)
    out: list[int] = []
    for i in range(0, len(nums), n):
        out += modmath.matvec(key, nums[i : i + n], 26)
    return to_text(out)


def encrypt(plaintext: str, key: Matrix) -> str:
    return _apply(pad(clean(plaintext), len(key)), key)


def decrypt(ciphertext: str, key: Matrix) -> str:
    letters = clean(ciphertext)
    if len(letters) % len(key):
        raise ValueError("ciphertext length is not a multiple of the block size")
    return _apply(letters, modmath.inverse(key, 26))
