"""Text helpers shared by the classical ciphers (letters A-Z only)."""

from __future__ import annotations

import re

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_NON_LETTERS = re.compile(r"[^A-Z]")

# English letter frequencies (percent), used by the chi-squared tests.
# fmt: off
ENGLISH_FREQ = [
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
    6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074,
]
# fmt: on


def clean(text: str) -> str:
    """Upper-case letters only. Classical ciphers here work on A-Z."""
    return _NON_LETTERS.sub("", text.upper())


def to_nums(text: str) -> list[int]:
    return [ord(c) - 65 for c in text]


def to_text(nums: list[int]) -> str:
    return "".join(chr(n + 65) for n in nums)


def letters_to_text(letters: str, group: int = 5) -> str:
    """Group ciphertext in blocks of five, the traditional way to hide word lengths."""
    return " ".join(letters[i : i + group] for i in range(0, len(letters), group))


def chi_squared(nums: list[int]) -> float:
    """How far a letter distribution is from English (lower is closer)."""
    n = len(nums)
    if n == 0:
        return float("inf")
    counts = [0] * 26
    for x in nums:
        counts[x] += 1
    total = 0.0
    for i in range(26):
        expected = ENGLISH_FREQ[i] / 100 * n
        total += (counts[i] - expected) ** 2 / expected
    return total


def index_of_coincidence(nums: list[int]) -> float:
    n = len(nums)
    if n < 2:
        return 0.0
    counts = [0] * 26
    for x in nums:
        counts[x] += 1
    return sum(c * (c - 1) for c in counts) / (n * (n - 1))


def letter_accuracy(expected: str, got: str) -> float:
    """Share of positions where two letter strings agree (over the expected length)."""
    if not expected:
        return 1.0
    same = sum(1 for a, b in zip(expected, got, strict=False) if a == b)
    return same / len(expected)
