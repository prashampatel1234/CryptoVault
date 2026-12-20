"""Playfair cipher (Wheatstone, 1854): digraph substitution on a 5x5 key square.

Playfair only works on the 25 letters A-Z without J. Spaces, digits, case and punctuation are
lost, J becomes I, and filler letters are inserted. The original project ran every file through
it, which is why decryption could never give back the original bytes.
"""

from __future__ import annotations

from cryptovault.classical.text import clean

SQUARE_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # no J


def key_square(keyword: str) -> str:
    """25-letter key square, row by row: keyword letters first, then the rest of the alphabet."""
    seen: list[str] = []
    for ch in clean(keyword).replace("J", "I") + SQUARE_ALPHABET:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def square_rows(square: str) -> list[str]:
    return [square[i : i + 5] for i in range(0, 25, 5)]


def prepare(text: str) -> str:
    """Letters only, J->I, split doubled letters with X (Q after X), pad to even length."""
    letters = clean(text).replace("J", "I")
    out: list[str] = []
    i = 0
    while i < len(letters):
        a = letters[i]
        b = letters[i + 1] if i + 1 < len(letters) else ""
        if not b or a == b:
            out += [a, "Q" if a == "X" else "X"]
            i += 1
        else:
            out += [a, b]
            i += 2
    return "".join(out)


def digraphs(prepared: str) -> list[str]:
    return [prepared[i : i + 2] for i in range(0, len(prepared), 2)]


def _positions(square: str) -> dict[str, tuple[int, int]]:
    return {ch: divmod(i, 5) for i, ch in enumerate(square)}


def _apply(square: str, text: str, shift: int) -> str:
    pos = _positions(square)
    out = []
    for i in range(0, len(text) - 1, 2):
        (r1, c1), (r2, c2) = pos[text[i]], pos[text[i + 1]]
        if r1 == r2:
            out += [square[r1 * 5 + (c1 + shift) % 5], square[r2 * 5 + (c2 + shift) % 5]]
        elif c1 == c2:
            out += [square[((r1 + shift) % 5) * 5 + c1], square[((r2 + shift) % 5) * 5 + c2]]
        else:
            out += [square[r1 * 5 + c2], square[r2 * 5 + c1]]
    return "".join(out)


def encrypt(plaintext: str, keyword: str) -> str:
    return _apply(key_square(keyword), prepare(plaintext), 1)


def decrypt(ciphertext: str, keyword: str) -> str:
    return decrypt_with_square(ciphertext, key_square(keyword))


def decrypt_with_square(ciphertext: str, square: str) -> str:
    text = clean(ciphertext).replace("J", "I")
    if len(text) % 2:
        raise ValueError("Playfair ciphertext has an even number of letters")
    return _apply(square, text, -1)


def explain(plaintext: str, keyword: str) -> list[dict]:
    """Per-digraph rule used, for the lab's step-by-step view."""
    square = key_square(keyword)
    pos = _positions(square)
    steps = []
    for pair in digraphs(prepare(plaintext)):
        (r1, c1), (r2, c2) = pos[pair[0]], pos[pair[1]]
        rule = (
            "same row: shift right"
            if r1 == r2
            else ("same column: shift down" if c1 == c2 else "rectangle: swap columns")
        )
        steps.append({"pair": pair, "rule": rule, "result": _apply(square, pair, 1)})
    return steps
