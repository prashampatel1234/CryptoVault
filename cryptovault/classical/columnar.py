"""Columnar transposition: write the text in rows, read the columns in key order.

It only moves letters around, so letter frequencies stay those of English, and a search over
column orders scored by quadgrams recovers the text. Here the last row may be short
(irregular transposition), so no padding letters are added.
"""

from __future__ import annotations

from cryptovault.classical.text import clean


def order_from_keyword(keyword: str) -> list[int]:
    """Column read order: alphabetical order of the keyword letters, ties left to right."""
    letters = clean(keyword)
    if len(letters) < 2:
        raise ValueError("keyword needs at least two letters")
    return [i for i, _ in sorted(enumerate(letters), key=lambda t: (t[1], t[0]))]


def _column_lengths(n: int, cols: int) -> list[int]:
    rows, extra = divmod(n, cols)
    return [rows + (1 if c < extra else 0) for c in range(cols)]


def encrypt_order(plaintext: str, order: list[int]) -> str:
    letters = clean(plaintext)
    cols = len(order)
    return "".join(letters[c::cols] for c in order)


def decrypt_order(ciphertext: str, order: list[int]) -> str:
    letters = clean(ciphertext)
    cols = len(order)
    lengths = _column_lengths(len(letters), cols)
    columns: list[str] = [""] * cols
    pos = 0
    for c in order:
        columns[c] = letters[pos : pos + lengths[c]]
        pos += lengths[c]
    out = []
    for r in range(lengths[0]):
        for c in range(cols):
            if r < len(columns[c]):
                out.append(columns[c][r])
    return "".join(out)


def encrypt(plaintext: str, keyword: str) -> str:
    return encrypt_order(plaintext, order_from_keyword(keyword))


def decrypt(ciphertext: str, keyword: str) -> str:
    return decrypt_order(ciphertext, order_from_keyword(keyword))
