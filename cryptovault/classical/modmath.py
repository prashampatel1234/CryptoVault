"""Exact integer matrix arithmetic modulo m.

The original Hill cipher inverted its key with numpy floating point (round(det * inv(M))), which
is inexact for large values, and it used keys whose determinant was even, so for two passwords
in three the key had no inverse modulo 256 and decryption returned garbage. Integers only here.
"""

from __future__ import annotations

from math import gcd

Matrix = list[list[int]]


def det(m: Matrix) -> int:
    """Integer determinant by cofactor expansion (fine for the n <= 5 used here)."""
    n = len(m)
    if n == 1:
        return m[0][0]
    if n == 2:
        return m[0][0] * m[1][1] - m[0][1] * m[1][0]
    total = 0
    for j in range(n):
        minor = [row[:j] + row[j + 1 :] for row in m[1:]]
        total += (-1) ** j * m[0][j] * det(minor)
    return total


def is_invertible(m: Matrix, mod: int) -> bool:
    return gcd(det(m) % mod, mod) == 1


def inverse(m: Matrix, mod: int) -> Matrix:
    """Inverse modulo mod via the adjugate. Raises ValueError if none exists."""
    n = len(m)
    d = det(m) % mod
    if gcd(d, mod) != 1:
        raise ValueError(f"matrix is not invertible modulo {mod} (det {d})")
    d_inv = pow(d, -1, mod)
    if n == 1:
        return [[d_inv]]
    adj = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [row[:j] + row[j + 1 :] for k, row in enumerate(m) if k != i]
            adj[j][i] = ((-1) ** (i + j) * det(minor)) % mod
    return [[(d_inv * adj[i][j]) % mod for j in range(n)] for i in range(n)]


def matmul(a: Matrix, b: Matrix, mod: int) -> Matrix:
    return [
        [sum(a[i][k] * b[k][j] for k in range(len(b))) % mod for j in range(len(b[0]))]
        for i in range(len(a))
    ]


def matvec(m: Matrix, v: list[int], mod: int) -> list[int]:
    return [sum(m[i][k] * v[k] for k in range(len(v))) % mod for i in range(len(m))]
