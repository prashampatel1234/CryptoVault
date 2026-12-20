"""Attacks that recover classical cipher keys.

| Cipher               | Attack                                      | Needs                   |
|----------------------|---------------------------------------------|-------------------------|
| Vigenere             | index of coincidence + chi-squared          | ciphertext only         |
| Hill                 | linear algebra mod 26                       | n*n known letters       |
| Hill (2x2, 3x3)      | row-by-row search + frequency fit           | ciphertext only         |
| Columnar             | permutation search scored by quadgrams      | ciphertext only         |
| Playfair             | simulated annealing over key squares        | ciphertext only         |

Every attack takes an optional `progress(fraction, best_text)` callback so the lab can show it
working, and a seeded random.Random so evaluation runs are repeatable.
"""

from __future__ import annotations

import itertools
import math
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import numpy as np

from cryptovault.classical import columnar, hill, modmath, playfair
from cryptovault.classical.ngrams import QuadgramScorer, default_scorer
from cryptovault.classical.text import (
    ENGLISH_FREQ,
    chi_squared,
    clean,
    index_of_coincidence,
    to_nums,
    to_text,
)

Progress = Callable[[float, str], None] | None


@dataclass
class AttackResult:
    cipher: str
    plaintext: str
    key: object
    score: float
    seconds: float
    details: dict = field(default_factory=dict)


# ------------------------------------------------------------------ Vigenere


def _best_shift(column: list[int]) -> int:
    return min(range(26), key=lambda s: chi_squared([(x - s) % 26 for x in column]))


def _minimal_period(key: list[int]) -> list[int]:
    for p in range(1, len(key) + 1):
        if len(key) % p == 0 and key == key[:p] * (len(key) // p):
            return key[:p]
    return key


def _vig_plain(nums: list[int], key: list[int]) -> list[int]:
    n = len(key)
    return [(x - key[i % n]) % 26 for i, x in enumerate(nums)]


def _refine_key(nums: list[int], key: list[int], scorer: QuadgramScorer) -> tuple[float, list[int]]:
    """Coordinate ascent: change one key letter at a time while English fitness improves.
    Fixes columns where letter counts alone picked the wrong shift (short texts)."""
    best = scorer.score_nums(_vig_plain(nums, key))
    improved = True
    while improved:
        improved = False
        for i in range(len(key)):
            for shift in range(26):
                if shift == key[i]:
                    continue
                cand = key[:i] + [shift] + key[i + 1 :]
                score = scorer.score_nums(_vig_plain(nums, cand))
                if score > best:
                    best, key, improved = score, cand, True
    return best, key


def vigenere_break(
    ciphertext: str, max_key_len: int = 20, scorer: QuadgramScorer | None = None
) -> AttackResult:
    started = time.perf_counter()
    scorer = scorer or default_scorer()
    nums = to_nums(clean(ciphertext))
    ioc_by_len = {}
    candidates: list[tuple[float, int, list[int]]] = []
    for length in range(1, min(max_key_len, max(1, len(nums) // 4)) + 1):
        columns = [nums[i::length] for i in range(length)]
        ioc_by_len[length] = sum(index_of_coincidence(c) for c in columns) / length
        key = [_best_shift(c) for c in columns]
        candidates.append((scorer.score_nums(_vig_plain(nums, key)), length, key))
    # Refine the most promising key lengths, judged by score and by index of coincidence.
    by_score = sorted(candidates, key=lambda t: -t[0])[:3]
    by_ioc = sorted(candidates, key=lambda t: -ioc_by_len[t[1]])[:3]
    best: tuple[float, list[int]] | None = None
    for _, _, key in {id(c): c for c in by_score + by_ioc}.values():
        score, refined = _refine_key(nums, key, scorer)
        refined = _minimal_period(refined)
        if (
            best is None
            or score > best[0] + 1e-9
            or (abs(score - best[0]) <= 1e-9 and len(refined) < len(best[1]))
        ):
            best = (score, refined)
    assert best is not None
    score, key = best
    return AttackResult(
        "vigenere",
        to_text(_vig_plain(nums, key)),
        to_text(key),
        score,
        time.perf_counter() - started,
        {"ioc_by_key_length": ioc_by_len},
    )


# ------------------------------------------------------------------ Hill


def hill_known_plaintext(plaintext: str, ciphertext: str, n: int) -> list[list[int]] | None:
    """Solve K * P = C (mod 26) from aligned known plaintext. Returns the key or None."""
    p, c = to_nums(clean(plaintext)), to_nums(clean(ciphertext))
    blocks = min(len(p), len(c)) // n
    if blocks < n:
        return None
    pblocks = [p[i * n : (i + 1) * n] for i in range(blocks)]
    cblocks = [c[i * n : (i + 1) * n] for i in range(blocks)]
    for combo in itertools.islice(itertools.combinations(range(blocks), n), 20000):
        pm = [[pblocks[j][r] for j in combo] for r in range(n)]  # blocks as columns
        if not modmath.is_invertible(pm, 26):
            continue
        cm = [[cblocks[j][r] for j in combo] for r in range(n)]
        key = modmath.matmul(cm, modmath.inverse(pm, 26), 26)
        if not modmath.is_invertible(key, 26):
            continue
        if all(modmath.matvec(key, pb, 26) == cb for pb, cb in zip(pblocks, cblocks, strict=True)):
            return key
    return None


# log10 of English letter probabilities: a row's letters are scored by their likelihood, which is
# steadier than chi-squared when each row only yields a few dozen letters.
_LOG_FREQ = [math.log10(f / 100) for f in ENGLISH_FREQ]


def hill_ciphertext_only(
    ciphertext: str,
    n: int = 2,
    top_rows: int | None = None,
    scorer: QuadgramScorer | None = None,
    progress: Progress = None,
) -> AttackResult:
    """Each row of the decryption matrix gives every n-th plaintext letter, so rows can be
    scored one at a time by how English their letter counts look: 26^n candidates per row
    instead of 26^(n*n) for the whole key. Rows are ranked by the log-likelihood of their
    letters under English letter frequencies."""
    if n not in (2, 3):
        raise ValueError("ciphertext-only search is implemented for 2x2 and 3x3 keys")
    started = time.perf_counter()
    scorer = scorer or default_scorer()
    nums = to_nums(clean(ciphertext))
    nums = nums[: len(nums) - len(nums) % n]
    blocks = [nums[i : i + n] for i in range(0, len(nums), n)]
    cols = list(zip(*blocks, strict=True))  # cols[k] = k-th letter of every block

    scored_rows: list[tuple[float, tuple[int, ...]]] = []
    total_rows = 26**n
    for idx, row in enumerate(itertools.product(range(26), repeat=n)):
        if not any(row):
            continue
        letters = [sum(row[k] * cols[k][b] for k in range(n)) % 26 for b in range(len(blocks))]
        scored_rows.append((-sum(_LOG_FREQ[x] for x in letters), row))
        if progress and idx % 2000 == 0:
            progress(0.8 * idx / total_rows, "")
    scored_rows.sort()

    best: tuple[float, list[list[int]], str] | None = None
    # Widen the candidate list if the best rows cannot form an invertible matrix (happens on
    # short texts, where letter counts are noisy).
    limit = top_rows or (12 if n == 2 else 30)
    while best is None and limit <= (48 if n == 2 else 60):
        candidates = [row for _, row in scored_rows[:limit]]
        for rows in itertools.permutations(candidates, n):
            dec = [list(r) for r in rows]
            if not modmath.is_invertible(dec, 26):
                continue
            plain = to_text([x for b in blocks for x in modmath.matvec(dec, b, 26)])
            score = scorer.score(plain)
            if best is None or score > best[0]:
                best = (score, dec, plain)
        limit *= 2
    if best is None:
        return AttackResult(
            "hill", "", None, -math.inf, time.perf_counter() - started, {"failed": True}
        )
    score, dec, plain = best
    if progress:
        progress(1.0, plain)
    return AttackResult(
        "hill", plain, modmath.inverse(dec, 26), score, time.perf_counter() - started
    )


# ------------------------------------------------------------------ Columnar


def _hill_climb_order(
    letters: str, cols: int, scorer: QuadgramScorer, rng: random.Random, restarts: int, steps: int
) -> tuple[float, list[int]]:
    best_score, best_order = -math.inf, list(range(cols))
    for _ in range(restarts):
        order = list(range(cols))
        rng.shuffle(order)
        score = scorer.score(columnar.decrypt_order(letters, order))
        stale = 0
        while stale < steps:
            cand = order[:]
            move = rng.random()
            i, j = sorted(rng.sample(range(cols), 2))
            if move < 0.4:
                cand[i], cand[j] = cand[j], cand[i]
            elif move < 0.7:
                # Move one column to another position (the others shift along).
                src, dst = rng.sample(range(cols), 2)
                cand.insert(dst, cand.pop(src))
            elif move < 0.85:
                cand[i : j + 1] = reversed(cand[i : j + 1])
            else:
                shift = rng.randrange(1, cols)
                cand = cand[shift:] + cand[:shift]
            s = scorer.score(columnar.decrypt_order(letters, cand))
            if s > score:
                order, score, stale = cand, s, 0
            else:
                stale += 1
        if score > best_score:
            best_score, best_order = score, order
    return best_score, best_order


def columnar_break(
    ciphertext: str,
    max_cols: int = 10,
    exhaustive_up_to: int = 7,
    scorer: QuadgramScorer | None = None,
    rng: random.Random | None = None,
    progress: Progress = None,
) -> AttackResult:
    started = time.perf_counter()
    scorer = scorer or default_scorer()
    rng = rng or random.Random()
    letters = clean(ciphertext)
    best: tuple[float, list[int]] = (-math.inf, [0, 1])
    widths = list(range(2, min(max_cols, max(2, len(letters) // 2)) + 1))
    for wi, cols in enumerate(widths):
        if cols <= exhaustive_up_to:
            for order in itertools.permutations(range(cols)):
                s = scorer.score(columnar.decrypt_order(letters, list(order)))
                if s > best[0]:
                    best = (s, list(order))
        else:
            s, order = _hill_climb_order(letters, cols, scorer, rng, restarts=20, steps=600)
            if s > best[0]:
                best = (s, order)
        if progress:
            progress((wi + 1) / len(widths), columnar.decrypt_order(letters, best[1]))
    score, order = best
    return AttackResult(
        "columnar",
        columnar.decrypt_order(letters, order),
        order,
        score,
        time.perf_counter() - started,
        {"columns": len(order)},
    )


# ------------------------------------------------------------------ Playfair

_SQ = playfair.SQUARE_ALPHABET
_SQ_INDEX = {ch: i for i, ch in enumerate(_SQ)}  # letter -> 0..24
_SQ_TO_AZ = [ord(ch) - 65 for ch in _SQ]  # 0..24 -> 0..25 for the scorer


def _build_position_table() -> list[tuple[int, int]]:
    """Decryption depends only on the two letters' positions in the square, not on which
    letters sit there, so precompute the output positions for all 25 x 25 position pairs."""
    table = []
    for a in range(25):
        for b in range(25):
            (r1, c1), (r2, c2) = divmod(a, 5), divmod(b, 5)
            if r1 == r2:
                out = (r1 * 5 + (c1 - 1) % 5, r2 * 5 + (c2 - 1) % 5)
            elif c1 == c2:
                out = (((r1 - 1) % 5) * 5 + c1, ((r2 - 1) % 5) * 5 + c2)
            else:
                out = (r1 * 5 + c2, r2 * 5 + c1)
            table.append(out)
    return table


_DEC_POS = _build_position_table()
_DEC_POS_NP = np.array(_DEC_POS, dtype=np.int64)
_SQ_TO_AZ_NP = np.array(_SQ_TO_AZ, dtype=np.int64)

# Decryptions whose quadgrams average above this read as English; stop restarting there.
ENGLISH_PER_QUADGRAM = -5.6
# Once a run reads as English, stop after this many steps without improvement.
SETTLED_STEPS = 30000


def _pf_decrypt(square: list[int], pairs: list[tuple[int, int]]) -> list[int]:
    pos = [0] * 25
    for i, letter in enumerate(square):
        pos[letter] = i
    out: list[int] = []
    for a, b in pairs:
        oa, ob = _DEC_POS[pos[a] * 25 + pos[b]]
        out.append(_SQ_TO_AZ[square[oa]])
        out.append(_SQ_TO_AZ[square[ob]])
    return out


class _PlayfairScorer:
    """Vectorised decrypt-and-score for one ciphertext: about 15 us per candidate square."""

    def __init__(self, text: str, scorer: QuadgramScorer):
        self.a = np.array([_SQ_INDEX[c] for c in text[0::2]], dtype=np.int64)
        self.b = np.array([_SQ_INDEX[c] for c in text[1::2]], dtype=np.int64)
        self.table = np.asarray(scorer.table, dtype=np.float64)
        self.pos = np.empty(25, dtype=np.int64)
        self.arange = np.arange(25, dtype=np.int64)

    def letters(self, square: np.ndarray) -> np.ndarray:
        self.pos[square] = self.arange
        out = _DEC_POS_NP[self.pos[self.a] * 25 + self.pos[self.b]]
        return _SQ_TO_AZ_NP[square[out]].ravel()

    def __call__(self, square: np.ndarray) -> float:
        x = self.letters(square)
        if len(x) < 4:
            return 0.0
        idx = ((x[:-3] * 26 + x[1:-2]) * 26 + x[2:-1]) * 26 + x[3:]
        return float(self.table[idx].sum())


def _pf_big_move(square: np.ndarray, rng: random.Random) -> np.ndarray:
    """Rarer whole-row/column moves that single swaps reach only slowly."""
    grid = square.reshape(5, 5).copy()
    r = rng.random()
    i, j = rng.sample(range(5), 2)
    if r < 0.3:
        grid[[i, j]] = grid[[j, i]]
    elif r < 0.6:
        grid[:, [i, j]] = grid[:, [j, i]]
    elif r < 0.75:
        grid = grid[::-1]
    elif r < 0.9:
        grid = grid[:, ::-1]
    else:
        grid = grid.T
    return np.ascontiguousarray(grid).ravel()


def playfair_break(
    ciphertext: str,
    restarts: int = 8,
    iterations: int = 300000,
    scorer: QuadgramScorer | None = None,
    rng: random.Random | None = None,
    progress: Progress = None,
    time_limit: float | None = None,
    t_start: float | None = None,
    t_end: float | None = None,
) -> AttackResult:
    """Simulated annealing: start from a random square, keep changes that read more like
    English, and sometimes accept worse ones to escape local maxima. Restarts stop once a
    decryption scores like English text."""
    started = time.perf_counter()
    scorer = scorer or default_scorer()
    rng = rng or random.Random()
    text = clean(ciphertext).replace("J", "I")
    if len(text) % 2:
        raise ValueError("Playfair ciphertext has an even number of letters")
    if len(text) < 8:
        raise ValueError("ciphertext too short to attack")
    score = _PlayfairScorer(text, scorer)
    quads = len(text) - 3
    # Temperature in log10 score units. A constant 0.03 x text length worked best when tuned on
    # the lab samples (11 of 15 single runs solved at 400 letters, against about 1 in 3 for cooling
    # linearly from a high start); see the README.
    t0 = t_start if t_start is not None else 0.03 * len(text)
    t1 = t_end if t_end is not None else t0
    rand = rng.random

    best_square = np.arange(25, dtype=np.int64)
    best_score = -math.inf
    total_steps = restarts * iterations
    done = runs = 0
    for _ in range(restarts):
        runs += 1
        square = np.array(rng.sample(range(25), 25), dtype=np.int64)
        current = score(square)
        local_best, local_square = current, square.copy()
        last_gain = 0
        for step in range(iterations):
            temp = t0 + (t1 - t0) * step / iterations + 1e-3
            if rand() < 0.9:
                i, j = int(rand() * 25), int(rand() * 25)
                if i == j:
                    continue
                square[i], square[j] = square[j], square[i]
                s = score(square)
                delta = s - current
                if delta > 0 or rand() < math.exp(delta / temp):
                    current = s
                else:
                    square[i], square[j] = square[j], square[i]
            else:
                cand = _pf_big_move(square, rng)
                s = score(cand)
                delta = s - current
                if delta > 0 or rand() < math.exp(delta / temp):
                    square, current = cand, s
            if current > local_best:
                local_best, local_square = current, square.copy()
                last_gain = step
            elif local_best / quads > ENGLISH_PER_QUADGRAM and step - last_gain > SETTLED_STEPS:
                break  # reads as English and has stopped improving
            done += 1
            if progress and done % 10000 == 0:
                shown = local_square if local_best > best_score else best_square
                fraction = done / total_steps
                if time_limit:
                    fraction = max(fraction, (time.perf_counter() - started) / time_limit)
                progress(min(fraction, 1.0), to_text(score.letters(shown).tolist()))
            if time_limit and done % 2000 == 0 and time.perf_counter() - started > time_limit:
                break
        if local_best > best_score:
            best_score, best_square = local_best, local_square
        if best_score / quads > ENGLISH_PER_QUADGRAM:
            break
        if time_limit and time.perf_counter() - started > time_limit:
            break
    plain = to_text(score.letters(best_square).tolist())
    key = "".join(_SQ[i] for i in best_square)
    if progress:
        progress(1.0, plain)
    return AttackResult(
        "playfair",
        plain,
        key,
        best_score,
        time.perf_counter() - started,
        {"restarts_used": runs, "per_quadgram": best_score / quads},
    )


def playfair_equivalent(plaintext_with_fillers: str, recovered: str) -> float:
    """Share of letters recovered. Squares that are row/column rotations of each other decrypt
    identically, so the plaintext is compared, not the key."""
    from cryptovault.classical.text import letter_accuracy

    return letter_accuracy(plaintext_with_fillers, recovered)


def hill_random_key(n: int, rng: random.Random) -> list[list[int]]:
    return hill.random_key(n, rng)
