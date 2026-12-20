"""How often each attack recovers the plaintext, by ciphertext length, on held-out text.

    python -m evaluation.attack_eval [--quick]

Plaintexts come from evaluation/texts (fictional news articles written for the CrossDoc
project), which were not used to build the quadgram table. Keys are random. A trial counts as
solved when at least 90% of the letters come back right. Writes evaluation/results/attacks.json.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

from cryptovault.classical import attacks, columnar, hill, playfair, vigenere  # noqa: E402
from cryptovault.classical.text import clean, letter_accuracy  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evaluation" / "results" / "attacks.json"
SOLVED = 0.9

PLAN = {
    # cipher: (lengths, trials)
    "vigenere": ([50, 100, 200, 300], 20),
    "hill2": ([30, 60, 100, 200], 20),
    "hill3": ([60, 100, 200, 300], 20),
    "columnar": ([60, 100, 200, 300], 20),
    "playfair": ([100, 200, 300, 400], 10),
}
LABELS = {
    "vigenere": ("Vigenère, key 3-12 letters", "IoC + chi-squared, refined by quadgrams"),
    "hill2": ("Hill 2x2", "row-by-row likelihood search"),
    "hill3": ("Hill 3x3", "row-by-row likelihood search"),
    "columnar": ("Columnar, 4-10 columns", "permutation search + quadgrams"),
    "playfair": ("Playfair, random square", "simulated annealing + quadgrams"),
}


def corpus() -> str:
    files = sorted((ROOT / "evaluation" / "texts").glob("*.txt"))
    return clean(" ".join(f.read_text(encoding="utf-8") for f in files))


def trial(args: tuple[str, int, int]) -> dict:
    try:
        return _trial(args)
    except Exception as exc:  # noqa: BLE001 - a crashed attack counts as unsolved, and is listed
        cipher, length, _ = args
        return {
            "cipher": cipher,
            "length": length,
            "accuracy": 0.0,
            "seconds": 0.0,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _trial(args: tuple[str, int, int]) -> dict:
    cipher, length, index = args
    text = corpus()
    rng = random.Random(f"{cipher}-{length}-{index}")
    start = rng.randrange(0, len(text) - length)
    plain = text[start : start + length]
    began = time.perf_counter()
    if cipher == "vigenere":
        key = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(rng.randint(3, 12)))
        truth = plain
        got = attacks.vigenere_break(vigenere.encrypt(plain, key)).plaintext
    elif cipher in ("hill2", "hill3"):
        n = int(cipher[-1])
        key = hill.random_key(n, rng)
        truth = hill.pad(plain, n)
        got = attacks.hill_ciphertext_only(hill.encrypt(plain, key), n).plaintext
    elif cipher == "columnar":
        cols = rng.randint(4, 10)
        order = rng.sample(range(cols), cols)
        truth = plain
        got = attacks.columnar_break(
            columnar.encrypt_order(plain, order), rng=random.Random(index)
        ).plaintext
    else:
        square = "".join(rng.sample(playfair.SQUARE_ALPHABET, 25))
        truth = playfair.prepare(plain)
        result = attacks.playfair_break(
            playfair.encrypt(plain, square), rng=random.Random(index), time_limit=240
        )
        got = result.plaintext
    seconds = time.perf_counter() - began
    return {
        "cipher": cipher,
        "length": length,
        "accuracy": round(letter_accuracy(truth, got), 4),
        "seconds": round(seconds, 3),
    }


def known_plaintext(trials: int = 50) -> list[dict]:
    """Letters of known plaintext needed by the Hill linear-algebra attack."""
    text = corpus()
    rows = []
    for n in (2, 3):
        for known in (n * n, n * n + n, 2 * n * n, 3 * n * n):
            solved = 0
            times = []
            for i in range(trials):
                rng = random.Random(f"kpa-{n}-{known}-{i}")
                start = rng.randrange(0, len(text) - known)
                plain = text[start : start + known]
                key = hill.random_key(n, rng)
                began = time.perf_counter()
                found = attacks.hill_known_plaintext(plain, hill.encrypt(plain, key), n)
                times.append(time.perf_counter() - began)
                solved += found == key
            rows.append(
                {
                    "key": f"{n}x{n}",
                    "known letters": known,
                    "key recovered": f"{solved} / {trials}",
                    "median ms": round(1000 * statistics.median(times), 2),
                }
            )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="3 trials each, for a smoke test")
    parser.add_argument("--workers", type=int, default=max(1, min(5, (os.cpu_count() or 2) - 1)))
    args = parser.parse_args()

    jobs = []
    for cipher, (lengths, trials) in PLAN.items():
        for length in lengths:
            for i in range(3 if args.quick else trials):
                jobs.append((cipher, length, i))
    # Longest jobs first so the pool stays busy.
    jobs.sort(key=lambda j: (j[0] != "playfair", -j[1]))
    started = time.perf_counter()
    with ProcessPoolExecutor(args.workers) as pool:
        trials_out = list(pool.map(trial, jobs))

    table = []
    for cipher, (lengths, _) in PLAN.items():
        for length in lengths:
            rows = [t for t in trials_out if t["cipher"] == cipher and t["length"] == length]
            solved = sum(t["accuracy"] >= SOLVED for t in rows)
            table.append(
                {
                    "cipher": LABELS[cipher][0],
                    "attack": LABELS[cipher][1],
                    "letters": length,
                    "solved": f"{solved} / {len(rows)}",
                    "median seconds": round(statistics.median(t["seconds"] for t in rows), 2),
                    "max seconds": round(max(t["seconds"] for t in rows), 2),
                }
            )
    result = {
        "table": table,
        "known_plaintext": known_plaintext(),
        "trials": trials_out,
        "solved_threshold": SOLVED,
        "workers": args.workers,
        "wall_seconds": round(time.perf_counter() - started, 1),
        "quick": args.quick,
    }
    if not args.quick:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    for row in table:
        print(row)
    for row in result["known_plaintext"]:
        print(row)


if __name__ == "__main__":
    main()
