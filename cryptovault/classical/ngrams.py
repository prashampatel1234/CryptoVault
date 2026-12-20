"""English quadgram statistics for scoring candidate decryptions.

A text that reads like English contains common four-letter sequences (TION, THER, NTHE...).
The sum of log probabilities of its quadgrams is a fitness score that lets a search climb
towards the right key without any known plaintext.

The table is built from WordNet glosses by evaluation/build_ngrams.py. The held-out texts used
to measure the attacks are not part of it.
"""

from __future__ import annotations

import gzip
import math
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name("data") / "quadgrams.txt.gz"


class QuadgramScorer:
    """Scores letter sequences. Index = ((a*26+b)*26+c)*26+d for letters as numbers 0-25."""

    def __init__(self, counts: dict[str, int]):
        total = sum(counts.values())
        self.floor = math.log10(0.01 / total)
        table = [self.floor] * (26**4)
        for quad, count in counts.items():
            a, b, c, d = (ord(ch) - 65 for ch in quad)
            table[((a * 26 + b) * 26 + c) * 26 + d] = math.log10(count / total)
        self.table = table

    @classmethod
    def from_file(cls, path: Path = DATA) -> QuadgramScorer:
        counts: dict[str, int] = {}
        with gzip.open(path, "rt", encoding="ascii") as fh:
            for line in fh:
                quad, count = line.split()
                counts[quad] = int(count)
        return cls(counts)

    def score_nums(self, nums: list[int]) -> float:
        table = self.table
        total = 0.0
        if len(nums) < 4:
            return self.floor * 4
        idx = (nums[0] * 26 + nums[1]) * 26 + nums[2]
        for x in nums[3:]:
            idx = (idx % 17576) * 26 + x
            total += table[idx]
        return total

    def score(self, text: str) -> float:
        return self.score_nums([ord(c) - 65 for c in text])

    def per_quadgram(self, text: str) -> float:
        n = max(1, len(text) - 3)
        return self.score(text) / n


@lru_cache(maxsize=1)
def default_scorer() -> QuadgramScorer:
    return QuadgramScorer.from_file()
