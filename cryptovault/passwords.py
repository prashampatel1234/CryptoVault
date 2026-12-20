"""Password strength checks and a random password generator.

A vault is only as strong as its password: anyone holding the file can guess offline, as fast
as their hardware allows. Argon2id makes each guess expensive, and this module refuses
passwords that common guessing strategies find quickly.
"""

from __future__ import annotations

import math
import secrets
from dataclasses import dataclass

from zxcvbn import zxcvbn

MIN_SCORE = 3  # zxcvbn: "safely unguessable: moderate protection from offline slow-hash attacks"
LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]

# Assumed attacker for the estimate below: 100 machines, each running 64 Argon2id guesses
# (64 MiB each) in parallel at the measured single-guess time. Stated in the README.
ATTACKER_PARALLEL_GUESSES = 100 * 64


@dataclass(frozen=True)
class Strength:
    score: int
    label: str
    guesses_log10: float
    warning: str
    suggestions: tuple[str, ...]

    @property
    def acceptable(self) -> bool:
        return self.score >= MIN_SCORE

    def offline_years(self, seconds_per_guess: float) -> float:
        """Expected years to find the password (half the search space) for the assumed attacker."""
        guesses = 10**self.guesses_log10 / 2
        return guesses * seconds_per_guess / ATTACKER_PARALLEL_GUESSES / (365.25 * 86400)


def assess(password: str, user_inputs: list[str] | None = None) -> Strength:
    if not password:
        return Strength(0, LABELS[0], 0.0, "Enter a password.", ())
    # zxcvbn's cost grows with length; the first 100 characters decide the score anyway.
    result = zxcvbn(password[:100], user_inputs=user_inputs or [])
    feedback = result.get("feedback", {})
    return Strength(
        score=int(result["score"]),
        label=LABELS[int(result["score"])],
        guesses_log10=float(result["guesses_log10"]),
        warning=feedback.get("warning") or "",
        suggestions=tuple(feedback.get("suggestions") or ()),
    )


_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"  # no 0/o or 1/l: easy to read aloud and copy


def generate_password(groups: int = 5, group_len: int = 5) -> str:
    """Random password like 'k7m2q-...'; 5x5 characters from 32 symbols = 125 bits."""
    return "-".join(
        "".join(secrets.choice(_ALPHABET) for _ in range(group_len)) for _ in range(groups)
    )


def entropy_bits(groups: int = 5, group_len: int = 5) -> float:
    return groups * group_len * math.log2(len(_ALPHABET))


def format_duration_years(years: float) -> str:
    if years < 1 / 365.25 / 24:
        return "under an hour"
    if years < 1 / 365.25:
        return f"{years * 365.25 * 24:.0f} hours"
    if years < 1:
        return f"{years * 365.25:.0f} days"
    if years > 1.4e10:
        return "longer than the age of the universe"
    for value, word in ((1e9, "billion"), (1e6, "million"), (1e3, "thousand")):
        if years >= value:
            return f"{years / value:.0f} {word} years"
    return f"{years:.0f} years"
