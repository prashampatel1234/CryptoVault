import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cryptovault.classical import attacks, columnar, feistel, hill, modmath, playfair, vigenere
from cryptovault.classical.text import clean, letter_accuracy
from cryptovault.lab.samples import SAMPLES

TEXT = clean(" ".join(SAMPLES.values()))
letters = st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=1, max_size=120)

# ------------------------------------------------------------------ known answers


def test_playfair_textbook_vector():
    # Wikipedia's Playfair example.
    assert playfair.encrypt("Hide the gold in the tree stump", "playfair example") == (
        "BMODZBXDNABEKUDMUIXMMOUVIF"
    )
    assert playfair.decrypt("BMODZBXDNABEKUDMUIXMMOUVIF", "playfair example") == (
        "HIDETHEGOLDINTHETREXESTUMP"
    )


def test_playfair_preparation_rules():
    assert playfair.prepare("balloon") == "BALXLOON"
    assert playfair.prepare("jazz") == "IAZXZX"
    assert playfair.prepare("xx") == "XQXQ"
    assert len(playfair.key_square("anything")) == 25


def test_hill_textbook_vector():
    key = hill.key_from_text("GYBNQKURP", 3)
    assert hill.encrypt("ACT", key) == "POH"
    assert hill.decrypt("POH", key) == "ACT"


def test_hill_rejects_non_invertible_keys():
    with pytest.raises(ValueError, match="no inverse"):
        hill.key_from_text("AAAA", 2)  # det 0
    with pytest.raises(ValueError):
        hill.key_from_text("CABA", 2)  # det = 2*0... even


def test_modular_inverse_is_exact_for_large_entries():
    rng = random.Random(0)
    for _ in range(200):
        n = rng.choice([2, 3, 4])
        m = hill.random_key(n, rng)
        inv = modmath.inverse(m, 26)
        identity = [[int(i == j) for j in range(n)] for i in range(n)]
        assert modmath.matmul(m, inv, 26) == identity


def test_vigenere_textbook_vector():
    assert vigenere.encrypt("attack at dawn", "LEMON") == "LXFOPVEFRNHR"


def test_columnar_known_order():
    assert columnar.order_from_keyword("ZEBRAS") == [4, 2, 1, 3, 5, 0]
    assert columnar.encrypt("WEAREDISCOVEREDFLEEATONCE", "ZEBRAS") == ("EVLNACDTESEAROFODEECWIREE")


# ------------------------------------------------------------------ round trips


@settings(max_examples=150, deadline=None)
@given(text=letters, kw=letters)
def test_playfair_round_trip(text, kw):
    assert playfair.decrypt(playfair.encrypt(text, kw), kw) == playfair.prepare(text)


@settings(max_examples=150, deadline=None)
@given(text=letters, seed=st.integers(0, 10_000), n=st.sampled_from([2, 3, 4]))
def test_hill_round_trip(text, seed, n):
    key = hill.random_key(n, random.Random(seed))
    assert hill.decrypt(hill.encrypt(text, key), key) == hill.pad(text, n)


@settings(max_examples=150, deadline=None)
@given(text=letters, kw=st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=2, max_size=12))
def test_columnar_round_trip(text, kw):
    assert columnar.decrypt(columnar.encrypt(text, kw), kw) == text


@settings(max_examples=150, deadline=None)
@given(text=letters, kw=letters)
def test_vigenere_round_trip(text, kw):
    assert vigenere.decrypt(vigenere.encrypt(text, kw), kw) == text


@settings(max_examples=100, deadline=None)
@given(
    data=st.binary(max_size=300), key=st.binary(min_size=1, max_size=32), rounds=st.integers(1, 20)
)
def test_feistel_round_trip_any_length(data, key, rounds):
    # The original Feistel layer silently cut everything after byte 64.
    assert feistel.decrypt_ecb(feistel.encrypt_ecb(data, key, rounds), key, rounds) == data


def test_feistel_avalanche_rises_to_half():
    one, four = feistel.avalanche(1, 400), feistel.avalanche(4, 400)
    assert one < 0.35
    assert 0.45 < four < 0.55


def test_ecb_repeats_are_visible():
    blocks = feistel.ecb_blocks(b"ABCDEFGH" * 3 + b"x", b"k")
    assert blocks[0] == blocks[1] == blocks[2] != blocks[3]


# ------------------------------------------------------------------ attacks (fast)


def test_vigenere_attack():
    pt = TEXT[:300]
    result = attacks.vigenere_break(vigenere.encrypt(pt, "SECURITY"))
    assert result.key == "SECURITY"
    assert result.plaintext == pt


def test_hill_known_plaintext_attack():
    rng = random.Random(3)
    for n in (2, 3, 4):
        key = hill.random_key(n, rng)
        pt = TEXT[: n * n * 4]
        assert attacks.hill_known_plaintext(pt, hill.encrypt(pt, key), n) == key


@pytest.mark.parametrize("n", [2, 3])
def test_hill_ciphertext_only_attack(n):
    key = hill.random_key(n, random.Random(11))
    pt = hill.pad(TEXT[:240], n)
    result = attacks.hill_ciphertext_only(hill.encrypt(pt, key), n)
    assert letter_accuracy(pt, result.plaintext) > 0.95
    assert result.key == key


@pytest.mark.parametrize("kw", ["ZEBRAS", "CRYPTOGRAM"])
def test_columnar_attack(kw):
    pt = TEXT[:260]
    result = attacks.columnar_break(columnar.encrypt(pt, kw), rng=random.Random(2))
    assert result.plaintext == pt


def test_attack_reports_progress():
    seen = []
    attacks.columnar_break(
        columnar.encrypt(TEXT[:120], "KEY"), max_cols=4, progress=lambda f, t: seen.append(f)
    )
    assert seen and seen[-1] == 1.0


@pytest.mark.slow
def test_playfair_attack_on_300_letters():
    pt = TEXT[:300]
    ct = playfair.encrypt(pt, "QUESTIONABLY")
    result = attacks.playfair_break(ct, rng=random.Random(5))
    assert letter_accuracy(playfair.prepare(pt), result.plaintext) > 0.9


def test_playfair_attack_runs_and_respects_time_limit():
    ct = playfair.encrypt(TEXT[:100], "KEYWORD")
    result = attacks.playfair_break(ct, rng=random.Random(1), time_limit=1.0)
    assert result.seconds < 3
    assert len(result.plaintext) == len(ct)
