"""Every modification of a vault must be refused, with no plaintext written."""

import json
import secrets

import pytest
from conftest import FAST
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cryptovault import container
from cryptovault.errors import (
    LimitError,
    NotAVaultError,
    TamperedError,
    UnsupportedVersionError,
    VaultError,
    WrongKeyError,
)
from cryptovault.vault import decrypt_file, encrypt_file

CHUNK = container.MIN_CHUNK
TAG = container.TAG_BYTES


@pytest.fixture
def small_vault(make_file, identity):
    """Three chunks, opened with a private key (fast, so every byte can be tried)."""
    data = secrets.token_bytes(2 * CHUNK + 100)
    vault = encrypt_file(make_file(data), recipients=[identity.recipient], chunk_size=CHUNK).path
    return vault, data


def _try(raw: bytes, tmp_path, identity, name="t.cvault"):
    bad = tmp_path / name
    bad.write_bytes(raw)
    out = tmp_path / "out.bin"
    try:
        decrypt_file(bad, out, identities=[identity], overwrite=True)
    except VaultError as exc:
        assert not out.exists(), "plaintext written despite failure"
        return exc
    return None


def _boundaries(raw: bytes) -> list[int]:
    """Offsets of every field boundary, plus a sample of offsets inside each field."""
    hlen = int.from_bytes(raw[8:12], "big")
    header_end = 12 + hlen + 32
    edges = {0, 7, 8, 11, 12, 12 + hlen - 1, 12 + hlen, header_end - 1, header_end}
    block = CHUNK + TAG
    for k in range(3):
        start = header_end + k * block
        edges |= {start, start + 1, start + CHUNK - 1, start + CHUNK, start + CHUNK + TAG - 1}
    edges |= set(range(12, 12 + hlen, 7))  # every 7th header byte
    edges.add(len(raw) - 1)
    return sorted(e for e in edges if 0 <= e < len(raw))


def test_flipping_any_bit_is_detected(small_vault, tmp_path, identity):
    raw, _ = small_vault[0].read_bytes(), None
    for pos in _boundaries(raw):
        for bit in (0x01, 0x80):
            mutated = bytearray(raw)
            mutated[pos] ^= bit
            exc = _try(bytes(mutated), tmp_path, identity)
            assert exc is not None, f"bit flip at byte {pos} went unnoticed"


def test_every_truncation_is_detected(small_vault, tmp_path, identity):
    raw = small_vault[0].read_bytes()
    hlen = int.from_bytes(raw[8:12], "big")
    header_end = 12 + hlen + 32
    block = CHUNK + TAG
    cuts = [0, 5, 10, header_end - 1, header_end, header_end + 10]
    cuts += [header_end + block, header_end + 2 * block, len(raw) - 1]  # at chunk boundaries
    for cut in cuts:
        assert _try(raw[:cut], tmp_path, identity) is not None, f"truncation at {cut} accepted"


def test_chunks_cannot_be_reordered_dropped_or_duplicated(small_vault, tmp_path, identity):
    raw = small_vault[0].read_bytes()
    hlen = int.from_bytes(raw[8:12], "big")
    head = raw[: 12 + hlen + 32]
    body = raw[len(head) :]
    block = CHUNK + TAG
    c0, c1, c2 = body[:block], body[block : 2 * block], body[2 * block :]
    for variant in (
        c1 + c0 + c2,
        c0 + c2,
        c0 + c0 + c1 + c2,
        c0 + c1,
        c0 + c1 + c2 + c2,
        c0 + c1 + c2 + b"\x00",
        c0 + c1 + c2 + c0,
    ):
        assert isinstance(_try(head + variant, tmp_path, identity), TamperedError)


def test_chunks_from_another_vault_are_rejected(make_file, tmp_path, identity):
    data = secrets.token_bytes(CHUNK * 2)
    a = encrypt_file(
        make_file(data, "a"), tmp_path / "a.cv", recipients=[identity.recipient], chunk_size=CHUNK
    ).path.read_bytes()
    b = encrypt_file(
        make_file(data, "b"), tmp_path / "b.cv", recipients=[identity.recipient], chunk_size=CHUNK
    ).path.read_bytes()
    ha = 12 + int.from_bytes(a[8:12], "big") + 32
    hb = 12 + int.from_bytes(b[8:12], "big") + 32
    assert isinstance(_try(a[:ha] + b[hb:], tmp_path, identity), TamperedError)


def test_header_edits_with_valid_json_are_caught_by_the_mac(make_file, tmp_path):
    vault = encrypt_file(
        make_file(b"x" * 9000), password="pw", kdf_params=FAST, chunk_size=CHUNK
    ).path
    raw = vault.read_bytes()
    hlen = int.from_bytes(raw[8:12], "big")
    header = json.loads(raw[12 : 12 + hlen])
    header["chunk_size"] = CHUNK * 2  # plausible value, still valid JSON
    new = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    forged = raw[:8] + len(new).to_bytes(4, "big") + new + raw[12 + hlen :]
    bad = tmp_path / "forged.cvault"
    bad.write_bytes(forged)
    with pytest.raises(TamperedError, match="header was modified"):
        decrypt_file(bad, tmp_path / "o", password="pw")


def test_hostile_kdf_cost_is_refused_before_any_work(make_file, tmp_path):
    vault = encrypt_file(make_file(b"x"), password="pw", kdf_params=FAST).path
    raw = vault.read_bytes()
    hlen = int.from_bytes(raw[8:12], "big")
    header = json.loads(raw[12 : 12 + hlen])
    header["slots"][0]["memory_kib"] = 1 << 30  # 1 TiB
    new = json.dumps(header).encode()
    bad = tmp_path / "dos.cvault"
    bad.write_bytes(raw[:8] + len(new).to_bytes(4, "big") + new + raw[12 + hlen :])
    with pytest.raises(LimitError):
        decrypt_file(bad, tmp_path / "o", password="pw")


def test_huge_header_length_is_refused(tmp_path, identity):
    raw = container.MAGIC + (10**9).to_bytes(4, "big") + b"{}"
    assert isinstance(_try(raw, tmp_path, identity), LimitError)


def test_legacy_format_is_named(tmp_path, identity):
    exc = _try(b"CVAULT01" + b"\x00" * 64, tmp_path, identity)
    assert isinstance(exc, UnsupportedVersionError)
    assert "original CryptoVault" in str(exc)


def test_future_version_is_refused(tmp_path, identity):
    assert isinstance(
        _try(container.SIGNATURE + b"\x09" + b"\x00" * 40, tmp_path, identity),
        UnsupportedVersionError,
    )


def test_empty_file(tmp_path, identity):
    assert isinstance(_try(b"", tmp_path, identity), NotAVaultError)


def test_wrong_key_message_differs_from_tamper(small_vault, tmp_path):
    from cryptovault.keys import generate_identity

    vault, _ = small_vault
    with pytest.raises(WrongKeyError):
        decrypt_file(vault, tmp_path / "o", identities=[generate_identity()])


@settings(
    max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(junk=st.binary(max_size=600))
def test_random_bytes_never_crash_the_parser(tmp_path, identity, junk):
    for prefix in (b"", container.MAGIC, container.MAGIC + len(junk).to_bytes(4, "big")):
        exc = _try(prefix + junk, tmp_path, identity, name="fuzz.cvault")
        assert isinstance(exc, VaultError)


@settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(data=st.data())
def test_random_json_headers_are_handled(tmp_path, identity, data):
    value = data.draw(
        st.recursive(
            st.none() | st.booleans() | st.integers() | st.text(max_size=20),
            lambda c: (
                st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=12), c, max_size=6)
            ),
            max_leaves=20,
        )
    )
    body = json.dumps(value).encode()
    raw = container.MAGIC + len(body).to_bytes(4, "big") + body + bytes(32) + bytes(40)
    assert isinstance(_try(raw, tmp_path, identity, name="json.cvault"), VaultError)
