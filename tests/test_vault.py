import os
import secrets

import pytest
from conftest import FAST

from cryptovault import container, kdf
from cryptovault.errors import LimitError, NotAVaultError, VaultError, WrongKeyError
from cryptovault.vault import (
    decrypt_file,
    encrypt_file,
    inspect_file,
    rekey_file,
    safe_filename,
    verify_file,
)

CHUNK = container.MIN_CHUNK  # small chunks so boundaries are cheap to test


@pytest.mark.parametrize(
    "size", [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7]
)
def test_round_trip_every_size_around_chunk_boundaries(make_file, tmp_path, size):
    data = secrets.token_bytes(size)
    src = make_file(data)
    vault = encrypt_file(src, password="pw", kdf_params=FAST, chunk_size=CHUNK).path
    out = decrypt_file(vault, tmp_path / "out.bin", password="pw")
    assert (tmp_path / "out.bin").read_bytes() == data
    assert out.plaintext_bytes == size


def test_binary_and_text_files_come_back_byte_for_byte(make_file, tmp_path):
    # Everything the original lost: case, digits, punctuation, J, doubled letters, NUL bytes,
    # trailing underscores and zeros, non-ASCII text.
    data = "Jazz 10:30, naïve café — £5_\n".encode() + bytes(range(256)) + b"__\x00\x00"
    src = make_file(data)
    vault = encrypt_file(src, password="pw", kdf_params=FAST).path
    decrypt_file(vault, tmp_path / "back", password="pw")
    assert (tmp_path / "back").read_bytes() == data


def test_default_output_names(make_file, tmp_path):
    src = make_file(b"hello", "report.pdf")
    vault = encrypt_file(src, password="pw", kdf_params=FAST).path
    assert vault.name == "report.pdf.cvault"
    os.remove(src)
    out = decrypt_file(vault, password="pw")
    assert out.path == tmp_path / "report.pdf"
    assert out.original_name == "report.pdf"


def test_same_file_encrypts_differently_each_time(make_file, tmp_path):
    src = make_file(b"A" * 1000)
    a = encrypt_file(src, tmp_path / "a", password="pw", kdf_params=FAST).path.read_bytes()
    b = encrypt_file(src, tmp_path / "b", password="pw", kdf_params=FAST).path.read_bytes()
    assert a != b
    assert b"A" * 16 not in a


def test_file_name_is_not_stored_in_clear(make_file):
    src = make_file(b"x", "salary-2026-confidential.xlsx")
    raw = encrypt_file(src, password="pw", kdf_params=FAST).path.read_bytes()
    assert b"salary" not in raw


def test_wrong_password(make_file):
    vault = encrypt_file(make_file(b"data"), password="right", kdf_params=FAST).path
    with pytest.raises(WrongKeyError):
        decrypt_file(vault, password="wrong")


def test_recipient_only_vault(make_file, tmp_path, identity):
    vault = encrypt_file(make_file(b"for you"), recipients=[identity.recipient]).path
    decrypt_file(vault, tmp_path / "o", identities=[identity])
    assert (tmp_path / "o").read_bytes() == b"for you"
    with pytest.raises(WrongKeyError, match="x25519"):
        decrypt_file(vault, password="anything")


def test_other_private_key_is_rejected(make_file, identity):
    from cryptovault.keys import generate_identity

    vault = encrypt_file(make_file(b"x"), recipients=[identity.recipient]).path
    with pytest.raises(WrongKeyError):
        decrypt_file(vault, identities=[generate_identity()])


def test_password_and_several_recipients(make_file, tmp_path):
    from cryptovault.keys import generate_identity

    people = [generate_identity() for _ in range(3)]
    vault = encrypt_file(
        make_file(b"shared"),
        password="pw",
        recipients=[p.recipient for p in people],
        kdf_params=FAST,
    ).path
    for i, person in enumerate(people):
        decrypt_file(vault, tmp_path / f"o{i}", identities=[person])
    decrypt_file(vault, tmp_path / "opw", password="pw")
    assert len(inspect_file(vault)["key_slots"]) == 4


def test_needs_some_credential(make_file):
    with pytest.raises(VaultError):
        encrypt_file(make_file(b"x"))


def test_refuses_to_overwrite_unless_asked(make_file, tmp_path):
    src = make_file(b"new")
    vault = encrypt_file(src, password="pw", kdf_params=FAST).path
    (tmp_path / "exists.txt").write_bytes(b"keep me")
    with pytest.raises(FileExistsError):
        decrypt_file(vault, tmp_path / "exists.txt", password="pw")
    assert (tmp_path / "exists.txt").read_bytes() == b"keep me"
    decrypt_file(vault, tmp_path / "exists.txt", password="pw", overwrite=True)
    assert (tmp_path / "exists.txt").read_bytes() == b"new"
    with pytest.raises(FileExistsError):
        encrypt_file(src, password="pw", kdf_params=FAST)


def test_output_cannot_be_input(make_file):
    src = make_file(b"x")
    with pytest.raises(VaultError):
        encrypt_file(src, src, password="pw", kdf_params=FAST, overwrite=True)


def test_no_temporary_files_left_behind(make_file, tmp_path):
    vault = encrypt_file(make_file(b"x" * 10000), password="pw", kdf_params=FAST).path
    with pytest.raises(WrongKeyError):
        decrypt_file(vault, tmp_path / "o", password="bad")
    decrypt_file(vault, tmp_path / "o", password="pw")
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".cvault-")]


def test_verify_writes_nothing(make_file, tmp_path):
    vault = encrypt_file(make_file(b"z" * 5000), password="pw", kdf_params=FAST).path
    before = set(tmp_path.iterdir())
    result = verify_file(vault, password="pw")
    assert result.plaintext_bytes == 5000
    assert set(tmp_path.iterdir()) == before


def test_progress_reaches_total(make_file):
    seen = []
    encrypt_file(
        make_file(b"q" * (3 * CHUNK + 5)),
        password="pw",
        kdf_params=FAST,
        chunk_size=CHUNK,
        progress=lambda d, t: seen.append((d, t)),
    )
    assert seen[-1] == (3 * CHUNK + 5, 3 * CHUNK + 5)
    assert [d for d, _ in seen] == sorted(d for d, _ in seen)


def test_inspect_reveals_no_secrets(make_file):
    vault = encrypt_file(
        make_file(b"secret", "secret-plans.txt"), password="pw", kdf_params=FAST
    ).path
    info = inspect_file(vault)
    assert info["file_name"] == "(encrypted)"
    assert "secret" not in str(info)
    assert info["key_slots"][0]["kdf"] == "Argon2id"


def test_rekey_changes_password_without_touching_payload(make_file, tmp_path, identity):
    src = make_file(b"payload " * 1000)
    vault = encrypt_file(src, password="old", kdf_params=FAST).path
    before = vault.read_bytes()
    with open(vault, "rb") as fh:
        old_header = container.read_header(fh)
    rekey_file(
        vault,
        password="old",
        new_password="new",
        new_recipients=[identity.recipient],
        kdf_params=FAST,
    )
    after = vault.read_bytes()
    with open(vault, "rb") as fh:
        new_header = container.read_header(fh)
    assert before[old_header.size :] == after[new_header.size :]
    with pytest.raises(WrongKeyError):
        decrypt_file(vault, password="old")
    decrypt_file(vault, tmp_path / "a", password="new")
    decrypt_file(vault, tmp_path / "b", identities=[identity])
    assert (tmp_path / "a").read_bytes() == (tmp_path / "b").read_bytes() == b"payload " * 1000


def test_unicode_password_normalisation(make_file, tmp_path):
    composed, decomposed = "caf\u00e9-pass", "cafe\u0301-pass"
    vault = encrypt_file(make_file(b"x"), password=composed, kdf_params=FAST).path
    decrypt_file(vault, tmp_path / "o", password=decomposed)


def test_not_a_vault(make_file):
    with pytest.raises(NotAVaultError):
        decrypt_file(make_file(b"hello world, plain text"), password="pw")


def test_kdf_limits_refuse_absurd_cost():
    with pytest.raises(LimitError):
        kdf.KdfParams(iterations=1, memory_kib=64 * 1024 * 1024, lanes=1).validate()
    with pytest.raises(LimitError):
        kdf.KdfParams(iterations=1000, memory_kib=64 * 1024, lanes=1).validate()
    for preset in kdf.PRESETS.values():
        preset.validate()


def test_empty_password_rejected(make_file):
    with pytest.raises(ValueError):
        encrypt_file(make_file(b"x"), password="", kdf_params=FAST)


@pytest.mark.parametrize(
    "stored, expected",
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\Windows\\win.ini", "win.ini"),
        ("C:\\Users\\x\\evil.exe", "evil.exe"),
        ("..", "decrypted"),
        ("", "decrypted"),
        ("CON", "_CON"),
        ("nul.txt", "_nul.txt"),
        ("a<b>c:d|e?.txt", "a_b_c_d_e_.txt"),
        ("trailing.", "trailing"),
        (None, "decrypted"),
        (42, "decrypted"),
    ],
)
def test_safe_filename(stored, expected):
    assert safe_filename(stored) == expected


def test_stored_name_cannot_escape_folder(tmp_path, monkeypatch):
    """A vault made by someone who knows the password, with a hostile stored name."""
    from cryptovault import vault as vault_mod

    inner = tmp_path / "inbox"
    inner.mkdir()
    src = inner / "x.txt"
    src.write_bytes(b"x")
    real_seal = container.seal_meta

    def evil_seal(file_key, file_id, meta):
        return real_seal(file_key, file_id, {**meta, "name": "../escaped.txt"})

    monkeypatch.setattr(vault_mod.container, "seal_meta", evil_seal)
    vault = encrypt_file(src, password="pw", kdf_params=FAST).path
    monkeypatch.undo()
    src.unlink()
    out = decrypt_file(vault, password="pw")
    assert out.path == inner / "escaped.txt"
    assert not (tmp_path / "escaped.txt").exists()
