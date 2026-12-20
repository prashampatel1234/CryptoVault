import pytest

from cryptovault import passwords
from cryptovault.errors import VaultError
from cryptovault.keys import PUBLIC_PREFIX, Identity, Recipient, generate_identity


def test_public_key_round_trip(identity):
    text = identity.recipient.encode()
    assert text.startswith(PUBLIC_PREFIX)
    assert Recipient.parse(text).raw == identity.recipient.raw


def test_public_key_typo_is_caught(identity):
    text = identity.recipient.encode()
    swapped = text[:-3] + ("A" if text[-3] != "A" else "B") + text[-2:]
    with pytest.raises(VaultError, match="checksum|base64|length"):
        Recipient.parse(swapped)
    with pytest.raises(VaultError):
        Recipient.parse(text[:-4])
    with pytest.raises(VaultError):
        Recipient.parse("ssh-ed25519 AAAA")


def test_private_key_with_passphrase(tmp_path, identity):
    path = tmp_path / "me.key"
    identity.save(path, "a long key passphrase")
    assert Identity.is_encrypted(path)
    assert b"PRIVATE KEY" in path.read_bytes()
    loaded = Identity.load(path, "a long key passphrase")
    assert loaded.recipient.raw == identity.recipient.raw
    with pytest.raises(VaultError):
        Identity.load(path, "wrong")
    with pytest.raises(VaultError):
        Identity.load(path, None)


def test_private_key_file_carries_its_public_key(tmp_path, identity):
    path = tmp_path / "me.key"
    identity.save(path, None)
    assert Recipient.load(path).raw == identity.recipient.raw
    assert not Identity.is_encrypted(path)


def test_key_files_are_never_overwritten(tmp_path, identity):
    path = tmp_path / "me.key"
    identity.save(path, None)
    with pytest.raises(FileExistsError):
        generate_identity().save(path, None)


def test_fingerprint_format(identity):
    fp = identity.recipient.fingerprint()
    assert len(fp) == 19 and fp.count(":") == 3


@pytest.mark.parametrize("pw", ["password", "123456", "Password1!", "qwertyuiop", "dragon2026"])
def test_common_passwords_are_weak(pw):
    assert not passwords.assess(pw).acceptable


@pytest.mark.parametrize("pw", ["correct horse battery staple violet", "u8$Kq!2nVz#pL4wE"])
def test_strong_passwords(pw):
    assert passwords.assess(pw).acceptable


def test_generated_passwords():
    pw = passwords.generate_password()
    assert len(pw) == 29 and pw.count("-") == 4
    assert passwords.assess(pw).score == 4
    assert passwords.entropy_bits() == pytest.approx(125)
    assert len({passwords.generate_password() for _ in range(50)}) == 50


def test_offline_estimate_grows_with_strength():
    weak = passwords.assess("dragon2026").offline_years(0.1)
    strong = passwords.assess(passwords.generate_password()).offline_years(0.1)
    assert strong > weak * 1e10
    assert passwords.format_duration_years(1e-9) == "under an hour"
    assert passwords.format_duration_years(5e20) == "longer than the age of the universe"


def test_empty_password_assessment():
    assert passwords.assess("").score == 0
