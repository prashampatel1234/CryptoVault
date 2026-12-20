import io
import json
import sys

import pytest

from cryptovault.cli import main

STRONG = "plum-anchor-violet-orbit-meadow"


def run(monkeypatch, capsys, argv, stdin=""):
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_encrypt_decrypt_verify_inspect(tmp_path, monkeypatch, capsys):
    src = tmp_path / "notes.txt"
    src.write_text("meet at noon")
    code, out, _ = run(
        monkeypatch,
        capsys,
        ["encrypt", str(src), "--password-stdin", "--kdf", "test"],
        STRONG + "\n",
    )
    assert code == 0 and "notes.txt.cvault" in out
    vault = tmp_path / "notes.txt.cvault"

    code, out, _ = run(monkeypatch, capsys, ["inspect", str(vault)])
    info = json.loads(out)
    assert code == 0 and info["format_version"] == 2

    code, out, _ = run(
        monkeypatch, capsys, ["verify", str(vault), "--password-stdin"], STRONG + "\n"
    )
    assert code == 0 and "authenticated" in out

    src.unlink()
    code, _, _ = run(
        monkeypatch, capsys, ["decrypt", str(vault), "--password-stdin"], STRONG + "\n"
    )
    assert code == 0 and src.read_text() == "meet at noon"

    code, _, err = run(
        monkeypatch, capsys, ["decrypt", str(vault), "--password-stdin"], STRONG + "\n"
    )
    assert code == 1 and "already exists" in err

    code, _, err = run(
        monkeypatch,
        capsys,
        ["decrypt", str(vault), "-o", str(tmp_path / "x"), "--password-stdin"],
        "wrong\n",
    )
    assert code == 1 and "WrongKeyError" in err


def test_weak_password_refused(tmp_path, monkeypatch, capsys):
    src = tmp_path / "a.txt"
    src.write_text("x")
    with pytest.raises(SystemExit, match="weak"):
        run(
            monkeypatch,
            capsys,
            ["encrypt", str(src), "--password-stdin", "--kdf", "test"],
            "password123\n",
        )
    code, _, _ = run(
        monkeypatch,
        capsys,
        ["encrypt", str(src), "--password-stdin", "--kdf", "test", "--allow-weak-password"],
        "password123\n",
    )
    assert code == 0


def test_keygen_share_and_rekey(tmp_path, monkeypatch, capsys):
    base = tmp_path / "alice"
    code, out, _ = run(
        monkeypatch,
        capsys,
        ["keygen", "-o", str(base), "--password-stdin", "--kdf", "test"],
        STRONG + "\n",
    )
    assert code == 0 and "cv-pub-" in out
    assert (tmp_path / "alice.key").exists() and (tmp_path / "alice.pub").exists()

    src = tmp_path / "data.bin"
    src.write_bytes(bytes(range(256)) * 50)
    code, _, _ = run(monkeypatch, capsys, ["encrypt", str(src), "-R", str(tmp_path / "alice.pub")])
    assert code == 0
    vault = tmp_path / "data.bin.cvault"

    out_path = tmp_path / "back.bin"
    code, _, _ = run(
        monkeypatch,
        capsys,
        ["decrypt", str(vault), "-i", str(base) + ".key", "-o", str(out_path), "--password-stdin"],
        STRONG + "\n",
    )
    assert code == 0 and out_path.read_bytes() == src.read_bytes()

    # Switch the vault to a password: key passphrase first, then the new password.
    new_pw = "quiet-river-lantern-copper-falcon"
    code, out, _ = run(
        monkeypatch,
        capsys,
        ["rekey", str(vault), "-i", str(base) + ".key", "--password-stdin", "--kdf", "test"],
        STRONG + "\n" + new_pw + "\n",
    )
    assert code == 0, out
    code, _, _ = run(monkeypatch, capsys, ["verify", str(vault), "--password-stdin"], new_pw + "\n")
    assert code == 0

    with pytest.raises(SystemExit, match="already exists"):
        run(monkeypatch, capsys, ["keygen", "-o", str(base), "--no-passphrase"])


def test_genpass(monkeypatch, capsys):
    code, out, _ = run(monkeypatch, capsys, ["genpass"])
    assert code == 0 and len(out.strip()) == 29


def test_missing_file(tmp_path, monkeypatch, capsys):
    code, _, err = run(
        monkeypatch,
        capsys,
        ["encrypt", str(tmp_path / "nope"), "--password-stdin", "--kdf", "test"],
        STRONG + "\n",
    )
    assert code == 1 and "FileNotFoundError" in err


def test_module_entry_point(tmp_path):
    import subprocess

    result = subprocess.run(
        [sys.executable, "-m", "cryptovault", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "2.0.0" in result.stdout
