"""Smoke tests for the Streamlit lab and the Tk desktop app, driven through their own controls."""

import time
import tkinter as tk
from pathlib import Path

import pytest

APP = str(Path(__file__).resolve().parents[1] / "cryptovault" / "lab" / "app.py")


# ------------------------------------------------------------------ Streamlit lab


def _lab():
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(APP, default_timeout=120)
    at.run()
    assert not at.exception, at.exception
    return at


def test_lab_renders_every_tab():
    at = _lab()
    assert len(at.tabs) == 4
    text = " ".join(m.value for m in at.markdown)
    assert "Cipher Lab" in text
    assert "Ciphertext" in text


@pytest.mark.parametrize("cipher", ["Playfair", "Hill", "Columnar transposition", "Vigenère"])
def test_lab_encrypt_by_hand(cipher):
    at = _lab()
    at.radio(key="hand_cipher").set_value(cipher).run()
    assert not at.exception, at.exception


def test_lab_bad_hill_key_shows_error():
    at = _lab()
    at.radio(key="hand_cipher").set_value("Hill").run()
    at.text_input[0].set_value("AAAA").run()
    assert not at.exception
    assert any("inverse" in e.value for e in at.error)


@pytest.mark.parametrize("cipher", ["Vigenère", "Hill", "Columnar transposition"])
def test_lab_break_it(cipher):
    at = _lab()
    at.session_state.brk_seed = 20261219  # fixed key, so the test is repeatable
    at.radio(key="brk_cipher").set_value(cipher).run()
    next(b for b in at.button if "Break it" in b.label).click().run()
    assert not at.exception, at.exception
    assert any("Broken" in s.value for s in at.success), [w.value for w in at.warning]


def test_lab_tamper_demo_refuses():
    at = _lab()
    assert any("Refused" in s.value for s in at.success)


def test_lab_escapes_user_text():
    at = _lab()
    at.text_area(key="hand_text").set_value('<script>alert("x")</script> hello').run()
    html_out = " ".join(m.value for m in at.markdown)
    assert "<script>" not in html_out


# ------------------------------------------------------------------ desktop app


@pytest.fixture
def gui_app(monkeypatch):
    # Tcl's library lookup occasionally fails on Windows right after other suites have run in
    # the same process ("tcl_findLibrary", "usable tk.tcl"); a second attempt succeeds.
    root = None
    for _ in range(3):
        try:
            root = tk.Tk()
            break
        except tk.TclError as exc:
            error = exc
    if root is None:
        pytest.skip(f"no display available: {error}")
    root.withdraw()
    from cryptovault import gui

    app = gui.App(root)
    yield app, gui
    root.destroy()


def _wait(app, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        app.root.update()
        if not app.busy:
            return
        time.sleep(0.02)
    raise AssertionError("GUI job did not finish")


@pytest.mark.gui
def test_gui_encrypt_then_decrypt(gui_app, tmp_path, monkeypatch):
    app, gui = gui_app
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: True)
    src = tmp_path / "photo.jpg"
    data = bytes(range(256)) * 400
    src.write_bytes(data)

    app.enc_path.set(str(src))
    pw = "violet-harbour-quartz-lantern"
    app.enc_pw1.set(pw)
    app.enc_pw2.set(pw)
    app.root.update()
    assert "Strong" in app.meter_text.cget("text") or "Very strong" in app.meter_text.cget("text")
    app.start_encrypt()
    _wait(app)
    assert "Encrypted" in app.status.get(), app.status.get()
    vault = tmp_path / "photo.jpg.cvault"
    assert vault.exists()

    src.unlink()
    app.dec_path.set(str(vault))
    app.root.update()
    assert "Opens with: password" in app.info.cget("text")
    app.dec_pw.set("wrong password here")
    app.start_decrypt()
    _wait(app)
    assert "Could not unlock" in app.status.get()
    assert not src.exists()

    app.dec_pw.set(pw)
    app.start_decrypt(verify_only=True)
    _wait(app)
    assert "Intact" in app.status.get()

    app.dec_pw.set(pw)
    app.start_decrypt()
    _wait(app)
    assert src.read_bytes() == data, app.status.get()


@pytest.mark.gui
def test_gui_validation_messages(gui_app, tmp_path):
    app, _ = gui_app
    app.start_encrypt()
    assert "Choose a file" in app.status.get()
    f = tmp_path / "a.txt"
    f.write_text("x")
    app.enc_path.set(str(f))
    app.enc_pw1.set("one")
    app.enc_pw2.set("two")
    app.start_encrypt()
    assert "do not match" in app.status.get()
    app.dec_path.set(str(f))
    app.root.update()
    assert "Not readable" in app.info.cget("text")


@pytest.mark.gui
def test_gui_tampered_vault_message(gui_app, tmp_path, identity):
    app, _ = gui_app
    from cryptovault.vault import encrypt_file

    src = tmp_path / "x.bin"
    src.write_bytes(b"x" * 20000)
    vault = encrypt_file(src, recipients=[identity.recipient]).path
    raw = bytearray(vault.read_bytes())
    raw[-30] ^= 1
    vault.write_bytes(bytes(raw))
    key = tmp_path / "me.key"
    identity.save(key, None)
    src.unlink()
    app.dec_path.set(str(vault))
    app.dec_key.set(str(key))
    app.start_decrypt()
    _wait(app)
    assert "Refused" in app.status.get()
    assert not src.exists()
