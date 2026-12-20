"""CryptoVault Cipher Lab (Streamlit).

Encrypt with the classical ciphers the original project used, then watch them get broken, and
look inside a real vault file. Run: cryptovault lab   (or: streamlit run lab_app.py)
"""

from __future__ import annotations

import html
import json
import random
import tempfile
import time
from pathlib import Path

import altair as alt
import streamlit as st

from cryptovault import container, kdf
from cryptovault.classical import attacks, columnar, feistel, hill, modmath, playfair, vigenere
from cryptovault.classical.text import clean, letter_accuracy, letters_to_text
from cryptovault.errors import VaultError
from cryptovault.lab.samples import SAMPLES
from cryptovault.vault import decrypt_file, encrypt_file

RESULTS = Path(__file__).resolve().parents[2] / "evaluation" / "results"
CIPHERS = ["Playfair", "Hill", "Columnar transposition", "Vigenère"]

st.set_page_config(page_title="CryptoVault · Cipher Lab", page_icon="🔐", layout="wide")
st.markdown(
    """
<style>
.block-container {padding-top: 2rem; max-width: 1180px;}
.cv-hero h1 {font-size: 2.1rem; margin-bottom: .2rem;}
.cv-hero p {color: #5b6078; font-size: 1.02rem; margin-top: 0;}
.cv-grid {border-collapse: collapse; margin: .4rem 0 1rem 0;}
.cv-grid td, .cv-grid th {width: 2.4rem; height: 2.4rem; text-align: center;
  font: 600 1.05rem ui-monospace, Consolas, monospace; border: 1px solid #d9dcea;}
.cv-grid th {background: #eef0fb; color: #4338ca; font-size: .8rem;}
.cv-grid td.hi {background: #4338ca; color: white;}
.cv-mono {font-family: ui-monospace, Consolas, monospace; font-size: .95rem;
  background: #f4f5fb; border-radius: 8px; padding: .8rem 1rem; line-height: 1.6;
  word-break: normal; overflow-wrap: anywhere;}
.cv-mono .ok {color: #15803d;} .cv-mono .bad {color: #b91c1c; text-decoration: underline;}
.cv-tag {display:inline-block; padding:.1rem .5rem; border-radius:999px; font-size:.8rem;
  background:#eef0fb; color:#4338ca; margin-right:.3rem;}
.cv-seg {display:inline-block; padding:.05rem .25rem; border-radius:4px; margin:1px;}
</style>
""",
    unsafe_allow_html=True,
)


def mono(text: str) -> None:
    st.markdown(f'<div class="cv-mono">{html.escape(text)}</div>', unsafe_allow_html=True)


def diff_html(expected: str, got: str) -> str:
    """Recovered text with wrong letters marked."""
    out = []
    for i, ch in enumerate(got):
        ok = i < len(expected) and expected[i] == ch
        out.append(f'<span class="{"ok" if ok else "bad"}">{html.escape(ch)}</span>')
    return '<div class="cv-mono">' + "".join(out) + "</div>"


def grid_html(rows: list[str], header: list[str] | None = None, hi: set[str] = frozenset()) -> str:
    parts = ['<table class="cv-grid">']
    if header:
        parts.append("<tr>" + "".join(f"<th>{html.escape(h)}</th>" for h in header) + "</tr>")
    for row in rows:
        cells = "".join(
            f'<td class="{"hi" if ch in hi else ""}">{html.escape(ch)}</td>' for ch in row
        )
        parts.append(f"<tr>{cells}</tr>")
    parts.append("</table>")
    return "".join(parts)


def matrix_html(m: list[list[int]]) -> str:
    return grid_html(["".join(chr(65 + x) for x in row) for row in m]) + (
        "<div style='color:#5b6078;font-size:.85rem'>as numbers: " + html.escape(str(m)) + "</div>"
    )


def load_result(name: str) -> dict | None:
    # Not cached: the file is small, and a cache would keep old numbers after a redeploy.
    path = RESULTS / name
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


@st.cache_data(show_spinner=False)
def avalanche_curve() -> list[dict]:
    return [{"rounds": r, "bits changed": feistel.avalanche(r, trials=600)} for r in range(1, 9)]


# ---------------------------------------------------------------------------------------- hero

st.markdown(
    '<div class="cv-hero"><h1>🔐 CryptoVault · Cipher Lab</h1>'
    "<p>Classical ciphers, the attacks that break them, and what a modern encrypted file "
    "looks like inside.</p></div>",
    unsafe_allow_html=True,
)
tab_hand, tab_break, tab_block, tab_vault = st.tabs(
    ["✍️ Encrypt by hand", "🔓 Break it", "🧱 Block ciphers", "📦 Inside a vault"]
)

# ------------------------------------------------------------------------------- encrypt by hand

with tab_hand:
    left, right = st.columns([1, 1], gap="large")
    with left:
        cipher = st.radio("Cipher", CIPHERS, horizontal=True, key="hand_cipher")
        sample = st.selectbox("Sample text", list(SAMPLES), key="hand_sample")
        text = st.text_area("Plaintext", SAMPLES[sample][:220], height=130, key="hand_text")
    letters = clean(text)
    with right:
        try:
            if cipher == "Playfair":
                kw = st.text_input("Keyword", "MONARCHY")
                square = playfair.key_square(kw)
                st.markdown("**Key square** (I and J share a cell)")
                st.markdown(
                    grid_html(playfair.square_rows(square), hi=set(clean(kw))),
                    unsafe_allow_html=True,
                )
                ct = playfair.encrypt(text, kw)
                steps = playfair.explain(text, kw)[:10]
                st.dataframe(steps, hide_index=True, width="stretch")
                back = playfair.decrypt(ct, kw)
            elif cipher == "Hill":
                n = st.radio("Block size", [2, 3], horizontal=True)
                kw = st.text_input(f"Key ({n * n} letters)", "HILL" if n == 2 else "GYBNQKURP")
                key = hill.key_from_text(kw, n)
                c1, c2 = st.columns(2)
                c1.markdown("**Key matrix K**")
                c1.markdown(matrix_html(key), unsafe_allow_html=True)
                c2.markdown("**Inverse K⁻¹ (mod 26)**")
                c2.markdown(matrix_html(modmath.inverse(key, 26)), unsafe_allow_html=True)
                st.caption(
                    f"det K = {modmath.det(key) % 26} (mod 26). A key works only if this "
                    "shares no factor with 26, i.e. it is odd and not 13."
                )
                ct = hill.encrypt(text, key)
                back = hill.decrypt(ct, key)
            elif cipher == "Columnar transposition":
                kw = st.text_input("Keyword", "ZEBRAS")
                order = columnar.order_from_keyword(kw)
                cols = len(order)
                rows = [letters[i : i + cols] for i in range(0, min(len(letters), cols * 6), cols)]
                header = [f"{clean(kw)[c]}{order.index(c) + 1}" for c in range(cols)]
                st.markdown("**Grid** (columns are read in the numbered order)")
                st.markdown(grid_html(rows, header), unsafe_allow_html=True)
                ct = columnar.encrypt(text, kw)
                back = columnar.decrypt(ct, kw)
            else:
                kw = st.text_input("Key", "LEMON")
                ct = vigenere.encrypt(text, kw)
                k = clean(kw)
                mono(
                    "plain  "
                    + letters[:36]
                    + "\nkey    "
                    + (k * 40)[: min(36, len(letters))]
                    + "\ncipher "
                    + ct[:36]
                )
                back = vigenere.decrypt(ct, kw)
        except ValueError as exc:
            st.error(str(exc))
            ct = back = ""
    if ct:
        st.markdown("**Ciphertext**")
        mono(letters_to_text(ct))
        st.markdown("**Decrypted again**")
        mono(back)
        st.caption(
            "Spaces, digits, punctuation and case are gone, and Playfair adds filler X's. "
            "These ciphers only handle letters, which is why the original project could not "
            "give back the files it encrypted."
        )

# ------------------------------------------------------------------------------------ break it

ATTACK_NOTES = {
    "Playfair": "Simulated annealing over key squares, scored by English quadgram statistics. "
    "Needs 300 letters or more to be reliable; usually takes seconds.",
    "Hill": "Each row of the decryption matrix is searched on its own (26² or 26³ options) and "
    "ranked by how English its letters look. With known plaintext it is pure algebra.",
    "Columnar transposition": "Tries every column order up to 7 columns, hill-climbs beyond. "
    "Transposition keeps English letter frequencies, which gives it away.",
    "Vigenère": "Index of coincidence finds the key length, then each column is a Caesar "
    "shift solved by letter frequencies.",
}

with tab_break:
    left, right = st.columns([1, 1], gap="large")
    with left:
        cipher = st.radio("Cipher", CIPHERS, horizontal=True, key="brk_cipher")
        st.caption(ATTACK_NOTES[cipher])
        source = st.selectbox("Plaintext", [*SAMPLES, "My own text"], key="brk_sample")
        if source == "My own text":
            own = st.text_area("Your text (English, at least a few sentences)", height=120)
            base = clean(own)
        else:
            base = clean(SAMPLES[source])
        default_len = 400 if cipher == "Playfair" else 300
        length = st.slider(
            "Letters to encrypt",
            60,
            max(60, min(len(base), 500)),
            min(default_len, max(60, len(base))),
            step=10,
            key=f"brk_len_{cipher}",
        )
        plain = base[:length]
        if "brk_seed" not in st.session_state:
            st.session_state.brk_seed = random.randrange(1 << 30)
        if st.button("🎲 New random key"):
            st.session_state.brk_seed = random.randrange(1 << 30)
        rng = random.Random(st.session_state.brk_seed)
        hill_n = 3
        if cipher == "Playfair":
            secret = "".join(rng.sample(playfair.SQUARE_ALPHABET, 25))
            ct = playfair.encrypt(plain, secret)
            truth = playfair.prepare(plain)
        elif cipher == "Hill":
            hill_n = st.radio("Key size", [2, 3], index=1, horizontal=True)
            secret = hill.random_key(hill_n, rng)
            ct = hill.encrypt(plain, secret)
            truth = hill.pad(plain, hill_n)
        elif cipher == "Columnar transposition":
            cols = rng.randint(5, 9)
            secret = rng.sample(range(cols), cols)
            ct = columnar.encrypt_order(plain, secret)
            truth = plain
        else:
            secret = "".join(
                rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(rng.randint(4, 9))
            )
            ct = vigenere.encrypt(plain, secret)
            truth = plain
        with st.expander("Secret key (the attacker does not see this)"):
            st.code(str(secret))
    with right:
        st.markdown("**Intercepted ciphertext**")
        mono(letters_to_text(ct))
        go = st.button("🔓 Break it", type="primary", width="stretch")
        if cipher == "Hill":
            kpa = st.button(
                f"Use known plaintext instead (first {hill_n * hill_n * 2} letters)",
                width="stretch",
            )
        else:
            kpa = False
        if not len(plain) or len(ct) < 20:
            st.warning("Need more text.")
            go = False
        if kpa:
            started = time.perf_counter()
            known = hill_n * hill_n * 2
            key = attacks.hill_known_plaintext(truth[:known], ct[:known], hill_n)
            if key is None:
                st.error("Those letters did not give an invertible system; try a new key.")
            else:
                ms = 1000 * (time.perf_counter() - started)
                st.success(
                    f"Key solved by linear algebra in {ms:.1f} ms from {known} known letters."
                )
                st.markdown(matrix_html(key), unsafe_allow_html=True)
                st.markdown(diff_html(truth, hill.decrypt(ct, key)), unsafe_allow_html=True)
        if go:
            bar = st.progress(0.0, text="Searching…")
            live = st.empty()

            def progress(fraction: float, best: str) -> None:
                bar.progress(min(1.0, fraction), text=f"Searching… {fraction:.0%}")
                if best:
                    live.markdown(diff_html(truth, best), unsafe_allow_html=True)

            if cipher == "Playfair":
                # A fresh random search on every click, restarting until the time limit, so
                # "Break it" again really tries something new on a hard key.
                result = attacks.playfair_break(
                    ct, progress=progress, time_limit=120, restarts=100, rng=random.Random()
                )
            elif cipher == "Hill":
                result = attacks.hill_ciphertext_only(ct, hill_n, progress=progress)
            elif cipher == "Columnar transposition":
                result = attacks.columnar_break(ct, progress=progress, rng=random.Random(1))
            else:
                result = attacks.vigenere_break(ct)
            bar.progress(1.0, text="Done")
            live.markdown(diff_html(truth, result.plaintext), unsafe_allow_html=True)
            acc = letter_accuracy(truth, result.plaintext)
            m1, m2, m3 = st.columns(3)
            m1.metric("Letters recovered", f"{acc:.0%}")
            m2.metric("Time", f"{result.seconds:.1f} s")
            m3.metric("Ciphertext letters", len(ct))
            if acc > 0.9:
                st.success(f"Broken. Recovered key: {result.key}")
            else:
                st.warning(
                    "Not solved this time. Short texts are harder; try more letters, "
                    "or press Break it again (the search is random)."
                )

    results = load_result("attacks.json")
    if results:
        st.divider()
        st.markdown("**Measured on held-out text** (`python -m evaluation.attack_eval`)")
        st.dataframe(results["table"], hide_index=True, width="stretch")

# -------------------------------------------------------------------------------- block ciphers

with tab_block:
    st.markdown(
        "#### Feistel network: how many rounds until one flipped bit changes half the output?"
    )
    st.caption(
        "A good block cipher reaches 50%: every output bit flips with even odds. The toy "
        "Feistel cipher here gets there after about three rounds; real designs use many "
        "more for a safety margin."
    )
    curve = alt.Data(values=avalanche_curve())
    line = (
        alt.Chart(curve)
        .mark_line(point=True, color="#4338ca")
        .encode(
            x=alt.X("rounds:O", title="Feistel rounds"),
            y=alt.Y(
                "bits changed:Q",
                title="share of output bits changed",
                scale=alt.Scale(domain=[0, 0.6]),
                axis=alt.Axis(format="%"),
            ),
            tooltip=["rounds:O", alt.Tooltip("bits changed:Q", format=".1%")],
        )
    )
    ideal = (
        alt.Chart(alt.Data(values=[{"y": 0.5}]))
        .mark_rule(strokeDash=[4, 4], color="#9ca3af")
        .encode(y="y:Q")
    )
    st.altair_chart((ideal + line).properties(height=260), width="stretch")

    st.markdown("#### Why the block mode matters (ECB leaks repeats)")
    msg = st.text_input("Message", "ATTACK AT DAWN! ATTACK AT DAWN! ATTACK AT DAWN! HOLD")
    blocks = feistel.ecb_blocks(msg.encode(), b"lab key")
    seen: dict[str, int] = {}
    palette = ["#fde68a", "#bfdbfe", "#bbf7d0", "#fecaca", "#ddd6fe", "#fbcfe8"]
    cells = []
    for b in blocks:
        seen.setdefault(b, len(seen))
        cells.append(
            f'<span class="cv-seg" style="background:{palette[seen[b] % len(palette)]}">{b}</span>'
        )
    st.markdown('<div class="cv-mono">' + " ".join(cells) + "</div>", unsafe_allow_html=True)
    st.caption(
        f"{len(blocks)} blocks, {len(seen)} distinct. Equal 8-byte plaintext blocks give "
        "equal ciphertext blocks in ECB mode. The vault uses AES-GCM with a unique nonce "
        "per chunk, so encrypting the same file twice gives unrelated output."
    )

    st.markdown("#### What happened to the original six layers")
    audit = load_result("legacy_audit.json")
    if audit:
        st.dataframe(audit["summary"], hide_index=True, width="stretch")
    st.markdown(
        "- **Layers 1-4 (Playfair, Hill, columnar, Feistel) ran *inside* AES**, so an attacker "
        "never sees their output. They could add no security, only bugs: together they "
        "destroyed the data.\n"
        "- **Layer 6 (RSA) protected nothing.** A fresh key pair encrypted a random session "
        "key that was never used, and the private key was saved unencrypted beside the vault.\n"
        "- **Per-layer HMACs were stored but never checked.**\n"
        "- Security comes from one well-studied construction used correctly: a memory-hard "
        "password hash, an authenticated cipher, and a format that refuses any modified byte."
    )

# -------------------------------------------------------------------------------- inside a vault

SEG_COLOURS = {
    "magic": "#fde68a",
    "length": "#fed7aa",
    "header": "#bfdbfe",
    "mac": "#ddd6fe",
    "chunk": "#bbf7d0",
    "tag": "#fecaca",
}

with tab_vault:
    left, right = st.columns([1, 1], gap="large")
    with left:
        secret_text = st.text_area("Something to encrypt", "Meet at the old mill at 6.", height=90)
        pw = st.text_input("Password", "correct horse battery staple", type="password")
        st.caption(
            "Uses the cheapest Argon2id setting so the demo is instant; real vaults use "
            "64 MiB per guess."
        )
    if secret_text and pw:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "note.txt"
            src.write_text(secret_text, encoding="utf-8")
            res = encrypt_file(src, password=pw, kdf_params=kdf.FAST_INSECURE, chunk_size=4096)
            raw = res.path.read_bytes()
            with open(res.path, "rb") as fh:
                header = container.read_header(fh)
            hlen = len(header.raw_json)
            segments = [
                ("magic", raw[:8]),
                ("length", raw[8:12]),
                ("header", raw[12 : 12 + hlen]),
                ("mac", raw[12 + hlen : header.size]),
            ]
            body = raw[header.size :]
            segments += [("chunk", body[:-16]), ("tag", body[-16:])]
            with right:
                st.markdown("**The file, byte by byte**")
                legend = " ".join(
                    f'<span class="cv-seg" style="background:{c}">{k}</span>'
                    for k, c in SEG_COLOURS.items()
                )
                st.markdown(legend, unsafe_allow_html=True)
                hexes = []
                for kind, data in segments:
                    shown = data.hex(" ")
                    if len(shown) > 360:
                        shown = shown[:360] + " …"
                    colour = SEG_COLOURS[kind]
                    hexes.append(f'<span class="cv-seg" style="background:{colour}">{shown}</span>')
                st.markdown(
                    '<div class="cv-mono">' + " ".join(hexes) + "</div>", unsafe_allow_html=True
                )
                st.markdown(
                    f"{len(raw)} bytes for {len(secret_text.encode())} bytes of text. "
                    "The public header:"
                )
                st.json(json.loads(header.raw_json))
            st.markdown("**Tamper with it**")
            pos = st.slider("Flip one bit at byte", 0, len(raw) - 1, len(raw) - 5)
            flipped = bytearray(raw)
            flipped[pos] ^= 0x01
            bad = Path(tmp) / "tampered.cvault"
            bad.write_bytes(bytes(flipped))
            try:
                out = decrypt_file(bad, Path(tmp) / "out.txt", password=pw)
                st.error(f"Unexpected: decrypted {out.plaintext_bytes} bytes")
            except VaultError as exc:
                region = next(
                    k
                    for k, start, end in [
                        ("magic", 0, 8),
                        ("length", 8, 12),
                        ("header", 12, 12 + hlen),
                        ("mac", 12 + hlen, header.size),
                        ("chunk", header.size, len(raw) - 16),
                        ("tag", len(raw) - 16, len(raw)),
                    ]
                    if start <= pos < end
                )
                st.success(
                    f"Refused ({type(exc).__name__}): {exc}. The changed byte was in the "
                    f"**{region}**, and no output file was written."
                )
                if not (Path(tmp) / "out.txt").exists():
                    st.caption("Checked: out.txt does not exist.")
