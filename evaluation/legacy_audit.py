"""Measure what the original code actually did, next to CryptoVault 2, on the same files.

    python -m evaluation.legacy_audit

Writes evaluation/results/legacy_audit.json. The original code is in legacy/ unchanged.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import random
import shutil
import sys
import tempfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "legacy"))

import cryptovault_lite as lite  # noqa: E402
import multi_cipher as six  # noqa: E402

from cryptovault import kdf  # noqa: E402
from cryptovault.vault import decrypt_file, encrypt_file  # noqa: E402

OUT = ROOT / "evaluation" / "results" / "legacy_audit.json"
PASSWORDS = 10


def corpus(rng: random.Random) -> dict[str, bytes]:
    return {
        "empty file": b"",
        "1 byte": b"A",
        "upper-case letters only (22 B)": b"HELLOWORLDATTACKATDAWN",
        "short note (54 B)": b"Meet me at 10:30 near the old bridge, bring the files.",
        "64 bytes of text": (b"The quick brown fox jumps over the lazy dog. " * 2)[:64],
        "65 bytes of text": (b"The quick brown fox jumps over the lazy dog. " * 2)[:65],
        "Python source (2 KB)": (ROOT / "evaluation" / "build_ngrams.py").read_bytes()[:2048],
        "JSON (1 KB)": json.dumps({"user": "demo", "items": list(range(200))}).encode()[:1024],
        "CSV (4 KB)": b"\n".join(b"%d,%d,%s" % (i, i * i, b"row") for i in range(400))[:4096],
        "random binary (16 KB)": rng.randbytes(16 * 1024),
        "PDF-like header + binary (64 KB)": b"%PDF-1.7\n" + rng.randbytes(64 * 1024),
    }


def run_six(path: Path, password: str) -> tuple[str, bytes | None]:
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            vault_file = six.FileVault().encrypt_file(str(path), password)
            original = path.read_bytes()
            path.unlink()
            out = six.FileVault().decrypt_file(vault_file, password)
        got = Path(out).read_bytes()
        path.write_bytes(original)
        return ("ok" if got == original else "wrong output"), got
    except Exception as exc:  # noqa: BLE001 - we are recording how the original fails
        return f"crash: {type(exc).__name__}", None


def run_lite(path: Path, password: str) -> tuple[str, bytes | None]:
    try:
        v = lite.CryptoVaultLite().encrypt_file(str(path), password)
        out = lite.CryptoVaultLite().decrypt_file(v, password)
        got = Path(out).read_bytes()
        return ("ok" if got == path.read_bytes() else "wrong output"), got
    except Exception as exc:  # noqa: BLE001
        return f"crash: {type(exc).__name__}", None


def run_new(path: Path, password: str, work: Path) -> tuple[str, bytes | None]:
    vault = encrypt_file(
        path, work / "v.cvault", password=password, kdf_params=kdf.FAST_INSECURE, overwrite=True
    ).path
    decrypt_file(vault, work / "out.bin", password=password, overwrite=True)
    got = (work / "out.bin").read_bytes()
    return ("ok" if got == path.read_bytes() else "wrong output"), got


def hill_invertibility(samples: int = 10000) -> float:
    """Share of passwords whose original Hill key (SHA-256 bytes, mod 256) has no inverse."""
    bad = 0
    for i in range(samples):
        k = hashlib.sha256(f"password-{i}".encode()).digest()
        det = (
            int(
                round(np.linalg.det(np.array([[k[a * 3 + b] for b in range(3)] for a in range(3)])))
            )
            % 256
        )
        bad += det % 2 == 0
    return bad / samples


def traversal_and_metadata_checks(work: Path) -> dict:
    """Edit the original's unauthenticated metadata: name and size."""
    os.chdir(work)
    inbox = work / "inbox"
    inbox.mkdir()
    src = inbox / "note.txt"
    escaped = False
    # The original often crashes before its final write, so try passwords until one gets that far.
    for attempt in range(50):
        password = f"{attempt}-audit-password"
        os.chdir(inbox)
        src.write_bytes(b"Meet me at 10:30 near the old bridge, bring the files.")
        with contextlib.redirect_stdout(io.StringIO()):
            vault_file = six.FileVault().encrypt_file(str(src), password)
        raw = Path(vault_file).read_bytes()
        meta_len = int.from_bytes(raw[8:12], "big")
        meta = json.loads(raw[12 : 12 + meta_len])
        meta["filename"] = str(Path("..") / "escaped.txt")
        meta_bytes = json.dumps(meta).encode()
        Path(vault_file).write_bytes(
            raw[:8] + len(meta_bytes).to_bytes(4, "big") + meta_bytes + raw[12 + meta_len :]
        )
        try:
            six.FileVault().decrypt_file(vault_file, password)
        except Exception:  # noqa: BLE001, S112 - crashed before writing; try the next password
            continue
        escaped = (work / "escaped.txt").exists()
        break

    hmacs_checked = "hmac.compare_digest" in (ROOT / "legacy" / "multi_cipher.py").read_text(
        encoding="utf-8"
    )
    key_file = Path(vault_file + ".key").read_bytes()
    os.chdir(ROOT)
    return {
        "edited stored name '../escaped.txt' wrote outside the folder": escaped,
        "per-layer HMACs ever verified": hmacs_checked,
        "RSA private key saved unencrypted next to the vault": b"BEGIN PRIVATE KEY" in key_file,
    }


def main() -> None:
    rng = random.Random(2026)
    passwords = [
        "".join(rng.choice("abcdefghijkmnpqrstuvwxyz23456789") for _ in range(16))
        for _ in range(PASSWORDS)
    ]
    files = corpus(rng)
    work = Path(tempfile.mkdtemp(prefix="cv-audit-"))
    rows = []
    totals = {"six": 0, "lite": 0, "new": 0}
    try:
        for name, data in files.items():
            counts: dict[str, dict[str, int]] = {"six": {}, "lite": {}, "new": {}}
            for pw in passwords:
                case = work / "case"
                shutil.rmtree(case, ignore_errors=True)
                case.mkdir()
                os.chdir(case)  # the original writes its output to the working directory
                path = case / "input.dat"
                path.write_bytes(data)
                for label, fn in (("six", run_six), ("lite", run_lite)):
                    status, _ = fn(path, pw)
                    counts[label][status] = counts[label].get(status, 0) + 1
                    path.write_bytes(data)
                os.chdir(ROOT)
                status, _ = run_new(path, pw, case)
                counts["new"][status] = counts["new"].get(status, 0) + 1
            for k in totals:
                totals[k] += counts[k].get("ok", 0)
            rows.append(
                {
                    "file": name,
                    "bytes": len(data),
                    **{k: dict(sorted(v.items())) for k, v in counts.items()},
                }
            )
        checks = traversal_and_metadata_checks(work)
    finally:
        os.chdir(ROOT)
        shutil.rmtree(work, ignore_errors=True)

    n = len(files) * PASSWORDS
    hill_bad = hill_invertibility()
    summary = [
        {
            "check": f"Files restored exactly ({n} runs)",
            "original (6 layers)": f"{totals['six']} / {n}",
            "original lite": f"{totals['lite']} / {n}",
            "CryptoVault 2": f"{totals['new']} / {n}",
        },
        {
            "check": "Hill layer: passwords whose key cannot be inverted",
            "original (6 layers)": f"{hill_bad:.0%}",
            "original lite": "no Hill layer",
            "CryptoVault 2": "no classical layers",
        },
        {
            "check": "Edited file name escapes the output folder",
            "original (6 layers)": "yes"
            if checks["edited stored name '../escaped.txt' wrote outside the folder"]
            else "no",
            "original lite": "name not stored",
            "CryptoVault 2": "no (authenticated and sanitised)",
        },
        {
            "check": "Integrity tags (HMAC) verified on decrypt",
            "original (6 layers)": "yes" if checks["per-layer HMACs ever verified"] else "never",
            "original lite": "GCM tag only",
            "CryptoVault 2": "header MAC + every chunk",
        },
        {
            "check": "Private key protected",
            "original (6 layers)": "no, saved in plain PEM"
            if checks["RSA private key saved unencrypted next to the vault"]
            else "yes",
            "original lite": "no key pair",
            "CryptoVault 2": "passphrase-encrypted PKCS#8",
        },
    ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        json.dumps(
            {
                "summary": summary,
                "per_file": rows,
                "checks": checks,
                "passwords_per_file": PASSWORDS,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    for row in summary:
        print(row)


if __name__ == "__main__":
    main()
