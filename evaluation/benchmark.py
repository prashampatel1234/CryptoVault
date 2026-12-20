"""Speed and memory of CryptoVault 2, and the cost of a password guess.

    python -m evaluation.benchmark [--sizes-mb 1 64 512]

Each encryption and decryption runs in a fresh process so its peak memory can be measured.
Writes evaluation/results/benchmark.json. Run on an idle machine.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evaluation" / "results" / "benchmark.json"

CHILD = r"""
import json, sys, time, psutil
from cryptovault import kdf
from cryptovault.vault import encrypt_file, decrypt_file
op, src, dst = sys.argv[1:4]
proc = psutil.Process()
base = proc.memory_info().rss
t = time.perf_counter()
if op == "enc":
    encrypt_file(src, dst, password="benchmark-password-not-secret", overwrite=True)
else:
    decrypt_file(src, dst, password="benchmark-password-not-secret", overwrite=True)
seconds = time.perf_counter() - t
info = proc.memory_info()
peak = getattr(info, "peak_wset", None)
if peak is None:
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
print(json.dumps({"seconds": seconds, "peak_mb": peak / 2**20, "base_mb": base / 2**20}))
"""


def child(op: str, src: Path, dst: Path) -> dict:
    out = subprocess.run(
        [sys.executable, "-c", CHILD, op, str(src), str(dst)],
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def throughput(sizes_mb: list[int], work: Path) -> list[dict]:
    rows = []
    for mb in sizes_mb:
        src = work / f"in-{mb}.bin"
        with open(src, "wb") as fh:
            for _ in range(mb):
                fh.write(os.urandom(1 << 20))
        enc = child("enc", src, work / "v.cvault")
        dec = child("dec", work / "v.cvault", work / "out.bin")
        same = _same(src, work / "out.bin")
        rows.append(
            {
                "file MB": mb,
                "encrypt s": round(enc["seconds"], 2),
                "decrypt s": round(dec["seconds"], 2),
                "encrypt MB/s": round(mb / enc["seconds"], 1),
                "decrypt MB/s": round(mb / dec["seconds"], 1),
                "peak memory MB (enc/dec)": f"{enc['peak_mb']:.0f} / {dec['peak_mb']:.0f}",
                "identical": same,
            }
        )
        for p in (src, work / "v.cvault", work / "out.bin"):
            p.unlink()
    return rows


def _same(a: Path, b: Path) -> bool:
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(1 << 20), fb.read(1 << 20)
            if x != y:
                return False
            if not x:
                return True


def _time(fn, repeat: int) -> float:
    best = float("inf")
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best


def guess_cost() -> list[dict]:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    from cryptovault import kdf

    def pbkdf2():
        PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"s" * 16, iterations=100000).derive(
            b"guess"
        )

    rows = [
        {
            "scheme": "PBKDF2-SHA256, 100,000 iterations (original)",
            "seconds per guess": round(_time(pbkdf2, 5), 4),
            "memory per guess": "under 1 KB",
        }
    ]
    for name, params in (("default", kdf.DEFAULT), ("strong", kdf.STRONG)):
        rows.append(
            {
                "scheme": f"Argon2id {name}: t={params.iterations}, "
                f"m={params.memory_kib // 1024} MiB, p={params.lanes}",
                "seconds per guess": round(
                    _time(lambda p=params: kdf.derive_key("guess", b"s" * 16, p), 3), 4
                ),
                "memory per guess": f"{params.memory_kib // 1024} MiB",
            }
        )
    return rows


def original_speed(work: Path) -> dict:
    sys.path.insert(0, str(ROOT / "legacy"))
    import multi_cipher as six

    src = work / "orig.bin"
    src.write_bytes(os.urandom(1 << 20))
    t = time.perf_counter()
    with contextlib.redirect_stdout(io.StringIO()):
        six.FileVault().encrypt_file(str(src), "benchmark-password")
    return {
        "original 6-layer: encrypt 1 MB (s)": round(time.perf_counter() - t, 2),
        "original 6-layer: decrypt": "never restored a non-empty file (see legacy_audit.json)",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes-mb", type=int, nargs="+", default=[1, 64, 512])
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="cv-bench-", dir=ROOT))  # same disk as the project
    try:
        result = {
            "machine": {
                "python": platform.python_version(),
                "system": platform.platform(),
                "processor": platform.processor(),
                "cpus": os.cpu_count(),
            },
            "throughput": throughput(args.sizes_mb, work),
            "guess_cost": guess_cost(),
            "original": original_speed(work),
        }
    finally:
        for p in work.glob("*"):
            p.unlink()
        work.rmdir()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
