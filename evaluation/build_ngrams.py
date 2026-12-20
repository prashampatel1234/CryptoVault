"""Build the English quadgram table from WordNet 3.0 glosses (definitions and examples).

    python -m evaluation.build_ngrams [path/to/wordnet.zip]

Without a path it looks for NLTK's copy (python -m nltk.downloader wordnet). WordNet's licence
allows redistribution with its notice, which is in cryptovault/classical/data/WORDNET_LICENSE.
Only the derived counts are stored, not the text. The held-out texts in evaluation/texts are
not used here.
"""

from __future__ import annotations

import collections
import gzip
import os
import re
import sys
import zipfile
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "cryptovault" / "classical" / "data"
MIN_COUNT = 3


def find_wordnet() -> Path:
    candidates = [
        Path(os.environ.get("APPDATA", "")) / "nltk_data" / "corpora" / "wordnet.zip",
        Path.home() / "nltk_data" / "corpora" / "wordnet.zip",
        Path("/usr/share/nltk_data/corpora/wordnet.zip"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise SystemExit("wordnet.zip not found; run: python -m nltk.downloader wordnet")


def glosses(zip_path: Path):
    with zipfile.ZipFile(zip_path) as z:
        for name in ("data.noun", "data.verb", "data.adj", "data.adv"):
            with z.open(f"wordnet/{name}") as fh:
                for raw in fh:
                    line = raw.decode("utf-8", "replace")
                    if line.startswith("  ") or " | " not in line:
                        continue  # licence header
                    yield line.split(" | ", 1)[1]
            if name == "data.noun":
                licence = z.read("wordnet/LICENSE")
    (OUT / "WORDNET_LICENSE").write_bytes(licence)


def main() -> None:
    zip_path = Path(sys.argv[1]) if len(sys.argv) > 1 else find_wordnet()
    OUT.mkdir(parents=True, exist_ok=True)
    counts: collections.Counter[str] = collections.Counter()
    letters_total = 0
    for gloss in glosses(zip_path):
        # Quoted examples and definitions, letters only, as a cipher would see them.
        text = re.sub(r"[^A-Z]", "", gloss.upper())
        letters_total += len(text)
        for i in range(len(text) - 3):
            counts[text[i : i + 4]] += 1
    kept = {q: c for q, c in counts.items() if c >= MIN_COUNT}
    with gzip.open(OUT / "quadgrams.txt.gz", "wt", encoding="ascii", compresslevel=9) as fh:
        for quad, count in sorted(kept.items(), key=lambda t: -t[1]):
            fh.write(f"{quad} {count}\n")
    print(f"{letters_total:,} letters, {len(counts):,} distinct quadgrams, kept {len(kept):,}")


if __name__ == "__main__":
    main()
