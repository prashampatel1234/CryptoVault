# CryptoVault

**Authenticated file encryption and a classical cipher attack lab.**

CryptoVault encrypts files so that only someone with the password, or with a private key you
chose, can read them — and it refuses to decrypt a file if a single byte was changed. It uses
**Argon2id**, **AES-256-GCM** in authenticated chunks, and **X25519** for sharing with other
people. It comes with a command-line tool, a Tkinter desktop app, and a Streamlit **Cipher Lab**
that breaks the classical ciphers the first version of this project relied on.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)](https://www.python.org/downloads/)
[![Repository](https://img.shields.io/badge/GitHub-prashampatel1234%2FCryptoVault-181717?logo=github)](https://github.com/prashampatel1234/CryptoVault)

![CryptoVault desktop app — encrypt tab](docs/desktop-encrypt.jpg)

## Contents

- [Why it was rebuilt](#why-it-was-rebuilt)
- [How it works](#how-it-works)
- [Screenshots](#screenshots)
- [Results](#results)
- [Run it](#run-it)
- [Project structure](#project-structure)
- [Tests and evaluation](#tests-and-evaluation)
- [Limits](#limits)
- [Credits](#credits)

## Why it was rebuilt

The first version was an Information Security lab project. It advertised "six layers of
security": Playfair, Hill, columnar transposition and a Feistel network, then AES-256-GCM, then
RSA-2048. Measured on 11 kinds of file with 10 passwords each
([legacy/README.md](legacy/README.md), `python -m evaluation.legacy_audit`):

| Check | Original, 6 layers | Original, lite | CryptoVault 2 |
|---|---|---|---|
| Files restored exactly | **10 / 110** (only the empty file) | 10 / 110 | **110 / 110** |
| Passwords whose Hill key had no inverse | 67% | n/a | n/a |
| Edited file name writes outside the output folder | yes | n/a | no |
| Integrity tags checked on decrypt | never | GCM tag only | header MAC and every chunk |
| Private key stored | unencrypted, beside the vault | n/a | passphrase-encrypted |

The classical layers ran *inside* AES, so they could not add any security, only bugs, and
together they destroyed the data: 85 of the 110 runs crashed and 15 returned wrong bytes. The RSA
layer encrypted a session key that nothing used. Version 2 replaces all of this with one standard
construction, used carefully, and keeps the classical ciphers where they belong: in a lab, next
to the attacks that break them.

## How it works

```
password ──► Argon2id (64 MiB, 3 passes) ──► key-encryption key ─┐
                                                                 ├─► wraps a random 256-bit file key
recipient's X25519 public key ──► ECDH + HKDF ──► key-encryption key ┘           │
                                                                                 ▼
file ──► 64 KiB chunks ──► AES-256-GCM, nonce = chunk number + "last chunk" flag ──► .cvault
                                   header (slots, encrypted name and size) ──► HMAC-SHA256
```

| Part | Code | What it does |
|---|---|---|
| Format | [`cryptovault/container.py`](cryptovault/container.py) | Header, key slots, header MAC, chunked AEAD ([docs/FORMAT.md](docs/FORMAT.md)) |
| Passwords | [`cryptovault/kdf.py`](cryptovault/kdf.py), [`passwords.py`](cryptovault/passwords.py) | Argon2id with limits on untrusted settings; zxcvbn strength check; 125-bit generator |
| Keys | [`cryptovault/keys.py`](cryptovault/keys.py) | X25519 key pairs, checksummed public keys, passphrase-protected private keys |
| Files | [`cryptovault/vault.py`](cryptovault/vault.py) | Encrypt, decrypt, verify, inspect, rekey; atomic output, safe file names |
| Apps | [`cli.py`](cryptovault/cli.py), [`gui.py`](cryptovault/gui.py), [`lab/app.py`](cryptovault/lab/app.py) | Command line, Tkinter desktop app, Streamlit lab |
| Lab | [`cryptovault/classical/`](cryptovault/classical/) | Playfair, Hill, columnar, Vigenère, toy Feistel, and attacks on each |

What the format guarantees, each backed by tests in [`tests/test_tamper.py`](tests/test_tamper.py):

- Flipping any bit, cutting the file anywhere, or reordering, dropping, repeating or appending
  chunks makes decryption fail. Chunks from another vault are rejected.
- Nothing is written unless the whole file authenticates. Output goes to a temporary file that is
  moved into place at the end, and existing files are never overwritten without asking.
- The original file name is encrypted, and when restored it cannot point outside the output
  folder.
- A crafted header cannot make the reader allocate unlimited memory.
- Random bytes and random JSON headers (450 generated cases per run) only ever produce a clean
  error.

See [docs/FORMAT.md](docs/FORMAT.md) for the byte-level container spec and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what this does and does **not** protect against.

## Screenshots

| Desktop app — Tamper rejected | Cipher Lab — Breaking Playfair |
|---|---|
| ![A vault with one changed byte is refused, and nothing is written](docs/desktop-tampered.jpg) | ![Breaking a Playfair cipher in the lab](docs/lab-break.jpg) |
| One modified byte causes authentication to fail — nothing is written to disk. | Automated simulated annealing recovers 100% of a 310-letter Playfair ciphertext. |

## Results

### Breaking the classical ciphers

Every attack runs on held-out text (fictional news articles in
[`evaluation/texts/`](evaluation/texts/README.md)), not the WordNet text the English statistics
were built from. Keys are random. A trial counts as solved when at least 90% of the letters come
back right. In short: Vigenère and Hill fall within two seconds once there are 100 to 200 letters,
columnar transposition within seconds, and Playfair within seconds from about 300 letters.

| cipher | attack | letters | solved | median seconds | max seconds |
|---|---|---|---|---|---|
| Vigenère, key 3-12 letters | IoC + chi-squared, refined by quadgrams | 50 | 11 / 20 | 0.04 | 0.07 |
| Vigenère, key 3-12 letters | IoC + chi-squared, refined by quadgrams | 100 | 19 / 20 | 0.12 | 0.23 |
| Vigenère, key 3-12 letters | IoC + chi-squared, refined by quadgrams | 200 | 20 / 20 | 0.19 | 0.3 |
| Vigenère, key 3-12 letters | IoC + chi-squared, refined by quadgrams | 300 | 20 / 20 | 0.24 | 0.44 |
| Hill 2x2 | row-by-row likelihood search | 30 | 11 / 20 | 0.01 | 0.01 |
| Hill 2x2 | row-by-row likelihood search | 60 | 19 / 20 | 0.01 | 0.01 |
| Hill 2x2 | row-by-row likelihood search | 100 | 20 / 20 | 0.02 | 0.02 |
| Hill 2x2 | row-by-row likelihood search | 200 | 20 / 20 | 0.04 | 0.05 |
| Hill 3x3 | row-by-row likelihood search | 60 | 11 / 20 | 0.34 | 0.85 |
| Hill 3x3 | row-by-row likelihood search | 100 | 13 / 20 | 0.47 | 1.02 |
| Hill 3x3 | row-by-row likelihood search | 200 | 20 / 20 | 0.84 | 0.93 |
| Hill 3x3 | row-by-row likelihood search | 300 | 20 / 20 | 1.24 | 1.31 |
| Columnar, 4-10 columns | permutation search + quadgrams | 60 | 17 / 20 | 1.05 | 1.11 |
| Columnar, 4-10 columns | permutation search + quadgrams | 100 | 17 / 20 | 1.58 | 1.76 |
| Columnar, 4-10 columns | permutation search + quadgrams | 200 | 18 / 20 | 2.86 | 2.97 |
| Columnar, 4-10 columns | permutation search + quadgrams | 300 | 19 / 20 | 4.16 | 4.5 |
| Playfair, random square | simulated annealing + quadgrams | 100 | 0 / 10 | 5.24 | 23.95 |
| Playfair, random square | simulated annealing + quadgrams | 200 | 8 / 10 | 24.51 | 46.7 |
| Playfair, random square | simulated annealing + quadgrams | 300 | 10 / 10 | 2.18 | 17.48 |
| Playfair, random square | simulated annealing + quadgrams | 400 | 10 / 10 | 3.82 | 16.0 |

The Hill cipher is linear, so known plaintext breaks it by solving equations:

| key | known letters | key recovered | median ms |
|---|---|---|---|
| 2x2 | 4 | 11 / 50 | 0.02 |
| 2x2 | 6 | 25 / 50 | 0.03 |
| 2x2 | 8 | 38 / 50 | 0.04 |
| 2x2 | 12 | 46 / 50 | 0.04 |
| 3x3 | 9 | 18 / 50 | 0.02 |
| 3x3 | 12 | 30 / 50 | 0.06 |
| 3x3 | 18 | 45 / 50 | 0.09 |
| 3x3 | 27 | 49 / 50 | 0.13 |

The Playfair search first cooled from a high temperature. That version solved 5 of 10 texts at
200 letters (median 58 s) and took a median of 10 s at 300. Tuning on the lab's own sample texts
(not the held-out texts above) showed that a constant temperature, as Cowan (2008) uses, works far
better, which gave the numbers above.

Run `python -m evaluation.attack_eval`; raw results are in
[`evaluation/results/attacks.json`](evaluation/results/attacks.json).

### Speed, memory and the cost of a guess

Measured on a Windows 11 laptop (AMD Zen 3 CPU, 12 threads), each run in a fresh process
(`python -m evaluation.benchmark`). Times include the Argon2id unlock, about 0.07 s, which is
most of the time for small files. Peak memory stays near 92 MB whatever the file size, because
files are processed 64 KiB at a time; most of that is Argon2id's 64 MiB. The original read whole
files into memory and took 4.8 s to encrypt 1 MB.

| file MB | encrypt s | decrypt s | encrypt MB/s | decrypt MB/s | peak memory MB (enc/dec) | identical |
|---|---|---|---|---|---|---|
| 1 | 0.09 | 0.08 | 10.8 | 11.8 | 92 / 92 | yes |
| 64 | 0.19 | 0.21 | 342.4 | 300.0 | 92 / 91 | yes |
| 512 | 0.8 | 0.77 | 642.2 | 665.8 | 92 / 91 | yes |

What one password guess costs on the same CPU. Argon2id is about five times slower per guess
than the original's PBKDF2, but the larger difference is memory: every Argon2id guess needs
64 MiB, which limits how many guesses a GPU can run at once, while PBKDF2 needs almost none.

| scheme | seconds per guess | memory per guess |
|---|---|---|
| PBKDF2-SHA256, 100,000 iterations (original) | 0.0139 | under 1 KB |
| Argon2id default: t=3, m=64 MiB, p=4 | 0.0736 | 64 MiB |
| Argon2id strong: t=4, m=256 MiB, p=4 | 0.3627 | 256 MiB |

Raw results are in [`evaluation/results/benchmark.json`](evaluation/results/benchmark.json).

## Run it

To run everything locally you need **Python 3.11 or newer**.

```bash
git clone https://github.com/prashampatel1234/CryptoVault.git
cd CryptoVault
python -m venv .venv
.venv\Scripts\activate          # Windows; on macOS or Linux: source .venv/bin/activate
pip install -e ".[lab]"
```

```bash
cryptovault gui                                   # desktop app
cryptovault lab                                   # Cipher Lab in the browser (or: streamlit run lab_app.py)

cryptovault encrypt report.pdf                    # asks for a password
cryptovault decrypt report.pdf.cvault
cryptovault verify report.pdf.cvault              # checks every chunk, writes nothing
cryptovault inspect report.pdf.cvault             # public header, no password needed

cryptovault keygen -o alice                       # alice.key (passphrase) + alice.pub
cryptovault encrypt notes.txt -R alice.pub        # only Alice's private key opens it
cryptovault decrypt notes.txt.cvault -i alice.key
cryptovault rekey notes.txt.cvault -i alice.key   # switch to a password, data untouched
cryptovault genpass                               # random 125-bit password
```

## Project structure

```text
cryptovault/
├── container.py        # .cvault v2 format, key slots, header MAC, STREAM chunked AEAD
├── kdf.py              # Argon2id presets and untrusted header parameter limits
├── passwords.py        # zxcvbn strength checks and 125-bit password generator
├── keys.py             # X25519 key pairs, checksummed public keys, encrypted private keys
├── vault.py            # High-level encrypt, decrypt, verify, inspect, rekey
├── errors.py           # VaultError exception hierarchy
├── cli.py              # Command-line interface (`cryptovault`)
├── gui.py              # Tkinter desktop app
├── lab/                # Streamlit Cipher Lab (4 tabs: encrypt, break, Feistel, inspect)
└── classical/          # Playfair, Hill, columnar, Vigenère, toy Feistel & attacks + WordNet stats
docs/                   # FORMAT.md, THREAT_MODEL.md, and screenshots
evaluation/             # legacy_audit.py, attack_eval.py, benchmark.py, texts/, results/
legacy/                 # Original v1 implementation kept unchanged for comparison
tests/                  # Unit, CLI, GUI, classical, tamper, and Hypothesis fuzz tests
lab_app.py              # Entry point for `streamlit run lab_app.py`
```

## Tests and evaluation

```bash
pip install -r requirements-dev.txt
pytest -m "not slow"                  # 114 tests, about a minute
pytest                                # adds the Playfair attack test
python -m evaluation.legacy_audit     # the original code, measured
python -m evaluation.attack_eval      # attack success rates (a few minutes)
python -m evaluation.benchmark        # speed, memory, guess cost
```

Line coverage was last measured at 91% (`pytest --cov=cryptovault`). Lint with `ruff check .`.

## Limits

- It includes tampering tests and fuzzing, but has had no independent security review. For
  important data use [age](https://age-encryption.org), whose chunked format this one follows.
- A weak password is still weak. The app refuses passwords zxcvbn rates below 3 of 4 unless you
  override it.
- Key slots say who can open a file, not who made it. There are no signatures.
- Python cannot reliably wipe keys from memory, and the tool does not delete or shred originals.
- The guess-time estimate in the app assumes an attacker with 100 machines running 64 guesses
  each at your PC's Argon2id speed. Real attackers may be faster or slower.
- The Cipher Lab's attacks need enough text: see the tables above for where each one starts to
  fail.

## Credits

Started as an Information Security lab project built by [DevGami](https://github.com/DevGami),
[prashampatel1234](https://github.com/prashampatel1234) and [mjha616](https://github.com/mjha616).
The original code is kept unchanged in `legacy/`.

Uses [pyca/cryptography](https://cryptography.io), [zxcvbn](https://github.com/dwolfhub/zxcvbn-python),
[Streamlit](https://streamlit.io), NumPy, and English letter statistics derived from
[WordNet 3.0](https://wordnet.princeton.edu) glosses (licence in
[`cryptovault/classical/data/WORDNET_LICENSE`](cryptovault/classical/data/WORDNET_LICENSE)).
