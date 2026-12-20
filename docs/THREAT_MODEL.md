# Threat model

## What it protects

**An attacker who gets a copy of a vault file** (stolen laptop, leaked backup, cloud storage)
learns only the file's approximate size and the public header: format version, cost settings and
how many password and key slots it has. The name, contents and timestamps are encrypted.

To read it they must guess the password or steal a private key. Guessing is offline, so the only
brakes are the password's strength and Argon2id's cost (64 MiB and about 0.1 s per guess at the
default setting on a laptop CPU). The app refuses passwords that zxcvbn rates below 3 of 4
unless the user overrides it, and can generate 125-bit passwords.

**An attacker who can modify the file** (in transit, on shared storage) cannot change, reorder,
drop or append a single byte without decryption failing. On failure no output file is created,
so nothing partly decrypted or forged is ever left on disk. A crafted header cannot make the
reader use unlimited memory or write outside the chosen folder.

## What it does not protect

* **A compromised computer.** Malware or a keylogger on the machine where you type the password
  sees everything. Python cannot reliably wipe keys from memory either.
* **Weak passwords chosen with the override.** No KDF saves "password123".
* **Who sent a file.** Anyone with your public key can make a vault for you. Key slots prove
  who can open a file, not who wrote it. Add a signature (for example minisign) if that
  matters.
* **Deleting the original.** The tool never deletes your plaintext. Securely erasing it is not
  reliable on SSDs and journaling filesystems; use full-disk encryption for that.
* **File size and existence.** Sizes are visible to within one chunk tag per 64 KiB.
* **Past key holders after `rekey`.** The file key stays the same (see FORMAT.md).
* **Quantum computers** against X25519 slots. Password slots (Argon2id + AES-256) are not
  affected by known quantum attacks beyond a square-root speed-up of guessing.

## Design choices

| Choice | Instead of | Why |
|---|---|---|
| Argon2id (RFC 9106) | PBKDF2 (original) | Memory-hard: GPUs and ASICs gain far less |
| AES-256-GCM in STREAM chunks | one GCM call over the whole file | Constant memory, and truncation is detected |
| Random file key wrapped per slot | key derived straight from the password | Several passwords and recipients, cheap password changes |
| X25519 + HKDF | RSA-2048 key per file (original) | Small keys, no padding pitfalls, and the key actually protects the file |
| Header MAC before use | unchecked per-layer HMACs (original) | Tampered headers are refused before anything is trusted |
| One construction | five stacked ciphers (original) | Classical layers under AES add no security; they only add bugs |

The cryptographic primitives come from [pyca/cryptography](https://cryptography.io) (OpenSSL).
Nothing here implements a primitive by hand. The classical ciphers in `cryptovault/classical`
are for teaching and are never used by the vault.

This is a student project. It has tests for every tampering case I could think of and
fuzzing of the parser, but it has not had an independent security review. For important data,
use [age](https://age-encryption.org), which this format borrows ideas from.
