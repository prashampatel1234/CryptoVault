# CryptoVault file format, version 2

All integers are big-endian. `||` is concatenation.

```
offset  size        field
0       8           magic: "CVAULT" 0x00 0x02   (0x02 = format version)
8       4           header_len
12      header_len  header: UTF-8 JSON (below)
12+n    32          header_mac: HMAC-SHA256
...                 chunks
```

## Keys

A random 32-byte **file key** `FK` and a random 16-byte `file_id` are made for every file.
Sub-keys come from HKDF-SHA256 with `salt = file_id`:

| Purpose | HKDF info |
|---|---|
| Header MAC | `cryptovault/v2/header` |
| Payload (chunks) | `cryptovault/v2/payload` |
| Encrypted metadata | `cryptovault/v2/meta` |

`FK` itself never appears in the file. Each **key slot** in the header wraps it:

```
wrapped = AES-256-GCM(KEK, nonce, FK, aad = "cryptovault/v2/slot/" || type || "/" || file_id)
```

* **password slot**: `KEK = Argon2id(password (NFC, UTF-8), salt, t, m, p, 32 bytes)`. The salt
  (16 bytes) and cost parameters are stored in the slot.
* **x25519 slot**: the writer makes an ephemeral key pair `(e, E)`, computes `S = X25519(e, R)`
  for the recipient's public key `R`, and `KEK = HKDF-SHA256(S, salt = E || R,
  info = "cryptovault/v2/x25519")`. `E` is stored in the slot. An all-zero `S` is refused.

A reader tries every slot it has a credential for. The first slot that unwraps gives `FK`; the
header MAC is then checked before anything else is used.

## Header

```json
{
  "version": 2,
  "aead": "AES-256-GCM",
  "chunk_size": 65536,
  "file_id": "<base64, 16 bytes>",
  "slots": [
    {"type": "password", "kdf": "argon2id", "salt": "<16 B>", "iterations": 3,
     "memory_kib": 65536, "lanes": 4, "nonce": "<12 B>", "wrapped": "<48 B>"},
    {"type": "x25519", "epk": "<32 B>", "nonce": "<12 B>", "wrapped": "<48 B>"}
  ],
  "meta": {"nonce": "<12 B>", "ct": "<AES-GCM of {name, size, mtime}>"}
}
```

`header_mac = HMAC-SHA256(header key, magic || header_len || header)`. Because the MAC covers the
raw bytes, the JSON does not need a canonical form.

The original file name, size and modification time are encrypted in `meta`. The name is still
treated as untrusted on output: folders, `..`, reserved Windows names and control characters
are removed.

## Chunks

The plaintext is split into `chunk_size` pieces (4 KiB to 16 MiB, default 64 KiB). Chunk `i` is

```
AES-256-GCM(payload key, nonce = i (11 bytes) || last (1 byte), plaintext_i, aad = empty)
```

with `last = 0x01` only on the final chunk. That is the STREAM construction (Hoang, Reyhanitabar,
Rogaway and Vizár, 2015), as also used by age. An empty file is one empty final chunk; a
non-empty file never ends with an empty chunk. The nonce makes reordering, dropping,
duplicating or cutting off chunks fail authentication, and because every file has its own key,
nonces never repeat under one key.

## Limits enforced before any expensive work

| Field | Limit |
|---|---|
| header_len | 64 KiB |
| key slots | 1 to 32 |
| Argon2 memory | 8 MiB to 1 GiB |
| Argon2 iterations | 1 to 16 |
| Argon2 lanes | 1 to 16 |
| chunk size | 4 KiB to 16 MiB |

Without these, a crafted header could ask for terabytes of memory before authentication.

## Changing keys

`rekey` builds new slots around the same `FK`, recomputes the header MAC and copies the chunks
unchanged, so a password change takes the same time for 1 KB or 10 GB. Anyone who learned `FK`
before keeps access; decrypt and encrypt again to rotate `FK` itself.

## Version 1

Files starting with `CVAULT01` came from the original project. They are refused with a
message, because that code could not restore files (see [legacy/README.md](../legacy/README.md)).
