# The original project

These two files are the Information Security lab project as it was submitted, kept unchanged so
the problems can be reproduced (`python -m evaluation.legacy_audit`). **Do not use them to
protect anything.**

* `multi_cipher.py`: "six layers of security": Playfair, Hill, columnar transposition, a Feistel
  network, AES-256-GCM and RSA-2048.
* `cryptovault_lite.py`: Playfair followed by AES-256-GCM, for text files.

## What went wrong

Measured on 11 kinds of file × 10 passwords (`evaluation/results/legacy_audit.json`):

| Problem | Effect |
|---|---|
| Playfair only keeps the letters A-Z (J becomes I, filler X's added) | Spaces, digits, punctuation, case and every binary byte are lost |
| Hill key from SHA-256 bytes, mod 256, with no invertibility check | For 67% of passwords the key has no inverse, so decryption is garbage |
| Hill inverse computed with floating-point `numpy.linalg.inv` | Inexact; the code rounds and hopes |
| Feistel round function returns at most 32 bytes | Everything after byte 64 is cut off, and decryption then crashes (`IndexError`) |
| Padding removed with `rstrip(b"\x00")` and `rstrip(b"_")` | Files that end in zero bytes or underscores lose them |
| HMAC computed for every layer | Never checked |
| Output written to the file name stored in the vault, without checks | An edited vault writes `../anything` outside the chosen folder |
| New RSA key pair per file | Encrypts a session key that is never used; the private key is saved unencrypted next to the vault |
| Name and size stored in plain JSON | Leaks the file name; size can be edited without detection |

Result: of 110 encrypt-and-decrypt runs, the six-layer version restored **10** files exactly
(all of them the empty file); 85 runs crashed and 15 returned wrong data. The lite version also
restored only the 10 empty files.

The deeper mistake is the idea of stacking: the classical ciphers ran *inside* AES, so an
attacker never sees their output. They could not add security, only failure modes. Each of
them is also broken on its own; the Cipher Lab (`cryptovault lab`) shows the attacks.
