"""Classical ciphers and the attacks that break them.

These are for teaching only. The original project stacked Playfair, Hill, columnar
transposition and a toy Feistel network under AES and called it six layers of security. Every
one of these ciphers falls to the attacks in this package in seconds to minutes, and under AES
they add nothing, because AES already makes the ciphertext independent of the plaintext.
"""

from cryptovault.classical.text import clean, letters_to_text

__all__ = ["clean", "letters_to_text"]
