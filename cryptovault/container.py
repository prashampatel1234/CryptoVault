"""The CryptoVault v2 file format. docs/FORMAT.md describes it byte by byte.

    magic(8) | header_len(4, big endian) | header (UTF-8 JSON) | header_mac(32) | chunks...

* A random 256-bit file key encrypts everything. Each key slot in the header wraps that file key,
  under a password (Argon2id) or a recipient's X25519 public key.
* The header is authenticated with HMAC-SHA256 under a key derived from the file key, so changing
  any header byte is detected once a slot has been opened.
* The payload is split into chunks sealed with AES-256-GCM. The nonce holds the chunk number and
  a flag on the last chunk, so chunks cannot be reordered, dropped, duplicated or cut off.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptovault import kdf
from cryptovault.errors import (
    LimitError,
    NotAVaultError,
    TamperedError,
    UnsupportedVersionError,
    VaultError,
    WrongKeyError,
)
from cryptovault.keys import Identity, Recipient

SIGNATURE = b"CVAULT\x00"
VERSION = 2
MAGIC = SIGNATURE + bytes([VERSION])
LEGACY_MAGIC = b"CVAULT01"
AEAD_NAME = "AES-256-GCM"
TAG_BYTES = 16
NONCE_BYTES = 12
FILE_KEY_BYTES = 32
FILE_ID_BYTES = 16
MAC_BYTES = 32

DEFAULT_CHUNK = 64 * 1024
MIN_CHUNK = 4 * 1024
MAX_CHUNK = 16 * 1024 * 1024
MAX_HEADER_BYTES = 64 * 1024
MAX_SLOTS = 32

ProgressFn = Callable[[int], None]


# ---------------------------------------------------------------- helpers


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: object, length: int | None, what: str) -> bytes:
    if not isinstance(value, str):
        raise TamperedError(f"header field {what} is missing or not text")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TamperedError(f"header field {what} is not valid base64") from exc
    if length is not None and len(data) != length:
        raise TamperedError(f"header field {what} has the wrong length")
    return data


def _int(value: object, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TamperedError(f"header field {what} is not an integer")
    return value


def _subkey(file_key: bytes, file_id: bytes, purpose: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=file_id,
        info=b"cryptovault/v2/" + purpose,
    ).derive(file_key)


def _slot_aad(kind: str, file_id: bytes) -> bytes:
    return b"cryptovault/v2/slot/" + kind.encode("ascii") + b"/" + file_id


def read_exact(fh: BinaryIO, n: int) -> bytes:
    """Read n bytes, or fewer only at end of file (handles short reads from pipes)."""
    parts = []
    remaining = n
    while remaining:
        block = fh.read(remaining)
        if not block:
            break
        parts.append(block)
        remaining -= len(block)
    return b"".join(parts)


# ---------------------------------------------------------------- key slots


def password_slot(file_key: bytes, file_id: bytes, password: str, params: kdf.KdfParams) -> dict:
    salt = kdf.new_salt()
    kek = kdf.derive_key(password, salt, params)
    nonce = secrets.token_bytes(NONCE_BYTES)
    wrapped = AESGCM(kek).encrypt(nonce, file_key, _slot_aad("password", file_id))
    return {
        "type": "password",
        "kdf": "argon2id",
        "salt": _b64(salt),
        "iterations": params.iterations,
        "memory_kib": params.memory_kib,
        "lanes": params.lanes,
        "nonce": _b64(nonce),
        "wrapped": _b64(wrapped),
    }


def _x25519_kek(shared: bytes, epk: bytes, rpk: bytes) -> bytes:
    if shared == bytes(32):
        raise TamperedError("X25519 produced an all-zero secret (invalid public key)")
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=epk + rpk, info=b"cryptovault/v2/x25519"
    ).derive(shared)


def x25519_slot(file_key: bytes, file_id: bytes, recipient: Recipient) -> dict:
    ephemeral = X25519PrivateKey.generate()
    epk = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    shared = ephemeral.exchange(recipient.public_key)
    kek = _x25519_kek(shared, epk, recipient.raw)
    nonce = secrets.token_bytes(NONCE_BYTES)
    wrapped = AESGCM(kek).encrypt(nonce, file_key, _slot_aad("x25519", file_id))
    return {"type": "x25519", "epk": _b64(epk), "nonce": _b64(nonce), "wrapped": _b64(wrapped)}


def _validate_slot(slot: object) -> dict:
    if not isinstance(slot, dict):
        raise TamperedError("key slot is not an object")
    kind = slot.get("type")
    if kind == "password":
        if slot.get("kdf") != "argon2id":
            raise UnsupportedVersionError(f"unknown KDF {slot.get('kdf')!r}")
        _unb64(slot.get("salt"), kdf.SALT_BYTES, "salt")
        kdf.KdfParams(
            _int(slot.get("iterations"), "iterations"),
            _int(slot.get("memory_kib"), "memory_kib"),
            _int(slot.get("lanes"), "lanes"),
        ).validate()
    elif kind == "x25519":
        _unb64(slot.get("epk"), 32, "epk")
    else:
        raise UnsupportedVersionError(f"unknown key slot type {kind!r}")
    _unb64(slot.get("nonce"), NONCE_BYTES, "nonce")
    _unb64(slot.get("wrapped"), FILE_KEY_BYTES + TAG_BYTES, "wrapped")
    return slot


# ---------------------------------------------------------------- header


@dataclass
class Header:
    chunk_size: int
    file_id: bytes
    slots: list[dict]
    meta_nonce: bytes
    meta_ct: bytes
    raw_json: bytes = b""
    mac: bytes = b""
    extra: dict = field(default_factory=dict)

    def to_json(self) -> bytes:
        body = {
            "version": VERSION,
            "aead": AEAD_NAME,
            "chunk_size": self.chunk_size,
            "file_id": _b64(self.file_id),
            "slots": self.slots,
            "meta": {"nonce": _b64(self.meta_nonce), "ct": _b64(self.meta_ct)},
        }
        return json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")

    @property
    def size(self) -> int:
        """Bytes from the start of the file to the first chunk."""
        return len(MAGIC) + 4 + len(self.raw_json) + MAC_BYTES


def _mac_input(raw_json: bytes) -> bytes:
    return MAGIC + len(raw_json).to_bytes(4, "big") + raw_json


def seal_header(header: Header, file_key: bytes) -> bytes:
    """Serialise the header and append its MAC. Returns the bytes that precede the chunks."""
    raw = header.to_json()
    if len(raw) > MAX_HEADER_BYTES:
        raise LimitError("header is too large (too many key slots?)")
    key = _subkey(file_key, header.file_id, b"header")
    mac = hmac.new(key, _mac_input(raw), hashlib.sha256).digest()
    header.raw_json, header.mac = raw, mac
    return _mac_input(raw) + mac


def read_header(fh: BinaryIO) -> Header:
    """Parse the header without any key. Checks structure and limits, not authenticity."""
    magic = read_exact(fh, len(MAGIC))
    if magic == LEGACY_MAGIC:
        raise UnsupportedVersionError(
            "this file was made by the original CryptoVault (format 1), which could not "
            "restore files correctly; see legacy/README.md"
        )
    if len(magic) < len(MAGIC) or not magic.startswith(SIGNATURE):
        raise NotAVaultError("not a CryptoVault file")
    if magic[-1] != VERSION:
        raise UnsupportedVersionError(f"format version {magic[-1]} is not supported")
    length_bytes = read_exact(fh, 4)
    if len(length_bytes) < 4:
        raise TamperedError("file ends inside the header")
    length = int.from_bytes(length_bytes, "big")
    if length > MAX_HEADER_BYTES:
        raise LimitError(f"header length {length} exceeds {MAX_HEADER_BYTES}")
    raw = read_exact(fh, length)
    mac = read_exact(fh, MAC_BYTES)
    if len(raw) < length or len(mac) < MAC_BYTES:
        raise TamperedError("file ends inside the header")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TamperedError("header is not valid JSON") from exc
    if not isinstance(body, dict):
        raise TamperedError("header is not an object")
    if body.get("version") != VERSION or body.get("aead") != AEAD_NAME:
        raise UnsupportedVersionError("header names an unsupported version or cipher")
    chunk_size = _int(body.get("chunk_size"), "chunk_size")
    if not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise LimitError(f"chunk size {chunk_size} outside {MIN_CHUNK}..{MAX_CHUNK}")
    slots = body.get("slots")
    if not isinstance(slots, list) or not 1 <= len(slots) <= MAX_SLOTS:
        raise LimitError(f"a file needs 1..{MAX_SLOTS} key slots")
    meta = body.get("meta")
    if not isinstance(meta, dict):
        raise TamperedError("header has no metadata block")
    meta_ct = _unb64(meta.get("ct"), None, "meta.ct")
    if len(meta_ct) < TAG_BYTES:
        raise TamperedError("metadata block is too short")
    return Header(
        chunk_size=chunk_size,
        file_id=_unb64(body.get("file_id"), FILE_ID_BYTES, "file_id"),
        slots=[_validate_slot(s) for s in slots],
        meta_nonce=_unb64(meta.get("nonce"), NONCE_BYTES, "meta.nonce"),
        meta_ct=meta_ct,
        raw_json=raw,
        mac=mac,
    )


def open_file_key(
    header: Header,
    password: str | None = None,
    identities: list[Identity] | tuple[Identity, ...] = (),
) -> bytes:
    """Unwrap the file key with any credential that fits, then authenticate the header."""
    kinds = {slot["type"] for slot in header.slots}
    if password is None and not identities:
        raise WrongKeyError("give a password or a private key")
    tried = False
    for slot in header.slots:
        nonce = _unb64(slot["nonce"], NONCE_BYTES, "nonce")
        wrapped = _unb64(slot["wrapped"], FILE_KEY_BYTES + TAG_BYTES, "wrapped")
        aad = _slot_aad(slot["type"], header.file_id)
        keks: list[bytes] = []
        if slot["type"] == "password" and password is not None:
            params = kdf.KdfParams(slot["iterations"], slot["memory_kib"], slot["lanes"])
            keks.append(kdf.derive_key(password, _unb64(slot["salt"], 16, "salt"), params))
        elif slot["type"] == "x25519":
            epk = _unb64(slot["epk"], 32, "epk")
            for ident in identities:
                try:
                    shared = ident.private_key.exchange(X25519PublicKey.from_public_bytes(epk))
                except ValueError:
                    continue  # low-order point: can never be a slot we wrote
                keks.append(_x25519_kek(shared, epk, ident.recipient.raw))
        for kek in keks:
            tried = True
            try:
                file_key = AESGCM(kek).decrypt(nonce, wrapped, aad)
            except InvalidTag:
                continue
            verify_header_mac(header, file_key)
            return file_key
    if not tried:
        have = " and ".join(sorted(kinds))
        raise WrongKeyError(f"this file can only be opened with: {have}")
    raise WrongKeyError("wrong password or key (or the key slot was damaged)")


def verify_header_mac(header: Header, file_key: bytes) -> None:
    key = _subkey(file_key, header.file_id, b"header")
    expected = hmac.new(key, _mac_input(header.raw_json), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, header.mac):
        raise TamperedError("the header was modified")


# ---------------------------------------------------------------- metadata


def seal_meta(file_key: bytes, file_id: bytes, meta: dict) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(NONCE_BYTES)
    data = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    return nonce, AESGCM(_subkey(file_key, file_id, b"meta")).encrypt(nonce, data, None)


def open_meta(header: Header, file_key: bytes) -> dict:
    try:
        data = AESGCM(_subkey(file_key, header.file_id, b"meta")).decrypt(
            header.meta_nonce, header.meta_ct, None
        )
    except InvalidTag as exc:  # pragma: no cover - the header MAC catches this first
        raise TamperedError("the metadata was modified") from exc
    try:
        meta = json.loads(data)
    except json.JSONDecodeError as exc:  # pragma: no cover - authenticated, so only on a bug
        raise VaultError("metadata is not valid JSON") from exc
    return meta if isinstance(meta, dict) else {}


# ---------------------------------------------------------------- payload


def _chunk_nonce(counter: int, last: bool) -> bytes:
    if counter >= 1 << 88:  # pragma: no cover - 2^88 chunks will not be reached
        raise LimitError("file too large")
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    file_key: bytes,
    file_id: bytes,
    chunk_size: int,
    progress: ProgressFn | None = None,
) -> int:
    """Encrypt src into dst chunk by chunk. Memory use stays at about two chunks."""
    aead = AESGCM(_subkey(file_key, file_id, b"payload"))
    counter = total = 0
    current = read_exact(src, chunk_size)
    while True:
        following = read_exact(src, chunk_size) if len(current) == chunk_size else b""
        last = not following
        dst.write(aead.encrypt(_chunk_nonce(counter, last), current, None))
        total += len(current)
        if progress:
            progress(total)
        if last:
            return total
        current, counter = following, counter + 1


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    file_key: bytes,
    header: Header,
    progress: ProgressFn | None = None,
) -> int:
    aead = AESGCM(_subkey(file_key, header.file_id, b"payload"))
    block = header.chunk_size + TAG_BYTES
    counter = total = 0
    current = read_exact(src, block)
    while True:
        if len(current) < TAG_BYTES:
            raise TamperedError("the file was cut short")
        following = read_exact(src, block) if len(current) == block else b""
        last = not following
        if last and counter > 0 and len(current) == TAG_BYTES:
            raise TamperedError("unexpected empty final chunk")
        try:
            plain = aead.decrypt(_chunk_nonce(counter, last), current, None)
        except InvalidTag as exc:
            if last:
                raise TamperedError(
                    f"chunk {counter} failed authentication: the file was cut short or modified"
                ) from exc
            raise TamperedError(f"chunk {counter} failed authentication") from exc
        dst.write(plain)
        total += len(plain)
        if progress:
            progress(total)
        if last:
            return total
        current, counter = following, counter + 1


def new_file_key() -> tuple[bytes, bytes]:
    return secrets.token_bytes(FILE_KEY_BYTES), secrets.token_bytes(FILE_ID_BYTES)
