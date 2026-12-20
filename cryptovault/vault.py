"""File-level operations: encrypt, decrypt, verify, inspect and change keys.

Output is written to a temporary file in the destination folder and only moved into place once
every chunk has been authenticated, so a failed or tampered decryption never leaves partial
plaintext behind, and an existing file is never overwritten unless asked.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptovault import container, kdf
from cryptovault.errors import TamperedError, VaultError
from cryptovault.keys import Identity, Recipient

VAULT_SUFFIX = ".cvault"
ProgressFn = Callable[[int, int], None]

_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{p}{i}" for p in ("COM", "LPT") for i in range(1, 10)
}
_BAD_CHARS = re.compile(r'[\x00-\x1f<>:"/\\|?*]')


def safe_filename(name: object, fallback: str = "decrypted") -> str:
    """Turn a name stored inside a vault into a plain file name with no folders.

    The stored name is protected by the header MAC, but anyone holding the password can write
    any name, so it is still treated as untrusted. The original project wrote to the stored
    name directly, which let a vault drop files outside the chosen folder.
    """
    if not isinstance(name, str):
        return fallback
    name = re.split(r"[\\/]", name)[-1]
    name = _BAD_CHARS.sub("_", name).strip().rstrip(".")
    if name in {"", ".", ".."}:
        return fallback
    stem = name.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED:
        name = "_" + name
    return name[:200]


@contextlib.contextmanager
def _atomic_output(path: Path, overwrite: bool) -> Iterator[io.BufferedWriter]:
    """Write to a temporary file beside path; move it into place only if the block succeeds."""
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists (use overwrite/--force to replace it)")
    fd, tmp = tempfile.mkstemp(prefix=".cvault-", suffix=".part", dir=path.parent or ".")
    try:
        with os.fdopen(fd, "wb") as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        if overwrite:
            os.replace(tmp, path)
        else:
            # A hard link fails if the target appeared meanwhile, so nothing is clobbered.
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise FileExistsError(f"{path} already exists") from None
            except OSError:  # pragma: no cover - filesystems without hard links
                if path.exists():
                    raise FileExistsError(f"{path} already exists") from None
                os.replace(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def _progress_adapter(progress: ProgressFn | None, total: int):
    if progress is None:
        return None
    return lambda done: progress(done, total)


@dataclass(frozen=True)
class EncryptResult:
    path: Path
    plaintext_bytes: int
    seconds: float


@dataclass(frozen=True)
class DecryptResult:
    path: Path | None
    plaintext_bytes: int
    original_name: str
    seconds: float


def _build_slots(
    file_key: bytes,
    file_id: bytes,
    password: str | None,
    recipients: Sequence[Recipient],
    kdf_params: kdf.KdfParams,
) -> list[dict]:
    if password is None and not recipients:
        raise VaultError("give a password, a recipient public key, or both")
    slots = []
    if password is not None:
        slots.append(container.password_slot(file_key, file_id, password, kdf_params))
    for recipient in recipients:
        slots.append(container.x25519_slot(file_key, file_id, recipient))
    if len(slots) > container.MAX_SLOTS:
        raise VaultError(f"at most {container.MAX_SLOTS} recipients")
    return slots


def encrypt_file(
    source: str | Path,
    output: str | Path | None = None,
    *,
    password: str | None = None,
    recipients: Sequence[Recipient] = (),
    kdf_params: kdf.KdfParams = kdf.DEFAULT,
    chunk_size: int = container.DEFAULT_CHUNK,
    overwrite: bool = False,
    progress: ProgressFn | None = None,
) -> EncryptResult:
    """Encrypt any file (text or binary, any size) into a .cvault file."""
    started = time.perf_counter()
    source = Path(source)
    if not source.is_file():
        raise FileNotFoundError(f"{source} is not a file")
    if not container.MIN_CHUNK <= chunk_size <= container.MAX_CHUNK:
        raise VaultError("chunk size out of range")
    output = Path(output) if output else source.with_name(source.name + VAULT_SUFFIX)
    if output.resolve() == source.resolve():
        raise VaultError("output would overwrite the input")
    size = source.stat().st_size

    file_key, file_id = container.new_file_key()
    meta = {"name": source.name, "size": size, "mtime": int(source.stat().st_mtime)}
    meta_nonce, meta_ct = container.seal_meta(file_key, file_id, meta)
    header = container.Header(
        chunk_size=chunk_size,
        file_id=file_id,
        slots=_build_slots(file_key, file_id, password, recipients, kdf_params),
        meta_nonce=meta_nonce,
        meta_ct=meta_ct,
    )
    prefix = container.seal_header(header, file_key)
    with open(source, "rb") as src, _atomic_output(output, overwrite) as dst:
        dst.write(prefix)
        written = container.encrypt_stream(
            src, dst, file_key, file_id, chunk_size, _progress_adapter(progress, size)
        )
    if written != size:
        raise VaultError("the input file changed while it was being encrypted")
    return EncryptResult(output, written, time.perf_counter() - started)


def _open(
    vault_path: Path, password: str | None, identities: Sequence[Identity]
) -> tuple[container.Header, bytes, dict]:
    with open(vault_path, "rb") as fh:
        header = container.read_header(fh)
    file_key = container.open_file_key(header, password, tuple(identities))
    return header, file_key, container.open_meta(header, file_key)


def default_output_path(vault_path: Path, meta: dict) -> Path:
    name = safe_filename(meta.get("name"))
    if name == vault_path.name:
        name = "decrypted-" + name
    return vault_path.with_name(name)


def decrypt_file(
    vault_path: str | Path,
    output: str | Path | None = None,
    *,
    password: str | None = None,
    identities: Sequence[Identity] = (),
    overwrite: bool = False,
    progress: ProgressFn | None = None,
) -> DecryptResult:
    """Decrypt a vault. Output appears only if the whole file authenticates."""
    started = time.perf_counter()
    vault_path = Path(vault_path)
    header, file_key, meta = _open(vault_path, password, identities)
    target = Path(output) if output else default_output_path(vault_path, meta)
    if target.resolve() == vault_path.resolve():
        raise VaultError("output would overwrite the vault file")
    expected = meta.get("size") if isinstance(meta.get("size"), int) else -1
    with open(vault_path, "rb") as src, _atomic_output(target, overwrite) as dst:
        src.seek(header.size)
        total = container.decrypt_stream(
            src, dst, file_key, header, _progress_adapter(progress, max(expected, 0))
        )
        if expected >= 0 and total != expected:
            raise TamperedError("decrypted size does not match the stored size")
    return DecryptResult(target, total, str(meta.get("name", "")), time.perf_counter() - started)


class _NullWriter(io.RawIOBase):
    def writable(self) -> bool:
        return True

    def write(self, b) -> int:  # type: ignore[override]
        return len(b)


def verify_file(
    vault_path: str | Path,
    *,
    password: str | None = None,
    identities: Sequence[Identity] = (),
    progress: ProgressFn | None = None,
) -> DecryptResult:
    """Check that a vault opens and every chunk authenticates, without writing plaintext."""
    started = time.perf_counter()
    vault_path = Path(vault_path)
    header, file_key, meta = _open(vault_path, password, identities)
    expected = meta.get("size") if isinstance(meta.get("size"), int) else -1
    with open(vault_path, "rb") as src:
        src.seek(header.size)
        total = container.decrypt_stream(
            src, _NullWriter(), file_key, header, _progress_adapter(progress, max(expected, 0))
        )
    if expected >= 0 and total != expected:
        raise TamperedError("decrypted size does not match the stored size")
    return DecryptResult(None, total, str(meta.get("name", "")), time.perf_counter() - started)


def inspect_file(vault_path: str | Path) -> dict:
    """Describe a vault's public header. Needs no key and reveals no secret."""
    vault_path = Path(vault_path)
    with open(vault_path, "rb") as fh:
        header = container.read_header(fh)
    payload = vault_path.stat().st_size - header.size
    block = header.chunk_size + container.TAG_BYTES
    chunks = max(1, -(-payload // block))
    slots = []
    for slot in header.slots:
        if slot["type"] == "password":
            slots.append(
                {
                    "type": "password",
                    "kdf": "Argon2id",
                    "iterations": slot["iterations"],
                    "memory_mib": slot["memory_kib"] / 1024,
                    "lanes": slot["lanes"],
                }
            )
        else:
            slots.append({"type": "x25519 public key"})
    return {
        "format_version": container.VERSION,
        "cipher": container.AEAD_NAME,
        "chunk_size": header.chunk_size,
        "chunks": chunks,
        "approx_plaintext_bytes": max(0, payload - chunks * container.TAG_BYTES),
        "header_bytes": header.size,
        "key_slots": slots,
        "file_name": "(encrypted)",
    }


def rekey_file(
    vault_path: str | Path,
    *,
    password: str | None = None,
    identities: Sequence[Identity] = (),
    new_password: str | None = None,
    new_recipients: Sequence[Recipient] = (),
    kdf_params: kdf.KdfParams = kdf.DEFAULT,
) -> None:
    """Replace every key slot. Only the header is rewritten; the encrypted payload is copied.

    The file key stays the same, so someone who already knew it (or saved the decrypted file)
    keeps that access. To shut out a past key holder completely, decrypt and encrypt again.
    """
    vault_path = Path(vault_path)
    header, file_key, _meta = _open(vault_path, password, identities)
    header.slots = _build_slots(file_key, header.file_id, new_password, new_recipients, kdf_params)
    prefix = container.seal_header(header, file_key)
    # The source must be closed before the replacement is moved into place (Windows refuses
    # to replace a file that is still open).
    with _atomic_output(vault_path, overwrite=True) as dst:
        dst.write(prefix)
        with open(vault_path, "rb") as src:
            container.read_header(src)  # leaves src at the first chunk
            while block := src.read(1 << 20):
                dst.write(block)
