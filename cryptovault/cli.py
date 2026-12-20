"""Command line interface: cryptovault encrypt | decrypt | verify | inspect | keygen | rekey ..."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from cryptovault import __version__, kdf, passwords
from cryptovault.errors import VaultError
from cryptovault.keys import Identity, Recipient, generate_identity
from cryptovault.vault import decrypt_file, encrypt_file, inspect_file, rekey_file, verify_file

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


class _Progress:
    """One-line progress on stderr, only when stderr is a terminal."""

    def __init__(self, label: str):
        self.label = label
        self.enabled = sys.stderr.isatty()
        self.last = 0.0

    def __call__(self, done: int, total: int) -> None:
        now = time.monotonic()
        if not self.enabled or (now - self.last < 0.1 and done < total):
            return
        self.last = now
        pct = 100 * done / total if total else 100
        print(f"\r{self.label} {pct:5.1f}%  {done / 1e6:,.1f} MB", end="", file=sys.stderr)
        if done >= total:
            print(file=sys.stderr)


def _read_stdin_line() -> str:
    line = sys.stdin.readline()
    if not line:
        raise SystemExit("expected a password on standard input")
    return line.rstrip("\r\n")


def _ask_new_password(args, purpose: str = "password") -> str:
    if args.password_stdin:
        password = _read_stdin_line()
    else:
        password = getpass.getpass(f"New {purpose}: ")
        if getpass.getpass(f"Repeat {purpose}: ") != password:
            raise SystemExit("the two entries do not match")
    strength = passwords.assess(password)
    if not strength.acceptable and not args.allow_weak_password:
        hints = " ".join(filter(None, [strength.warning, *strength.suggestions]))
        raise SystemExit(
            f"{purpose} is {strength.label.lower()} (score {strength.score}/4). {hints}\n"
            "Use a longer passphrase, `cryptovault genpass`, or --allow-weak-password."
        )
    return password


def _load_recipients(args) -> list[Recipient]:
    recipients = [Recipient.parse(text) for text in args.recipient or []]
    recipients += [Recipient.load(path) for path in args.recipient_file or []]
    return recipients


def _load_identities(args) -> list[Identity]:
    identities = []
    for path in args.identity or []:
        passphrase = None
        if Identity.is_encrypted(path):
            passphrase = (
                _read_stdin_line()
                if args.password_stdin and not args.password
                else getpass.getpass(f"Passphrase for {path}: ")
            )
        identities.append(Identity.load(path, passphrase))
    return identities


def _opening_password(args, identities: list[Identity]) -> str | None:
    if identities and not args.password:
        return None
    if args.password_stdin:
        return _read_stdin_line()
    return getpass.getpass("Password: ")


def cmd_encrypt(args) -> int:
    recipients = _load_recipients(args)
    use_password = args.password or not recipients
    password = _ask_new_password(args) if use_password else None
    params = kdf.PRESETS[args.kdf]
    result = encrypt_file(
        args.file,
        args.output,
        password=password,
        recipients=recipients,
        kdf_params=params,
        overwrite=args.force,
        progress=_Progress("Encrypting"),
    )
    print(f"Encrypted {result.plaintext_bytes:,} bytes -> {result.path} ({result.seconds:.2f} s)")
    return EXIT_OK


def cmd_decrypt(args) -> int:
    identities = _load_identities(args)
    password = _opening_password(args, identities)
    result = decrypt_file(
        args.vault,
        args.output,
        password=password,
        identities=identities,
        overwrite=args.force,
        progress=_Progress("Decrypting"),
    )
    print(f"Decrypted {result.plaintext_bytes:,} bytes -> {result.path} ({result.seconds:.2f} s)")
    return EXIT_OK


def cmd_verify(args) -> int:
    identities = _load_identities(args)
    password = _opening_password(args, identities)
    result = verify_file(
        args.vault, password=password, identities=identities, progress=_Progress("Verifying")
    )
    print(f"OK: {result.plaintext_bytes:,} bytes authenticated ({result.original_name})")
    return EXIT_OK


def cmd_inspect(args) -> int:
    print(json.dumps(inspect_file(args.vault), indent=2))
    return EXIT_OK


def cmd_keygen(args) -> int:
    base = Path(args.output)
    key_path, pub_path = base.with_suffix(".key"), base.with_suffix(".pub")
    for path in (key_path, pub_path):
        if path.exists():
            raise SystemExit(f"{path} already exists; not overwriting a key")
    passphrase = None if args.no_passphrase else _ask_new_password(args, "key passphrase")
    identity = generate_identity()
    identity.save(key_path, passphrase)
    pub_path.write_text(identity.recipient.encode() + "\n", encoding="utf-8")
    print(f"Private key: {key_path}{'' if passphrase else ' (NOT passphrase-protected)'}")
    print(f"Public key:  {pub_path}")
    print(f"             {identity.recipient.encode()}")
    print(f"Fingerprint: {identity.recipient.fingerprint()}")
    return EXIT_OK


def cmd_rekey(args) -> int:
    identities = _load_identities(args)
    password = _opening_password(args, identities)
    recipients = _load_recipients(args)
    new_password = None
    if args.new_password or not recipients:
        new_password = _ask_new_password(args, "new password")
    rekey_file(
        args.vault,
        password=password,
        identities=identities,
        new_password=new_password,
        new_recipients=recipients,
        kdf_params=kdf.PRESETS[args.kdf],
    )
    print(f"Key slots replaced in {args.vault}; the encrypted data was not changed.")
    return EXIT_OK


def cmd_genpass(args) -> int:
    print(passwords.generate_password(args.groups))
    if sys.stderr.isatty():
        print(f"({passwords.entropy_bits(args.groups):.0f} bits of randomness)", file=sys.stderr)
    return EXIT_OK


def cmd_gui(_args) -> int:
    from cryptovault.gui import main as gui_main

    gui_main()
    return EXIT_OK


def cmd_lab(_args) -> int:
    from streamlit.web import cli as stcli

    app = Path(__file__).with_name("lab") / "app.py"
    sys.argv = ["streamlit", "run", str(app), "--server.address", "127.0.0.1"]
    return stcli.main()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptovault", description="Authenticated file encryption (Argon2id + AES-256-GCM)."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def password_opts(p, new: bool = False):
        p.add_argument(
            "--password-stdin",
            action="store_true",
            help="read password(s) from standard input, one per line (for scripts)",
        )
        if new:
            p.add_argument(
                "--allow-weak-password",
                action="store_true",
                help="accept a password that a guessing attack would find quickly",
            )
            p.add_argument(
                "--kdf",
                choices=sorted(kdf.PRESETS),
                default="default",
                help="Argon2id cost preset ('test' is insecure)",
            )

    def identity_opts(p):
        p.add_argument(
            "-i",
            "--identity",
            action="append",
            metavar="KEYFILE",
            help="private key file (repeatable)",
        )
        p.add_argument(
            "-p",
            "--password",
            action="store_true",
            help="also ask for a password when a key file is given",
        )

    def recipient_opts(p):
        p.add_argument(
            "-r",
            "--recipient",
            action="append",
            metavar="PUBKEY",
            help="encrypt to this public key (cv-pub-...); repeatable",
        )
        p.add_argument(
            "-R",
            "--recipient-file",
            action="append",
            metavar="FILE",
            help="read a public key from FILE; repeatable",
        )

    p = sub.add_parser("encrypt", help="encrypt a file")
    p.add_argument("file")
    p.add_argument("-o", "--output")
    p.add_argument(
        "-p", "--password", action="store_true", help="add a password slot as well as recipients"
    )
    p.add_argument("-f", "--force", action="store_true", help="overwrite the output")
    recipient_opts(p)
    password_opts(p, new=True)
    p.set_defaults(func=cmd_encrypt)

    p = sub.add_parser("decrypt", help="decrypt a vault")
    p.add_argument("vault")
    p.add_argument("-o", "--output")
    p.add_argument("-f", "--force", action="store_true", help="overwrite the output")
    identity_opts(p)
    password_opts(p)
    p.set_defaults(func=cmd_decrypt)

    p = sub.add_parser("verify", help="check a vault opens and is intact, writing nothing")
    p.add_argument("vault")
    identity_opts(p)
    password_opts(p)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("inspect", help="show a vault's public header (no key needed)")
    p.add_argument("vault")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("keygen", help="create an X25519 key pair")
    p.add_argument("-o", "--output", required=True, help="base name for NAME.key and NAME.pub")
    p.add_argument(
        "--no-passphrase",
        action="store_true",
        help="store the private key unencrypted (not recommended)",
    )
    password_opts(p, new=True)
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("rekey", help="change password or recipients without re-encrypting")
    p.add_argument("vault")
    identity_opts(p)
    recipient_opts(p)
    p.add_argument(
        "--new-password", action="store_true", help="set a new password slot as well as recipients"
    )
    password_opts(p, new=True)
    p.set_defaults(func=cmd_rekey)

    p = sub.add_parser("genpass", help="print a random 125-bit password")
    p.add_argument("--groups", type=int, default=5)
    p.set_defaults(func=cmd_genpass)

    sub.add_parser("gui", help="open the desktop app").set_defaults(func=cmd_gui)
    sub.add_parser("lab", help="open the classical cipher lab in a browser").set_defaults(
        func=cmd_lab
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (
        VaultError,
        FileExistsError,
        FileNotFoundError,
        IsADirectoryError,
        PermissionError,
    ) as exc:
        print(f"cryptovault: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAIL
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":  # pragma: no cover
    os.environ.setdefault("PYTHONUTF8", "1")
    sys.exit(main())
