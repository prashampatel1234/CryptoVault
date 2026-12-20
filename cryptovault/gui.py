"""Desktop app (Tkinter, no extra dependencies).

Work runs on a background thread and reports progress through a queue, so the window stays
responsive on large files (the original froze until encryption finished).
"""

from __future__ import annotations

import contextlib
import os
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cryptovault import kdf, passwords
from cryptovault.errors import VaultError
from cryptovault.keys import Identity, Recipient
from cryptovault.vault import (
    VAULT_SUFFIX,
    decrypt_file,
    default_output_path,
    encrypt_file,
    inspect_file,
    verify_file,
)

ACCENT = "#4338ca"
ACCENT_DARK = "#3730a3"
BG = "#f5f6fa"
CARD = "#ffffff"
TEXT = "#1f2333"
MUTED = "#6b7085"
OK = "#15803d"
BAD = "#b91c1c"
STRENGTH_COLOURS = ["#b91c1c", "#dc2626", "#d97706", "#16a34a", "#15803d"]
FONT = "Segoe UI" if os.name == "nt" else "Helvetica"


def _human(n: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"  # pragma: no cover


class App:
    def __init__(self, root: tk.Tk | None = None):
        self.root = root or tk.Tk()
        self.root.title("CryptoVault")
        self.root.geometry("780x800")
        self.root.minsize(700, 760)
        self.root.configure(bg=BG)
        self.events: queue.Queue = queue.Queue()
        self.busy = False
        self.worker: threading.Thread | None = None
        self.seconds_per_guess: float | None = None
        self._style()
        self._build()
        threading.Thread(target=self._measure_kdf, daemon=True).start()
        self.root.after(50, self._poll)

    # ------------------------------------------------------------ look

    def _style(self) -> None:
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=TEXT, font=(FONT, 10))
        s.configure("Card.TFrame", background=CARD)
        s.configure("Card.TLabel", background=CARD, foreground=TEXT)
        s.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=(FONT, 9))
        s.configure("Title.TLabel", background=CARD, foreground=TEXT, font=(FONT, 11, "bold"))
        s.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(16, 8, 16, 0))
        s.configure(
            "TNotebook.Tab",
            padding=(18, 8),
            font=(FONT, 10, "bold"),
            background="#e6e8f0",
            foreground=MUTED,
            borderwidth=0,
        )
        s.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", ACCENT)])
        s.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="white",
            borderwidth=0,
            font=(FONT, 10, "bold"),
            padding=(18, 9),
            focuscolor=ACCENT,
        )
        s.map("Accent.TButton", background=[("disabled", "#a5a8c8"), ("active", ACCENT_DARK)])
        s.configure("TButton", padding=(12, 6), background="#eceef5", borderwidth=0)
        s.map("TButton", background=[("active", "#dfe2ee")])
        s.configure("TEntry", fieldbackground="#fbfbfe", bordercolor="#d5d8e4", padding=6)
        s.configure("TCheckbutton", background=CARD)
        s.configure(
            "Horizontal.TProgressbar",
            troughcolor="#e6e8f0",
            background=ACCENT,
            bordercolor="#e6e8f0",
            lightcolor=ACCENT,
            darkcolor=ACCENT,
            thickness=8,
        )
        for i, colour in enumerate(STRENGTH_COLOURS):
            s.configure(
                f"S{i}.Horizontal.TProgressbar",
                troughcolor="#e6e8f0",
                background=colour,
                bordercolor="#e6e8f0",
                lightcolor=colour,
                darkcolor=colour,
                thickness=6,
            )

    def _card(self, parent, title: str, subtitle: str = "") -> ttk.Frame:
        outer = ttk.Frame(parent, style="Card.TFrame", padding=(18, 14))
        outer.pack(fill="x", padx=18, pady=(10, 0))
        ttk.Label(outer, text=title, style="Title.TLabel").pack(anchor="w")
        if subtitle:
            ttk.Label(
                outer, text=subtitle, style="Muted.TLabel", wraplength=640, justify="left"
            ).pack(anchor="w", pady=(2, 8))
        body = ttk.Frame(outer, style="Card.TFrame")
        body.pack(fill="x")
        return body

    def _build(self) -> None:
        header = tk.Frame(self.root, bg=ACCENT, height=64)
        header.pack(fill="x")
        tk.Label(header, text="CryptoVault", bg=ACCENT, fg="white", font=(FONT, 17, "bold")).pack(
            side="left", padx=20, pady=12
        )
        tk.Label(
            header,
            text="Argon2id  ·  AES-256-GCM  ·  X25519",
            bg=ACCENT,
            fg="#c7c9f5",
            font=(FONT, 10),
        ).pack(side="left", pady=(6, 0))

        footer = ttk.Frame(self.root, padding=(18, 10))
        footer.pack(fill="x", side="bottom")
        self.progress = ttk.Progressbar(footer, mode="determinate", maximum=1000)
        self.progress.pack(fill="x")
        self.status = tk.StringVar(value="Ready.")
        self.status_label = ttk.Label(
            footer, textvariable=self.status, foreground=MUTED, wraplength=720, justify="left"
        )
        self.status_label.pack(anchor="w", pady=(6, 0))

        self.tabs = ttk.Notebook(self.root)
        self.tabs.pack(fill="both", expand=True)
        self.enc_tab = ttk.Frame(self.tabs)
        self.dec_tab = ttk.Frame(self.tabs)
        self.tabs.add(self.enc_tab, text="Encrypt")
        self.tabs.add(self.dec_tab, text="Decrypt")
        self._build_encrypt(self.enc_tab)
        self._build_decrypt(self.dec_tab)

    def _file_row(self, parent, var: tk.StringVar, command) -> None:
        row = ttk.Frame(parent, style="Card.TFrame")
        row.pack(fill="x")
        ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse…", command=command).pack(side="left", padx=(8, 0))

    def _secret_entry(self, parent, var: tk.StringVar, label: str) -> ttk.Entry:
        ttk.Label(parent, text=label, style="Card.TLabel").pack(anchor="w", pady=(8, 2))
        entry = ttk.Entry(parent, textvariable=var, show="•")
        entry.pack(fill="x")
        return entry

    # ------------------------------------------------------------ encrypt tab

    def _build_encrypt(self, tab) -> None:
        self.enc_path = tk.StringVar()
        self.enc_pw1 = tk.StringVar()
        self.enc_pw2 = tk.StringVar()
        self.enc_show = tk.BooleanVar(value=False)
        self.enc_recipients: list[Recipient] = []

        body = self._card(tab, "1. File  ·  any type, any size")
        self._file_row(body, self.enc_path, self._pick_plain)

        body = self._card(
            tab,
            "2. Password",
            "Anyone with the vault file can guess offline, so length matters more than "
            "symbols. Four or more random words work well.",
        )
        pw_row = ttk.Frame(body, style="Card.TFrame")
        pw_row.pack(fill="x")
        pw_row.columnconfigure((0, 1), weight=1, uniform="pw")
        ttk.Label(pw_row, text="Password", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(pw_row, text="Repeat", style="Card.TLabel").grid(
            row=0, column=1, sticky="w", padx=(10, 0)
        )
        self.enc_pw1_entry = ttk.Entry(pw_row, textvariable=self.enc_pw1, show="•")
        self.enc_pw1_entry.grid(row=1, column=0, sticky="ew")
        self.enc_pw2_entry = ttk.Entry(pw_row, textvariable=self.enc_pw2, show="•")
        self.enc_pw2_entry.grid(row=1, column=1, sticky="ew", padx=(10, 0))
        meter_row = ttk.Frame(body, style="Card.TFrame")
        meter_row.pack(fill="x", pady=(10, 0))
        self.meter = ttk.Progressbar(
            meter_row, maximum=4, length=120, style="S0.Horizontal.TProgressbar"
        )
        self.meter.pack(side="left")
        self.meter_text = ttk.Label(meter_row, text="", style="Muted.TLabel")
        self.meter_text.pack(side="left", padx=10)
        opts = ttk.Frame(body, style="Card.TFrame")
        opts.pack(fill="x", pady=(6, 0))
        ttk.Checkbutton(opts, text="Show", variable=self.enc_show, command=self._toggle_show).pack(
            side="left"
        )
        ttk.Label(
            opts,
            style="Muted.TLabel",
            text="  * 100 machines × 64 guesses at once, this PC's speed",
        ).pack(side="left")
        ttk.Button(opts, text="Suggest a strong password", command=self._suggest_password).pack(
            side="right"
        )
        self.enc_pw1.trace_add("write", lambda *_: self._update_meter())

        body = self._card(
            tab,
            "3. Share with key holders (optional)",
            "Add someone's public key (.pub) and they can open the vault with "
            "their private key instead of the password.",
        )
        row = ttk.Frame(body, style="Card.TFrame")
        row.pack(fill="x")
        self.recipient_label = ttk.Label(row, text="No public keys added.", style="Muted.TLabel")
        self.recipient_label.pack(side="left")
        ttk.Button(row, text="Clear", command=self._clear_recipients).pack(side="right")
        ttk.Button(row, text="Add public key…", command=self._add_recipient).pack(
            side="right", padx=8
        )

        bar = ttk.Frame(tab, padding=(18, 14))
        bar.pack(fill="x")
        self.enc_button = ttk.Button(
            bar, text="Encrypt file", style="Accent.TButton", command=self.start_encrypt
        )
        self.enc_button.pack(side="right")

    def _toggle_show(self) -> None:
        show = "" if self.enc_show.get() else "•"
        self.enc_pw1_entry.configure(show=show)
        self.enc_pw2_entry.configure(show=show)

    def _suggest_password(self) -> None:
        pw = passwords.generate_password()
        self.enc_pw1.set(pw)
        self.enc_pw2.set(pw)
        self.enc_show.set(True)
        self._toggle_show()
        self.root.clipboard_clear()
        self.root.clipboard_append(pw)
        self._set_status("Generated a 125-bit password and copied it. Store it somewhere safe.")

    def _update_meter(self) -> None:
        pw = self.enc_pw1.get()
        if not pw:
            self.meter.configure(value=0, style="S0.Horizontal.TProgressbar")
            self.meter_text.configure(text="")
            return
        st = passwords.assess(pw)
        self.meter.configure(value=max(st.score, 0.3), style=f"S{st.score}.Horizontal.TProgressbar")
        text = st.label
        if self.seconds_per_guess:
            years = st.offline_years(self.seconds_per_guess)
            text += f" · about {passwords.format_duration_years(years)} to guess offline*"
        if st.warning:
            text += f" · {st.warning}"
        self.meter_text.configure(text=text)

    def _measure_kdf(self) -> None:
        started = time.perf_counter()
        kdf.derive_key("calibration", bytes(16), kdf.DEFAULT)
        self.seconds_per_guess = time.perf_counter() - started
        self.events.put(("meter", None))

    def _pick_plain(self) -> None:
        path = filedialog.askopenfilename(title="Choose a file to encrypt")
        if path:
            self.enc_path.set(path)

    def _add_recipient(self) -> None:
        path = filedialog.askopenfilename(
            title="Public key", filetypes=[("Public key", "*.pub"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            self.enc_recipients.append(Recipient.load(path))
        except (VaultError, OSError, UnicodeDecodeError) as exc:
            messagebox.showerror("Not a public key", str(exc))
            return
        prints = ", ".join(r.fingerprint() for r in self.enc_recipients)
        self.recipient_label.configure(text=f"{len(self.enc_recipients)} key(s): {prints}")

    def _clear_recipients(self) -> None:
        self.enc_recipients.clear()
        self.recipient_label.configure(text="No public keys added.")

    def start_encrypt(self) -> None:
        if self.busy:
            return
        src = Path(self.enc_path.get().strip())
        pw = self.enc_pw1.get()
        if not src.is_file():
            return self._error("Choose a file to encrypt.")
        if pw != self.enc_pw2.get():
            return self._error("The two passwords do not match.")
        if not pw and not self.enc_recipients:
            return self._error("Enter a password or add a public key.")
        if pw:
            st = passwords.assess(pw)
            if not st.acceptable and not messagebox.askyesno(
                "Weak password",
                f"This password is {st.label.lower()}. Someone who gets the vault file "
                "could guess it. Use it anyway?",
            ):
                return
        out = src.with_name(src.name + VAULT_SUFFIX)
        overwrite = False
        if out.exists():
            if not messagebox.askyesno("Replace?", f"{out.name} already exists. Replace it?"):
                return
            overwrite = True
        recipients = list(self.enc_recipients)

        def job(progress):
            return encrypt_file(
                src,
                out,
                password=pw or None,
                recipients=recipients,
                overwrite=overwrite,
                progress=progress,
            )

        def done(result):
            self.enc_pw1.set("")
            self.enc_pw2.set("")
            self._set_status(
                f"Encrypted {_human(result.plaintext_bytes)} → {result.path.name} "
                f"in {result.seconds:.2f} s",
                OK,
            )

        self._run("Encrypting", job, done)

    # ------------------------------------------------------------ decrypt tab

    def _build_decrypt(self, tab) -> None:
        self.dec_path = tk.StringVar()
        self.dec_pw = tk.StringVar()
        self.dec_key = tk.StringVar()
        self.dec_key_pass = tk.StringVar()

        body = self._card(tab, "1. Vault file")
        self._file_row(body, self.dec_path, self._pick_vault)
        self.info = ttk.Label(body, text="", style="Muted.TLabel", justify="left")
        self.info.pack(anchor="w", pady=(8, 0))

        body = self._card(tab, "2. Unlock with a password…")
        self._secret_entry(body, self.dec_pw, "Password")

        body = self._card(tab, "…or with your private key")
        self._file_row(body, self.dec_key, self._pick_key)
        self._secret_entry(body, self.dec_key_pass, "Key passphrase (if it has one)")

        bar = ttk.Frame(tab, padding=(18, 14))
        bar.pack(fill="x")
        self.dec_button = ttk.Button(
            bar, text="Decrypt file", style="Accent.TButton", command=self.start_decrypt
        )
        self.dec_button.pack(side="right")
        self.verify_button = ttk.Button(
            bar, text="Check integrity only", command=lambda: self.start_decrypt(verify_only=True)
        )
        self.verify_button.pack(side="right", padx=10)
        self.dec_path.trace_add("write", lambda *_: self._show_info())

    def _pick_vault(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose a vault", filetypes=[("CryptoVault", "*.cvault"), ("All files", "*.*")]
        )
        if path:
            self.dec_path.set(path)

    def _pick_key(self) -> None:
        path = filedialog.askopenfilename(
            title="Private key", filetypes=[("Private key", "*.key"), ("All files", "*.*")]
        )
        if path:
            self.dec_key.set(path)

    def _show_info(self) -> None:
        path = Path(self.dec_path.get().strip())
        if not path.is_file():
            self.info.configure(text="")
            return
        try:
            info = inspect_file(path)
        except (VaultError, OSError) as exc:
            self.info.configure(text=f"Not readable as a vault: {exc}", foreground=BAD)
            return
        kinds = []
        for slot in info["key_slots"]:
            if slot["type"] == "password":
                kinds.append(
                    f"password (Argon2id, {slot['memory_mib']:.0f} MiB, "
                    f"{slot['iterations']} passes)"
                )
            else:
                kinds.append("a private key")
        self.info.configure(
            foreground=MUTED,
            text=f"Format v{info['format_version']} · {info['cipher']} · "
            f"{_human(info['approx_plaintext_bytes'])} in {info['chunks']} chunk(s)\n"
            f"Opens with: {', or '.join(kinds)}",
        )

    def start_decrypt(self, verify_only: bool = False) -> None:
        if self.busy:
            return
        vault = Path(self.dec_path.get().strip())
        if not vault.is_file():
            return self._error("Choose a vault file.")
        identities = []
        if self.dec_key.get().strip():
            try:
                identities.append(
                    Identity.load(self.dec_key.get().strip(), self.dec_key_pass.get() or None)
                )
            except (VaultError, OSError) as exc:
                return self._error(f"Could not open the private key: {exc}")
        password = self.dec_pw.get() or None
        if password is None and not identities:
            return self._error("Enter the password or choose your private key.")

        if verify_only:

            def job(progress):
                return verify_file(
                    vault, password=password, identities=identities, progress=progress
                )

            def done(result):
                self._set_status(
                    f"Intact: all {_human(result.plaintext_bytes)} authenticated "
                    f"({result.original_name}).",
                    OK,
                )

            return self._run("Checking", job, done)

        def job(progress):
            # Decide the output name once the header is open (the name is encrypted).
            return decrypt_with_prompt(vault, password, identities, progress, self._ask_on_ui)

        def done(result):
            if result is None:
                self._set_status("Cancelled.")
                return
            self.dec_pw.set("")
            self._set_status(f"Decrypted {_human(result.plaintext_bytes)} → {result.path}", OK)

        self._run("Decrypting", job, done)

    def _ask_on_ui(self, question: str) -> bool:
        """Ask a yes/no question on the Tk thread from the worker and wait for the answer."""
        answer: queue.Queue = queue.Queue()
        self.events.put(("ask", (question, answer)))
        return answer.get()

    # ------------------------------------------------------------ plumbing

    def _run(self, label: str, job, done) -> None:
        self.busy = True
        for b in (self.enc_button, self.dec_button, self.verify_button):
            b.state(["disabled"])
        self.progress.configure(value=0)
        self._set_status(f"{label}…")

        def progress(n, total):
            self.events.put(("progress", (label, n, total)))

        def work():
            try:
                self.events.put(("done", (done, job(progress))))
            except (VaultError, OSError) as exc:
                self.events.put(("error", exc))
            except Exception as exc:  # pragma: no cover - shown rather than lost
                self.events.put(("error", exc))

        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "progress":
                    label, n, total = payload
                    self.progress.configure(value=1000 * n / total if total else 1000)
                    self.status.set(f"{label}… {_human(n)} of {_human(total)}")
                elif kind == "done":
                    callback, result = payload
                    self._finish()
                    self.progress.configure(value=1000)
                    callback(result)
                elif kind == "error":
                    self._finish()
                    self.progress.configure(value=0)
                    self._set_status(friendly_error(payload), BAD)
                elif kind == "ask":
                    question, answer = payload
                    answer.put(messagebox.askyesno("CryptoVault", question))
                elif kind == "meter":
                    self._update_meter()
        except queue.Empty:
            pass
        self.root.after(50, self._poll)

    def _finish(self) -> None:
        self.busy = False
        for b in (self.enc_button, self.dec_button, self.verify_button):
            b.state(["!disabled"])

    def _set_status(self, text: str, colour: str = MUTED) -> None:
        self.status.set(text)
        self.status_label.configure(foreground=colour)

    def _error(self, text: str) -> None:
        self._set_status(text, BAD)

    def run(self) -> None:
        self.root.mainloop()


def decrypt_with_prompt(vault: Path, password, identities, progress, ask):
    """Decrypt next to the vault under the stored name; ask before replacing a file."""
    from cryptovault import container

    with open(vault, "rb") as fh:
        header = container.read_header(fh)
    file_key = container.open_file_key(header, password, tuple(identities))
    target = default_output_path(vault, container.open_meta(header, file_key))
    overwrite = False
    if target.exists():
        if not ask(f"{target.name} already exists in that folder. Replace it?"):
            return None
        overwrite = True
    return decrypt_file(
        vault,
        target,
        password=password,
        identities=identities,
        overwrite=overwrite,
        progress=progress,
    )


def friendly_error(exc: BaseException) -> str:
    from cryptovault.errors import NotAVaultError, TamperedError, WrongKeyError

    if isinstance(exc, WrongKeyError):
        return f"Could not unlock: {exc}."
    if isinstance(exc, TamperedError):
        return f"Refused: the vault was modified or damaged ({exc}). Nothing was written."
    if isinstance(exc, NotAVaultError):
        return "That file is not a CryptoVault vault."
    return f"{type(exc).__name__}: {exc}"


def main() -> None:
    with contextlib.suppress(Exception):  # sharper text on high-DPI Windows screens
        from ctypes import windll

        windll.shcore.SetProcessDpiAwareness(1)
    App().run()


if __name__ == "__main__":  # pragma: no cover
    main()
