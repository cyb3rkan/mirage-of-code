"""Local honeytokens (docs/SPEC.md §11 M6): fake credentials planted in the persona.

The persona names its tokens and their kinds (``persona.yaml`` ``honeytokens:``) and
uses them as ``{{honeytoken:<name>}}`` placeholders in its files. The values are made
per installation with :mod:`secrets` and kept in ``data/honeytokens.json`` (gitignored,
0600 on POSIX): the same value on two honeypots would be a fingerprint.

Pure functions apart from :func:`load_or_create` (the file). Nothing here sends a token
anywhere: a token is only ever compared with what the attacker types.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import string
from collections.abc import Callable, Mapping
from pathlib import Path

FILE_VERSION = 1
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
PLACEHOLDER_RE = re.compile(r"\{\{honeytoken:([^{}]{0,64})\}\}")
PLACEHOLDER_MARK = "{{honeytoken:"
MAX_SCAN_CHARS = 1 << 20  # text searched for token values (an output is bounded anyway)

# --- the passwords of the trap's notes (M7c) ----------------------------------------------
#
# Every connection's note has a password of its own, so its use on another connection names
# the connection that read it. Nothing is stored: a password is a random nonce and a MAC of
# it made with a key of the installation (the persona's ``trap.key`` token) that no output
# ever shows. It looks like any ``db_password`` value (24 URL-safe characters).
NOTE_KIND = "db_password"
NOTE_CHARS = 24
MAX_NOTE_SCAN = 1024  # characters searched for a note's password (one MAC each)
MAX_NOTES_FOUND = 8  # per search
_URLSAFE = str.maketrans("-_", "+/")
_NOTE_NONCE, _NOTE_MAC = 8, 10  # bytes: 18 = 24 characters
_NOTE_RUN = re.compile(rf"[A-Za-z0-9_-]{{{NOTE_CHARS},}}")

_ALNUM = string.ascii_letters + string.digits


def _debian_cnf() -> str:
    # Debian's mysql-server postinst: 16 characters of [a-zA-Z0-9]
    return "".join(secrets.choice(_ALNUM) for _ in range(16))


def _db_password() -> str:
    # an application password from a generator (openssl rand -base64 18 style, URL-safe:
    # it needs no quoting in .env or on a shell line)
    return secrets.token_urlsafe(18)


def _api_key() -> str:
    return secrets.token_hex(20)


# kind -> (generator, the format a stored value must have)
KINDS: dict[str, tuple[Callable[[], str], re.Pattern[str]]] = {
    "debian_cnf": (_debian_cnf, re.compile(r"^[A-Za-z0-9]{16}$")),
    "db_password": (_db_password, re.compile(r"^[A-Za-z0-9_-]{24}$")),
    "api_key": (_api_key, re.compile(r"^[0-9a-f]{40}$")),
}


class HoneytokenError(Exception):
    """The token file cannot be read or does not fit the persona."""


def generate(wanted: Mapping[str, str]) -> dict[str, str]:
    """Fresh values for ``wanted`` (name -> kind), distinct from one another."""
    values: dict[str, str] = {}
    for name, kind in wanted.items():
        maker, _ = KINDS[kind]
        value = maker()
        while value in values.values():
            value = maker()
        values[name] = value
    return values


def validate(values: Mapping[str, str], wanted: Mapping[str, str]) -> None:
    for name, kind in wanted.items():
        value = values.get(name)
        if not isinstance(value, str) or not KINDS[kind][1].match(value):
            raise HoneytokenError(f"honeytoken {name!r}: missing or not a {kind} value")
    present = [values[name] for name in wanted]
    if len(set(present)) != len(present):
        raise HoneytokenError("honeytoken values must be distinct")


def load_or_create(path: Path, wanted: Mapping[str, str], *, create: bool = True) -> dict[str, str]:
    """The installation's values: read ``path``, add values for new names, write it back.

    Values of names the persona no longer declares are kept (a persona switch back and
    forth keeps its tokens). Created 0600 on POSIX. ``create=False`` (serve --check)
    checks the file and writes nothing: values for new names are then throwaway.
    """
    path = Path(path)
    stored: dict[str, str] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise HoneytokenError(f"cannot read {path}: {exc}") from exc
        tokens = data.get("tokens") if isinstance(data, dict) else None
        if not isinstance(tokens, dict) or data.get("version") != FILE_VERSION:
            raise HoneytokenError(f"{path}: not a honeytoken file (version {FILE_VERSION})")
        stored = {str(k): v for k, v in tokens.items() if isinstance(v, str)}
    missing = {name: kind for name, kind in wanted.items() if name not in stored}
    if missing:
        fresh = generate(missing)
        while set(fresh.values()) & set(stored.values()):
            fresh = generate(missing)
        stored.update(fresh)
        if create:
            try:
                _write(path, stored)
            except OSError as exc:
                raise HoneytokenError(f"cannot write {path}: {exc}") from exc
    values = {name: stored[name] for name in wanted}
    validate(values, wanted)
    return values


def _write(path: Path, values: Mapping[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps({"version": FILE_VERSION, "tokens": dict(values)}, indent=2) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()  # a leftover could have a wider mode: O_EXCL makes a new file
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)  # the mode applies on POSIX only
    with os.fdopen(fd, "wb") as fh:
        fh.write(text.encode("utf-8"))
    if os.name == "posix":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def placeholders(text: str) -> set[str]:
    """The token names a text refers to."""
    return set(PLACEHOLDER_RE.findall(text))


def fill(text: str, values: Mapping[str, str]) -> str:
    """Replace every placeholder; an unknown name raises :class:`KeyError`."""
    return PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], text)


def find(text: str, values: Mapping[str, str]) -> list[str]:
    """Names of the tokens whose value occurs in ``text`` (values are long and random:
    a substring match is the token itself)."""
    text = text[:MAX_SCAN_CHARS]
    return [name for name, value in values.items() if value and value in text]


def _note_mac(secret: bytes, nonce: bytes) -> bytes:
    # keyed BLAKE2b: a MAC by design, one pass (every position of a line may be tried)
    return hashlib.blake2b(nonce, digest_size=_NOTE_MAC, key=secret, person=b"mirage-note").digest()


def new_note_password(secret: str) -> str:
    """A password for one connection's note; ``secret`` is Persona.note_secret."""
    nonce = secrets.token_bytes(_NOTE_NONCE)
    return base64.urlsafe_b64encode(nonce + _note_mac(secret.encode("ascii"), nonce)).decode()


def note_id(secret: str, password: str) -> str | None:
    """The id (for the log) of a note's password; None if no note of this installation
    gave it."""
    if len(password) != NOTE_CHARS:
        return None
    return next(iter(find_notes(secret, password)), None)


def find_notes(secret: str, text: str) -> dict[str, str]:
    """The notes' passwords in the first MAX_NOTE_SCAN characters of ``text`` (attached to
    other text too: ``-pPASSWORD``), at most MAX_NOTES_FOUND: id -> password."""
    found: dict[str, str] = {}
    if not secret:  # no trap in the persona
        return found
    key = secret.encode("ascii")
    for run in _NOTE_RUN.finditer(text[:MAX_NOTE_SCAN]):
        word = run[0]
        data = word.translate(_URLSAFE).encode("ascii")
        for start in range(len(data) - NOTE_CHARS + 1):
            raw = binascii.a2b_base64(data[start : start + NOTE_CHARS])
            if hmac.compare_digest(raw[_NOTE_NONCE:], _note_mac(key, raw[:_NOTE_NONCE])):
                password = word[start : start + NOTE_CHARS]
                found[hashlib.sha256(password.encode("ascii")).hexdigest()[:16]] = password
                if len(found) >= MAX_NOTES_FOUND:
                    return found
    return found
