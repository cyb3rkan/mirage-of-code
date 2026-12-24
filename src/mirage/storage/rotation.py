"""Rotated event logs: names, compression, retention, pseudonyms (docs/SPEC.md §11 M8a).

``mirage.json`` is renamed to ``mirage-<UTC time>Z.json`` (the time of the rotation: no
event in it is newer) and then compressed to ``.json.gz``. The names sort by time. All
functions take the path of the active log and only ever touch regular files next to it
whose name fits that pattern exactly: never the active log, a link or a foreign file.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, BinaryIO

logger = logging.getLogger(__name__)

MAX_LINE_BYTES = 4_000_000  # longer lines are copied, not parsed (events are far shorter)

_STAMP = "%Y%m%dT%H%M%S%f"
_STAMP_RE = r"([0-9]{8}T[0-9]{12})Z"
_ROTATED = re.compile(rf".+-{_STAMP_RE}(?:\.[^.]+){{0,2}}", re.DOTALL)


# --- names and listing ----------------------------------------------------------------------


def rotated_at(file: Path) -> datetime | None:
    """When a file was rotated, from its name; None if it is not a rotated log's name."""
    match = _ROTATED.fullmatch(file.name)
    if match is None:
        return None
    try:
        return datetime.strptime(match[1], _STAMP).replace(tzinfo=UTC)
    except ValueError:  # e.g. month 13
        return None


def rotated_files(path: Path) -> list[Path]:
    """Every rotated file of the log ``path``, oldest first (both files of a pair)."""
    pattern = re.compile(
        rf"{re.escape(path.stem)}-{_STAMP_RE}{re.escape(path.suffix)}(?:\.gz)?", re.DOTALL
    )
    try:
        with os.scandir(path.parent) as entries:
            names = [
                e.name
                for e in entries
                if pattern.fullmatch(e.name) and e.is_file(follow_symlinks=False)
            ]
    except (FileNotFoundError, NotADirectoryError):
        return []
    files = (path.with_name(name) for name in sorted(names))
    return [file for file in files if rotated_at(file) is not None]


def compressed(file: Path) -> Path:
    return file.with_name(file.name + ".gz")


def is_compressed(file: Path) -> bool:
    return file.suffix == ".gz"


def series(path: Path) -> list[Path]:
    """The rotated files to read, oldest first. If a compression died before it deleted
    the original, both hold the same events: only the ``.gz`` is returned."""
    files = rotated_files(path)
    present = set(files)
    return [file for file in files if is_compressed(file) or compressed(file) not in present]


# --- rotating and compressing ---------------------------------------------------------------


def rotate(path: Path, now: datetime) -> Path:
    """Rename the (closed) active log; never overwrites an existing file."""
    if path.is_symlink():  # the link would be renamed, not the log
        raise OSError(f"{path} is a symbolic link")
    while True:
        stamp = now.astimezone(UTC).strftime(_STAMP)
        target = path.with_name(f"{path.stem}-{stamp}Z{path.suffix}")
        if not os.path.lexists(target) and not os.path.lexists(compressed(target)):
            os.rename(path, target)
            return target
        now += timedelta(microseconds=1)


@contextlib.contextmanager
def _replacing(target: Path, like: os.stat_result) -> Iterator[BinaryIO]:
    """Write ``target`` through a temporary file, with the owner and mode of ``like``."""
    tmp = _tmp(target)
    tmp.unlink(missing_ok=True)  # a leftover could have a wider mode
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            with contextlib.suppress(OSError):  # only root may give files away
                os.chown(tmp, like.st_uid, like.st_gid)
            os.chmod(tmp, stat.S_IMODE(like.st_mode))
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _tmp(target: Path) -> Path:
    return target.with_name(target.name + ".tmp")


def compress(rotated: Path) -> None:
    """Replace a rotated ``X.json`` by ``X.json.gz``. The ``.gz`` appears complete or not
    at all, and only then is the original deleted."""
    target = compressed(rotated)
    if not target.exists():
        with (
            rotated.open("rb") as source,
            _replacing(target, os.fstat(source.fileno())) as raw,
            gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=6) as out,
        ):
            shutil.copyfileobj(source, out, 1 << 20)
    try:
        rotated.unlink(missing_ok=True)
    except OSError as exc:  # Windows: a reader has it open; the next start tries again
        logger.warning("cannot delete %s after compressing it: %s", rotated.name, exc)


# --- retention ------------------------------------------------------------------------------


def older_than(path: Path, before: datetime) -> list[Path]:
    """The rotated files of the log that were rotated before ``before``, oldest first."""
    return [f for f in rotated_files(path) if (at := rotated_at(f)) is not None and at < before]


def delete(file: Path) -> None:
    """Delete a rotated file, and what an interrupted rewrite of it left behind."""
    for tmp in {_tmp(file), _tmp(compressed(file))}:
        tmp.unlink(missing_ok=True)
    file.unlink(missing_ok=True)


# --- pseudonyms -----------------------------------------------------------------------------

_SECRET_RE = re.compile(r"[0-9a-f]{64}")
# The honeypot's own fields, which are not the attacker's to fill in
_KEPT_FIELDS = frozenset({"dst_ip", "sensor", "eventid", "timestamp", "session"})


class SecretError(Exception):
    """The pseudonym secret cannot be read, is malformed or cannot be made."""


def load_secret(path: Path, *, create: bool) -> bytes | None:
    """The installation's pseudonym secret, made if missing (None with ``create=False``).
    A malformed file is an error: a new secret would change every pseudonym."""
    try:
        with path.open("rb") as fh:
            text = fh.read(1024).decode("ascii", errors="replace").strip()
    except FileNotFoundError:
        if not create:
            return None
    except OSError as exc:
        raise SecretError(f"cannot read {path}: {exc}") from exc
    else:
        if not _SECRET_RE.fullmatch(text):
            raise SecretError(f"{path}: not a pseudonym secret (64 hex digits)")
        return bytes.fromhex(text)
    text = secrets.token_hex(32)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)  # the mode applies on POSIX only
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("ascii") + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        raise SecretError(f"cannot write {path}: {exc}") from exc
    return bytes.fromhex(text)


# Bounded groups: an unbounded one is quadratic on a long run of hex digits
_IPV6_LIKE = re.compile(r"(?:(?<![0-9a-f])[0-9a-f]{1,4})?:[0-9a-f:.]{1,60}", re.IGNORECASE)


def _readings(text: str) -> Iterator[tuple[str, str, str]]:
    """What may be the address in ``text``: all of it, or without a label ("tcp6:ADDR"),
    a port ("ADDR:80") or punctuation. When in doubt, the address is replaced."""
    heads = (0, text.index(":") + 1)
    tails = [len(text), text.rindex(":")]
    if text[-1] in ".:":
        tails.append(len(text) - 1)
    for start in heads:
        for end in tails:
            if start < end:
                yield text[:start], text[start:end], text[end:]


def _parsed(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if len(text) > 45:  # the longest spelling
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


class Pseudonymizer:
    """Replaces the attacker's address in events by ``ip-<16 hex digits>``: the same
    address gives the same pseudonym, which cannot be computed without the secret."""

    def __init__(self, secret: bytes) -> None:
        self._secret = secret
        self._lookup = lru_cache(maxsize=4096)(self._compute)

    def _compute(self, text: str) -> tuple[str, Callable[[str], str]] | None:
        """The pseudonym of an address and a function that replaces it inside other text;
        None if ``text`` is not an address (a pseudonym already, or empty)."""
        address = _parsed(text.partition("%")[0])  # without an IPv6 zone
        if address is None:
            return None
        digest = hmac.new(self._secret, str(address).encode("ascii"), hashlib.sha256)
        pseudonym = f"ip-{digest.hexdigest()[:16]}"
        if isinstance(address, ipaddress.IPv4Address):
            # Whole addresses only: 10.0.0.1 is not in 110.0.0.1, 10.0.0.12 or 10.0.0.1.5,
            # but it is in "10.0.0.1:80" and "from 10.0.0.1."
            pattern = re.compile(
                rf"(?:(?<![0-9a-f:])::ffff:|(?<![0-9])(?<![0-9]\.))"
                rf"{re.escape(str(address))}(?![0-9])(?!\.[0-9])",
                re.IGNORECASE,
            )
            return pseudonym, lambda other: pattern.sub(pseudonym, other)

        def replace(match: re.Match[str]) -> str:  # any spelling of the same address
            for head, body, tail in _readings(match[0]):
                if _parsed(body) == address:
                    return head + pseudonym + tail
            return match[0]

        return pseudonym, lambda other: _IPV6_LIKE.sub(replace, other)

    def address(self, value: Any) -> Any:
        """The pseudonym of an address; anything else is returned as it is."""
        found = self._lookup(value) if isinstance(value, str) else None
        return value if found is None else found[0]

    def event(self, event: dict[str, Any]) -> dict[str, Any]:
        """A copy of the event without the attacker's address."""
        source = event.get("src_ip")
        found = self._lookup(source) if isinstance(source, str) else None

        def clean(value: Any) -> Any:
            if isinstance(value, str):
                return value if found is None else found[1](value)
            if isinstance(value, list):
                return [clean(item) for item in value]
            if isinstance(value, dict):
                return {key: clean(item) for key, item in value.items()}
            return value

        out = {}
        for key, value in event.items():
            if key == "src_ip":
                value = self.address(value)
            elif key == "src_ips" and isinstance(value, list):
                value = [self.address(item) for item in value]
            elif key not in _KEPT_FIELDS:
                value = clean(value)
            out[key] = value
        return out


@dataclass(slots=True)
class PseudonymResult:
    events: int = 0  # events with an address that was replaced
    unparsed: int = 0  # lines kept as they are that could not be read as an event


def pseudonymize(
    file: Path, pseudonymizer: Pseudonymizer, *, dry_run: bool = False
) -> PseudonymResult:
    """Replace the attacker addresses in one rotated ``.gz`` file. It is rewritten only if
    something changes, through a temporary file: an error leaves it untouched."""
    result = PseudonymResult()
    if dry_run:
        for _ in _pseudonymized(file, pseudonymizer, result):
            pass
        return result
    with contextlib.suppress(_Unchanged), _replacing(file, file.lstat()) as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=6) as out:
            for line in _pseudonymized(file, pseudonymizer, result):
                out.write(line)
        if not result.events:
            raise _Unchanged
    return result


_PSEUDONYM = re.compile(r"ip-[0-9a-f]{16}")


def holds_pseudonyms(file: Path) -> bool:
    """Whether an event of a rotated log has a pseudonym as its source address (the same
    text in what an attacker typed does not count). Stops at the first one."""
    with gzip.open(file, "rb") if is_compressed(file) else file.open("rb") as fh:
        while line := fh.readline(MAX_LINE_BYTES):
            if b'"ip-' not in line:
                continue
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(event, dict):
                continue
            several = event.get("src_ips")  # mirage.connection.dropped
            found = [event.get("src_ip"), *(several if isinstance(several, list) else ())]
            if any(isinstance(ip, str) and _PSEUDONYM.fullmatch(ip) for ip in found):
                return True
    return False


class _Unchanged(Exception):
    """Nothing was replaced: drop the temporary file."""


def _pseudonymized(
    file: Path, pseudonymizer: Pseudonymizer, result: PseudonymResult
) -> Iterator[bytes]:
    with gzip.open(file, "rb") as source:
        partial = False  # inside a line that is too long
        while line := source.readline(MAX_LINE_BYTES):
            continues = partial
            partial = not line.endswith(b"\n") and len(line) >= MAX_LINE_BYTES
            if continues or not line.strip():
                yield line
                continue
            try:
                if partial:
                    raise ValueError("line too long")
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("not an event")
                cleaned = pseudonymizer.event(event)
                if cleaned != event:
                    line = _encode(cleaned)
                    result.events += 1
            except (ValueError, RecursionError):
                result.unparsed += 1
            yield line


def _encode(event: dict[str, Any]) -> bytes:
    try:
        text = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        return text.encode("utf-8") + b"\n"
    except UnicodeEncodeError:  # a lone surrogate, escaped in the original
        return json.dumps(event, separators=(",", ":")).encode("ascii") + b"\n"
