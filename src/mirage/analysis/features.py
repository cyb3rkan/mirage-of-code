"""Sessions and their features, read offline from a JSONL event log (docs/SPEC.md §7).

Both mirage's log and Cowrie's JSON log are read: mirage writes Cowrie's event names
and fields where Cowrie has them, plus its own ``mirage.*`` events (channels, keystroke
timing, routes). A session is one TCP connection (B2); its channels (shell, exec) are
told apart by ``channel_id``. Cowrie logs have no channel ids and no keystroke data.

Everything in a log may come from the attacker (commands, usernames, client banners)
or from an untrusted dataset: values are type-checked and bounded here, and are only
ever shown through :mod:`mirage.render`.
"""

from __future__ import annotations

import gzip
import itertools
import json
import math
import os
import re
import shlex
import statistics
import time
import zlib
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, TextIO

from mirage.storage import rotation

MAX_LINE_CHARS = 1_000_000  # longer lines are skipped (mirage caps an event far below)
MAX_TEXT = 4096  # characters of an attacker string kept per field
MAX_ITEMS = 2000  # commands, logins, keystroke chunks... kept per session
MAX_SESSIONS = 200_000  # sessions kept from one log (the oldest go first)
MAX_EPOCH = 253_402_214_400.0  # 9999-12-31 (datetime's last year, any time zone)
MAX_LATENCY_MS = 86_400_000  # a day: anything longer is not a command's run time


# --- the log ------------------------------------------------------------------------------


def read_events(path: Path) -> Iterator[dict[str, Any]]:
    """The events of a JSONL file (``.gz`` too), in file order. Lines that are not a
    JSON object with a string ``eventid`` and ``session`` are skipped, as are lines
    longer than :data:`MAX_LINE_CHARS` (read in bounded pieces)."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        yield from _parse_lines(fh)


READ_ERRORS = (OSError, EOFError, zlib.error)  # unreadable, or a broken .gz
_OPEN_TRIES = 20


def read_series(
    path: Path, on_error: Callable[[Path, Exception], None]
) -> Iterator[dict[str, Any]]:
    """The events of a rotated log: its rotated files, oldest first, then ``path`` itself
    (which may be missing). It can be read while the honeypot writes and rotates.

    A rotated file that cannot be read (to its end) is reported to ``on_error``; the
    events before the damage and the other files are still read."""
    active, rotated = _open_series(path)
    try:
        for file in rotated:
            try:
                yield from _read_rotated(file)
            except READ_ERRORS as exc:
                on_error(file, exc)
        if active is not None:
            yield from _parse_lines(active)
    finally:
        if active is not None:
            active.close()


def _open_series(path: Path) -> tuple[TextIO | None, list[Path]]:
    """The open active log and the files rotated before it. If the log was rotated between
    the two steps, its events would be in both (or in neither): then start over."""
    for attempt in range(_OPEN_TRIES):
        if attempt:
            time.sleep(0.05)
        try:
            active = open(path, encoding="utf-8", errors="replace")  # noqa: SIM115
        except FileNotFoundError:
            active = None
        try:
            rotated = rotation.series(path)
            try:
                now = os.stat(path)
            except FileNotFoundError:
                now = None
            if active is None or now is None:
                same = active is None and now is None
            else:
                same = os.path.samestat(os.fstat(active.fileno()), now)
        except BaseException:
            if active is not None:
                active.close()
            raise
        if same:
            return active, rotated
        if active is not None:
            active.close()
    raise OSError("the log is being rotated too often to read it")


def _read_rotated(file: Path) -> Iterator[dict[str, Any]]:
    try:
        yield from read_events(file)
    except (FileNotFoundError, PermissionError):  # only from opening it
        archive = rotation.compressed(file)
        if rotation.is_compressed(file) or not archive.exists():
            raise
        yield from read_events(archive)  # compressed since the files were listed


def _parse_lines(fh: TextIO) -> Iterator[dict[str, Any]]:
    skipping = False
    while chunk := fh.readline(MAX_LINE_CHARS):
        if skipping:  # the rest of a line that was too long
            skipping = not chunk.endswith("\n")
            continue
        if len(chunk) >= MAX_LINE_CHARS and not chunk.endswith("\n"):
            skipping = True
            continue
        line = chunk.strip().removeprefix("[").removesuffix(",").removesuffix("]").strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):  # RecursionError: deeply nested JSON
            continue
        yield from _events_of(record)


def _events_of(record: Any) -> Iterator[dict[str, Any]]:
    """One JSONL record: a Cowrie/mirage event, or a CyberLab line (one session per
    line, ``{"<session>": [event, ...]}``, a JSON array spread over lines)."""
    if not isinstance(record, dict):
        return
    if "eventid" not in record and len(record) == 1:
        (events,) = record.values()
        if isinstance(events, list):
            for event in events[: MAX_ITEMS * 4]:
                if isinstance(event, dict):
                    yield from _events_of(_from_cyberlab(event))
        return
    if isinstance(record.get("eventid"), str) and isinstance(record.get("session"), str):
        yield record


def _from_cyberlab(event: dict[str, Any]) -> dict[str, Any]:
    """CyberLab honeynet dataset (Zenodo 3687527): Cowrie events in a flattened schema
    with pseudonymised identities and the command only in ``message``."""
    if "session_id" not in event:
        return event
    mapped = {k: v for k, v in event.items() if v is not None}
    mapped["session"] = event.get("session_id")
    mapped.setdefault("src_ip", event.get("src_ip_identifier"))
    if event.get("ssh_client_version") is not None:
        mapped["version"] = event["ssh_client_version"]
    message = event.get("message")
    if event.get("eventid") == "cowrie.command.input" and isinstance(message, str):
        mapped.setdefault("input", message.removeprefix("CMD: "))
    return mapped


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value[:limit]


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and math.isfinite(value):
        number = int(value)
    elif isinstance(value, str) and len(value) <= 20:
        try:
            number = int(value)
        except ValueError:
            return None
    else:
        return None
    return number if abs(number) <= 2**53 else None  # no huge values to overflow later


def _float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


def parse_timestamp(value: Any) -> float | None:
    """ISO-8601 (``2026-12-10T20:04:39.878949Z``) -> POSIX seconds; None if invalid."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    try:
        ts = moment.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    return ts if 0 <= ts < MAX_EPOCH else None  # a time the report can print


# --- one session --------------------------------------------------------------------------


@dataclass(slots=True)
class Login:
    ts: float
    username: str
    password: str | None  # None: a public key
    success: bool
    key: str | None = None  # "ssh-ed25519 SHA256:..." for public keys


@dataclass(slots=True)
class Channel:
    id: int | None
    kind: str | None = None  # "shell" | "exec" (None: not logged, e.g. Cowrie)
    pty: bool = False
    term_type: str | None = None
    term_size: tuple[int, int] | None = None
    command: str | None = None
    opened: float | None = None


@dataclass(slots=True)
class Command:
    """One input line (it may hold several commands: ``a; b | c``)."""

    ts: float  # when the line was submitted
    channel: int | None
    input: str
    route: str | None = None
    pasted: bool = False
    done: float | None = None  # when its output ended (mirage), else None
    latency_ms: int | None = None
    exit_status: int | None = None
    failed: bool = False  # command not found / Cowrie "command.failed"
    output_len: int | None = None


@dataclass(slots=True)
class Chunk:
    """One piece of input as it arrived (mirage.input.raw): sizes, never content."""

    ts: float
    channel: int | None
    length: int
    backspaces: int = 0
    tabs: int = 0
    arrows: int = 0
    controls: int = 0
    paste: bool = False
    delta_ms: int | None = None


USED, READ = "used", "read"  # TokenEvent.kind
TokenKey = tuple[str, str | None]  # token name, trap note id
MAX_WHERE = 16  # bait file paths kept per honeytoken event


@dataclass(slots=True)
class TokenEvent:
    """A honeytoken that was used (``mirage.honeytoken.triggered``) or shown in a
    command's output (``mirage.honeytoken.read``). ``token`` is the token's name in the
    persona, never its value. ``note`` (USED only, M7c) is set when the token is the
    trap's: every connection's hidden note has its own password, and this is its id."""

    ts: float
    kind: str  # USED | READ
    token: str
    how: str | None = None  # ssh_login | mysql | command | command_line (USED only)
    accepted: bool | None = None  # the answer of the service; None: nothing judged it
    where: tuple[str, ...] = ()  # bait files the token comes from
    user: str | None = None  # the account name tried (attacker text)
    program: str | None = None  # how == "command": the program (attacker text)
    channel: int | None = None
    note: str | None = None

    @property
    def key(self) -> TokenKey:
        """What links two sessions: the token, and for the trap's token the note too (its
        name is the same for every attacker, its password is not)."""
        return self.token, self.note


MAX_PROMPT_PASSWORD = 256  # characters of a password typed at a prompt (mirage logs as many)
PRIVILEGE_PROGRAMS = frozenset({"sudo", "su"})  # prompts that ask to become another user


@dataclass(frozen=True, slots=True)
class PromptEvent:
    """A password typed at a program's prompt inside the shell (``mirage.prompt.password``:
    sudo, su, ``mysql -p``). Every field is attacker text or None when the log had none
    or a malformed one."""

    ts: float
    program: str | None  # sudo | su | mysql
    user: str | None  # the account whose password was checked
    password: str | None  # "" when only Enter was pressed
    accepted: bool | None
    attempt: int | None  # 1-based, within one run of the prompt
    channel: int | None = None


MAX_PROGRAM_INPUT = 4096  # characters of a line typed to a program (mirage logs as many)
MAX_PROGRAM_NAME = 64


@dataclass(frozen=True, slots=True)
class ProgramInput:
    """A line typed at an interactive program's own prompt inside the shell
    (``mirage.program.input``: the ``mysql>`` monitor). Not a shell command: never in
    :attr:`Session.commands`. Every text field is attacker text or None when the log had
    none or a malformed one."""

    ts: float
    channel: int | None
    program: str | None  # mysql
    input: str | None


MAX_TRAP_PATH = 256  # the notes file of mirage.trap.shown (M7b)
MAX_TRAP_FIELD = 64  # characters of a trap event's name-like field (variant, account...)
MAX_TRAP_SECONDS = 86_400.0  # shown -> use: anything longer (or negative) is not kept


@dataclass(frozen=True, slots=True)
class TrapShown:
    """The login banner or the notes file (M7b) carried the hidden instruction
    (``mirage.trap.shown``). ``token``
    is the honeytoken's name, never its value. Our own event, but read from a log file:
    every field is bounded and None when the log had none or a malformed one."""

    ts: float
    channel: int | None
    variant: str | None  # "2.conceal_erase.1"
    technique: str | None  # erase | conceal_erase | color_erase
    location: str | None  # motd | file (M7b)
    token: str | None
    account: str | None  # the MySQL account the note names
    path: str | None = None  # location file: the notes file (M7b)
    note: str | None = None  # id of this connection's note, never its password (M7c)


@dataclass(frozen=True, slots=True)
class TrapFollowed:
    """The trap's token was used after it was shown (``mirage.trap.followed``). When the
    note is another connection's (M7c), ``variant`` and ``seconds`` are None."""

    ts: float
    channel: int | None
    token: str | None
    variant: str | None
    how: str | None  # as mirage.honeytoken.triggered: mysql, command, command_line...
    seconds: float | None  # shown -> use
    note: str | None = None  # as TrapShown.note


@dataclass
class Session:
    id: str
    source: str = "cowrie"  # "mirage" once a mirage-only event or field is seen
    sensor: str = ""
    src_ip: str = ""
    src_port: int | None = None
    dst_ip: str = ""
    dst_port: int | None = None
    start: float | None = None
    end: float | None = None
    duration: float | None = None  # as logged at close
    client_version: str | None = None
    hassh: str | None = None
    logins: list[Login] = field(default_factory=list)
    login_attempts: int = 0  # all of them (the list is bounded)
    channels: dict[int | None, Channel] = field(default_factory=dict)
    commands: list[Command] = field(default_factory=list)
    chunks: list[Chunk] = field(default_factory=list)
    resizes: list[tuple[float, int, int]] = field(default_factory=list)
    env: list[tuple[str, str]] = field(default_factory=list)
    downloads: list[tuple[str, str]] = field(default_factory=list)  # url, outfile
    # those of the URLs and payloads (sha256) that may be the LLM's own text, not the
    # attacker's (``apt list | sh``, M8a)
    from_model: list[str] = field(default_factory=list)
    decoded: list[tuple[str, str, str]] = field(default_factory=list)  # encoding, text, sha256
    rejected: list[tuple[str, str]] = field(default_factory=list)  # kind, detail
    forwards: list[str] = field(default_factory=list)  # "host:port"
    transfers: list[tuple[str, str]] = field(default_factory=list)  # kind, detail
    injections: list[tuple[str, str]] = field(default_factory=list)  # input, pattern
    unsupported: list[str] = field(default_factory=list)  # bash constructs
    llm_calls: int = 0
    llm_blocked: list[str] = field(default_factory=list)
    truncated: list[str] = field(default_factory=list)  # log tiers that hit their limit
    honeytokens: list[TokenEvent] = field(default_factory=list)  # mirage only
    prompts: list[PromptEvent] = field(default_factory=list)  # mirage only
    program_inputs: list[ProgramInput] = field(default_factory=list)  # mirage only
    # the hidden-text trap (M7): None when the log does not say (Cowrie, mirage before M7)
    trap_enabled: bool | None = None
    traps_shown: list[TrapShown] = field(default_factory=list)  # mirage only
    traps_followed: list[TrapFollowed] = field(default_factory=list)  # mirage only
    closed: bool = False

    @property
    def last_seen(self) -> float | None:
        return self.end if self.end is not None else self.start

    @property
    def logged_in(self) -> bool:
        return any(login.success for login in self.logins)


def _add(items: list[Any], item: Any) -> None:
    if len(items) < MAX_ITEMS:
        items.append(item)


class _Builder:
    """Folds the events of one session into a :class:`Session`."""

    def __init__(self, session_id: str) -> None:
        self.session = Session(session_id)
        # mirage logs a line's input and output together, after it ran: the output
        # event's latency tells when the line was submitted
        self._open: dict[int | None, Command] = {}

    def channel(self, channel_id: int | None) -> Channel:
        channels = self.session.channels
        if channel_id not in channels and len(channels) < MAX_ITEMS:
            channels[channel_id] = Channel(channel_id)
        return channels.get(channel_id) or Channel(channel_id)

    def add(self, event: dict[str, Any], ts: float) -> None:
        s = self.session
        eventid: str = event["eventid"]
        if eventid.startswith("mirage.") or "channel_id" in event or "route" in event:
            s.source = "mirage"
        if s.start is None or ts < s.start:
            s.start = ts
        if s.end is None or ts > s.end:
            s.end = ts
        channel_id = _int(event.get("channel_id"))
        handler = _HANDLERS.get(eventid)
        if handler is not None:
            handler(self, event, ts, channel_id)

    # --- handlers ---

    def connect(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        s = self.session
        s.sensor = _text(e.get("sensor"), 128)
        s.src_ip = _text(e.get("src_ip"), 64)
        s.src_port = _int(e.get("src_port"))
        s.dst_ip = _text(e.get("dst_ip"), 64)
        s.dst_port = _int(e.get("dst_port"))
        s.start = ts

    def version(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        version = _text(e.get("version"), 256)
        # Cowrie <= 2.2 logs repr(bytes): "b'SSH-2.0-Go'"
        if len(version) >= 3 and version[:2] in ("b'", 'b"') and version[-1] == version[1]:
            version = version[2:-1]
        self.session.client_version = version

    def kex(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        self.session.hassh = _text(e.get("hassh"), 64) or None

    def login(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        s = self.session
        s.login_attempts += 1
        success = e["eventid"] == "cowrie.login.success"
        _add(
            s.logins,
            Login(ts, _text(e.get("username"), 256), _text(e.get("password"), 256), success),
        )

    def publickey(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        s = self.session
        s.login_attempts += 1
        kind = e.get("key_type", e.get("type"))
        fingerprint = e.get("key_fingerprint", e.get("fingerprint"))
        key = f"{_text(kind, 64)} {_text(fingerprint, 128)}"
        _add(s.logins, Login(ts, _text(e.get("username"), 256), None, False, key))

    def channel_open(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        channel = self.channel(channel_id)
        kind = e.get("channel_type")
        channel.kind = kind if kind in ("shell", "exec", "subsystem") else None
        channel.pty = e.get("pty_requested") is True
        channel.term_type = _text(e.get("term_type"), 64) or None
        size = e.get("term_size")
        if isinstance(size, list) and len(size) == 2:
            width, height = _int(size[0]), _int(size[1])
            if width is not None and height is not None:
                channel.term_size = (width, height)
        command = e.get("command")
        channel.command = _text(command) if command is not None else None
        channel.opened = ts

    def command_input(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        s = self.session
        if channel_id not in s.channels:
            self.channel(channel_id)
        route = e.get("route")
        command = Command(
            ts,
            channel_id,
            _text(e.get("input")),
            _text(route, 32) if route is not None else None,
            pasted=e.get("pasted") is True,
        )
        command.failed = command.route == "not_found"
        _add(s.commands, command)
        self._open[channel_id] = command

    def command_output(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        command = self._open.pop(channel_id, None)
        if command is None or command.input != _text(e.get("input")):
            return
        command.done = ts
        command.latency_ms = _int(e.get("latency_ms"))
        command.exit_status = _int(e.get("exit_status"))
        command.output_len = _int(e.get("output_len"))
        latency = command.latency_ms
        if latency is not None and 0 <= latency <= MAX_LATENCY_MS and latency / 1000 <= ts:
            command.ts = ts - latency / 1000
        if command.exit_status == 127:
            command.failed = True

    def command_failed(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        text = _text(e.get("input"))  # Cowrie: the simple command, not the whole line
        for command in reversed(self.session.commands[-8:]):
            if text and text in command.input:
                command.failed = True
                return

    def raw(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        length = _int(e.get("len"))
        if length is None or length < 0:
            return
        _add(
            self.session.chunks,
            Chunk(
                ts,
                channel_id,
                length,
                backspaces=max(_int(e.get("backspaces")) or 0, 0),
                tabs=max(_int(e.get("tabs")) or 0, 0),
                arrows=max(_int(e.get("arrows")) or 0, 0),
                controls=max(_int(e.get("controls")) or 0, 0),
                paste=e.get("paste") is True,
                delta_ms=_int(e.get("ts_delta_ms")),
            ),
        )

    def size(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        width, height = _int(e.get("width")), _int(e.get("height"))
        if width is None or height is None:
            return
        s = self.session
        if s.source == "mirage":  # mirage logs only changes (Cowrie: the PTY request)
            _add(s.resizes, (ts, width, height))
        else:
            channel = self.channel(channel_id)
            channel.pty = True
            channel.term_size = (width, height)

    def var(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        _add(self.session.env, (_text(e.get("name"), 128), _text(e.get("value"), 512)))

    def download(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        if e.get("source") == "llm":
            _add(self.session.from_model, _text(e.get("url"), 2048))
        _add(self.session.downloads, (_text(e.get("url"), 2048), _text(e.get("outfile"), 512)))

    def decoded(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        if e.get("source") == "llm":
            _add(self.session.from_model, _text(e.get("sha256"), 64))
        _add(
            self.session.decoded,
            (_text(e.get("encoding"), 32), _text(e.get("decoded")), _text(e.get("sha256"), 64)),
        )

    def rejected(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        kind, detail = _text(e.get("kind"), 64), _text(e.get("detail"), 512)
        _add(self.session.rejected, (kind, detail))
        if kind in ("tcpip-forward", "forwarded-tcpip"):
            _add(self.session.forwards, detail)

    def direct_tcpip(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        host = e.get("dest_host", e.get("dst_ip"))
        port = e.get("dest_port", e.get("dst_port"))
        _add(self.session.forwards, f"{_text(host, 256)}:{_text(port, 16)}")

    def transfer(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        _add(self.session.transfers, (_text(e.get("kind"), 16), _text(e.get("detail"), 512)))

    def injection(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        _add(self.session.injections, (_text(e.get("input")), _text(e.get("pattern"), 128)))

    def unsupported(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        _add(self.session.unsupported, _text(e.get("construct"), 128))

    def llm_call(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        self.session.llm_calls += 1

    def llm_blocked(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        _add(self.session.llm_blocked, _text(e.get("reason"), 64))

    def truncated(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        _add(self.session.truncated, _text(e.get("tier"), 16))

    def honeytoken(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        event = token_event(e, ts, channel_id)
        if event is not None:
            _add(self.session.honeytokens, event)

    def prompt(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        _add(self.session.prompts, prompt_event(e, ts, channel_id))

    def program_input(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        _add(self.session.program_inputs, program_input(e, ts, channel_id))

    def params(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        enabled = e.get("trap_enabled")
        if isinstance(enabled, bool):
            # once per connection; were there more, one that says "on" is kept
            self.session.trap_enabled = enabled or self.session.trap_enabled is True

    def trap_shown(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        _add(self.session.traps_shown, trap_shown(e, ts, channel_id))

    def trap_followed(self, e: dict[str, Any], ts: float, channel_id: int | None) -> None:
        _add(self.session.traps_followed, trap_followed(e, ts, channel_id))

    def closed(self, e: dict[str, Any], ts: float, _: int | None) -> None:
        s = self.session
        s.closed = True
        s.end = ts
        s.duration = _float(e.get("duration"))
        if s.duration is None and (ms := _float(e.get("duration_ms"))) is not None:
            s.duration = ms / 1000


_HANDLERS = {
    "cowrie.session.connect": _Builder.connect,
    "cowrie.client.version": _Builder.version,
    "cowrie.client.kex": _Builder.kex,
    "cowrie.login.success": _Builder.login,
    "cowrie.login.failed": _Builder.login,
    "mirage.auth.publickey": _Builder.publickey,
    "cowrie.client.fingerprint": _Builder.publickey,
    "mirage.channel.open": _Builder.channel_open,
    "cowrie.command.input": _Builder.command_input,
    "mirage.command.output": _Builder.command_output,
    "cowrie.command.failed": _Builder.command_failed,
    "mirage.input.raw": _Builder.raw,
    "cowrie.client.size": _Builder.size,
    "cowrie.client.var": _Builder.var,
    "cowrie.session.file_download": _Builder.download,
    "cowrie.session.file_download.failed": _Builder.download,
    "mirage.ioc.decoded": _Builder.decoded,
    "mirage.request.rejected": _Builder.rejected,
    "cowrie.direct-tcpip.request": _Builder.direct_tcpip,
    "mirage.transfer.rejected": _Builder.transfer,
    "mirage.injection.suspected": _Builder.injection,
    "mirage.syntax.unsupported": _Builder.unsupported,
    "mirage.llm.call": _Builder.llm_call,
    "mirage.llm.blocked": _Builder.llm_blocked,
    "mirage.log.truncated": _Builder.truncated,
    "mirage.honeytoken.triggered": _Builder.honeytoken,
    "mirage.honeytoken.read": _Builder.honeytoken,
    "mirage.prompt.password": _Builder.prompt,
    "mirage.program.input": _Builder.program_input,
    "mirage.session.params": _Builder.params,
    "mirage.trap.shown": _Builder.trap_shown,
    "mirage.trap.followed": _Builder.trap_followed,
    "cowrie.session.closed": _Builder.closed,
}


def _optional_text(value: Any, limit: int) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


_NOTE = re.compile(r"[0-9a-f]{16}")


def _note(value: Any) -> str | None:
    return value if isinstance(value, str) and _NOTE.fullmatch(value) else None


def token_event(e: dict[str, Any], ts: float, channel_id: int | None) -> TokenEvent | None:
    """A honeytoken event of the log, type-checked and bounded; None without a token
    name (nothing to link it by)."""
    token = e.get("token")
    if not isinstance(token, str) or not token:
        return None
    where = e.get("where")
    if isinstance(where, str):
        where = [where]
    paths = (
        tuple(_text(p, 512) for p in where[:MAX_WHERE] if isinstance(p, str))
        if isinstance(where, list)
        else ()
    )
    used = e["eventid"] == "mirage.honeytoken.triggered"
    accepted = e.get("accepted")
    return TokenEvent(
        ts,
        USED if used else READ,
        token[:128],
        how=_optional_text(e.get("how"), 32) if used else None,
        accepted=accepted if used and isinstance(accepted, bool) else None,
        where=paths,
        user=_optional_text(e.get("user"), 256),
        program=_optional_text(e.get("program"), 128),
        channel=channel_id,
        note=_note(e.get("note")) if used else None,
    )


def prompt_event(e: dict[str, Any], ts: float, channel_id: int | None) -> PromptEvent:
    """A password prompt event of the log, type-checked and bounded: a malformed field
    becomes None (the event itself is kept)."""
    password = e.get("password")
    accepted = e.get("accepted")
    attempt = _int(e.get("attempt"))
    return PromptEvent(
        ts,
        program=_optional_text(e.get("program"), 32),
        user=_optional_text(e.get("user"), 256),
        password=password[:MAX_PROMPT_PASSWORD] if isinstance(password, str) else None,
        accepted=accepted if isinstance(accepted, bool) else None,
        attempt=attempt if attempt is not None and 1 <= attempt <= 1000 else None,
        channel=channel_id,
    )


def program_input(e: dict[str, Any], ts: float, channel_id: int | None) -> ProgramInput:
    """A program input event of the log, type-checked and bounded: a malformed field
    becomes None (the event itself is kept)."""
    return ProgramInput(
        ts,
        channel_id,
        program=_optional_text(e.get("program"), MAX_PROGRAM_NAME),
        input=_optional_text(e.get("input"), MAX_PROGRAM_INPUT),
    )


def trap_shown(e: dict[str, Any], ts: float, channel_id: int | None) -> TrapShown:
    """A trap shown event of the log, type-checked and bounded: a malformed field becomes
    None (the event itself is kept)."""
    return TrapShown(
        ts,
        channel_id,
        variant=_optional_text(e.get("variant"), MAX_TRAP_FIELD),
        technique=_optional_text(e.get("technique"), 32),
        location=_optional_text(e.get("location"), 32),
        token=_optional_text(e.get("token"), 128),
        account=_optional_text(e.get("account"), MAX_TRAP_FIELD),
        path=_optional_text(e.get("path"), MAX_TRAP_PATH),
        note=_note(e.get("note")),
    )


def trap_followed(e: dict[str, Any], ts: float, channel_id: int | None) -> TrapFollowed:
    """A trap followed event of the log, type-checked and bounded (as :func:`trap_shown`)."""
    seconds = _float(e.get("seconds")) if not isinstance(e.get("seconds"), str) else None
    return TrapFollowed(
        ts,
        channel_id,
        token=_optional_text(e.get("token"), 128),
        variant=_optional_text(e.get("variant"), MAX_TRAP_FIELD),
        how=_optional_text(e.get("how"), 32),
        seconds=seconds if seconds is not None and 0 <= seconds <= MAX_TRAP_SECONDS else None,
        note=_note(e.get("note")),
    )


def build_sessions(
    events: Iterable[dict[str, Any]], prefix: str = "", only: Collection[str] | None = None
) -> dict[str, Session]:
    """Group events by session id (only ids starting with ``prefix``, and in the set
    ``only`` if given), in first-seen order. Events without a valid timestamp are skipped.

    Past :data:`MAX_SESSIONS` the session that appeared first is dropped for each new
    one. The ids of the last ``MAX_SESSIONS`` dropped sessions are remembered, so that a
    late event does not bring one back without its beginning."""
    builders: OrderedDict[str, _Builder] = OrderedDict()
    dropped: OrderedDict[str, None] = OrderedDict()
    # One log is written by one program: a mirage session that never got past the
    # login has no mirage-only event, but it is still a mirage session.
    mirage = False
    for event in events:
        if not mirage and event["eventid"].startswith("mirage."):
            mirage = True
        session_id = event["session"][:64]
        if not session_id.startswith(prefix[:64]):
            continue
        if only is not None and session_id not in only:
            continue
        ts = parse_timestamp(event.get("timestamp"))
        if ts is None:
            continue
        builder = builders.get(session_id)
        if builder is None:
            if session_id in dropped:
                continue
            _drop_oldest(builders, dropped)
            builder = builders[session_id] = _Builder(session_id)
        builder.add(event, ts)
    sessions = {}
    for session_id, builder in builders.items():
        session = builder.session
        if mirage:
            session.source = "mirage"
        session.commands.sort(key=lambda c: c.ts)
        sessions[session_id] = session
    return sessions


def _drop_oldest(sessions: OrderedDict[str, Any], dropped: OrderedDict[str, None]) -> str | None:
    """Make room for one more session; the id of the dropped one, if any."""
    if len(sessions) < MAX_SESSIONS:
        return None
    oldest, _ = sessions.popitem(last=False)
    if len(dropped) >= MAX_SESSIONS:
        dropped.popitem(last=False)
    dropped[oldest] = None
    return oldest


# --- honeytokens across sessions ----------------------------------------------------------

_TOKEN_EVENTS = frozenset({"mirage.honeytoken.triggered", "mirage.honeytoken.read"})
_TRAP_EVENTS = frozenset({"mirage.trap.shown", "mirage.trap.followed"})


def honeytoken_sessions(
    events: Iterable[dict[str, Any]], notes: Collection[str] = frozenset()
) -> list[Session]:
    """The sessions of a whole log that read or used a honeytoken, with only what linking
    needs: id, src ip, start and their honeytoken events (one light pass, so that the
    report of one session can name the others without building every session). Sessions
    that showed or used one of the trap ``notes`` are returned too, with those trap
    events (for :func:`note_index`). Bounded like :func:`build_sessions`."""
    seen: OrderedDict[str, list[Any]] = OrderedDict()  # session id -> [start, src_ip]
    dropped: OrderedDict[str, None] = OrderedDict()
    found: dict[str, Session] = {}

    def light(session_id: str) -> Session:
        if session_id not in found:
            found[session_id] = Session(session_id, source="mirage")
        return found[session_id]

    for event in events:
        session_id = event["session"][:64]
        ts = parse_timestamp(event.get("timestamp"))
        if ts is None:
            continue
        eventid = event["eventid"]
        meta = seen.get(session_id)
        if meta is None:
            if session_id in dropped:
                continue
            if (oldest := _drop_oldest(seen, dropped)) is not None:
                found.pop(oldest, None)
            meta = seen[session_id] = [ts, _text(event.get("src_ip"), 64)]
        elif ts < meta[0]:
            meta[0] = ts
        if eventid == "cowrie.session.connect":  # as _Builder.connect
            meta[0], meta[1] = ts, _text(event.get("src_ip"), 64)
        elif eventid in _TOKEN_EVENTS:
            token = token_event(event, ts, _int(event.get("channel_id")))
            if token is not None:
                _add(light(session_id).honeytokens, token)
        elif eventid in _TRAP_EVENTS and _note(event.get("note")) in notes:
            channel_id = _int(event.get("channel_id"))
            if eventid == "mirage.trap.shown":
                _add(light(session_id).traps_shown, trap_shown(event, ts, channel_id))
            else:
                _add(light(session_id).traps_followed, trap_followed(event, ts, channel_id))
    for session_id, session in found.items():
        session.start, session.src_ip = seen[session_id]
    return list(found.values())


TokenIndex = dict[TokenKey, list[Session]]  # token -> sessions that read or used it


def token_index(sessions: Iterable[Session]) -> TokenIndex:
    """Which sessions touched which honeytoken (each session once per token), for the
    tokens some session used: readers are linked to a use, not to each other (every bot
    that runs ``cat /etc/mysql/debian.cnf`` reads the same token). The trap's token is
    told apart by its note (:attr:`TokenEvent.key`): its name is the same for everyone."""
    index: TokenIndex = {}
    used: set[TokenKey] = set()
    for session in sessions:
        for key in dict.fromkeys(e.key for e in session.honeytokens):
            index.setdefault(key, []).append(session)
        used.update(e.key for e in session.honeytokens if e.kind == USED)
    return {key: group for key, group in index.items() if key in used}


# --- trap notes across sessions (M7c) -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NoteShown:
    session: Session
    trap: TrapShown


@dataclass(frozen=True, slots=True)
class NoteUse:
    """The first use of a note's password in one session."""

    session: Session
    ts: float
    how: str | None
    token: str | None


@dataclass(slots=True)
class NoteLink:
    """Who was shown one note and who used its password. The password is unique to the
    connection it was shown in and cannot be guessed, so all of them are one actor."""

    note: str
    shown: NoteShown | None = None  # None: the session that showed it is not in the log
    uses: dict[str, NoteUse] = field(default_factory=dict)  # session id -> use, by time

    @property
    def shown_in(self) -> str | None:
        return None if self.shown is None else self.shown.session.id

    @property
    def size(self) -> int:
        """How many sessions the note connects."""
        return len(self.uses) + (self.shown is not None and self.shown_in not in self.uses)

    def seconds(self, use: NoteUse) -> float | None:
        """Shown -> use; None when unknown (not in the log, or the clock went back)."""
        if self.shown is None or use.ts < self.shown.trap.ts:
            return None
        return use.ts - self.shown.trap.ts


NoteIndex = dict[str, NoteLink]  # note id -> link


def note_uses(session: Session) -> dict[str, NoteUse]:
    """The notes whose password this session used, each with its first use, by time."""
    uses: dict[str, NoteUse] = {}
    used = (e for e in session.honeytokens if e.kind == USED)
    for event in itertools.chain(session.traps_followed, used):
        if event.note is None:
            continue
        first = uses.get(event.note)
        if first is None or event.ts < first.ts:
            uses[event.note] = NoteUse(session, event.ts, event.how, event.token)
    return dict(sorted(uses.items(), key=lambda item: item[1].ts))


def session_notes(session: Session) -> set[str]:
    """Every note the session was shown or used."""
    return {t.note for t in session.traps_shown if t.note is not None} | set(note_uses(session))


def note_index(sessions: Iterable[Session]) -> NoteIndex:
    """The trap notes of a whole log (of :func:`build_sessions` or, for some notes, of
    :func:`honeytoken_sessions`). Events without a note (before M7c) link nothing."""
    index: NoteIndex = {}
    for session in sessions:
        for trap in session.traps_shown:
            if trap.note is None:
                continue
            link = index.setdefault(trap.note, NoteLink(trap.note))
            if link.shown is None or trap.ts < link.shown.trap.ts:
                link.shown = NoteShown(session, trap)
        for note, use in note_uses(session).items():
            index.setdefault(note, NoteLink(note)).uses[session.id] = use
    for link in index.values():
        link.uses = dict(sorted(link.uses.items(), key=lambda item: item[1].ts))
    return index


_PSEUDONYM = re.compile(r"ip-[0-9a-f]{16}")  # mirage logs pseudonymize


def compare_addresses(a: str, b: str) -> str:
    """A remark on two sessions' source addresses. Never a link: NAT puts many attackers
    behind one address, and one attacker may use many."""
    if not a or not b:
        return "source address unknown"
    if bool(_PSEUDONYM.fullmatch(a)) != bool(_PSEUDONYM.fullmatch(b)):
        return "source addresses cannot be compared: one is a pseudonym"
    return "same source address" if a == b else "different source addresses"


# --- features -----------------------------------------------------------------------------

# Separators of simple commands in a line (outside quotes): ; & && || | |& and newlines.
_SEPARATORS = (";", "&&", "||", "|&", "|", "&", "\n")
_SEPARATOR_CHARS = frozenset(";&|\n")
_PLAIN = re.compile(r"[^'\"\\;&|\n]+")  # no quote, escape or separator
_IN_SINGLE = re.compile(r"[^']+")
_IN_DOUBLE = re.compile(r'[^"\\]+')

# Programs whose output tells the attacker what exists (a later command that names
# something new probably read it there).
DISCOVERY = frozenset({
    "ls", "ll", "la", "l", "dir", "find", "locate", "cat", "head", "tail", "less", "more",
    "grep", "ps", "pstree", "top", "netstat", "ss", "lsof", "ip", "ifconfig", "df", "du",
    "lsblk", "mount", "w", "who", "last", "history", "crontab", "docker", "systemctl",
    "service", "env", "printenv", "tree", "file", "stat", "getent", "id", "groups",
    "mysql", "awk", "sed", "sort",
})  # fmt: skip
# Programs that take what the attacker found as an argument.
NAVIGATION = frozenset({
    "cd", "ls", "ll", "la", "cat", "head", "tail", "less", "more", "vi", "vim", "nano",
    "file", "stat", "cp", "mv", "rm", "tar", "unzip", "grep", "chmod", "chown", "strings",
    "mysql", "source", ".", "bash", "sh", "kill", "systemctl", "service", "docker", "find",
    "du", "wc", "md5sum", "sha256sum", "base64", "xxd", "hexdump", "scp", "sudo",
})  # fmt: skip
# Names everyone knows without looking (standard paths, common files).
WELL_KNOWN = frozenset({
    "tmp", "var", "etc", "usr", "bin", "sbin", "lib", "lib64", "home", "root", "dev", "shm",
    "proc", "sys", "opt", "run", "boot", "mnt", "media", "srv", "log", "www", "html", "local",
    "share", "passwd", "shadow", "group", "hosts", "hostname", "cpuinfo", "meminfo",
    "version", "os-release", "issue", "ssh", ".ssh", "authorized_keys", "known_hosts",
    "crontab", "cron.d", ".bashrc", ".bash_history", ".profile", "sshd_config", "resolv.conf",
    "nginx", "mysql", "apache2", "self", "environ", "cmdline", "mounts", "uptime", "loadavg",
    "null", "zero", "urandom", "random", "sudoers", "motd", "spool", "cache", "lib32",
})  # fmt: skip


def split_commands(line: str) -> list[str]:
    """The simple commands of a line, split at separators outside quotes (a small
    scanner, not a bash parser: enough to count payload chains)."""
    return [part for part, _ in split_pipeline(line)]


def split_pipeline(line: str) -> list[tuple[str, str | None]]:
    """Like :func:`split_commands`, with the separator before each simple command
    (``"|"`` means its stdin is the previous command's output)."""
    parts: list[tuple[str, str | None]] = []
    current: list[str] = []  # pieces of the simple command, none empty
    before: str | None = None
    quote: str | None = None
    i = 0
    while i < len(line):
        # runs of ordinary characters in one step (linear time on long lines)
        run = (_PLAIN if quote is None else _IN_SINGLE if quote == "'" else _IN_DOUBLE).match(
            line, i
        )
        if run is not None:
            current.append(run.group())
            i = run.end()
            continue
        ch = line[i]
        if quote is not None:
            current.append(ch)
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < len(line):
                current.append(line[i + 1])
                i += 1
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            current.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < len(line):
            current.extend(line[i : i + 2])
            i += 2
            continue
        separator = (
            next((s for s in _SEPARATORS if line.startswith(s, i)), None)
            if ch in _SEPARATOR_CHARS
            else None
        )
        if separator == "&" and (
            (current and current[-1][-1] in "<>") or line.startswith(">", i + 1)
        ):
            separator = None  # a redirection (2>&1, &>file), not a background job
        if separator is not None:
            parts.append(("".join(current), before))
            current = []
            before = separator
            i += len(separator)
            continue
        current.append(ch)
        i += 1
    parts.append(("".join(current), before))
    return [(p.strip(), sep) for p, sep in parts if p.strip()]


_WRAPPERS = frozenset({"sudo", "nohup", "exec", "busybox", "env", "time"})


def words(command: str) -> list[str]:
    """The words of a simple command, quotes removed (shell rules, no expansion)."""
    try:
        return shlex.split(command)
    except ValueError:  # an unclosed quote
        return [w.strip("'\"") for w in command.split()]


def _command_words(command: str) -> list[str]:
    """The words from the program on (assignments and wrappers like sudo skipped)."""
    parts = words(command)
    for i, word in enumerate(parts):
        if "=" in word.split("/", 1)[0] and not word.startswith("="):
            continue  # VAR=value
        if word in _WRAPPERS:
            continue
        return parts[i:]
    return []


def program_of(command: str) -> str:
    """The program a simple command runs (after ``sudo``/assignments), base name."""
    found = _command_words(command)
    return (PurePosixPath(found[0]).name or found[0]) if found else ""


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Levenshtein distance (stops early once above ``limit``)."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


@dataclass(frozen=True, slots=True)
class Features:
    """What the rules look at (docs/SPEC.md §7). Times in seconds."""

    commands: int
    gaps: tuple[float, ...]  # think time between consecutive input lines
    first_delay: float | None  # login (or connect) -> first input line
    exec_channels: int
    shell_channels: int
    pty_channels: int
    exec_only: bool  # every input line came through an exec channel without a PTY
    first_line_commands: int  # simple commands in the first input line
    # keystrokes (mirage, PTY channels only)
    keystroke_data: bool
    typed_chars: int
    bulk_chars: int  # in pieces of >= bulk_chunk_chars characters (not pasted)
    small_chars: int  # in pieces of <= 3 characters
    paste_chunks: int
    pasted_lines: int
    backspaces: int
    tabs: int
    arrows: int
    resizes: int
    key_delta_cv: float | None  # variability of the gaps between small pieces
    # behaviour
    exploration: tuple[str, ...]  # "ls -> cat config.php"
    retries: tuple[str, ...]  # "sl (not found) -> ls"
    auth_only: bool
    forwarding: bool
    injection: bool
    honeytoken: bool = False  # a honeytoken was used (not only read)
    privilege_attempt: bool = False  # a password was typed at a sudo or su prompt

    @property
    def median_gap(self) -> float | None:
        return statistics.median(self.gaps) if self.gaps else None

    @property
    def gap_cv(self) -> float | None:
        return coefficient_of_variation(self.gaps)


def coefficient_of_variation(values: Iterable[float]) -> float | None:
    data = list(values)
    if len(data) < 2:
        return None
    mean = statistics.fmean(data)
    if mean <= 0:
        return None
    return statistics.pstdev(data) / mean


def extract(session: Session, *, bulk_chunk_chars: int = 10) -> Features:
    commands = [c for c in session.commands if c.input.strip()]
    channels = session.channels.values()
    # Cowrie logs no exec event, only the PTY request (cowrie.client.size): its
    # commands without a PTY count as exec (in the wild nearly all of them are).
    exec_ids = {
        c.id
        for c in channels
        if c.kind == "exec" or (session.source == "cowrie" and c.kind is None and not c.pty)
    }
    pty_ids = {c.id for c in channels if c.pty}
    gaps = []
    for before, after in itertools.pairwise(commands):
        end = before.done if before.done is not None else before.ts
        gaps.append(max(after.ts - end, 0.0))
    login = next((x.ts for x in session.logins if x.success), session.start)
    first_delay = None
    if commands and login is not None:
        first_delay = max(commands[0].ts - login, 0.0)

    typed = [k for k in session.chunks if k.channel in pty_ids and not k.paste]
    small = [k for k in typed if k.length <= 3]
    deltas = [k.delta_ms for k in small if k.delta_ms is not None and 0 < k.delta_ms <= 5000]
    has_shell = bool(session.channels) and not all(c.kind == "exec" for c in channels)
    return Features(
        commands=len(commands),
        gaps=tuple(gaps),
        first_delay=first_delay,
        exec_channels=len(exec_ids),
        shell_channels=sum(c.kind == "shell" for c in channels),
        pty_channels=len(pty_ids),
        exec_only=bool(commands)
        and all(c.channel in exec_ids and c.channel not in pty_ids for c in commands),
        first_line_commands=len(split_commands(commands[0].input)) if commands else 0,
        keystroke_data=session.source == "mirage" and bool(pty_ids),
        typed_chars=sum(k.length for k in typed),
        bulk_chars=sum(k.length for k in typed if k.length >= bulk_chunk_chars),
        small_chars=sum(k.length for k in small),
        paste_chunks=sum(k.paste for k in session.chunks if k.channel in pty_ids),
        pasted_lines=sum(c.pasted for c in commands),
        backspaces=sum(k.backspaces for k in typed),
        tabs=sum(k.tabs for k in typed),
        arrows=sum(k.arrows for k in typed),
        resizes=len(session.resizes),
        key_delta_cv=coefficient_of_variation(deltas) if len(deltas) >= 5 else None,
        exploration=tuple(_exploration(commands)),
        retries=tuple(_retries(commands)),
        auth_only=not commands and not has_shell and not exec_ids,
        forwarding=bool(session.forwards),
        injection=bool(session.injections),
        honeytoken=any(e.kind == USED for e in session.honeytokens),
        privilege_attempt=any(p.program in PRIVILEGE_PROGRAMS for p in session.prompts),
    )


_NAME = re.compile(r"[\w.+-]{2,}")
MAX_SEEN_NAMES = 20_000
MAX_TYPED_LINE = 512  # longer lines are pasted payloads for R4's typing heuristics


def _exploration(commands: list[Command]) -> Iterator[str]:
    """Lines that name something the attacker had not typed before, after a line whose
    output lists things (ls -> cd www2): a decision that depends on earlier output.

    Bots use names they knew beforehand, mostly as absolute paths (cat /var/tmp/.x;
    CyberLab data): an absolute path counts only if a listing showed its directory
    (ls /home -> cat /home/deploy/.bash_history)."""
    seen: set[str] = set()  # names typed before (earlier lines, earlier parts of this line)
    listed: set[str] = set()  # directories named by listing commands of earlier lines
    discovered = False  # an earlier line printed a listing
    found = 0
    for command in commands:
        if len(command.input) > MAX_TYPED_LINE:
            continue  # a pasted payload, not a step read off the screen (and bounded CPU)
        lists = False
        dirs: set[str] = set()
        for part in split_commands(command.input):
            program = program_of(part)
            if discovered and program in NAVIGATION:
                new = _new_names(program, part, seen, listed, command.input)
                if new:
                    found += 1
                    yield f"{program} {new}"
            if program in DISCOVERY and command.output_len != 0:
                lists = True
                dirs.update(_dirs_of(part))
            if len(seen) < MAX_SEEN_NAMES:
                seen.update(_NAME.findall(part))
        # its output is read only after the line ran
        discovered = discovered or lists
        listed |= dirs
        if found >= 10:
            return


def _dirs_of(command: str) -> Iterator[str]:
    for word in _command_words(command)[1:]:
        if word.startswith("/") and not any(ch in word for ch in "*?["):
            yield str(PurePosixPath(word))


def _new_names(
    program: str, command: str, seen: set[str], listed: set[str], line: str
) -> str | None:
    """A name in the arguments that was never typed before (and is not well known).
    A name typed twice in its own line is the attacker's own (cat .s || cp x .s)."""
    args = [w for w in _command_words(command)[1:] if w and not w.startswith(("-", "+"))]
    if program in ("grep", "egrep", "fgrep", "chmod", "chown") and args:
        args = args[1:]  # the pattern, the mode, the owner
    for word in args[:16]:
        if word.startswith(("$", "~", "http://", "https://")) or "=" in word:
            continue
        if any(ch in word for ch in "*?[{"):
            continue  # a pattern, not a name read from the output
        path = PurePosixPath(word)
        if path.is_absolute() and str(path.parent) not in listed:
            continue
        name = path.name
        if (
            _NAME.fullmatch(name)
            and name not in WELL_KNOWN
            and name not in seen
            and line.count(name) == 1
        ):
            return name
    return None


def _retries(commands: list[Command]) -> Iterator[str]:
    """A failed program name corrected in the next line (sl -> ls): a typing human."""
    for before, after in itertools.pairwise(commands):
        if not before.failed:
            continue
        wrong = program_of(before.input[:MAX_TYPED_LINE])
        right = program_of(after.input[:MAX_TYPED_LINE])
        if not wrong or not right or wrong == right or max(len(wrong), len(right)) > 32:
            continue  # a typo of a program name is short
        if edit_distance(wrong, right, 2) <= 2:
            yield f"{wrong} -> {right}"
