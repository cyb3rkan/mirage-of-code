"""Shared data types used across layers (ssh, engine, storage, analysis)."""

from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal


class EventId(StrEnum):
    """Event identifiers written to the JSONL log (docs/SPEC.md §6).

    ``cowrie.*`` names and their fields mirror Cowrie so that Cowrie tooling
    and public Cowrie datasets can be read by the same analysis code.
    """

    SESSION_CONNECT = "cowrie.session.connect"
    SESSION_CLOSED = "cowrie.session.closed"
    CLIENT_VERSION = "cowrie.client.version"
    CLIENT_SIZE = "cowrie.client.size"
    CLIENT_VAR = "cowrie.client.var"
    LOGIN_SUCCESS = "cowrie.login.success"
    LOGIN_FAILED = "cowrie.login.failed"
    DIRECT_TCPIP_REQUEST = "cowrie.direct-tcpip.request"
    COMMAND_INPUT = "cowrie.command.input"
    FILE_DOWNLOAD = "cowrie.session.file_download"

    AUTH_PUBLICKEY = "mirage.auth.publickey"
    CHANNEL_OPEN = "mirage.channel.open"
    REQUEST_REJECTED = "mirage.request.rejected"
    COMMAND_OUTPUT = "mirage.command.output"
    INPUT_RAW = "mirage.input.raw"
    IOC_DECODED = "mirage.ioc.decoded"
    TRANSFER_REJECTED = "mirage.transfer.rejected"
    LLM_CALL = "mirage.llm.call"
    LLM_BLOCKED = "mirage.llm.blocked"
    INJECTION_SUSPECTED = "mirage.injection.suspected"
    LOG_TRUNCATED = "mirage.log.truncated"
    CONNECTION_DROPPED = "mirage.connection.dropped"  # MaxStartups / connection limit summary
    SYNTAX_UNSUPPORTED = "mirage.syntax.unsupported"  # valid bash mirage does not model
    # A honeytoken was used (login, mysql, a command) or shown (docs/SPEC.md §11 M6).
    HONEYTOKEN_TRIGGERED = "mirage.honeytoken.triggered"
    HONEYTOKEN_READ = "mirage.honeytoken.read"
    # A password typed at a program's prompt (sudo, su, mysql -p): the only place it
    # is logged (never in mirage.input.raw), docs/SPEC.md §11 M6b.
    PROMPT_PASSWORD = "mirage.prompt.password"  # noqa: S105 - an event name
    PROGRAM_INPUT = "mirage.program.input"  # a line typed to a program (mysql>)
    # The hidden-text trap for LLM agents (docs/SPEC.md §11 M7): whether it is on for
    # this connection, when the login banner carried it, when its token was used.
    SESSION_PARAMS = "mirage.session.params"
    TRAP_SHOWN = "mirage.trap.shown"
    TRAP_FOLLOWED = "mirage.trap.followed"


class Route(StrEnum):
    """Which part of the engine answered a command."""

    BUILTIN = "builtin"
    STATIC = "static"
    VFS = "vfs"
    HANDLER = "handler"
    PREGEN = "pregen"
    LLM = "llm"
    NOT_FOUND = "not_found"
    BLOCKED = "blocked"
    ECHO = "echo"  # M1 placeholder: the line is echoed back (no engine yet)
    # The program exists in the persona but nothing answers these arguments yet; the
    # LLM may (M3b: mirage.engine.llmpolicy decides, PENDING until then).
    PENDING = "pending"
    # Same, but the LLM must never answer it (files, stdin, interactive, network...):
    # the output stays empty.
    UNMODELLED = "unmodelled"


STDOUT = 1
STDERR = 2
# Not a stream: a pause of float(text) seconds (sleep), in output order. The SSH
# layer waits it out; everything after it is shown only then.
DELAY = -1
# Not a stream either: terminal bytes written as they are (bash's PS0 before a command).
RAW = -2
# Not a chunk: sent straight to the sink while a command waits on something slow (the
# LLM). The sink watches the terminal and raises Interrupted on Ctrl+C; the caller
# cancels the call when the wait is over. A sink may also just return (no watching).
WATCH = -3

# Where the output of an input line goes while it runs: (fd, text) chunks in order,
# STDOUT/STDERR, DELAY (the sink waits; raising Interrupted stops the rest of the
# line), RAW and WATCH. The SSH session is the sink of the engine (docs/SPEC.md §5.3).
Sink = Callable[[int, str], Awaitable[None]]


class Interrupted(Exception):
    """Raised by a sink: the terminal interrupted the running command (Ctrl+C).

    ``echo``: the terminal shows ``^C`` (a running command, ECHOCTL). False when the
    program had turned echo off and showed the interruption itself (a password
    prompt: sudo prints a new line, no ``^C``).
    """

    def __init__(self, *, echo: bool = True) -> None:
        super().__init__()
        self.echo = echo


@dataclass(frozen=True, slots=True)
class ReadRequest:
    """A program reads one line from the terminal (sudo's password, ``mysql>``).

    ``echo``: "hidden" (password, nothing shown), "stars" (sudo-rs pwfeedback: ``*``
    per key) or "line" (normal echo and line editing). ``timeout``: seconds without a
    complete line before the program gives up (sudo: 300), None for none (the
    session's idle timeout still applies). ``interrupt``: Ctrl+C ends the read
    ("end") or is ignored ("ignore": mysql's password prompt).
    """

    echo: Literal["hidden", "stars", "line"] = "hidden"
    timeout: float | None = None
    interrupt: Literal["end", "ignore"] = "end"
    # the events the program queued before this read: the SSH layer writes them
    # now (a long mysql> session or three sudo tries are logged as they happen)
    events: tuple[tuple[str, dict[str, object]], ...] = ()


@dataclass(frozen=True, slots=True)
class LineInput:
    """What a ReadRequest got: ``text`` (without the newline) when ``end`` is "line"."""

    end: Literal["line", "eof", "interrupt", "timeout"]
    text: str = ""


# Reads a line from the terminal for a running program (the SSH session; tests fake it).
Reader = Callable[[ReadRequest], Awaitable[LineInput]]


@dataclass(frozen=True, slots=True)
class CommandResult:
    """What one command line printed, in order, and how it ended."""

    chunks: tuple[tuple[int, str], ...]  # (STDOUT | STDERR, text) or (DELAY, seconds)
    exit_status: int
    route: Route
    end_session: bool = False  # exit / logout
    exit_signal: str | None = None  # the shell was killed ("KILL"): no "logout"
    # The line is incomplete (open quote, trailing |): show PS2 and read more.
    continuation: bool = False
    interrupted: bool = False  # Ctrl+C during a pause stopped the rest of the line
    interrupt_echo: bool = True  # the terminal shows ^C (False: the program showed it)
    events: tuple[tuple[str, dict[str, object]], ...] = ()  # (EventId, fields) to log

    @property
    def text(self) -> str:
        """Everything as a terminal shows it (stdout and stderr interleaved)."""
        return "".join(text for fd, text in self.chunks if fd in (STDOUT, STDERR))

    @property
    def delay(self) -> float:
        """Seconds the command line sleeps in total."""
        return sum(float(text) for fd, text in self.chunks if fd == DELAY)

    @property
    def stdout(self) -> str:
        return "".join(text for fd, text in self.chunks if fd == STDOUT)

    @property
    def stderr(self) -> str:
        return "".join(text for fd, text in self.chunks if fd == STDERR)


@dataclass(frozen=True, slots=True)
class ShellContext:
    """How the attacker's shell was started (the SSH layer fills this in)."""

    username: str
    mode: Literal["interactive", "login", "exec"]  # PTY shell / shell without PTY / exec
    src_ip: str = "0.0.0.0"  # noqa: S104 - attacker address, not a bind address
    src_port: int = 0
    dst_ip: str = "0.0.0.0"  # noqa: S104
    term: str | None = None
    width: int = 80
    height: int = 24
    # the SSH connection (SessionInfo.session): its channels share one LLM budget
    connection: str | None = None
    # the password this SSH login was accepted with: sudo asks for it (persona rule:
    # the account's own password). Never logged or shown; repr hides it.
    password: str | None = field(default=None, repr=False)


def new_session_id() -> str:
    """Short random session id (12 hex chars, same shape as Cowrie's)."""
    return secrets.token_hex(6)


@dataclass(frozen=True, slots=True)
class SessionInfo:
    """Connection-level identity of a session (one session = one TCP connection)."""

    session: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    @classmethod
    def new(cls, src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> SessionInfo:
        return cls(new_session_id(), src_ip, src_port, dst_ip, dst_port)
