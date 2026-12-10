"""Shared data types used across layers (ssh, engine, storage, analysis)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from enum import StrEnum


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
