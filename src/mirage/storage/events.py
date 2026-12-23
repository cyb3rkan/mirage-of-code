"""Cowrie-compatible JSON Lines event log.

Every event in the system is written through :class:`EventLog` (architecture
rule 5). One event per line, UTF-8, ``json.dumps`` encoded, so attacker data
can never break the line structure.

Writes are serialized with an ``asyncio.Lock`` and the blocking file I/O runs
in a worker thread, so a slow disk never stalls the event loop.

Per-session byte limits are tiered (docs/SPEC.md §6), so a flooding attacker
loses the least valuable data first:

- ``ALWAYS``   session connect/closed: always written.
- ``CRITICAL`` logins, command lines, IOCs: own, higher budget.
- ``NORMAL``   everything else (outputs, LLM calls, channel info): general budget.
- ``RAW``      keystroke timing, window size: dropped first, when the general
  budget passes the lower raw limit.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Self

from mirage.models import EventId, SessionInfo

COMMON_FIELDS = frozenset(
    {"eventid", "timestamp", "session", "src_ip", "src_port", "dst_ip", "dst_port", "sensor"}
)


class Tier(StrEnum):
    ALWAYS = "always"
    CRITICAL = "critical"
    NORMAL = "normal"
    RAW = "raw"


EVENT_TIERS: dict[str, Tier] = {
    EventId.SESSION_CONNECT: Tier.ALWAYS,
    EventId.SESSION_CLOSED: Tier.ALWAYS,
    EventId.LOGIN_SUCCESS: Tier.CRITICAL,
    EventId.LOGIN_FAILED: Tier.CRITICAL,
    EventId.COMMAND_INPUT: Tier.CRITICAL,
    EventId.FILE_DOWNLOAD: Tier.CRITICAL,
    EventId.IOC_DECODED: Tier.CRITICAL,
    EventId.HONEYTOKEN_TRIGGERED: Tier.CRITICAL,
    EventId.HONEYTOKEN_READ: Tier.CRITICAL,
    EventId.PROMPT_PASSWORD: Tier.CRITICAL,
    EventId.PROGRAM_INPUT: Tier.CRITICAL,
    EventId.SESSION_PARAMS: Tier.ALWAYS,
    EventId.TRAP_SHOWN: Tier.CRITICAL,
    EventId.TRAP_FOLLOWED: Tier.CRITICAL,
    EventId.INPUT_RAW: Tier.RAW,
    EventId.CLIENT_SIZE: Tier.RAW,
}


def tier_of(eventid: EventId | str) -> Tier:
    return EVENT_TIERS.get(str(eventid), Tier.NORMAL)


@dataclass(frozen=True, slots=True)
class LogLimits:
    """Per-session byte budgets.

    ``raw_bytes`` and ``session_bytes`` apply to the same general counter
    (RAW + NORMAL events): RAW events stop at ``raw_bytes``, NORMAL events at
    ``session_bytes``. CRITICAL events have their own counter and limit.
    """

    raw_bytes: int
    session_bytes: int
    critical_bytes: int

    def __post_init__(self) -> None:
        if not 0 < self.raw_bytes <= self.session_bytes <= self.critical_bytes:
            raise ValueError("log limits must satisfy 0 < raw <= session <= critical")


@dataclass(slots=True)
class _SessionUsage:
    general: int = 0
    critical: int = 0
    truncated: set[Tier] = field(default_factory=set)


def utc_timestamp(now: datetime | None = None) -> str:
    """ISO-8601 UTC timestamp with microseconds, Cowrie style (``...Z``)."""
    now = now or datetime.now(UTC)
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class EventLog:
    """Append-only JSONL writer with tiered per-session byte limits."""

    def __init__(self, path: Path, *, sensor: str, limits: LogLimits) -> None:
        self._path = Path(path)
        self._sensor = sensor
        self._limits = limits
        self._lock = asyncio.Lock()
        self._fh: BinaryIO | None = None
        self._usage: dict[str, _SessionUsage] = {}

    @property
    def path(self) -> Path:
        return self._path

    async def open(self) -> None:
        if self._fh is not None:
            return
        await asyncio.to_thread(self._path.parent.mkdir, parents=True, exist_ok=True)
        self._fh = await asyncio.to_thread(self._path.open, "ab")

    async def close(self) -> None:
        async with self._lock:
            if self._fh is not None:
                await asyncio.to_thread(self._fh.close)
                self._fh = None

    async def __aenter__(self) -> Self:
        await self.open()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    def build(
        self, eventid: EventId | str, session: SessionInfo | None, fields: dict[str, Any]
    ) -> dict[str, Any]:
        """Build the event record (pure function, no I/O)."""
        clash = COMMON_FIELDS.intersection(fields)
        if clash:
            raise ValueError(f"event fields override common fields: {sorted(clash)}")
        record: dict[str, Any] = {"eventid": str(eventid), "timestamp": utc_timestamp()}
        if session is not None:
            record.update(
                session=session.session,
                src_ip=session.src_ip,
                src_port=session.src_port,
                dst_ip=session.dst_ip,
                dst_port=session.dst_port,
            )
        record["sensor"] = self._sensor
        record.update(fields)
        return record

    @staticmethod
    def encode(record: dict[str, Any]) -> bytes:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str)
        return (line + "\n").encode("utf-8")

    def _limit_for(self, tier: Tier) -> int:
        if tier is Tier.RAW:
            return self._limits.raw_bytes
        if tier is Tier.CRITICAL:
            return self._limits.critical_bytes
        return self._limits.session_bytes

    async def emit(
        self, eventid: EventId | str, session: SessionInfo | None = None, **fields: Any
    ) -> bool:
        """Write one event. Returns False if it was dropped by a session byte limit."""
        data = self.encode(self.build(eventid, session, fields))
        tier = tier_of(eventid)
        sid = session.session if session is not None else None

        async with self._lock:
            if self._fh is None:
                raise RuntimeError("EventLog is not open")

            usage = self._usage.setdefault(sid, _SessionUsage()) if sid is not None else None
            written = True

            if usage is not None and tier is not Tier.ALWAYS:
                used = usage.critical if tier is Tier.CRITICAL else usage.general
                limit = self._limit_for(tier)
                if used + len(data) > limit:
                    written = False
                    if tier in usage.truncated:
                        data = b""
                    else:
                        # Write a marker once per tier instead of the event.
                        usage.truncated.add(tier)
                        data = self.encode(
                            self.build(
                                EventId.LOG_TRUNCATED,
                                session,
                                {"tier": str(tier), "limit_bytes": limit},
                            )
                        )

            if data:
                await asyncio.to_thread(self._write, data)
                if usage is not None and written:
                    if tier is Tier.CRITICAL:
                        usage.critical += len(data)
                    elif tier is not Tier.ALWAYS:
                        usage.general += len(data)

            if sid is not None and str(eventid) == EventId.SESSION_CLOSED:
                self._usage.pop(sid, None)

        return written

    def _write(self, data: bytes) -> None:
        assert self._fh is not None  # noqa: S101 - guarded by emit()
        self._fh.write(data)
        self._fh.flush()
