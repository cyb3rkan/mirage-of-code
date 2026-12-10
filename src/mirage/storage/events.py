"""Cowrie-compatible JSON Lines event log.

Every event in the system is written through :class:`EventLog` (architecture
rule 5). One event per line, UTF-8, ``json.dumps`` encoded, so attacker data
can never break the line structure.

Writes are serialized with an ``asyncio.Lock`` and the blocking file I/O runs
in a worker thread, so a slow disk never stalls the event loop.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Self

from mirage.models import EventId, SessionInfo

COMMON_FIELDS = frozenset(
    {"eventid", "timestamp", "session", "src_ip", "src_port", "dst_ip", "dst_port", "sensor"}
)

# Events that are always written, even after a session hit its byte limit.
ALWAYS_KEPT = frozenset({EventId.SESSION_CONNECT, EventId.SESSION_CLOSED})


def utc_timestamp(now: datetime | None = None) -> str:
    """ISO-8601 UTC timestamp with microseconds, Cowrie style (``...Z``)."""
    now = now or datetime.now(UTC)
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class EventLog:
    """Append-only JSONL writer with a per-session byte limit."""

    def __init__(self, path: Path, *, sensor: str, max_bytes_per_session: int) -> None:
        self._path = Path(path)
        self._sensor = sensor
        self._max_bytes = max_bytes_per_session
        self._lock = asyncio.Lock()
        self._fh: BinaryIO | None = None
        self._session_bytes: dict[str, int] = {}
        self._truncated: set[str] = set()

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

    async def emit(
        self, eventid: EventId | str, session: SessionInfo | None = None, **fields: Any
    ) -> bool:
        """Write one event. Returns False if it was dropped by the session byte limit."""
        data = self.encode(self.build(eventid, session, fields))
        sid = session.session if session is not None else None

        async with self._lock:
            if self._fh is None:
                raise RuntimeError("EventLog is not open")

            written = True
            if sid is not None and eventid not in ALWAYS_KEPT:
                used = self._session_bytes.get(sid, 0)
                if used + len(data) > self._max_bytes:
                    written = False
                    if sid in self._truncated:
                        data = b""
                    else:
                        # Write the truncation marker once, instead of the event.
                        self._truncated.add(sid)
                        data = self.encode(
                            self.build(
                                EventId.LOG_TRUNCATED, session, {"limit_bytes": self._max_bytes}
                            )
                        )

            if data:
                await asyncio.to_thread(self._write, data)
                if sid is not None:
                    self._session_bytes[sid] = self._session_bytes.get(sid, 0) + len(data)

            if sid is not None and eventid == EventId.SESSION_CLOSED:
                self._session_bytes.pop(sid, None)
                self._truncated.discard(sid)

        return written

    def _write(self, data: bytes) -> None:
        assert self._fh is not None  # noqa: S101 - guarded by emit()
        self._fh.write(data)
        self._fh.flush()
