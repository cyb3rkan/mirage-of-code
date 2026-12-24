"""Cowrie-compatible JSON Lines event log.

Every event in the system is written through :class:`EventLog` (architecture
rule 5). One event per line, UTF-8, ``json.dumps`` encoded, so attacker data
can never break the line structure.

Writes are serialized with an ``asyncio.Lock`` and the blocking file I/O runs
in a worker thread, so a slow disk never stalls the event loop. A thread keeps running
when the task that awaits it is cancelled, so the file itself (writing, rotating,
closing) is guarded by a second, threading lock.

The log is rotated before a write that would pass the size limit, or on the first write
of a new UTC day (:mod:`mirage.storage.rotation`). Rotated files are compressed in the
background. A rotation that fails never costs an event: writing goes on in the same file.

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
import logging
import os
import stat
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Self

from mirage.models import EventId, SessionInfo
from mirage.storage import rotation

logger = logging.getLogger(__name__)

ROTATE_RETRY_SECONDS = 60.0  # after a failed rotation (Windows: a reader has the log open)
MAX_PENDING_BYTES = 1_000_000  # events kept in memory while the log cannot be reopened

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
    """Append-only JSONL writer with tiered per-session byte limits and rotation.

    ``rotate_max_bytes`` and ``rotate_daily`` are off by default. ``clock`` gives the
    time of the events and of the rotations.
    """

    def __init__(
        self,
        path: Path,
        *,
        sensor: str,
        limits: LogLimits,
        rotate_max_bytes: int | None = None,
        rotate_daily: bool = False,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._path = Path(path)
        self._sensor = sensor
        self._limits = limits
        self._rotate_max_bytes = rotate_max_bytes
        self._rotate_daily = rotate_daily
        self._clock = clock
        self._lock = asyncio.Lock()
        self._usage: dict[str, _SessionUsage] = {}
        # Everything below is used by worker threads, under this lock
        self._io = threading.Lock()
        self._opened = False
        self._fh: BinaryIO | None = None  # None while opened: reopening failed
        self._mode: int | None = None  # permissions a new file takes over from the last
        self._day: date | None = None  # UTC day of the events in the file, None if empty
        self._pending = b""
        self._retry_at = 0.0
        self._warned = False
        self._compressor: ThreadPoolExecutor | None = None
        self._queued: set[Path] = set()  # files waiting for it

    @property
    def path(self) -> Path:
        return self._path

    async def open(self) -> None:
        await asyncio.to_thread(self._open)

    async def close(self) -> None:
        """Close the log and wait for the running compressions."""
        async with self._lock:
            await asyncio.to_thread(self._close)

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
        record: dict[str, Any] = {
            "eventid": str(eventid),
            "timestamp": utc_timestamp(self._clock()),
        }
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
            if not self._opened:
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

    # --- the file (worker threads) ---

    def _open(self) -> None:
        with self._io:
            if self._opened:
                return
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._open_file()
            self._opened = True
            self._compressor = ThreadPoolExecutor(1, thread_name_prefix="log-compress")
            if self._rotate_max_bytes is not None or self._rotate_daily:
                self._compress_rotated()

    def _close(self) -> None:
        with self._io:
            compressor, self._compressor = self._compressor, None
            was_open, self._opened = self._opened, False
            try:
                if was_open and self._pending:
                    if self._fh is None:
                        self._open_file()
                    self._append(b"")
            finally:
                fh, self._fh, self._day = self._fh, None, None
                try:
                    if fh is not None:
                        fh.close()
                finally:
                    if compressor is not None:
                        compressor.shutdown(wait=True)

    def _open_file(self) -> None:
        mode = self._mode
        opener = None if mode is None else (lambda path, flags: os.open(path, flags, mode))
        fh = open(self._path, "ab", opener=opener)  # noqa: SIM115 - closed by _close/_rotate
        info = os.fstat(fh.fileno())
        if self._day is None and info.st_size:  # known already after a failed rotation
            self._day = datetime.fromtimestamp(info.st_mtime, UTC).date()
        self._fh = fh

    def _write(self, data: bytes) -> None:
        with self._io:
            if not self._opened:  # the emit was cancelled and the log closed since
                raise RuntimeError("EventLog is not open")
            now = self._clock()
            if self._fh is not None and self._rotation_due(self._fh, len(data), now):
                self._rotate(self._fh, now)
            if self._fh is None:
                try:
                    self._open_file()
                except OSError as exc:  # e.g. no file descriptor left: the next write retries
                    if len(self._pending) + len(data) > MAX_PENDING_BYTES:
                        raise
                    self._warn("cannot reopen the event log, keeping events in memory: %s", exc)
                    self._pending += data
                    return
            self._append(data)
            if self._day is None:
                self._day = now.astimezone(UTC).date()

    def _append(self, data: bytes) -> None:
        assert self._fh is not None  # noqa: S101 - opened by the caller
        data, self._pending = self._pending + data, b""
        self._fh.write(data)
        self._fh.flush()

    def _rotation_due(self, fh: BinaryIO, size: int, now: datetime) -> bool:
        if self._rotate_max_bytes is None and not self._rotate_daily:
            return False
        current = os.fstat(fh.fileno()).st_size
        if not current or time.monotonic() < self._retry_at:
            return False
        if self._rotate_max_bytes is not None and current + size > self._rotate_max_bytes:
            return True
        return self._rotate_daily and self._day not in (None, now.astimezone(UTC).date())

    def _rotate(self, fh: BinaryIO, now: datetime) -> None:
        """Close and rename the file; :meth:`_write` opens the new one (or, if the rename
        failed, the same one again)."""
        try:
            fh.flush()  # what an earlier failed write (disk full) left in the buffer
        except OSError:
            return
        self._mode = stat.S_IMODE(os.fstat(fh.fileno()).st_mode)
        self._fh = None
        fh.close()
        try:
            rotation.rotate(self._path, now)
        except OSError as exc:
            self._retry_at = time.monotonic() + ROTATE_RETRY_SECONDS
            self._warn("cannot rotate the event log, writing on in the same file: %s", exc)
            return
        self._warned = False
        self._day = None
        self._compress_rotated()

    def _warn(self, message: str, exc: OSError) -> None:
        """One warning per series of failures, not one per retry."""
        logger.log(logging.DEBUG if self._warned else logging.WARNING, message, exc)
        self._warned = True

    def _compress_rotated(self) -> None:
        """The file just rotated, and those a crash or a full disk left uncompressed."""
        try:
            files = rotation.rotated_files(self._path)
        except OSError as exc:  # no reason not to log
            logger.warning("cannot look for uncompressed logs: %s", exc)
            return
        for file in files:
            if not rotation.is_compressed(file) and file not in self._queued:
                self._compress(file)

    def _compress(self, file: Path) -> None:
        assert self._compressor is not None  # noqa: S101 - set by _open
        try:
            job = self._compressor.submit(_compress, file)
            self._queued.add(file)
            job.add_done_callback(lambda _: self._queued.discard(file))
        except RuntimeError as exc:  # no thread to be had: the next start compresses it
            logger.warning("cannot compress %s now: %s", file.name, exc)


def _compress(file: Path) -> None:
    try:
        rotation.compress(file)
    except OSError as exc:  # stays readable as it is; the next start tries again
        logger.warning("cannot compress %s: %s", file.name, exc)
