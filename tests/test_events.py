import asyncio
import json
import re
from datetime import UTC, datetime

import pytest

from mirage.models import EventId, SessionInfo
from mirage.storage.events import EventLog, utc_timestamp

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")


def read_events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def session():
    return SessionInfo.new("203.0.113.7", 51234, "127.0.0.1", 2222)


async def test_event_has_cowrie_common_fields(tmp_path, session):
    path = tmp_path / "logs" / "mirage.json"
    async with EventLog(path, sensor="s1", max_bytes_per_session=100_000) as log:
        await log.emit(EventId.SESSION_CONNECT, session, protocol="ssh")

    (event,) = read_events(path)
    assert event["eventid"] == "cowrie.session.connect"
    assert TS_RE.match(event["timestamp"])
    assert event["session"] == session.session
    assert len(session.session) == 12
    assert event["src_ip"] == "203.0.113.7"
    assert event["src_port"] == 51234
    assert event["dst_ip"] == "127.0.0.1"
    assert event["dst_port"] == 2222
    assert event["sensor"] == "s1"
    assert event["protocol"] == "ssh"


async def test_attacker_data_cannot_break_lines(tmp_path, session):
    path = tmp_path / "mirage.json"
    nasty = 'ls\n{"eventid":"forged"}\r\x1b[2J şifre'
    async with EventLog(path, sensor="s", max_bytes_per_session=100_000) as log:
        await log.emit(EventId.COMMAND_INPUT, session, input=nasty, route="not_found")

    events = read_events(path)
    assert len(events) == 1
    assert events[0]["input"] == nasty  # stored losslessly, unicode kept


async def test_concurrent_emits_produce_valid_lines(tmp_path, session):
    path = tmp_path / "mirage.json"
    async with EventLog(path, sensor="s", max_bytes_per_session=10_000_000) as log:
        await asyncio.gather(
            *(log.emit(EventId.COMMAND_INPUT, session, input=f"cmd {i}") for i in range(200))
        )
    events = read_events(path)
    assert sorted(e["input"] for e in events) == sorted(f"cmd {i}" for i in range(200))


async def test_appends_across_reopen(tmp_path, session):
    path = tmp_path / "mirage.json"
    for _ in range(2):
        async with EventLog(path, sensor="s", max_bytes_per_session=100_000) as log:
            await log.emit(EventId.SESSION_CONNECT, session, protocol="ssh")
    assert len(read_events(path)) == 2


async def test_common_fields_cannot_be_overridden(tmp_path, session):
    async with EventLog(tmp_path / "m.json", sensor="s", max_bytes_per_session=100_000) as log:
        with pytest.raises(ValueError, match="src_ip"):
            await log.emit(EventId.COMMAND_INPUT, session, src_ip="1.2.3.4")


async def test_emit_before_open_fails(tmp_path, session):
    log = EventLog(tmp_path / "m.json", sensor="s", max_bytes_per_session=100_000)
    with pytest.raises(RuntimeError, match="not open"):
        await log.emit(EventId.SESSION_CONNECT, session)


async def test_session_byte_limit_truncates_once(tmp_path, session):
    path = tmp_path / "m.json"
    async with EventLog(path, sensor="s", max_bytes_per_session=2_000) as log:
        await log.emit(EventId.SESSION_CONNECT, session, protocol="ssh")
        results = [
            await log.emit(EventId.INPUT_RAW, session, len=1, ts_delta_ms=10) for _ in range(100)
        ]
        await log.emit(EventId.SESSION_CLOSED, session, duration=1.0)

    events = read_events(path)
    ids = [e["eventid"] for e in events]
    assert results.count(False) > 0
    assert ids.count("mirage.log.truncated") == 1
    assert ids[0] == "cowrie.session.connect"
    assert ids[-1] == "cowrie.session.closed"  # always kept
    truncated = next(e for e in events if e["eventid"] == "mirage.log.truncated")
    assert truncated["limit_bytes"] == 2_000


async def test_limit_is_per_session(tmp_path):
    a = SessionInfo.new("198.51.100.1", 1, "127.0.0.1", 2222)
    b = SessionInfo.new("198.51.100.2", 2, "127.0.0.1", 2222)
    path = tmp_path / "m.json"
    async with EventLog(path, sensor="s", max_bytes_per_session=2_000) as log:
        for _ in range(100):
            await log.emit(EventId.INPUT_RAW, a, len=1)
        assert await log.emit(EventId.INPUT_RAW, b, len=1) is True


async def test_session_counter_released_on_close(tmp_path, session):
    async with EventLog(tmp_path / "m.json", sensor="s", max_bytes_per_session=2_000) as log:
        for _ in range(100):
            await log.emit(EventId.INPUT_RAW, session, len=1)
        await log.emit(EventId.SESSION_CLOSED, session, duration=1.0)
        assert log._session_bytes == {}
        assert log._truncated == set()


def test_utc_timestamp_format():
    ts = utc_timestamp(datetime(2026, 12, 10, 8, 30, 0, 123, tzinfo=UTC))
    assert ts == "2026-12-10T08:30:00.000123Z"
