import asyncio
import json
import re
from datetime import UTC, datetime

import pytest

from mirage.models import EventId, SessionInfo
from mirage.storage.events import EventLog, LogLimits, Tier, tier_of, utc_timestamp

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
BIG = LogLimits(raw_bytes=10_000_000, session_bytes=10_000_000, critical_bytes=10_000_000)


def read_events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def session():
    return SessionInfo.new("203.0.113.7", 51234, "127.0.0.1", 2222)


async def test_event_has_cowrie_common_fields(tmp_path, session):
    path = tmp_path / "logs" / "mirage.json"
    async with EventLog(path, sensor="s1", limits=BIG) as log:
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
    async with EventLog(path, sensor="s", limits=BIG) as log:
        await log.emit(EventId.COMMAND_INPUT, session, input=nasty, route="not_found")

    events = read_events(path)
    assert len(events) == 1
    assert events[0]["input"] == nasty  # stored losslessly, unicode kept


async def test_concurrent_emits_produce_valid_lines(tmp_path, session):
    path = tmp_path / "mirage.json"
    async with EventLog(path, sensor="s", limits=BIG) as log:
        await asyncio.gather(
            *(log.emit(EventId.COMMAND_INPUT, session, input=f"cmd {i}") for i in range(200))
        )
    events = read_events(path)
    assert sorted(e["input"] for e in events) == sorted(f"cmd {i}" for i in range(200))


async def test_appends_across_reopen(tmp_path, session):
    path = tmp_path / "mirage.json"
    for _ in range(2):
        async with EventLog(path, sensor="s", limits=BIG) as log:
            await log.emit(EventId.SESSION_CONNECT, session, protocol="ssh")
    assert len(read_events(path)) == 2


async def test_common_fields_cannot_be_overridden(tmp_path, session):
    async with EventLog(tmp_path / "m.json", sensor="s", limits=BIG) as log:
        with pytest.raises(ValueError, match="src_ip"):
            await log.emit(EventId.COMMAND_INPUT, session, src_ip="1.2.3.4")


async def test_emit_before_open_fails(tmp_path, session):
    log = EventLog(tmp_path / "m.json", sensor="s", limits=BIG)
    with pytest.raises(RuntimeError, match="not open"):
        await log.emit(EventId.SESSION_CONNECT, session)


# --- tiered limits ---------------------------------------------------------------


def test_event_tiers():
    assert tier_of(EventId.SESSION_CONNECT) is Tier.ALWAYS
    assert tier_of(EventId.SESSION_CLOSED) is Tier.ALWAYS
    assert tier_of(EventId.LOGIN_FAILED) is Tier.CRITICAL
    assert tier_of(EventId.LOGIN_SUCCESS) is Tier.CRITICAL
    assert tier_of(EventId.COMMAND_INPUT) is Tier.CRITICAL
    assert tier_of(EventId.FILE_DOWNLOAD) is Tier.CRITICAL
    assert tier_of(EventId.INPUT_RAW) is Tier.RAW
    assert tier_of(EventId.COMMAND_OUTPUT) is Tier.NORMAL
    assert tier_of(EventId.LLM_CALL) is Tier.NORMAL
    assert tier_of("cowrie.some.unknown") is Tier.NORMAL


@pytest.mark.parametrize(
    ("raw", "session_", "critical"),
    [(0, 10, 10), (20, 10, 30), (10, 30, 20)],
)
def test_log_limits_must_be_ordered(raw, session_, critical):
    with pytest.raises(ValueError, match="raw <= session <= critical"):
        LogLimits(raw_bytes=raw, session_bytes=session_, critical_bytes=critical)


TIERED = LogLimits(raw_bytes=2_000, session_bytes=6_000, critical_bytes=12_000)


async def test_raw_dropped_first_then_outputs(tmp_path, session):
    path = tmp_path / "m.json"
    async with EventLog(path, sensor="s", limits=TIERED) as log:
        await log.emit(EventId.SESSION_CONNECT, session, protocol="ssh")
        # Phase 1: flood raw events until they are cut at the raw limit.
        raw = [await log.emit(EventId.INPUT_RAW, session, len=1) for _ in range(100)]
        assert raw.count(False) > 0
        # Outputs still have room between the raw limit and the session limit.
        assert await log.emit(EventId.COMMAND_OUTPUT, session, output_len=1) is True
        # Phase 2: flood outputs until they are cut at the session limit.
        out = [await log.emit(EventId.COMMAND_OUTPUT, session, input="x" * 50) for _ in range(100)]
        assert out.count(False) > 0
        # Command lines and logins have their own budget and still get through.
        assert await log.emit(EventId.COMMAND_INPUT, session, input="id") is True
        assert await log.emit(EventId.LOGIN_FAILED, session, username="root", password="x")
        await log.emit(EventId.SESSION_CLOSED, session, duration=1.0)

    events = read_events(path)
    markers = [e for e in events if e["eventid"] == "mirage.log.truncated"]
    assert [(m["tier"], m["limit_bytes"]) for m in markers] == [("raw", 2_000), ("normal", 6_000)]
    assert events[0]["eventid"] == "cowrie.session.connect"
    assert events[-1]["eventid"] == "cowrie.session.closed"
    # Raw stops before outputs do: the last raw event precedes the raw marker.
    ids = [e["eventid"] for e in events]
    raw_marker = ids.index("mirage.log.truncated")
    assert "mirage.input.raw" not in ids[raw_marker:]


async def test_critical_budget_is_separate_and_higher(tmp_path, session):
    path = tmp_path / "m.json"
    async with EventLog(path, sensor="s", limits=TIERED) as log:
        results = [
            await log.emit(EventId.COMMAND_INPUT, session, input="y" * 100) for _ in range(200)
        ]
        # The general budget is untouched, so raw events still pass.
        assert await log.emit(EventId.INPUT_RAW, session, len=1) is True
        await log.emit(EventId.SESSION_CLOSED, session, duration=1.0)

    accepted = results.count(True)
    events = read_events(path)
    written = sum(len(json.dumps(e)) for e in events if e["eventid"] == "cowrie.command.input")
    assert accepted > 6_000 // 200  # more than the session budget would allow
    assert written <= 12_000 + 1_000  # bounded by the critical budget
    markers = [e for e in events if e["eventid"] == "mirage.log.truncated"]
    assert [m["tier"] for m in markers] == ["critical"]
    assert events[-1]["eventid"] == "cowrie.session.closed"


async def test_connect_and_closed_always_written(tmp_path, session):
    tiny = LogLimits(raw_bytes=1, session_bytes=1, critical_bytes=1)
    path = tmp_path / "m.json"
    async with EventLog(path, sensor="s", limits=tiny) as log:
        assert await log.emit(EventId.SESSION_CONNECT, session, protocol="ssh") is True
        assert await log.emit(EventId.COMMAND_INPUT, session, input="id") is False
        assert await log.emit(EventId.SESSION_CLOSED, session, duration=0.1) is True
    ids = [e["eventid"] for e in read_events(path)]
    assert ids == ["cowrie.session.connect", "mirage.log.truncated", "cowrie.session.closed"]


async def test_limit_is_per_session(tmp_path):
    a = SessionInfo.new("198.51.100.1", 1, "127.0.0.1", 2222)
    b = SessionInfo.new("198.51.100.2", 2, "127.0.0.1", 2222)
    async with EventLog(tmp_path / "m.json", sensor="s", limits=TIERED) as log:
        for _ in range(100):
            await log.emit(EventId.INPUT_RAW, a, len=1)
        assert await log.emit(EventId.INPUT_RAW, a, len=1) is False
        assert await log.emit(EventId.INPUT_RAW, b, len=1) is True


async def test_session_usage_released_on_close(tmp_path, session):
    async with EventLog(tmp_path / "m.json", sensor="s", limits=TIERED) as log:
        for _ in range(100):
            await log.emit(EventId.INPUT_RAW, session, len=1)
        await log.emit(EventId.SESSION_CLOSED, session, duration=1.0)
        assert log._usage == {}


def test_utc_timestamp_format():
    ts = utc_timestamp(datetime(2026, 12, 10, 8, 30, 0, 123, tzinfo=UTC))
    assert ts == "2026-12-10T08:30:00.000123Z"
