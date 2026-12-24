"""Log rotation, reading a rotated series, retention and pseudonyms (docs/SPEC.md §11 M8a)."""

import asyncio
import gzip
import json
import os
import re
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from typer.testing import CliRunner

from mirage import cli
from mirage.analysis import features
from mirage.analysis.features import build_sessions, honeytoken_sessions, read_series
from mirage.models import EventId, SessionInfo
from mirage.storage import events as events_module
from mirage.storage import rotation
from mirage.storage.events import EventLog, LogLimits

BIG = LogLimits(raw_bytes=10_000_000, session_bytes=10_000_000, critical_bytes=10_000_000)
SESSION = SessionInfo.new("203.0.113.7", 51234, "127.0.0.1", 2222)
SECRET = bytes(range(32))
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX only")
runner = CliRunner()


class Clock:
    def __init__(self, now=datetime(2026, 12, 23, 10, tzinfo=UTC)):
        self.now = now

    def __call__(self):
        return self.now


def make_log(path, **kwargs):
    return EventLog(path, sensor="s", limits=BIG, **kwargs)


async def command(log, text):
    return await log.emit(EventId.COMMAND_INPUT, SESSION, input=text)


def no_damage(file, exc):
    raise AssertionError(f"{file}: {exc}")


def inputs(path, on_error=no_damage):
    return [e.get("input") for e in read_series(path, on_error)]


def names(directory):
    return sorted(p.name for p in directory.iterdir())


def rotated_name(path, days_ago=0.0, suffix=".gz"):
    at = datetime.now(UTC) - timedelta(days=days_ago)
    return path.with_name(f"{path.stem}-{at:%Y%m%dT%H%M%S%f}Z{path.suffix}{suffix}")


def event(eventid="cowrie.command.input", session="s1", second=0, **fields):
    record = {
        "eventid": eventid,
        "timestamp": f"2026-12-01T10:{second // 60:02d}:{second % 60:02d}.000000Z",
        "session": session,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.1",
        "sensor": "s",
    }
    return record | fields


def write(file, *records):
    lines = b"".join(
        r if isinstance(r, bytes) else json.dumps(r, ensure_ascii=False).encode() + b"\n"
        for r in records
    )
    file.write_bytes(gzip.compress(lines) if file.suffix == ".gz" else lines)
    return file


def read_gz(file):
    return [json.loads(line) for line in gzip.decompress(file.read_bytes()).splitlines()]


# --- rotation -------------------------------------------------------------------------------


async def test_no_rotation_by_default(tmp_path):
    clock = Clock()
    async with make_log(tmp_path / "m.json", clock=clock) as log:
        for i in range(20):
            clock.now += timedelta(days=1)
            await command(log, f"c{i}")
    assert names(tmp_path) == ["m.json"]


async def test_size_rotation(tmp_path):
    path = tmp_path / "m.json"
    clock = Clock()
    record = make_log(path, clock=clock).build(EventId.COMMAND_INPUT, SESSION, {"input": "c0"})
    size = len(EventLog.encode(record))
    async with make_log(path, rotate_max_bytes=3 * size, clock=clock) as log:
        for i in range(9):  # exactly three to a file, no clock tick between the rotations
            assert await command(log, f"c{i}")
    assert names(tmp_path) == [
        "m-20261223T100000000000Z.json.gz",
        "m-20261223T100000000001Z.json.gz",
        "m.json",
    ]
    assert [len(read_gz(f)) for f in rotation.series(path)] == [3, 3]
    assert inputs(path) == [f"c{i}" for i in range(9)]


async def test_an_event_above_the_limit_is_written_whole(tmp_path):
    path = tmp_path / "m.json"
    async with make_log(path, rotate_max_bytes=10) as log:
        await command(log, "a" * 100)
        await command(log, "b")
    assert inputs(path) == ["a" * 100, "b"]
    assert len(rotation.series(path)) == 1


async def test_daily_rotation(tmp_path):
    path = tmp_path / "m.json"
    clock = Clock(datetime(2026, 12, 23, 23, 59, 59, tzinfo=UTC))
    async with make_log(path, rotate_daily=True, clock=clock) as log:
        await command(log, "old")
        clock.now += timedelta(seconds=1)
        await command(log, "new")
        await command(log, "new2")
    (file,) = rotation.series(path)
    assert file.name == "m-20261224T000000000000Z.json.gz"
    assert [e["input"] for e in read_gz(file)] == ["old"]
    assert inputs(path) == ["old", "new", "new2"]


@pytest.mark.parametrize("age,rotations", [(0, 0), (1, 1)])
async def test_day_of_an_existing_file_is_its_mtime(tmp_path, age, rotations):
    path = write(tmp_path / "m.json", event(input="before"))
    then = datetime.now(UTC) - timedelta(days=age)
    os.utime(path, (then.timestamp(), then.timestamp()))
    # the clock stands still, so that midnight cannot pass during the test
    now = datetime.fromtimestamp(path.stat().st_mtime, UTC) + timedelta(days=age)
    async with make_log(path, rotate_daily=True, clock=Clock(now)) as log:
        await command(log, "after")
    assert len(rotation.series(path)) == rotations
    assert inputs(path) == ["before", "after"]


async def test_concurrent_emits_lose_nothing(tmp_path):
    path = tmp_path / "m.json"
    async with make_log(path, rotate_max_bytes=1000) as log:
        await asyncio.gather(*(command(log, f"c{i}") for i in range(300)))
    found = inputs(path)
    assert sorted(found) == sorted(f"c{i}" for i in range(300))
    assert len(rotation.series(path)) > 20
    assert all(rotation.is_compressed(f) for f in rotation.rotated_files(path))
    assert not [n for n in names(tmp_path) if n.endswith(".tmp")]


async def test_cancelled_emits_do_not_split_or_double_events(tmp_path):
    path = tmp_path / "m.json"
    async with make_log(path, rotate_max_bytes=1000) as log:
        tasks = [asyncio.create_task(command(log, f"c{i}")) for i in range(200)]
        for task in tasks[::3]:
            await asyncio.sleep(0)
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
    done = {f"c{i}" for i, result in enumerate(results) if result is True}
    found = inputs(path)
    assert len(found) == len(set(found)) and done <= set(found)
    raw = b"".join(gzip.decompress(f.read_bytes()) for f in rotation.series(path))
    for line in (raw + path.read_bytes()).splitlines():
        json.loads(line)


async def test_cancelled_write_and_rotation_do_not_overlap(tmp_path, monkeypatch):
    path = tmp_path / "m.json"
    renaming, go_on = threading.Event(), threading.Event()
    real = rotation.rotate

    def slow(*args):
        renaming.set()
        assert go_on.wait(10)
        return real(*args)

    async with make_log(path, rotate_max_bytes=10) as log:
        await command(log, "one")
        monkeypatch.setattr(rotation, "rotate", slow)
        cancelled = asyncio.create_task(command(log, "two"))
        await asyncio.to_thread(renaming.wait, 10)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        monkeypatch.setattr(rotation, "rotate", real)
        third = asyncio.create_task(command(log, "three"))  # its thread waits for the first
        await asyncio.sleep(0.05)
        go_on.set()
        assert await third
    assert inputs(path) == ["one", "two", "three"]


async def test_failed_rename_keeps_writing(tmp_path, monkeypatch, caplog):
    path = tmp_path / "m.json"
    calls = []

    def refuse(*args):
        calls.append(args)
        raise PermissionError("in use")

    clock = Clock()
    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", refuse)
        async with make_log(path, rotate_daily=True, clock=clock) as log:
            await command(log, "c0")
            clock.now += timedelta(days=1)
            for i in range(1, 4):
                await command(log, f"c{i}")
            assert len(calls) == 1  # no retry before ROTATE_RETRY_SECONDS
            log._retry_at = 0.0
            await command(log, "c4")
            assert len(calls) == 2
            assert names(tmp_path) == ["m.json"] and inputs(path) == [f"c{i}" for i in range(5)]
            patch.undo()
            log._retry_at = 0.0  # still due, although the file was written to today
            await command(log, "c5")
    assert len(rotation.series(path)) == 1
    assert inputs(path) == [f"c{i}" for i in range(6)]
    assert len([r for r in caplog.records if "cannot rotate" in r.message]) == 1


@pytest.mark.parametrize("recovers", [True, False])
async def test_failed_reopen_keeps_the_events(tmp_path, monkeypatch, recovers):
    path = tmp_path / "m.json"
    real = EventLog._open_file

    def refuse(self):
        raise OSError("too many open files")

    async with make_log(path, rotate_max_bytes=10) as log:
        await command(log, "c0")
        monkeypatch.setattr(EventLog, "_open_file", refuse)
        assert await command(log, "c1")
        assert await command(log, "c2")
        monkeypatch.setattr(events_module, "MAX_PENDING_BYTES", 10)
        with pytest.raises(OSError, match="too many"):  # bounded
            await command(log, "lost")
        monkeypatch.setattr(EventLog, "_open_file", real)
        if recovers:
            await command(log, "c3")
        # else: close() writes them
    assert inputs(path) == ["c0", "c1", "c2"] + ["c3"] * recovers


async def test_leftovers_are_compressed_on_open(tmp_path):
    path = tmp_path / "m.json"
    plain = write(rotated_name(path, 2, ""), event(input="a"))
    rotation._tmp(rotation.compressed(plain)).write_bytes(b"half")
    both = write(rotated_name(path, 1, ""), event(input="b"))
    write(rotation.compressed(both), event(input="b"))
    foreign = write(tmp_path / "m-copy.json", event(input="x"))
    async with make_log(path, rotate_daily=True) as log:
        await command(log, "c")
    expected = [rotation.compressed(plain).name, rotation.compressed(both).name]
    assert names(tmp_path) == sorted([*expected, foreign.name, "m.json"])
    assert inputs(path) == ["a", "b", "c"]


def test_rotate_never_overwrites(tmp_path):
    path = tmp_path / "m.json"
    now = datetime(2026, 12, 23, tzinfo=UTC)
    write(tmp_path / "m-20261223T000000000000Z.json.gz", event())
    write(tmp_path / "m-20261223T000000000001Z.json", event())
    write(path, event(input="new"))
    assert rotation.rotate(path, now).name == "m-20261223T000000000002Z.json"


def test_compress_keeps_the_original_on_error(tmp_path, monkeypatch):
    file = write(rotated_name(tmp_path / "m.json", 1, ""), event())

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(rotation.shutil, "copyfileobj", fail)
    with pytest.raises(OSError, match="disk full"):
        rotation.compress(file)
    assert names(tmp_path) == [file.name]


@posix_only
async def test_modes_are_kept(tmp_path):
    path = write(tmp_path / "m.json", event(input="a"))
    path.chmod(0o640)
    async with make_log(path, rotate_max_bytes=10) as log:
        await command(log, "b")
    (file,) = rotation.series(path)
    assert file.stat().st_mode & 0o777 == 0o640
    assert path.stat().st_mode & 0o777 & ~0o640 == 0  # the umask may take more away
    rotation.pseudonymize(file, rotation.Pseudonymizer(SECRET))
    assert file.stat().st_mode & 0o777 == 0o640


@posix_only
async def test_a_linked_log_is_not_rotated(tmp_path):
    (tmp_path / "real").mkdir()
    path = tmp_path / "m.json"
    path.symlink_to(tmp_path / "real" / "m.json")
    async with make_log(path, rotate_max_bytes=10) as log:
        await command(log, "a")
        await command(log, "b")
    assert path.is_symlink() and inputs(path) == ["a", "b"]


# --- reading the series ---------------------------------------------------------------------


def test_series_ignores_other_files(tmp_path):
    path = tmp_path / "m.json"
    good = write(rotated_name(path, 1), event())
    for name in (
        "m.json.gz",
        "m-20261223T100000000000Z.json.gz.tmp",
        "m-20261223T100000000000Z.txt",
        "m-20261323T100000000000Z.json",  # month 13
        "m-2026.json",
        "other-20261223T100000000000Z.json",
        "xm-20261223T100000000000Z.json",
    ):
        (tmp_path / name).write_bytes(b"x")
    rotated_name(path, 3).mkdir()
    assert rotation.rotated_files(path) == [good]
    assert rotation.rotated_files(tmp_path / "none" / "m.json") == []


@posix_only
def test_series_ignores_links(tmp_path):
    path = tmp_path / "m.json"
    target = write(tmp_path / "secret", event())
    rotated_name(path, 1).symlink_to(target)
    assert rotation.rotated_files(path) == []


def test_pair_is_read_once(tmp_path):
    path = write(tmp_path / "m.json", event(input="b"))
    plain = write(rotated_name(path, 1, ""), event(input="a"))
    write(rotation.compressed(plain), event(input="a"))
    assert inputs(path) == ["a", "b"]


def test_file_compressed_while_reading(tmp_path):
    path = write(tmp_path / "m.json", event(input="c"))
    write(rotated_name(path, 2), event(input="a"))
    plain = write(rotated_name(path, 1, ""), event(input="b"))
    reader = read_series(path, no_damage)
    assert next(reader)["input"] == "a"
    rotation.compress(plain)
    assert [e["input"] for e in reader] == ["b", "c"]


def test_active_file_appears_while_listing(tmp_path, monkeypatch):
    # opened between the rename and the reopening: the new file must not be missed
    path = tmp_path / "m.json"
    write(rotated_name(path, 0, ""), event(input="a"))
    real = rotation.series

    def series(log):
        found = real(log)
        if not path.exists():
            write(path, event(input="b"))
        return found

    monkeypatch.setattr(rotation, "series", series)
    assert inputs(path) == ["a", "b"]


@posix_only  # Windows refuses to rename a file that the reader has open
def test_rotation_between_open_and_list(tmp_path, monkeypatch):
    path = write(tmp_path / "m.json", event(input="a"))
    real, rotated = rotation.series, []

    def series(log):
        if not rotated:
            rotated.append(rotation.rotate(path, datetime.now(UTC)))
            write(path, event(input="b"))
        return real(log)

    monkeypatch.setattr(rotation, "series", series)
    assert inputs(path) == ["a", "b"]


def test_endless_rotation_is_an_error(tmp_path, monkeypatch):
    path = write(tmp_path / "m.json", event())
    monkeypatch.setattr(features.os.path, "samestat", lambda a, b: False)
    monkeypatch.setattr(features.time, "sleep", lambda seconds: None)
    with pytest.raises(OSError, match="rotated too often"):
        inputs(path)


async def test_reading_while_writing(tmp_path):
    path = tmp_path / "m.json"

    def read_all():
        for _ in range(10):
            found = inputs(path)
            assert found == [f"c{i}" for i in range(len(found))]

    async with make_log(path, rotate_max_bytes=2000) as log:
        await command(log, "c0")
        reader = asyncio.create_task(asyncio.to_thread(read_all))
        i = 1
        while not reader.done():
            await command(log, f"c{i}")
            i += 1
            await asyncio.sleep(0.002)
        await reader
    assert inputs(path) == [f"c{n}" for n in range(i)]


def test_corrupt_archive_does_not_hide_the_rest(tmp_path):
    path = write(tmp_path / "m.json", event(input="c"))
    broken = rotated_name(path, 2)
    write(broken, *(event(input=os.urandom(50).hex()) for _ in range(2000)))
    broken.write_bytes(broken.read_bytes()[:-5000])
    garbage = rotated_name(path, 1)
    garbage.write_bytes(b"not gzip")
    damaged = []
    found = inputs(path, lambda file, exc: damaged.append(file))
    assert damaged == [broken, garbage]
    assert len(found) > 100 and found[-1] == "c"


def report(*args):
    return runner.invoke(cli.app, ["report", *map(str, args)])


def test_report_reads_a_split_session(tmp_path):
    path = write(
        tmp_path / "m.json",
        event(second=20, input="uname -a"),
        event("cowrie.session.closed", second=30),
    )
    old = write(
        rotated_name(path, 1),
        event("cowrie.session.connect", src_port=1),
        event("cowrie.login.success", second=1, username="root", password="x"),
        event(second=10, input="whoami"),
    )
    result = report("s1", "--log", path)
    assert result.exit_code == 0, result.output
    assert "whoami" in result.output and "uname -a" in result.output
    alone = report("s1", "--log", old)
    assert "whoami" in alone.output and "uname -a" not in alone.output
    path.unlink()  # only rotated files left
    assert "whoami" in report("s1", "--log", path).output
    config = tmp_path / "config.yaml"
    config.write_text("logging:\n  event_log: m.json\n", encoding="utf-8")
    assert "s1" in report("--list", "-c", config).output


def test_report_names_a_damaged_file(tmp_path):
    path = write(tmp_path / "m.json", event("cowrie.session.connect"))
    broken = rotated_name(path, 1)
    broken.write_bytes(b"not gzip")
    result = report("s1", "--log", path)
    assert result.exit_code == 0
    assert result.output.count(f"note: {broken.name} was not read to its end") == 1
    assert report("s1", "--log", broken).exit_code == 2


def test_oldest_sessions_are_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(features, "MAX_SESSIONS", 3)
    monkeypatch.setattr(cli, "MAX_SESSIONS", 3)
    log = [event("cowrie.session.connect", f"s{i}", i) for i in range(5)]
    log += [event(session="s0", second=9), event(session="s3", second=9)]
    assert list(build_sessions(log)) == ["s2", "s3", "s4"]
    tokens = [event("mirage.honeytoken.read", e["session"], 10, token="t") for e in log]
    assert [s.id for s in honeytoken_sessions(log + tokens)] == ["s2", "s3", "s4"]
    # read, then dropped
    assert [s.id for s in honeytoken_sessions([*log[:1], *tokens[:1], *log[1:]])] == []
    path = write(tmp_path / "m.json", *log)
    assert "only the most recent 3 sessions" in report("--list", "--log", path).output


# --- mirage logs prune ----------------------------------------------------------------------


@pytest.fixture
def config(tmp_path):
    file = tmp_path / "config.yaml"
    file.write_text(
        "logging:\n  event_log: logs/m.json\n  pseudonym_secret: keys/secret\n"
        "  retention_days: 30\n",
        encoding="utf-8",
    )
    (tmp_path / "logs").mkdir()
    return file


@pytest.fixture
def log(config):
    return write(config.parent / "logs" / "m.json", event(input="active"))


def logs(command, config, *args):
    return runner.invoke(cli.app, ["logs", command, "-c", str(config), *args])


def test_prune(config, log):
    old = write(rotated_name(log, 31), event())
    old_plain = write(rotated_name(log, 40, ""), event())
    rotation._tmp(rotation.compressed(old_plain)).write_bytes(b"half")
    recent = write(rotated_name(log, 29), event())
    foreign = write(log.with_name("other-20200101T000000000000Z.json.gz"), event())
    os.utime(log, (0, 0))
    before = names(log.parent)

    dry = logs("prune", config, "--dry-run")
    assert dry.exit_code == 0 and names(log.parent) == before
    assert f"would delete {old.name}" in dry.output and "would delete 2 files" in dry.output
    result = logs("prune", config)
    assert result.exit_code == 0 and "deleted 2 files" in result.output
    assert names(log.parent) == sorted([recent.name, foreign.name, log.name])
    assert "no rotated log older than 30 days" in logs("prune", config).output
    assert logs("prune", config, "--older-than", "0").exit_code == 0
    assert names(log.parent) == sorted([foreign.name, log.name])
    assert logs("prune", config, "--older-than", "-1").exit_code == 2


def test_prune_reports_what_it_cannot_delete(config, log, monkeypatch):
    first, second = (write(rotated_name(log, days), event()) for days in (50, 40))
    real = rotation.delete

    def delete(file):
        if file == first:
            raise PermissionError("in use")
        real(file)

    monkeypatch.setattr(rotation, "delete", delete)
    result = logs("prune", config)
    assert result.exit_code == 1 and f"cannot delete {first.name}" in result.output
    assert first.exists() and not second.exists()


# --- mirage logs pseudonymize ---------------------------------------------------------------


def test_pseudonyms_replace_whole_addresses_only():
    p = rotation.Pseudonymizer(SECRET)
    name = p.address("10.0.0.1")
    assert re.fullmatch(r"ip-[0-9a-f]{16}", name)
    assert p.address("::ffff:10.0.0.1") == name == p.address("::FFFF:a00:1")
    assert p.address("10.0.0.2") != name
    assert rotation.Pseudonymizer(bytes(32)).address("10.0.0.1") != name
    for text in ("", "ip-0123456789abcdef", "example.org", None, 5):
        assert p.address(text) == text

    def clean(text, source="10.0.0.1"):
        return p.event({"src_ip": source, "input": text})["input"]

    for text in ("110.0.0.1", "10.0.0.12", "10.0.0.1.5", "1.10.0.0.1", "10.0.0.10"):
        assert clean(text) == text
    assert clean("wget http://10.0.0.1:80/x; ping 10.0.0.1.") == (
        f"wget http://{name}:80/x; ping {name}."
    )
    assert clean("[::ffff:10.0.0.1]", "::ffff:10.0.0.1") == f"[{name}]"

    six = "2001:db8::1"
    v6 = p.address(six)
    assert v6 == p.address("2001:0DB8:0:0::1")
    assert clean(f"[{six}]:22 2001:DB8::1, 2001:0db8:0000:0000:0000:0000:0000:0001", six) == (
        f"[{v6}]:22 {v6}, {v6}"
    )
    for text in ("2001:db8::12", "12001:db8::1"):
        assert clean(text, six) == text


def test_pseudonymize(config, log):
    records = [
        event("cowrie.session.connect", session="10.0.0.1", sensor="10.0.0.1"),
        event(
            "cowrie.direct-tcpip.request",
            orig_host="10.0.0.1",
            nested={"urls": ["http://10.0.0.1/ş", 5, None]},
        ),
        {
            "eventid": "mirage.connection.dropped",
            "timestamp": "t",
            "sensor": "s",
            "src_ips": ["10.0.0.1", "10.0.0.2"],
        },
        b'{"eventid": broken 10.0.0.1\n',
        event(src_ip="", input="10.0.0.1"),
    ]
    old = write(rotated_name(log, 31), *records)
    recent = write(rotated_name(log, 1), *records)
    waiting = write(rotated_name(log, 50, ""), *records)
    pair = write(rotated_name(log, 60, ""), *records)
    write(rotation.compressed(pair), *records)
    before = {p: p.read_bytes() for p in log.parent.iterdir()}
    secret = config.parent / "keys" / "secret"

    dry = logs("pseudonymize", config, "--dry-run")
    assert dry.exit_code == 0 and "would change 3 events in 1 of 1 files" in dry.output
    assert not secret.exists() and {p: p.read_bytes() for p in log.parent.iterdir()} == before

    result = logs("pseudonymize", config)
    assert result.exit_code == 0, result.output
    assert "changed 3 events in 1 of 1 files" in result.output
    assert "1 lines are not events" in result.output
    assert f"skipped {waiting.name}" in result.output and f"skipped {pair.name}" in result.output
    key = secret.read_text(encoding="ascii")
    assert re.fullmatch(r"[0-9a-f]{64}\n", key)
    p = rotation.Pseudonymizer(bytes.fromhex(key))
    one, two = p.address("10.0.0.1"), p.address("10.0.0.2")

    lines = gzip.decompress(old.read_bytes()).splitlines(keepends=True)
    assert lines[3] == records[3]
    connect, tcpip, dropped, untouched = (json.loads(lines[i]) for i in (0, 1, 2, 4))
    assert connect == records[0] | {"src_ip": one}  # dst_ip, sensor and session are kept
    assert tcpip["orig_host"] == one
    assert tcpip["nested"] == {"urls": [f"http://{one}/ş", 5, None]}
    assert dropped["src_ips"] == [one, two]
    assert untouched == records[4]
    after = {p: p.read_bytes() for p in log.parent.iterdir()}
    assert {p for p in after if after[p] != before[p]} == {old} and set(after) == set(before)
    assert recent in after

    again = logs("pseudonymize", config)  # idempotent, with the same secret
    assert "changed 0 events" in again.output
    assert old.read_bytes() == after[old] and secret.read_text(encoding="ascii") == key


@pytest.mark.parametrize("suffix", [".gz", ""])
@pytest.mark.parametrize("src", [{"src_ip": "ip-" + "0a" * 8}, {"src_ips": ["ip-" + "0a" * 8]}])
def test_a_missing_key_is_said_before_a_new_one_is_made(config, log, monkeypatch, src, suffix):
    rotated_name(log, 70).write_bytes(b"damaged")  # does not hide the next one
    done = write(rotated_name(log, 60, suffix), event() | src)
    secret = config.parent / "keys" / "secret"
    dry = logs("pseudonymize", config, "--dry-run", "--older-than", "0")
    assert "warning: the pseudonym key" in dry.output and done.name in dry.output
    assert not secret.exists()

    order = []
    load, warn = rotation.load_secret, cli._warn_new_key
    monkeypatch.setattr(
        rotation,
        "load_secret",
        lambda p, *, create: (order.append(create), load(p, create=create))[1],
    )
    monkeypatch.setattr(cli, "_warn_new_key", lambda *a: (order.append("warn"), warn(*a)))
    first = logs("pseudonymize", config)
    assert "old and new records will not match" in first.output
    assert order == [False, "warn", True] and secret.exists()
    assert "warning" not in logs("pseudonymize", config).output  # the key is there now


def test_no_warning_without_earlier_pseudonyms(config, log):
    typed = "ip-" + "0a" * 8  # an attacker can type one
    write(rotated_name(log, 50), event(input=typed, username=typed), event(input=f'"{typed}"'))
    result = logs("pseudonymize", config)
    assert result.exit_code == 0 and "warning" not in result.output
    assert (config.parent / "keys" / "secret").exists()


def test_pseudonymize_leaves_a_corrupt_file(config, log):
    broken = rotated_name(log, 50)
    broken.write_bytes(write(rotated_name(log, 60), event()).read_bytes()[:-4])
    content = broken.read_bytes()
    good = write(rotated_name(log, 40), event())
    result = logs("pseudonymize", config)
    assert result.exit_code == 1 and f"{broken.name} left unchanged" in result.output
    assert broken.read_bytes() == content
    assert read_gz(good)[0]["src_ip"].startswith("ip-")
    assert not [n for n in names(log.parent) if n.endswith(".tmp")]


def test_pseudonymize_odd_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(rotation, "MAX_LINE_BYTES", 300)
    long = b'{"src_ip": "10.0.0.1", "input": "' + b"A" * 1000 + b'"}\n'
    surrogate = b'{"src_ip": "10.0.0.1", "input": "\\ud800"}\n'
    file = write(tmp_path / "m-20200101T000000000000Z.json.gz", long, b"\n", b"[1]\n", surrogate)
    result = rotation.pseudonymize(file, rotation.Pseudonymizer(SECRET))
    assert (result.events, result.unparsed) == (1, 2)
    content = gzip.decompress(file.read_bytes())
    assert content.startswith(long + b"\n[1]\n")
    last = json.loads(content.splitlines()[-1])
    assert last["src_ip"].startswith("ip-") and last["input"] == "\ud800"


def test_malformed_secret_is_an_error(config, log):
    old = write(rotated_name(log, 50), event())
    content = old.read_bytes()
    secret = config.parent / "keys" / "secret"
    secret.parent.mkdir()
    for text in ("", "abc", "g" * 64, "0" * 65):
        secret.write_text(text, encoding="ascii")
        for args in ((), ("--dry-run",)):
            result = logs("pseudonymize", config, *args)
            assert result.exit_code == 2 and "not a pseudonym secret" in result.output
        assert secret.read_text(encoding="ascii") == text and old.read_bytes() == content


@posix_only
def test_secret_is_private(tmp_path):
    path = tmp_path / "keys" / "secret"
    assert rotation.load_secret(path, create=False) is None and not path.parent.exists()
    value = rotation.load_secret(path, create=True)
    assert path.stat().st_mode & 0o777 == 0o600
    assert rotation.load_secret(path, create=False) == value


def test_logs_help():
    result = runner.invoke(cli.app, ["logs", "--help"])
    assert "prune" in result.output and "pseudonymize" in result.output


@pytest.mark.parametrize(
    "text",
    ["2001:db8::1", "2001:DB8:0:0::1", "2001:0db8::1", "[2001:db8::1]:22", "from 2001:db8::1: x"],
)
def test_every_spelling_of_an_ipv6_address_is_replaced(text):
    pseudonymizer = rotation.Pseudonymizer(b"k" * 32)
    event = pseudonymizer.event({"src_ip": "2001:db8::1", "input": f"{text} 2001:db8::12"})
    assert event["input"].count(event["src_ip"]) == 1
    assert event["input"].endswith(" 2001:db8::12") and "db8::1:" not in event["input"]


async def test_a_failed_compression_is_retried_at_the_next_rotation(tmp_path, monkeypatch):
    path = tmp_path / "mirage.json"
    real, calls = rotation.compress, []

    def compress(file):
        calls.append(file)
        if len(calls) == 1:
            raise OSError(28, "No space left on device")
        real(file)

    monkeypatch.setattr(rotation, "compress", compress)
    async with make_log(path, rotate_max_bytes=400) as log:
        for number in range(12):
            await command(log, f"n{number} " + "x" * 60)
    rotated = rotation.rotated_files(path)
    assert len(rotated) > 1 and all(rotation.is_compressed(f) for f in rotated)


@pytest.mark.parametrize(
    "text",
    # "ADDR:5" and "1:ADDR" are ambiguous (a port, a label or another address): replaced
    [
        "{}:5",
        "addr:{}",
        "host:{}",
        "tcp6:{}",
        "deadbeef:{}",
        "{}:80",
        "2001:db8::0.0.0.1",
        "at {}.",
    ],
)
def test_an_ipv6_address_next_to_other_text_is_replaced(text):
    pseudonymizer = rotation.Pseudonymizer(b"k" * 32)
    address = "2001:db8::1"
    event = pseudonymizer.event({"src_ip": address, "input": text.format(address)})
    assert event["src_ip"] in event["input"] and "db8" not in event["input"]


@pytest.mark.parametrize("unit", ["a", ":", "a:", "ffff::", "1.", "abcd:"])
@pytest.mark.parametrize("address", ["2001:db8::1", "192.0.2.1"])
def test_a_hostile_field_does_not_stall_the_pseudonyms(address, unit):
    pseudonymizer = rotation.Pseudonymizer(b"k" * 32)
    start = time.perf_counter()
    pseudonymizer.event({"src_ip": address, "password": unit * (400_000 // len(unit))})
    assert time.perf_counter() - start < 5  # 64,000 characters took 35 s
