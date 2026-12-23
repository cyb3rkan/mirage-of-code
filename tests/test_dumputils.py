"""od, xxd and strings against tests/data/dump_ref.json: commands run on ref-ubuntu
(uutils od 0.10.0, xxd 2025-11-26, GNU strings 2.46; 2026-12-23), byte for byte."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from mirage.engine import dumputils, fsutils
from mirage.engine.handlers import Unhandled
from mirage.engine.router import Engine
from mirage.engine.state import MAX_OUTPUT_CHARS, Out
from mirage.models import EventId, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

REF = json.loads((Path(__file__).parent / "data" / "dump_ref.json").read_text(encoding="utf-8"))
UNMODELLED = {"xxd -e bin.dat", "xxd -E bin.dat", "od -t f4 str.dat"}


@pytest.fixture(scope="module")
def engine():
    return Engine(load_persona(PERSONA_DIR))


def shell(engine):
    ctx = ShellContext("deploy", "exec", "198.51.100.7", 40000, "127.0.0.1", connection=None)
    opened = engine.open_shell(ctx)
    state = opened.state
    for name, data in REF["files"].items():
        raw = base64.b64decode(data)
        state.fs.write_file(f"/home/deploy/{name}", raw, uid=1000, gids={1000}, append=False)
    state.fs.write_file("/home/deploy/secret", b"x", uid=1000, gids={1000}, append=False)
    fsutils.chmod(state, ["000", "/home/deploy/secret"], Out())
    return opened


@pytest.mark.parametrize("case", REF["cases"], ids=lambda c: c[0])
async def test_like_the_reference(engine, case):
    line, status, stdout, stderr = case
    result = await shell(engine).run(line)
    if line in UNMODELLED:
        assert result.stdout == "" and result.route == "unmodelled"
        return
    expected = stdout.encode("latin-1").decode("utf-8", "replace")
    assert (result.stdout, result.stderr) == (expected, stderr.encode("latin-1").decode())
    assert result.exit_status == status


async def test_xxd_colours_a_terminal_only(engine):
    ctx = ShellContext("root", "interactive", "h", 1, "h", connection=None)
    row = "00000000: \x1b[1;32m6162\x1b[0m \x1b[1;32m63\x1b[0m" + " " * 19
    row += f"\x1b[1;31m{' ' * 13}\x1b[0m  \x1b[1;32mabc\x1b[0m"  # script -c 'xxd odd' on ref
    result = await engine.open_shell(ctx).run("printf abc | xxd")
    assert result.stdout.replace("\r\n", "\n") == row + "\n"
    piped = await engine.open_shell(ctx).run("printf abc | xxd | cat")
    assert "\x1b" not in piped.stdout
    plain = await engine.open_shell(ctx).run("export NO_COLOR=1; printf abc | xxd")
    assert "\x1b" not in plain.stdout


async def test_a_hex_payload_is_logged_as_decoded(engine):
    result = await shell(engine).run("echo 6563686f206869 | xxd -r -p")
    (fields,) = [f for e, f in result.events if e == EventId.IOC_DECODED]
    assert fields["encoding"] == "hex" and fields["decoded"] == "echo hi"


@pytest.mark.parametrize(
    "line", ["strings /usr/bin/xxd", "od /dev/urandom", "xxd /dev/zero", "od -w999999999 -tx1z odd",
             "xxd -Q odd", "strings -Q odd", "strings -n", "xxd -l 99999999 /dev/zero"]
)  # fmt: skip
async def test_what_is_not_modelled(engine, line):
    result = await shell(engine).run(line)
    assert result.stdout == "" and result.route == "unmodelled"


async def test_random_bytes_for_a_key(engine):
    line = "od -An -N16 -tx1 /dev/urandom; xxd -l 8 -p /dev/urandom"
    first, second = [(await shell(engine).run(line)).stdout for _ in range(2)]
    assert first != second
    assert [len(x.split()) for x in first.splitlines()] == [16, 1]


@pytest.mark.parametrize("name", ["od", "xxd", "strings"])
async def test_output_and_work_are_bounded(engine, name):
    state = shell(engine).state
    state.fs.write_file("/home/deploy/big", b"abcdefg\n" * 100_000, uid=1000, gids={1000},
                        append=False)  # fmt: skip
    out = Out()
    argv = ["/home/deploy/big"] if name == "xxd" else ["-v", *["/home/deploy/big"] * 30]
    argv = argv[1:] if name == "strings" else argv
    assert getattr(dumputils, name)(state, argv, out) == 0
    assert sum(len(text) for _, text in out.chunks) <= MAX_OUTPUT_CHARS
    with pytest.raises(Unhandled):
        for _ in range(100):
            getattr(dumputils, name)(state, argv, Out())


@pytest.mark.parametrize(("name", "argv"), [("xxd", ["-a", "-c", "1"]), ("od", ["-tx1", "-w1"])])
async def test_collapsed_rows_are_work_too(engine, name, argv):
    state = shell(engine).state
    state.fs.write_file("/tmp/zero", bytes(900_000), uid=1000, gids={1000}, append=False)
    out = Out()
    with pytest.raises(Unhandled):  # a few characters of output, 900,000 rows
        getattr(dumputils, name)(state, [*argv, "/tmp/zero"], out)
    assert out.chunks == []


async def test_device_bytes_are_work_too(engine):
    state = shell(engine).state
    dumputils.read_bytes(state, "/dev/urandom", 65_536)
    dumputils.read_bytes(state, "/dev/zero", 65_536)
    assert state.bytes_worked == 131_072
