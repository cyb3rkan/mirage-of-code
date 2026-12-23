"""stat and md5sum on the virtual file system: formats measured on ref-ubuntu (uutils
coreutils 0.10.0, 2026-12-23; docs/fingerprint.md M7b)."""

from __future__ import annotations

import pytest

from mirage.engine import fsutils, statutils
from mirage.engine.handlers import Unhandled
from mirage.engine.router import Engine
from mirage.engine.state import MAX_LINE_BYTES, MAX_OUTPUT_CHARS, Out
from mirage.models import ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR


@pytest.fixture(scope="module")
def engine():
    return Engine(load_persona(PERSONA_DIR))


async def run(engine, line, user="root"):
    ctx = ShellContext(user, "exec", "198.51.100.7", 40000, "127.0.0.1", connection=None)
    return await engine.open_shell(ctx).run(line)


async def test_the_default_layout(engine):
    lines = (await run(engine, "stat /etc/hostname")).stdout.splitlines()
    assert lines[0] == "  File: /etc/hostname"
    assert lines[1] == "  Size: 12        \tBlocks: 8          IO Block: 4096   regular file"
    assert lines[2].startswith("Device: 253,1\tInode: ") and lines[2].endswith(" Links: 1")
    assert lines[3] == "Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)"
    assert [line[:8] for line in lines[4:]] == ["Access: ", "Modify: ", "Change: ", " Birth: "]
    assert all(line.endswith(" +0000") for line in lines[4:])


def test_the_device_is_the_root_disk_of_lsblk(engine):
    number = engine.persona.hardware.disk_number.replace(",", ":")
    lsblk = (PERSONA_DIR / "outputs" / "lsblk.txt").read_text(encoding="utf-8")
    (root,) = [line for line in lsblk.splitlines() if line.endswith(" /")]
    assert root.split()[1] == number and "vda1" in root.split()[0]


async def test_links_directories_and_empty_files(engine):
    link = (await run(engine, "stat /etc/os-release")).stdout.splitlines()
    assert link[0] == "  File: '/etc/os-release' -> '../usr/lib/os-release'"
    assert link[1].endswith("Blocks: 0          IO Block: 4096   symbolic link")
    line = "touch /tmp/e; stat -c '%N %F %s %a %f' /tmp/e /var /etc/os-release"
    assert (await run(engine, line)).stdout.splitlines() == [
        "'/tmp/e' regular empty file 0 644 81a4",
        "'/var' directory 4096 755 41ed",
        "'/etc/os-release' -> '../usr/lib/os-release' symbolic link 21 777 a1ff",
    ]
    assert (await run(engine, "stat -L -c %F /etc/os-release")).stdout == "regular file\n"


async def test_formats(engine):
    assert (await run(engine, r"stat -c '%s\n' /etc/hostname")).stdout == "12\\n\n"
    assert (await run(engine, r"stat --printf='%s\n' /etc/hostname")).stdout == "12\n"
    assert (await run(engine, "stat --format='%U:%G %%' /etc/hostname")).stdout == "root:root %\n"
    listed = (await run(engine, "ls -ld /home/deploy; stat -c %A /home/deploy")).stdout.split()
    assert listed[0] == listed[-1]


async def test_errors(engine):
    result = await run(engine, "stat -c %s /nope /etc/hostname")
    assert result.stdout == "12\n" and result.exit_status == 1
    assert result.stderr == "stat: cannot statx '/nope': No such file or directory\n"
    result = await run(engine, "stat")
    assert result.stderr.startswith("stat: missing operand\nTry 'stat --help'")
    denied = await run(engine, "stat /root/x", user="deploy")
    assert denied.stderr == "stat: cannot statx '/root/x': Permission denied\n"


@pytest.mark.parametrize(
    "line", ["stat /dev/null", "stat -f /", "stat -c %m /etc", "stat -c %5s /etc",
             "stat /proc/uptime", "md5sum --tag /etc/hostname", "md5sum -c x",
             "md5sum /usr/bin/bash"]
)  # fmt: skip
async def test_what_was_not_modelled(engine, line):
    result = await run(engine, line)
    assert result.stdout == "" and result.route == "unmodelled"


async def test_md5sum(engine):
    assert (await run(engine, "printf x | md5sum")).stdout == (
        "9dd4e461268c8034f5c8564e155c67a6  -\n"
    )
    result = await run(engine, "touch /tmp/e; md5sum /tmp/e /nope /etc")
    assert result.stdout == "d41d8cd98f00b204e9800998ecf8427e  /tmp/e\n"
    assert result.stderr == (
        "md5sum: /nope: No such file or directory\nmd5sum: /etc: Is a directory\n"
    )
    assert result.exit_status == 1
    assert (await run(engine, "touch /tmp/e; md5sum -b /tmp/e")).stdout.endswith(" */tmp/e\n")
    denied = await run(engine, "md5sum /etc/shadow", user="deploy")
    assert denied.stderr == "md5sum: /etc/shadow: Permission denied\n"


async def test_output_is_bounded(engine, monkeypatch):
    looked_up = []
    real = statutils._values
    monkeypatch.setattr(statutils, "_values", lambda *a: looked_up.append(1) or real(*a))
    big = "%n" * 2000
    result = await run(
        engine, f"x='{big[:900]}'; stat -c $x$x$x$x /usr/bin/* /usr/bin/* /usr/bin/*"
    )
    assert 0 < len(result.stdout) <= MAX_OUTPUT_CHARS
    assert sum(looked_up) < 100  # stopped at the cap, not after thousands of files
    result = await run(engine, f"x='{big[:900]}'; stat -c $x$x$x$x$x /etc")
    assert result.stdout == "" and result.route == "unmodelled"  # a format over MAX_TEMPLATE


async def test_odd_operands(engine):
    assert (await run(engine, "stat ''")).stderr == (
        "stat: cannot statx '': No such file or directory\n"
    )
    assert (await run(engine, "md5sum ''")).stderr == "md5sum: : No such file or directory\n"
    assert (await run(engine, "md5sum /dev/zero")).stdout == ""
    assert (await run(engine, "md5sum /dev/null")).stdout.startswith("d41d8cd98f00b204")
    assert (await run(engine, 'touch "/tmp/a\'b"; stat -c %N "/tmp/a\'b"')).stdout == ""


async def test_one_format_with_a_long_name_is_bounded(engine):
    state = engine.open_shell(ShellContext("root", "exec", "h", 1, "h", connection=None)).state
    out = Out()
    name = "/" + "./" * 2000 + "etc"  # 4,004 characters
    assert statutils.stat(state, ["-c", "%n" * 2048, name], out) == 0
    built = statutils._format("%n" * 2048, {"n": name})
    assert len(built) < MAX_OUTPUT_CHARS + len(name)
    out = Out()
    assert statutils.stat(state, ["/" + "./" * 2100 + "etc"], out) == 1
    assert out.chunks[-1][1].endswith(": File name too long\n")


async def test_bytes_per_line_are_bounded(engine):
    state = engine.open_shell(ShellContext("root", "exec", "h", 1, "h", connection=None)).state
    state.fs.write_file("/tmp/big", b"\x01" * 900_000, uid=0, gids={0}, append=False)
    with pytest.raises(Unhandled):
        statutils.md5sum(state, ["/tmp/big"] * 200, Out())
    assert state.bytes_worked < MAX_LINE_BYTES + 1_000_000
    state.bytes_worked = 0
    out = Out()
    assert fsutils.cat(state, ["-v"] + ["/tmp/big"] * 200, out) == 0
    assert state.bytes_worked == 900_000  # the first file already filled the output


async def test_cat_show_ends_keeps_utf8(engine):
    assert (await run(engine, "printf 'caf\u00e9\\t\\n' | cat -E")).stdout == "caf\u00e9\t$\n"
