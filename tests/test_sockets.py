"""M3a: ss from the persona's socket table (handlers/sockets.py).

Layouts measured on ref-ubuntu (iproute2 6.19; data/raw/ref4, ref4root, 2026-12-13): the
persona's TCP listeners are ref's own, so the -l forms are ref's output verbatim. The
renderer was also checked against ref's full root table (every -p form, compact and
80 columns): the scratch harness is described in docs/fingerprint.md.
"""

from datetime import UTC, datetime

import pytest

from mirage.engine.handlers import Unhandled, sockets
from mirage.engine.router import Engine
from mirage.models import STDERR, Route, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

NOW = datetime(2026, 12, 14, 7, 45, tzinfo=UTC).timestamp()
CLIENT = "198.51.100.7"


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona, clock=lambda: NOW)


def shell(engine, user="root", mode="exec", width=80):
    term = None if mode == "exec" else "xterm-256color"
    return engine.open_shell(
        ShellContext(user, mode, CLIENT, 40000, "127.0.0.1", term=term, width=width)
    )


def stderr(result) -> str:
    return "".join(text for fd, text in result.chunks if fd == STDERR)


# --- ref output verbatim (exec channel with COLUMNS=80 exported) ------------------------

REF_TLN_80 = (
    "State     Recv-Q    Send-Q       Local Address:Port        Peer Address:Port    \n"
    "LISTEN    0         4096         127.0.0.53%lo:53               0.0.0.0:*       \n"
    "LISTEN    0         4096               0.0.0.0:22               0.0.0.0:*       \n"
    "LISTEN    0         511                0.0.0.0:80               0.0.0.0:*       \n"
    "LISTEN    0         70               127.0.0.1:33060            0.0.0.0:*       \n"
    "LISTEN    0         4096            127.0.0.54:53               0.0.0.0:*       \n"
    "LISTEN    0         151              127.0.0.1:3306             0.0.0.0:*       \n"
    "LISTEN    0         4096                  [::]:22                  [::]:*       \n"
    "LISTEN    0         511                   [::]:80                  [::]:*       \n"
)
REF_TL_80 = (
    "State     Recv-Q    Send-Q       Local Address:Port         Peer Address:Port   \n"
    "LISTEN    0         4096         127.0.0.53%lo:domain            0.0.0.0:*      \n"
    "LISTEN    0         4096               0.0.0.0:ssh               0.0.0.0:*      \n"
    "LISTEN    0         511                0.0.0.0:http              0.0.0.0:*      \n"
    "LISTEN    0         70               127.0.0.1:33060             0.0.0.0:*      \n"
    "LISTEN    0         4096            127.0.0.54:domain            0.0.0.0:*      \n"
    "LISTEN    0         151              127.0.0.1:mysql             0.0.0.0:*      \n"
    "LISTEN    0         4096                  [::]:ssh                  [::]:*      \n"
    "LISTEN    0         511                   [::]:http                 [::]:*      \n"
)
# -H: no header, but the queues are printed with "%-6d" (at least 6 wide)
REF_TLNH_80 = (
    "LISTEN     0          4096           127.0.0.53%lo:53             0.0.0.0:*     \n"
    "LISTEN     0          4096                 0.0.0.0:22             0.0.0.0:*     \n"
    "LISTEN     0          511                  0.0.0.0:80             0.0.0.0:*     \n"
    "LISTEN     0          70                 127.0.0.1:33060          0.0.0.0:*     \n"
    "LISTEN     0          4096              127.0.0.54:53             0.0.0.0:*     \n"
    "LISTEN     0          151                127.0.0.1:3306           0.0.0.0:*     \n"
    "LISTEN     0          4096                    [::]:22                [::]:*     \n"
    "LISTEN     0          511                     [::]:80                [::]:*     \n"
)


@pytest.mark.parametrize(
    ("line", "expected"),
    [("ss -tln", REF_TLN_80), ("ss -lnt", REF_TLN_80), ("ss -tl", REF_TL_80),
     ("ss -tlnH", REF_TLNH_80), ("ss --tcp --listening --numeric", REF_TLN_80)],
)  # fmt: skip
async def test_listeners_with_columns_80_are_refs_output(engine, line, expected):
    for user in ("root", "deploy"):
        result = await shell(engine, user).run(f"export COLUMNS=80; {line}")
        assert result.stdout == expected
        assert result.route == Route.HANDLER


# --- compact layout (exec channel, no $COLUMNS; ref) -----------------------------------------


async def test_compact_tlnH_measures_rows_only(engine):
    lines = (await shell(engine).run("ss -tlnH")).stdout.splitlines()
    assert lines[0] == "LISTEN 0      4096   127.0.0.53%lo:53    0.0.0.0:*"
    assert lines[1] == "LISTEN 0      4096         0.0.0.0:22    0.0.0.0:*"


async def test_root_sees_the_holders(engine):
    lines = (await shell(engine).run("ss -tlnp")).stdout.splitlines()
    assert lines[0].startswith("State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess ")
    assert lines[2] == (
        'LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=1236,fd=3),'
        '("systemd",pid=1,fd=103))' + " " * 72
    )
    assert lines[3] == (
        "LISTEN 0      511          0.0.0.0:80         0.0.0.0:*    users:("
        '("nginx",pid=1255,fd=5),("nginx",pid=1254,fd=5),("nginx",pid=1253,fd=5),'
        '("nginx",pid=1252,fd=5),("nginx",pid=1251,fd=5))'
    )
    assert len({len(line) for line in lines}) == 1  # every column padded, the last too


async def test_a_user_sees_no_process(engine):
    lines = (await shell(engine, "deploy").run("ss -tlnp")).stdout.splitlines()
    assert lines[0] == "State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess"
    assert lines[1] == "LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*          "
    assert not any("users:" in line for line in lines)


async def test_udp_listeners(engine):
    assert (await shell(engine).run("ss -uln")).stdout == (
        "State  Recv-Q Send-Q   Local Address:Port Peer Address:Port\n"
        "UNCONN 0      0           127.0.0.54:53        0.0.0.0:*   \n"
        "UNCONN 0      0        127.0.0.53%lo:53        0.0.0.0:*   \n"
        "UNCONN 0      0      10.114.0.7%ens3:68        0.0.0.0:*   \n"
        "UNCONN 0      0            127.0.0.1:323       0.0.0.0:*   \n"
        "UNCONN 0      0                [::1]:323          [::]:*   \n"
    )


async def test_terminal_width_and_pipes(engine):
    sh = shell(engine, mode="interactive", width=100)
    on_terminal = (await sh.run("ss -tln")).stdout.replace("\r\n", "\n").splitlines()
    assert {len(line) for line in on_terminal} == {100}
    piped = (await sh.run("ss -tln | head -n 1")).stdout.replace("\r\n", "\n")
    assert piped == "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\n"


# --- the session's own sockets -------------------------------------------------------------


async def test_the_attackers_connection_follows_the_ipv4_listeners(engine, persona):
    sh = shell(engine)
    lines = (await sh.run("ss -tan")).stdout.splitlines()
    assert lines[7] == f"ESTAB  0      0         {persona.network.address}:22    {CLIENT}:40000"
    assert lines[8].startswith("LISTEN 0      4096            [::]:22")
    assert (await sh.run("ss -tn")).stdout.splitlines()[1].startswith("ESTAB")
    assert (await sh.run("ss -tln")).stdout.count("ESTAB") == 0


async def test_the_connection_is_held_by_the_sessions_sshd_processes(engine):
    sh = shell(engine)
    row = (await sh.run("ss -tnp")).stdout.splitlines()[1]
    ps = (await sh.run("ps -ef")).stdout
    pids = [int(part.split("=")[1]) for part in row.split(",") if part.startswith("pid=")]
    for pid in pids:
        assert any(f" {pid} " in line and "sshd-session: root" in line for line in ps.splitlines())


async def test_ss_names_its_own_netlink_socket(engine):
    sh = shell(engine)
    result = await sh.run("ss -a")
    assert stderr(result) == "RTNETLINK answers: Invalid argument\n"
    own = [line for line in result.stdout.splitlines() if "tcpdiag:ss/" in line]
    assert len(own) == 1 and own[0].split()[2] == "4352"
    assert stderr(await sh.run("ss -t")) == ""  # one table: no RTNETLINK error


async def test_non_numeric_names(engine, persona):
    listing = (await shell(engine).run("ss -a")).stdout
    assert "rtnl:kernel" in listing and "rtnl:systemd/1 " in listing
    assert f"LLDP:{persona.network.interface}" in listing
    assert f"*%{persona.network.interface}:ipv6-icmp" in listing
    assert "0.0.0.0:ssh" in listing and "127.0.0.1:33060" in listing


async def test_names_come_from_the_sessions_etc_services(engine):
    sh = shell(engine)
    await sh.run("echo 'nothing 22/tcp' > /etc/services")
    listing = (await sh.run("ss -tl")).stdout
    assert "0.0.0.0:nothing " in listing and "0.0.0.0:80 " in listing


async def test_unix_inodes_differ_between_boots_but_not_sessions(persona):
    line = "ss -xl | grep mysqld.sock"
    engines = [Engine(persona, clock=lambda: NOW) for _ in range(3)]
    rows = [(await shell(engine).run(line)).stdout for engine in engines]
    assert rows[0] == (await shell(engines[0]).run(line)).stdout
    assert len(set(rows)) > 1  # an offset per boot (equal for all three: 1 in 4096**2)


# --- state: killed holders ----------------------------------------------------------------


async def test_kill_9_nginx_master_is_consistent_everywhere(engine):
    sh = shell(engine)
    before = (await sh.run("ss -s")).stdout
    assert before.splitlines()[1] == "TCP:   9 (estab 1, closed 0, orphaned 0, timewait 0)"
    await sh.run("kill -9 1251")
    assert ":80 " not in (await sh.run("ss -tln")).stdout
    assert "nginx" not in (await sh.run("ss -tlnp")).stdout
    assert "nginx" not in (await sh.run("ss -anp")).stdout
    after = (await sh.run("ss -s")).stdout.splitlines()
    assert after[1] == "TCP:   7 (estab 1, closed 0, orphaned 0, timewait 0)"
    assert after[6] == "TCP\t  7         6         1        "
    status = (await sh.run("systemctl status nginx --no-pager")).stdout
    assert status.splitlines()[2].startswith("     Active: failed (Result: signal) ")


async def test_a_dead_worker_only_leaves_the_holders(engine):
    sh = shell(engine)
    await sh.run("kill -9 1253")
    row = (await sh.run("ss -tlnp | grep :80")).stdout.splitlines()[0]
    assert "pid=1253" not in row and row.count('("nginx"') == 4


async def test_killed_mysql_closes_its_unix_sockets(engine):
    sh = shell(engine)
    await sh.run("kill 1102")
    assert "mysqld" not in (await sh.run("ss -xa")).stdout
    assert ":3306" not in (await sh.run("ss -tln")).stdout


async def test_summary(engine):
    assert (await shell(engine).run("ss -s")).stdout == (
        "Total: 162\n"
        "TCP:   9 (estab 1, closed 0, orphaned 0, timewait 0)\n"
        "\n"
        "Transport Total     IP        IPv6\n"
        "RAW\t  1         0         1        \n"
        "UDP\t  5         4         1        \n"
        "TCP\t  9         7         2        \n"
        "INET\t  15        11        4        \n"
        "FRAG\t  0         0         0        \n"
        "\n"
    )


# --- not modelled: the fallback -------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    ["ss -e", "ss -tlne", "ss -o", "ss -i", "ss -K", "ss -s -t", "ss state established",
     "ss dst 1.2.3.4", "ss --help", "ss -f inet", "ss -A tcp"],
)  # fmt: skip
async def test_unmodelled_forms_go_to_the_fallback(engine, line):
    result = await shell(engine).run(line)
    assert result.route == Route.PENDING
    assert result.stdout == ""


def test_parse_rejects_unknown_letters():
    with pytest.raises(Unhandled):
        sockets._parse(["-tlz"])
    assert sockets._parse(["-tu", "-lpn"]).letters == set("tulpn")


def test_version(persona):
    assert persona.versions["ss"] == "ss utility, iproute2-6.19.0"
