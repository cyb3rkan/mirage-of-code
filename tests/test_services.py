"""M2c c): systemctl and ss derived from the process table. Layouts: ref-ubuntu
(data/raw/ref3, 2026-12-12; a probe unit killed with TERM and KILL)."""

import re
from datetime import UTC, datetime

import pytest

from mirage.engine.handlers import services
from mirage.engine.router import Engine
from mirage.models import Route, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

NGINX = "nginx.service - A high performance web server and a reverse proxy server"
LIST = "systemctl list-units --type=service --no-pager"
RUNNING = "systemctl list-units --type=service --state=running --no-pager"
ACTIVE = "     Active: active (running) "
FAILED = "     Active: failed (Result: signal) "
NOW = datetime(2026, 12, 14, 7, 45, tzinfo=UTC).timestamp()  # the tests' fixed clock


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def clock():
    return {"now": NOW}


@pytest.fixture
def engine(persona, clock):
    return Engine(persona, clock=lambda: clock["now"])


def shell(engine, user="root", mode="exec"):
    return engine.open_shell(ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1"))


# --- persona consistency -------------------------------------------------------------------


def test_every_service_runs_a_persona_process(persona):
    pids = {p.pid for p in persona.processes}
    assert all(s.pid in pids for s in persona.services)
    assert len({s.unit for s in persona.services}) == len(persona.services)


def test_every_running_unit_has_its_main_process(persona):
    listed = {row[0] for row in services._rows(persona.outputs[RUNNING].text)}
    assert {s.unit for s in persona.services} == listed - {"{user_unit:<27}"}


def test_every_inet_socket_is_held_by_a_persona_process(persona):
    pids = {p.pid for p in persona.processes}
    inet = [s for s in persona.sockets if s.netid in ("tcp", "udp")]
    assert len({(s.netid, s.local) for s in inet}) == len(inet)
    assert all(s.holders and {pid for pid, _fd in s.holders} <= pids for s in inet)


def test_status_bodies_name_the_main_process(persona):
    pids = {p.pid for p in persona.processes}
    for service in (s for s in persona.services if s.status):
        body = service.status_text
        assert re.search(rf"^   Main PID: {service.pid} \(", body, re.M), service.unit
        assert body.startswith(f"     Loaded: loaded (/usr/lib/systemd/system/{service.unit};")
        for helper in re.findall(r"^    Process: (\d+) ", body, re.M):
            assert int(helper) not in pids  # ExecStartPre/Post processes are gone


# --- time formats (systemd) ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (152, "2min 32s ago"),  # ref
        (3, "3s ago"),
        (0.0032, "3ms ago"),
        (400, "6min ago"),
        (3 * 3600 + 120, "3h 2min ago"),
        (7 * 3600, "7h ago"),
        (26 * 3600, "1 day 2h ago"),
        (2 * 86400 + 10, "2 days ago"),
        (8 * 86400, "1 week 1 day ago"),
        (0, "now"),
    ],
)
def test_relative_time(seconds, text):
    assert services.relative(seconds) == text


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (2.032, "2.032s"),  # ref
        (5, "5s"),
        (0.5, "500ms"),
        (4 * 86400 + 18 * 3600 + 34 * 60 + 22.105, "4d 18h 34min 22.105s"),
        (90.5, "1min 30.5s"),
    ],
)
def test_timespan(seconds, text):
    assert services.timespan(seconds) == text


# --- running services ----------------------------------------------------------------------


async def test_status_of_a_running_service(engine):
    result = await shell(engine).run("systemctl status nginx")
    lines = result.stdout.splitlines()
    assert lines[0] == "● " + NGINX
    assert lines[2] == ACTIVE + "since Sat 2026-12-12 13:30:11 UTC; 1 day 18h ago"
    cgroup = lines[lines.index("     CGroup: /system.slice/nginx.service") + 1 :]
    assert cgroup[0].startswith('             ├─1251 "nginx: master process')
    assert cgroup[4] == '             └─1255 "nginx: worker process"'
    assert cgroup[5] == ""
    assert cgroup[6:] == [
        f"Dec 12 13:30:11 web-prod-02 systemd[1]: Starting {NGINX}...",
        f"Dec 12 13:30:11 web-prod-02 systemd[1]: Started {NGINX}.",
    ]
    assert (result.exit_status, result.route) == (0, Route.HANDLER)


async def test_journal_lines_need_adm(engine):
    deploy = await shell(engine, "deploy").run("systemctl status mysql")  # deploy is in adm
    assert "Started mysql.service" in deploy.stdout
    stranger = await shell(engine, "guest").run("systemctl status mysql")
    assert stranger.stdout.endswith("└─1102 /usr/sbin/mysqld\n")
    quiet = await shell(engine).run("systemctl status php8.5-fpm -n 0")
    assert quiet.stdout.endswith('└─1181 "php-fpm: pool www"\n')


async def test_is_active_and_lists_when_all_runs(engine):
    sh = shell(engine)
    result = await sh.run("systemctl is-active nginx mysql nope; echo $?")
    assert result.stdout == "active\nactive\ninactive\n0\n"
    result = await sh.run("systemctl is-failed nginx; echo $?")
    assert result.stdout == "active\n1\n"
    assert (await sh.run("systemctl --failed")).stdout == (
        "  UNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
    )
    running = (await sh.run(RUNNING)).stdout
    assert running.endswith("\n\n22 loaded units listed.\n")  # ref: no --all hint here
    assert (await sh.run(LIST)).stdout == services.list_units(
        sh.state, services._prepared(sh.state, LIST), "units"
    )


async def test_unknown_unit(engine):
    result = await shell(engine).run("systemctl status nope")
    assert (result.stdout, result.stderr, result.exit_status) == (
        "",
        "Unit nope.service could not be found.\n",
        4,
    )


@pytest.mark.parametrize(
    "line",
    [
        "systemctl list-units",  # every unit type
        "systemctl list-units --all --type=service",
        "systemctl status",
        "systemctl status cron",  # cron's own journal lines are not modelled
        "systemctl status ssh.socket",
        "systemctl restart nginx",
        "ss -e",
        "ss state established",
    ],
)
async def test_unmodelled_forms_go_to_the_fallback(engine, line):
    assert (await shell(engine).run(line)).route == Route.PENDING


# --- killed services -----------------------------------------------------------------------


async def test_kill_9_leaves_nginx_failed_everywhere(engine, clock):
    sh = shell(engine)
    await sh.run("kill -9 1251")
    clock["now"] += 5
    status = await sh.run("systemctl status nginx")
    lines = status.stdout.splitlines()
    assert lines[0] == "× " + NGINX
    assert lines[2] == FAILED + "since Mon 2026-12-14 07:45:00 UTC; 5s ago"
    assert lines[3] == "   Duration: 1d 18h 14min 49s"
    assert "   Main PID: 1251 (code=killed, signal=KILL)" in lines
    assert "   Mem peak: 11.2M" in lines
    assert not any(line.startswith(("      Tasks:", "     CGroup:")) for line in lines)
    assert lines[-2].endswith("nginx.service: Main process exited, code=killed, status=9/KILL")
    assert lines[-1].endswith("nginx.service: Failed with result 'signal'.")
    assert status.exit_status == 3
    assert (await sh.run("systemctl is-active nginx; echo $?")).stdout == "failed\n3\n"
    assert (await sh.run("systemctl is-failed nginx; echo $?")).stdout == "failed\n0\n"
    failed = (await sh.run("systemctl --failed")).stdout.splitlines()
    assert failed[0] == "  UNIT          LOAD   ACTIVE SUB    DESCRIPTION"
    assert failed[1] == (
        "● nginx.service loaded failed failed "
        "A high performance web server and a reverse proxy server"
    )
    assert failed[-1] == "1 loaded units listed."
    listing = (await sh.run(LIST)).stdout
    assert "● nginx.service                                  loaded failed failed " in listing
    assert "59 loaded units listed." in listing
    assert "nginx" not in (await sh.run(RUNNING)).stdout
    assert ":80 " not in (await sh.run("ss -tulpn")).stdout


async def test_term_leaves_mysql_inactive(engine):
    sh = shell(engine)
    await sh.run("kill 1102")
    lines = (await sh.run("systemctl status mysql")).stdout.splitlines()
    assert lines[0] == "○ mysql.service - MySQL Community Server"
    assert lines[2].startswith("     Active: inactive (dead) since ")
    assert "   Main PID: 1102 (code=exited, status=0/SUCCESS)" in lines
    assert not any("Status:" in line for line in lines)
    assert lines[-1].endswith("mysql.service: Deactivated successfully.")
    assert "mysql" not in (await sh.run(LIST)).stdout  # inactive: listed with --all only
    assert "58 loaded units listed." in (await sh.run(LIST)).stdout
    assert "21 loaded units listed." in (await sh.run(RUNNING)).stdout
    ss = (await sh.run("ss -tulpn")).stdout
    assert ":3306" not in ss
    assert ":33060" not in ss
    assert (await sh.run("systemctl is-active mysql; echo $?")).stdout == "inactive\n3\n"


async def test_term_of_a_daemon_without_a_handler(engine):
    sh = shell(engine)
    await sh.run("kill 939")
    lines = (await sh.run("systemctl status cron -n0")).stdout.splitlines()
    assert lines[0].startswith("○ cron.service")
    assert "   Main PID: 939 (code=killed, signal=TERM)" in lines


async def test_a_dead_worker_leaves_the_unit_running(engine):
    sh = shell(engine)
    await sh.run("kill -9 1253")
    result = await sh.run("systemctl status nginx -n 0")
    assert result.stdout.splitlines()[0].startswith("● ")
    assert "1253" not in result.stdout
    assert result.stdout.endswith('└─1255 "nginx: worker process"\n')


async def test_killed_sshd_listener_leaves_port_22_to_systemd(engine):
    # ssh.socket (ref): systemd holds the listening sockets and passes them to sshd
    sh = shell(engine)
    await sh.run("kill 1236")
    listing = (await sh.run("ss -tlnp")).stdout
    assert ':22         0.0.0.0:*    users:(("systemd",pid=1,fd=103))' in listing
    assert "sshd" not in listing
    assert (await sh.run("echo still here")).stdout == "still here\n"


async def test_pkill_counts_too(engine):
    sh = shell(engine)
    await sh.run("pkill -KILL php-fpm")
    assert (await sh.run("systemctl is-active php8.5-fpm")).stdout == "failed\n"


@pytest.mark.parametrize("line", ["ss -nltup", "ss -t -u -l -p -n", "ss -tu -lpn"])
async def test_ss_flag_orders(engine, line):
    sh = shell(engine)
    await sh.run("kill -9 1251")
    result = await sh.run(line)
    assert result.stdout == (await sh.run("ss -tulpn")).stdout
    assert result.route == Route.HANDLER


async def test_states_belong_to_the_session(engine):
    await shell(engine).run("kill -9 1251")
    assert (await shell(engine).run("systemctl is-active nginx")).stdout == "active\n"


@pytest.mark.parametrize("name", ["'a b'", "../../etc/passwd", "'nginx;id'", "''"])
async def test_odd_unit_names_go_to_the_fallback(engine, name):
    result = await shell(engine).run(f"systemctl status {name}")
    assert (result.route, result.stderr) == (Route.PENDING, "")


@pytest.mark.parametrize(
    ("number", "name"),
    [(9, "KILL"), (29, "IO"), (34, "RTMIN+0"), (40, "RTMIN+6"), (64, "RTMIN+30")],
)
def test_systemd_signal_names(number, name):
    assert services.signal_name(number) == name


async def test_realtime_signal_in_status(engine):
    sh = shell(engine)
    await sh.run("kill -40 1251")
    assert (
        "   Main PID: 1251 (code=killed, signal=RTMIN+6)"
        in (await sh.run("systemctl status nginx -n0")).stdout.splitlines()
    )
