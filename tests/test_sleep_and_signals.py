"""sleep, base64 options, kill/pkill/killall and per-shell process death.

Expected texts were measured on the ref-ubuntu reference host (Ubuntu 26.04).
The SSH tests at the end use a local in-process honeypot on 127.0.0.1 (port 0).
"""

import asyncio
import contextlib
import time

import asyncssh
import pytest

from mirage.config import LLMConfig, MirageConfig
from mirage.engine.llm import LLMService
from mirage.engine.router import Engine
from mirage.engine.state import MAX_DELAY
from mirage.models import DELAY, ShellContext
from mirage.persona.loader import load_persona
from mirage.ssh.server import Honeypot
from mirage.storage.events import EventLog, LogLimits
from tests.conftest import PERSONA_DIR
from tests.fakes import FakeLLM

NOW = 1_797_150_300.0  # 2026-12-13 08:25:00 UTC
NGINX_PIDS = {1251, 1252, 1253, 1254, 1255}


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona, overlay_max_bytes=10_000, overlay_max_files=10, clock=lambda: NOW)


def shell(engine, mode="interactive", user="root", term="xterm-256color"):
    return engine.open_shell(
        ShellContext(user, mode, "198.51.100.7", 40000, "203.0.113.10", term=term)
    )


def deploy_exec(engine):
    return shell(engine, mode="exec", user="deploy")


SLEEP_TRY = "Try 'sleep --help' for more information.\n"


def clap_error(prog, arg, usage):
    return (
        f"error: unexpected argument '{arg}' found\n\n"
        f"  tip: to pass '{arg}' as a value, use '-- {arg}'\n\n"
        f"{usage}\n"
        "For more information, try '--help'.\n"
    )


SLEEP_USAGE = "Usage: sleep NUMBER[SUFFIX]...\n       sleep OPTION\n"
BASE64_USAGE = "Usage: base64 [OPTION]... [FILE]\n"


# --- sleep -------------------------------------------------------------------------


async def test_sleep_reports_delay_without_output(engine):
    result = await shell(engine).run("sleep 2")
    assert result.exit_status == 0
    assert result.stdout == "" and result.stderr == ""
    assert result.delay == 2.0
    assert (DELAY, "2.0") in result.chunks


async def test_sleep_delay_is_ordered_between_outputs(engine):
    result = await shell(engine).run("echo a; sleep 1; echo b")
    chunks = [(fd, text) for fd, text in result.chunks if text]
    assert chunks == [(1, "a\n"), (DELAY, "1.0"), (1, "b\n")]


@pytest.mark.parametrize(
    ("args", "seconds"),
    [
        ("0.2 0.1s", 0.3),
        ("1m", 60.0),
        ("1h", 3600.0),
        ("1d", 86400.0),
        ("2s", 2.0),
        ("0x1", 1.0),
        ("1e1", 10.0),
        ("inf", MAX_DELAY),
        ("infinity", MAX_DELAY),
        ("1d 1", MAX_DELAY),
        ("100000", MAX_DELAY),
    ],
)
async def test_sleep_interval_forms(engine, args, seconds):
    result = await shell(engine).run(f"sleep {args}")
    assert result.exit_status == 0
    assert result.stderr == ""
    assert result.delay == pytest.approx(seconds)


def test_max_delay_is_one_day():
    assert MAX_DELAY == 86400.0


async def test_pipeline_stages_sleep_concurrently(engine):
    result = await shell(engine).run("sleep 1 | sleep 2")
    assert result.delay == pytest.approx(2.0)


async def test_background_sleep_is_not_waited_for(engine):
    result = await shell(engine).run("sleep 5 &")
    assert result.delay == 0


@pytest.mark.parametrize("line", ["sleep 1 > /dev/null", "x=$(sleep 1)"])
async def test_redirection_and_substitution_still_wait(engine, line):
    result = await shell(engine).run(line)
    assert result.delay == pytest.approx(1.0)


async def test_timeout_cuts_sleep(engine):
    result = await shell(engine).run("timeout 1 sleep 3; echo $?")
    assert result.delay == pytest.approx(1.0)
    assert result.stdout == "124\n"


async def test_timeout_longer_than_sleep(engine):
    result = await shell(engine).run("timeout 5 sleep 1; echo $?")
    assert result.delay == pytest.approx(1.0)
    assert result.stdout == "0\n"


@pytest.mark.parametrize(
    ("line", "stderr"),
    [
        ("sleep", "sleep: missing operand\n" + SLEEP_TRY),
        ("sleep x", "sleep: invalid time interval 'x'\n" + SLEEP_TRY),
        ("sleep 1x", "sleep: invalid time interval '1x'\n" + SLEEP_TRY),
        ("sleep ''", "sleep: invalid time interval ''\n" + SLEEP_TRY),
        (
            "sleep x y",
            "sleep: invalid time interval 'x'\nsleep: invalid time interval 'y'\n" + SLEEP_TRY,
        ),
        ("sleep 0 x", "sleep: invalid time interval 'x'\n" + SLEEP_TRY),
        ("sleep -1", clap_error("sleep", "-1", SLEEP_USAGE)),
        ("sleep --nope", clap_error("sleep", "--nope", SLEEP_USAGE)),
    ],
)
async def test_sleep_errors(engine, line, stderr):
    result = await deploy_exec(engine).run(line)
    assert result.stderr == stderr
    assert result.stdout == ""
    assert result.exit_status == 1
    assert result.delay == 0


# --- base64 ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "stdout"),
    [
        ("printf 'aGk=!' | base64 -d -i", "hi"),
        ("base64 -w 0 /etc/hostname", "d2ViLXByb2QtMDIK"),
        ("base64 -w 4 /etc/hostname", "d2Vi\nLXBy\nb2Qt\nMDIK\n"),
        ("printf 'aGVsbG8' | base64 -d", "hello"),
    ],
)
async def test_base64_ok(engine, line, stdout):
    result = await deploy_exec(engine).run(line)
    assert result.stdout == stdout
    assert result.stderr == ""
    assert result.exit_status == 0


@pytest.mark.parametrize(
    ("line", "stderr"),
    [
        ("base64 -w x /etc/hostname", "base64: invalid wrap size: 'x'\n"),
        ("base64 --nope", clap_error("base64", "--nope", BASE64_USAGE)),
        ("base64 -z", clap_error("base64", "-z", BASE64_USAGE)),
        ("base64 -w -1 /etc/hostname", clap_error("base64", "-1", BASE64_USAGE)),
        ("printf '!!!' | base64 -d", "base64: error: invalid input\n"),
    ],
)
async def test_base64_errors(engine, line, stderr):
    result = await deploy_exec(engine).run(line)
    assert result.stderr == stderr
    assert result.exit_status == 1


# --- kill builtin ------------------------------------------------------------------

P = "bash: line 1: "


@pytest.mark.parametrize(
    ("line", "stderr"),
    [
        ("kill -0 1", P + "kill: (1) - Operation not permitted\n"),
        ("kill -0 999999", P + "kill: (999999) - No such process\n"),
        ("kill -0 abc", P + "kill: `abc': not a pid or valid job spec\n"),
        ("kill -SIGFOO 1", P + "kill: SIGFOO: invalid signal specification\n"),
        ("kill -99 1", P + "kill: 99: invalid signal specification\n"),
    ],
)
async def test_kill_errors_as_deploy(engine, line, stderr):
    result = await deploy_exec(engine).run(line)
    assert result.stderr == stderr
    assert result.exit_status == 1


async def test_kill_usage_has_no_line_prefix(engine):
    result = await deploy_exec(engine).run("kill -9")
    assert result.stderr == (
        "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... "
        "or kill -l [sigspec]\n"
    )
    assert result.exit_status == 2


async def test_kill_s_and_n_forms(engine):
    result = await deploy_exec(engine).run("kill -s 0 1; kill -s KILL 999999; kill -n 0 999999")
    assert result.stderr == (
        P
        + "kill: (1) - Operation not permitted\n"
        + P
        + "kill: (999999) - No such process\n"
        + P
        + "kill: (999999) - No such process\n"
    )


@pytest.mark.parametrize(("line", "stdout"), [("kill -l 9", "KILL\n"), ("kill -l KILL", "9\n")])
async def test_kill_l_translates(engine, line, stdout):
    result = await deploy_exec(engine).run(line)
    assert result.stdout == stdout
    assert result.exit_status == 0


def _kill_l_table():
    names = [
        "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1",
        "SEGV", "USR2", "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP",
        "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
    ]  # fmt: skip
    entries = [(i + 1, n) for i, n in enumerate(names)]
    entries += [(34, "RTMIN")] + [(34 + k, f"RTMIN+{k}") for k in range(1, 16)]
    entries += [(64 - k, f"RTMAX-{k}") for k in range(14, 0, -1)] + [(64, "RTMAX")]
    cells = [f"{num:2d}) SIG{name}" for num, name in entries]
    lines = ["\t".join(cells[i : i + 5]) for i in range(0, len(cells), 5)]
    return "\n".join(lines[:-1]) + "\n" + lines[-1] + "\t\n"


def test_kill_l_table_helper_matches_measured_shape():
    table = _kill_l_table()
    assert table.startswith(" 1) SIGHUP\t 2) SIGINT\t")
    assert "31) SIGSYS\t34) SIGRTMIN\t35) SIGRTMIN+1\t" in table
    assert "49) SIGRTMIN+15\t50) SIGRTMAX-14\t" in table
    assert table.endswith("63) SIGRTMAX-1\t64) SIGRTMAX\t\n")
    assert table.count("\n") == 13


async def test_kill_l_lists_all_signals(engine):
    result = await deploy_exec(engine).run("kill -l")
    assert result.stdout == _kill_l_table()
    assert result.exit_status == 0


async def test_kill_0_own_shell(engine):
    result = await deploy_exec(engine).run("kill -0 $$; echo $?")
    assert result.stdout == "0\n"
    assert result.stderr == ""


# --- killed processes disappear ----------------------------------------------------


async def test_pkill_nginx_removes_master_and_workers(engine):
    sh = shell(engine, mode="exec")
    assert (await sh.run("pkill nginx")).exit_status == 0
    assert "nginx" not in (await sh.run("ps aux")).stdout
    assert (await sh.run("pkill nginx")).exit_status == 1
    result = await sh.run("killall nginx")
    assert result.stderr == "nginx: no process found\n"
    assert result.exit_status == 1
    assert sh.state.dead_pids >= NGINX_PIDS


async def test_kill_9_mysqld(engine):
    sh = shell(engine, mode="exec")
    assert (await sh.run("kill -9 1102")).exit_status == 0
    ps = await sh.run("ps -p 1102")
    assert ps.exit_status == 1
    assert "mysqld" not in ps.stdout
    result = await sh.run("kill -0 1102")
    assert result.stderr == P + "kill: (1102) - No such process\n"


async def test_killing_nginx_master_stops_workers(engine):
    sh = shell(engine, mode="exec")
    assert (await sh.run("kill 1251")).exit_status == 0
    assert sh.state.dead_pids >= NGINX_PIDS
    assert "nginx" not in (await sh.run("ps aux")).stdout


@pytest.mark.parametrize(
    ("line", "pid", "name"),
    [
        ("kill -HUP 1251", 1251, "nginx: master process"),
        ("kill -USR1 1102", 1102, "mysqld"),
        ("kill -0 939", 939, "cron"),
        ("kill -STOP 939", 939, "cron"),
        ("kill -CONT 939", 939, "cron"),
    ],
)
async def test_harmless_signals_keep_process(engine, line, pid, name):
    sh = shell(engine, mode="exec")
    result = await sh.run(line)
    assert result.exit_status == 0
    assert result.stderr == ""
    assert pid not in sh.state.dead_pids
    assert name in (await sh.run("ps aux")).stdout


@pytest.mark.parametrize("pid", [1, 2])
async def test_init_and_kernel_threads_survive_kill_9(engine, pid):
    sh = shell(engine, mode="exec")
    assert (await sh.run(f"kill -9 {pid}")).exit_status == 0
    ps = await sh.run(f"ps -p {pid}")
    assert ps.exit_status == 0
    assert pid not in sh.state.dead_pids


async def test_deploy_cannot_pkill_mysqld(engine):
    sh = deploy_exec(engine)
    result = await sh.run("pkill mysqld")
    assert result.stderr == "pkill: killing pid 1102 failed: Operation not permitted\n"
    assert result.exit_status == 1
    assert "mysqld" in (await sh.run("ps aux")).stdout


NOT_PERMITTED = "cron(939): Operation not permitted\n"


@pytest.mark.parametrize(
    ("line", "stderr"),
    [
        ("killall -0 cron", NOT_PERMITTED + "cron: no process found\n"),
        ("killall -0 -q cron", NOT_PERMITTED),
        ("killall -0 nope", "nope: no process found\n"),
        ("killall -FOO cron", "FOO: unknown signal; killall -l lists signals.\n"),
    ],
)
async def test_killall_as_deploy(engine, line, stderr):
    result = await deploy_exec(engine).run(line)
    assert result.stderr == stderr
    assert result.exit_status == 1


async def test_killall_sequence_as_deploy(engine):
    result = await deploy_exec(engine).run("killall -s 0 cron; killall -0 cron nope")
    assert result.stderr == (
        NOT_PERMITTED
        + "cron: no process found\n"
        + NOT_PERMITTED
        + "cron: no process found\n"
        + "nope: no process found\n"
    )


async def test_killall_without_args_prints_usage(engine):
    result = await deploy_exec(engine).run("killall")
    text = result.stdout + result.stderr
    assert text.startswith("Usage: killall [OPTION]... [--] NAME...\n       killall -l, --list\n")
    assert text.endswith("(must precede other arguments)\n\n")
    assert result.exit_status == 1


@pytest.mark.parametrize(
    ("line", "stderr", "status"),
    [
        ("pkill -0 cron", "pkill: killing pid 939 failed: Operation not permitted\n", 1),
        ("pkill -0 -x cron", "pkill: killing pid 939 failed: Operation not permitted\n", 1),
        ("pkill --signal 0 cron", "pkill: killing pid 939 failed: Operation not permitted\n", 1),
        ("pkill -0 nope", "", 1),
        (
            "pkill",
            "pkill: no matching criteria specified\nTry `pkill --help' for more information.\n",
            2,
        ),
        (
            "pkill -FOO cron",
            "pkill: pidfile not valid\nTry `pkill --help' for more information.\n",
            1,
        ),
    ],
)
async def test_pkill_as_deploy(engine, line, stderr, status):
    result = await deploy_exec(engine).run(line)
    assert result.stderr == stderr
    assert result.stdout == ""
    assert result.exit_status == status


async def test_dead_state_is_per_shell(engine):
    first = shell(engine, mode="exec")
    await first.run("pkill nginx")
    assert "nginx" not in (await first.run("ps aux")).stdout
    second = shell(engine, mode="exec")
    assert "nginx" in (await second.run("ps aux")).stdout
    assert not (second.state.dead_pids & NGINX_PIDS)


# --- killing your own shell ---------------------------------------------------------


async def test_kill_9_own_shell_ends_exec_session(engine):
    result = await shell(engine, mode="exec").run("kill -9 $$; echo after")
    assert result.end_session is True
    assert result.exit_signal == "KILL"
    assert result.exit_status == 137
    assert "after" not in result.stdout


@pytest.mark.parametrize("line", ["kill $$", "kill -INT $$"])
async def test_interactive_shell_ignores_term_and_int(engine, line):
    result = await shell(engine).run(line)
    assert result.end_session is False
    assert result.exit_signal is None
    assert result.exit_status == 0


@pytest.mark.parametrize(("line", "signal"), [("kill -HUP $$", "HUP"), ("kill -9 -1", "KILL")])
async def test_interactive_shell_dies(engine, line, signal):
    result = await shell(engine).run(line)
    assert result.end_session is True
    assert result.exit_signal == signal


async def test_killing_sshd_session_process_ends_session(engine):
    sh = shell(engine)
    result = await sh.run(f"kill -9 {sh.state.pid - 1}")
    assert result.end_session is True


# --- SSH level: real waiting -------------------------------------------------------

PROMPT = "root@web-prod-02:~# "
LIMITS = LogLimits(raw_bytes=1_000_000, session_bytes=5_000_000, critical_bytes=10_000_000)


@pytest.fixture(scope="session")
def host_key_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("host_keys_sleep")


@pytest.fixture
async def make_honeypot(tmp_path, host_key_dir):
    started = []

    async def factory(llm=None, **overrides):
        data = {
            "server": {"host": "127.0.0.1", "port": 0, "host_key_dir": str(host_key_dir)},
            "auth": {
                "credentials": [{"username": "root", "password": "toor"}],
                "fail_delay_seconds": 0.01,
                "fail_delay_jitter_seconds": 0,
                "max_tries_disconnect_delay_seconds": 0.01,
            },
            "persona": {"directory": str(PERSONA_DIR.parent), "name": "web-prod-02"},
            "logging": {"event_log": str(tmp_path / "mirage.json")},
        }
        for section, values in overrides.items():
            data.setdefault(section, {}).update(values)
        config = MirageConfig.model_validate(data)
        events = EventLog(config.logging.event_log, sensor="test", limits=LIMITS)
        await events.open()
        persona = load_persona(PERSONA_DIR)
        service = None
        if llm is not None:
            llm_config = LLMConfig.model_validate(
                {"model": llm.model, "canary": "zq7-CANARY-x81bVt2", "timeout_seconds": 30}
            )
            service = LLMService(llm, llm_config, persona)
        hp = Honeypot(config, persona, events, Engine.from_config(persona, config.limits, service))
        try:
            await hp.start()
        except Exception:
            await events.close()
            raise
        started.append((hp, events))
        return hp

    yield factory
    for hp, events in started:
        await hp.stop()
        await events.close()


async def connect(port):
    return await asyncio.wait_for(
        asyncssh.connect(
            "127.0.0.1",
            port,
            username="root",
            password="toor",
            known_hosts=None,
            client_keys=None,
            agent_path=None,
            config=None,
        ),
        10,
    )


async def read_until(stream, marker, *, within=5.0):
    buf = ""
    async with asyncio.timeout(within):
        while marker not in buf:
            chunk = await stream.read(4096)
            if not chunk:
                break
            buf += chunk
    return buf


async def test_ssh_exec_sleep_really_waits(make_honeypot):
    hp = await make_honeypot()
    async with await connect(hp.port) as conn:
        start = time.monotonic()
        result = await asyncio.wait_for(conn.run("echo a; sleep 0.5; echo b"), 5)
        elapsed = time.monotonic() - start
    assert elapsed >= 0.45
    assert result.stdout == "a\nb\n"


async def test_ssh_ctrl_c_interrupts_sleep(make_honeypot):
    hp = await make_honeypot()
    async with await connect(hp.port) as conn:
        proc = await conn.create_process(term_type="xterm-256color")
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("sleep 5\r")
        await read_until(proc.stdout, "sleep 5\r\n")
        await asyncio.sleep(0.3)
        start = time.monotonic()
        proc.stdin.write("\x03")
        out = await read_until(proc.stdout, PROMPT, within=3)
        assert time.monotonic() - start < 2
        assert PROMPT in out
        assert out.index("^C\r\n") < out.index(PROMPT)
        proc.stdin.write("echo $?\r")
        out = await read_until(proc.stdout, PROMPT)
        assert "130" in out
        proc.stdin.write("exit\r")
        await asyncio.wait_for(proc.wait_closed(), 5)


async def test_ssh_ctrl_c_stops_an_llm_answer(make_honeypot):
    """Ctrl+C while the LLM streams: the stream closes at once, ^C, $? = 130."""
    gate = asyncio.Event()  # never set: the model "thinks" until the call is cancelled
    fake = FakeLLM({"apt list --upgradable": "Listing... Done\n"}, gate=gate)
    hp = await make_honeypot(llm=fake)
    async with await connect(hp.port) as conn:
        proc = await conn.create_process(term_type="xterm-256color")
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("apt list --upgradable; echo after\r")
        await read_until(proc.stdout, "echo after\r\n")
        await asyncio.sleep(0.3)
        assert fake.active == 1
        start = time.monotonic()
        proc.stdin.write("\x03")
        out = await read_until(proc.stdout, PROMPT, within=3)
        assert time.monotonic() - start < 2  # not the 30 s LLM timeout
        assert out.index("^C\r\n") < out.index(PROMPT)
        assert "after" not in out
        assert (fake.active, fake.closed) == (0, 1)  # the stream was closed
        proc.stdin.write("echo $?\r")
        out = await read_until(proc.stdout, PROMPT)
        assert "130" in out
        proc.stdin.write("exit\r")
        await asyncio.wait_for(proc.wait_closed(), 5)


async def test_ssh_ctrl_c_skips_rest_of_line(make_honeypot):
    hp = await make_honeypot()
    async with await connect(hp.port) as conn:
        proc = await conn.create_process(term_type="xterm-256color")
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("sleep 3; echo after\r")
        await read_until(proc.stdout, "echo after\r\n")
        await asyncio.sleep(0.3)
        proc.stdin.write("\x03")
        out = await read_until(proc.stdout, PROMPT, within=3)
        assert PROMPT in out
        assert "after" not in out
        proc.stdin.write("exit\r")
        await asyncio.wait_for(proc.wait_closed(), 5)


async def test_ssh_type_ahead_during_sleep(make_honeypot):
    hp = await make_honeypot()
    async with await connect(hp.port) as conn:
        proc = await conn.create_process(term_type="xterm-256color")
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("sleep 0.5\r")
        proc.stdin.write("ls")
        out = await read_until(proc.stdout, PROMPT + "ls", within=3)
        assert PROMPT + "ls" in out
        proc.stdin.write("\x15")
        proc.stdin.write("exit\r")
        await asyncio.wait_for(proc.wait_closed(), 5)


async def test_ssh_session_timeout_bounds_sleep(make_honeypot):
    hp = await make_honeypot(limits={"session_timeout_seconds": 1})
    conn = await connect(hp.port)
    start = time.monotonic()
    with contextlib.suppress(asyncssh.Error, OSError):
        await asyncio.wait_for(conn.run("sleep 100"), 5)
    await asyncio.wait_for(conn.wait_closed(), 5)
    assert time.monotonic() - start < 3


async def test_ssh_idle_timeout_does_not_cut_sleep(make_honeypot):
    hp = await make_honeypot(limits={"idle_timeout_seconds": 0.3})
    async with await connect(hp.port) as conn:
        result = await asyncio.wait_for(conn.run("sleep 0.8; echo done"), 5)
    assert result.stdout == "done\n"


# --- independent review 2026-12-12: regressions --------------------------------------


async def test_pause_does_not_spin_on_held_keys(make_honeypot):
    """Keys typed during a first sleep stayed held; the next pause re-read them in a busy loop."""
    hp = await make_honeypot()
    async with await connect(hp.port) as conn:
        proc = await conn.create_process(term_type="xterm-256color")
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("sleep 0.3; echo a; sleep 0.6\r")
        await asyncio.sleep(0.1)
        proc.stdin.write("x")
        ticks = 0

        async def count():
            nonlocal ticks
            with contextlib.suppress(asyncio.CancelledError):
                while True:
                    await asyncio.sleep(0.01)
                    ticks += 1

        counter = asyncio.create_task(count())
        out = await read_until(proc.stdout, PROMPT + "x", within=5)
        counter.cancel()
        assert "a\r\n" in out
        assert ticks >= 30  # the event loop kept running during the 0.9 s of sleeps
        proc.stdin.write("\x15exit\r")
        await asyncio.wait_for(proc.wait_closed(), 5)


@pytest.mark.parametrize("operand", ["1" * 200_000 + "x", "1." * 100_000, "1" * 200_000 + "e"])
def test_sleep_operand_is_parsed_in_linear_time(operand):
    """An operand can be megabytes long via $(cat f): the regex must not backtrack."""
    from mirage.engine.router import _interval

    start = time.monotonic()
    assert _interval(operand) is None
    assert time.monotonic() - start < 1


@pytest.mark.parametrize("operand", ["١٢", "²"])
async def test_sleep_rejects_unicode_digits(engine, operand):
    result = await shell(engine, mode="exec").run(f"sleep {operand}")
    assert (result.exit_status, result.delay) == (1, 0)
    assert result.stderr.startswith(f"sleep: invalid time interval '{operand}'")


async def test_sleep_huge_hex_waits_the_maximum(engine):
    result = await shell(engine, mode="exec").run("sleep 0x" + "f" * 400)
    assert (result.exit_status, result.delay) == (0, MAX_DELAY)


async def test_pgrep_lists_and_never_kills(engine):
    sh = shell(engine, mode="exec")
    result = await sh.run("pgrep -x mysqld; echo $?")
    assert result.stdout == "1102\n0\n"
    assert (await sh.run("pgrep -l cron")).stdout == "939 cron\n"
    assert (await sh.run("pgrep -c nginx")).stdout == "5\n"
    assert (await sh.run("pgrep -x nope")).exit_status == 1
    assert 1102 not in sh.state.dead_pids
    assert "mysqld" in (await sh.run("ps aux")).stdout


async def test_killing_the_sshd_listener_keeps_the_session(engine):
    sh = shell(engine, mode="exec")
    result = await sh.run("kill -9 1236; ps -ef")
    assert not result.end_session
    assert "sshd-session" in result.stdout
    assert "[listener]" not in result.stdout
    other = shell(engine, mode="exec")
    assert (await other.run("killall -9 sshd; echo $?")).stdout == "0\n"
    assert not (await other.run("echo alive")).end_session


@pytest.mark.parametrize(("command", "signal"), [("kill -9 0", "KILL"), ("pkill -9 bash", "KILL"),
                                                ("killall -9 bash", "KILL")])  # fmt: skip
async def test_killing_the_own_shell_by_name_or_group(engine, command, signal):
    result = await shell(engine, mode="exec").run(f"{command}; echo after")
    assert (result.end_session, result.exit_signal) == (True, signal)
    assert "after" not in result.stdout
