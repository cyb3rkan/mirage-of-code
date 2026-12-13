"""M2c b): test/[ as builtins and uutils programs, umask (0002 for normal users),
/usr/bin/kill (procps-ng 4.0.4) and "type -a". Texts: ref-ubuntu, 2026-12-12."""

import pytest

from mirage.engine.router import Engine
from mirage.models import Route, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

KILL = "/usr/bin/kill"
NO_SUCH = f"{KILL}: (999999): No such process\n"
PARSE_JOB = f"{KILL}: failed to parse argument: '%1'\n"
USAGE = """
Usage:
 kill [options] <pid> [...]

Options:
 <pid> [...]            send signal to every <pid> listed
 -<signal>, -s, --signal <signal>
                        specify the <signal> to be sent
 -q, --queue <value>    integer value to be sent with the signal
 -l, --list=[<signal>]  list all signal names, or convert one to a name
 -L, --table            list all signal names in a nice table

 -h, --help     display this help and exit
 -V, --version  output version information and exit

For more details see kill(1).
"""


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona)


def shell(engine, user="deploy", mode="exec"):
    return engine.open_shell(ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1"))


async def run(engine, line, user="deploy"):
    return await shell(engine, user).run(line)


# --- test and [ --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "stdout", "stderr"),
    [
        ("[ 1 -lt 2 ] && echo yes", "yes\n", ""),
        ("test -d /etc; echo $?", "0\n", ""),
        ("[ -f /etc/nope ]; echo $?", "1\n", ""),
        ("[ x; echo $?", "2\n", "bash: line 1: [: missing `]'\n"),
        ("[ a -eq 1 ]; echo $?", "2\n", "bash: line 1: [: a: integer expected\n"),
        ("test 0x10 -eq 16; echo $?", "2\n", "bash: line 1: test: 0x10: integer expected\n"),
        ("[ -w /etc/passwd ] || echo no", "no\n", ""),
        ("[ -r /etc/shadow ] || echo no", "no\n", ""),
    ],
)
async def test_test_builtin(engine, line, stdout, stderr):
    result = await run(engine, line)
    assert (result.stdout, result.stderr) == (stdout, stderr)


async def test_test_is_a_builtin_route(engine):
    assert (await run(engine, "[ -e /etc/hostname ]")).route == Route.BUILTIN


@pytest.mark.parametrize(
    ("line", "text"),
    [
        ("/usr/bin/test 1 -eq x; echo $?", "test: invalid integer 'x'\n2\n"),
        ("/usr/bin/[ 1 = 1; echo $?", "[: missing ']'\n2\n"),
        ("/usr/bin/[ 1 = 1 ]; echo $?", "0\n"),
        ("/usr/bin/test -d /etc; echo $?", "0\n"),
    ],
)
async def test_uutils_test_program(engine, line, text):
    assert (await run(engine, line)).text == text


async def test_uutils_test_unmeasured_error_goes_to_the_fallback(engine):
    assert (await run(engine, "/usr/bin/test a -eq")).route == Route.UNMODELLED


# --- umask ---------------------------------------------------------------------------------


async def test_normal_user_umask_is_0002_root_0022(engine):
    assert (await run(engine, "umask; umask -S; umask -p")).stdout == (
        "0002\nu=rwx,g=rwx,o=rx\numask 0002\n"
    )
    assert (await run(engine, "umask", user="root")).stdout == "0022\n"


@pytest.mark.parametrize(
    ("line", "text"),
    [
        ("(umask 077; umask; umask -S); umask", "0077\nu=rwx,g=,o=\n0002\n"),
        ("umask u=rwx,g=rx,o=; umask", "0027\n"),
        ("umask -S 027", "u=rwx,g=rx,o=\n"),
        ("umask g-w,o-rx; umask", "0027\n"),
        ("umask a=; umask -p -S", "umask -S u=,g=,o=\n"),
        ("umask 1 2; umask", "0001\n"),
        ("umask 999; echo $?", "bash: line 1: umask: 999: octal number out of range\n1\n"),
        ("umask 8; echo $?", "bash: line 1: umask: 8: octal number out of range\n1\n"),
        (
            "umask -x; echo $?",
            "bash: line 1: umask: -x: invalid option\numask: usage: umask [-p] [-S] [mode]\n2\n",
        ),
        ("umask a+q; echo $?", "bash: line 1: umask: `q': invalid symbolic mode character\n1\n"),
        ("umask x", "bash: line 1: umask: `x': invalid symbolic mode operator\n"),
        ("umask u", "bash: line 1: umask: `\x00': invalid symbolic mode operator\n"),
        ("umask u=r,", "bash: line 1: umask: `\x00': invalid symbolic mode operator\n"),
        ("umask u=r,,g=r", "bash: line 1: umask: `,': invalid symbolic mode operator\n"),
        ("umask =r; umask", "0333\n"),
        ("umask u+r+w; umask", "0002\n"),
    ],
)
async def test_umask_texts(engine, line, text):
    assert (await run(engine, line)).text == text


async def test_new_files_follow_the_umask(engine):
    sh = shell(engine)
    await sh.run("touch /tmp/a; mkdir /tmp/d; umask 077; touch /tmp/b; mkdir /tmp/e")
    listing = (await sh.run("ls -ld /tmp/a /tmp/b /tmp/d /tmp/e")).stdout.splitlines()
    assert [line.split()[0] for line in listing] == [
        "-rw-rw-r--",
        "-rw-------",
        "drwxrwxr-x",
        "drwx------",
    ]


async def test_redirection_creates_with_the_umask(engine):
    sh = shell(engine, user="root")
    out = (await sh.run("echo x > /tmp/r; umask 0; echo y > /tmp/s; ls -l /tmp/r /tmp/s")).stdout
    assert [line.split()[0] for line in out.splitlines()] == ["-rw-r--r--", "-rw-rw-rw-"]


async def test_subshell_umask_does_not_leak(engine):
    sh = shell(engine)
    await sh.run("(umask 077); bash -c 'umask 0'")
    assert (await sh.run("umask")).stdout == "0002\n"


# --- /usr/bin/kill ---------------------------------------------------------------------------


async def test_procps_kill_usage_and_version(engine):
    result = await run(engine, f"{KILL}; echo $?")
    assert (result.stdout, result.stderr) == ("1\n", USAGE)
    assert (await run(engine, f"{KILL} -V")).stdout == "kill from procps-ng 4.0.4\n"
    assert (await run(engine, f"{KILL} --help")).stdout == USAGE


async def test_procps_kill_lists(engine):
    assert (await run(engine, f"{KILL} -l")).stdout == (
        "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT\n"
        "CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL PWR SYS\n"
    )
    table = (await run(engine, f"{KILL} -L")).stdout.splitlines()
    assert table[0] == " 1 HUP      2 INT      3 QUIT     4 ILL      5 TRAP     6 ABRT     7 BUS"
    assert table[-1] == "29 POLL    30 PWR     31 SYS     "
    result = await run(engine, f"{KILL} -l 9; {KILL} -l KILL; {KILL} -l FOO; echo $?")
    assert (result.stdout, result.stderr) == ("KILL\n9\n0\n", f"{KILL}: unknown signal name FOO\n")


@pytest.mark.parametrize(
    ("args", "stderr"),
    [
        ("999999", f"{KILL}: (999999): No such process\n"),
        ("abc", f"{KILL}: failed to parse argument: 'abc'\n"),
        ("-F 1", f"{KILL}: invalid argument F\n" + USAGE),
        ("-s FOO 1", f"{KILL}: (1): Invalid argument\n"),
        ("1", f"{KILL}: (1): Operation not permitted\n"),
        ("-0 1 999999", f"{KILL}: (1): Operation not permitted\n" + NO_SUCH),
        ("%1", f"{KILL}: failed to parse argument: '(null)'\n" + PARSE_JOB),
        ("-SIGTERM 999999", f"{KILL}: (999999): No such process\n"),
    ],
)
async def test_procps_kill_errors(engine, args, stderr):
    result = await run(engine, f"{KILL} {args}; echo $?")
    assert (result.stdout, result.stderr) == ("1\n", stderr)


async def test_procps_kill_shares_the_process_table(engine):
    sh = shell(engine, user="root")
    assert (await sh.run(f"{KILL} -9 1251; echo $?")).stdout == "0\n"
    assert "nginx" not in (await sh.run("ps -ef")).stdout
    result = await sh.run("/bin/kill 1251; echo $?")
    assert result.stderr == "/bin/kill: (1251): No such process\n"


async def test_procps_kill_route(engine):
    assert (await run(engine, f"{KILL} -l")).route == Route.HANDLER


# --- type -a ----------------------------------------------------------------------------------


async def test_type_a_lists_builtin_and_programs(engine):
    assert (await run(engine, "type -a kill test [ umask")).stdout == (
        "kill is a shell builtin\nkill is /usr/bin/kill\nkill is /bin/kill\n"
        "test is a shell builtin\ntest is /usr/bin/test\ntest is /bin/test\n"
        "[ is a shell builtin\n[ is /usr/bin/[\n[ is /bin/[\n"
        "umask is a shell builtin\n"
    )
    assert (await run(engine, "type kill")).stdout == "kill is a shell builtin\n"
