"""sudo, su and nested shells (docs/SPEC.md §11 M6b): texts and timings as measured on
ref-ubuntu (sudo-rs 0.2.13, util-linux su), the session's own password, the frame stack.

The terminal is a fake reader: each test lists what the attacker types at each prompt.
"""

from dataclasses import replace

import pytest

from mirage.engine import identity, privilege
from mirage.engine.router import Engine
from mirage.engine.state import MAX_OUTPUT_CHARS, Out
from mirage.models import DELAY, STDERR, STDOUT, LineInput, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

PASSWORD = "deploy-login-pw"
SUDO_PROMPT = "[sudo: authenticate] Password: "


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture(scope="module")
def engine(persona):
    return Engine(persona)


def shell(engine, user="deploy", mode="interactive", password=PASSWORD):
    return engine.open_shell(
        ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1", password=password)
    )


class Terminal:
    """A fake terminal: the lines typed, what each read asked for, and the events
    the engine handed over with each read (the SSH layer writes them then)."""

    def __init__(self, *typed):
        self.typed = list(typed)
        self.requests = []
        self.events = []

    async def __call__(self, request):
        self.requests.append(request)
        self.events += request.events
        if not self.typed:
            return LineInput("eof")
        got = self.typed.pop(0)
        return got if isinstance(got, LineInput) else LineInput("line", got)


class Sink:
    def __init__(self):
        self.chunks = []

    async def __call__(self, fd, text):
        self.chunks.append((fd, text))


async def run(sh, line, *typed):
    terminal, sink = Terminal(*typed), Sink()
    result = await sh.run(line, sink=sink, reader=terminal)
    return with_read_events(result, terminal), terminal, sink


def with_read_events(result, terminal):
    """All the events of the line, in order: those written at each read, then the rest."""
    return replace(result, events=(*terminal.events, *result.events))


def events(result, eventid):
    return [fields for name, fields in result.events if name == eventid]


def screen(sink):
    """What reached the terminal (in a pipe, sudo's messages go there directly)."""
    return "".join(text for fd, text in sink.chunks if fd in (STDOUT, STDERR))


def delays(sink):
    return [float(text) for fd, text in sink.chunks if fd == DELAY]


# --- sudo -----------------------------------------------------------------------------------


async def test_sudo_asks_the_users_own_password_then_runs_as_root(engine):
    sh = shell(engine)
    result, terminal, _ = await run(sh, "sudo id", PASSWORD)
    assert result.text == SUDO_PROMPT + "\nuid=0(root) gid=0(root) groups=0(root)\n"
    assert result.exit_status == 0
    assert terminal.requests[0].echo == "stars"  # sudo-rs pwfeedback
    assert terminal.requests[0].timeout == 300
    [prompt] = events(result, "mirage.prompt.password")
    assert prompt == {
        "program": "sudo",
        "user": "deploy",
        "password": PASSWORD,
        "accepted": True,
        "attempt": 1,
    }
    # the command ran as root, then the shell is deploy's again
    assert (await sh.run("id -un")).text == "deploy\n"


async def test_sudo_remembers_the_authentication_until_k(engine):
    sh = shell(engine)
    await run(sh, "sudo true", PASSWORD)
    result, terminal, _ = await run(sh, "sudo id -un")
    assert result.text == "root\n" and terminal.requests == []
    result, terminal, _ = await run(sh, "sudo -k; sudo id -un", PASSWORD)
    assert result.text == SUDO_PROMPT + "\nroot\n"
    assert len(terminal.requests) == 1


async def test_sudo_three_wrong_passwords_as_measured(engine):
    sh = shell(engine)
    result, _, sink = await run(sh, "sudo id", "a", "b", "")  # an empty line counts too
    assert result.text == (
        SUDO_PROMPT + "\nsudo: Authentication failed, try again.\n"
        + SUDO_PROMPT + "\nsudo: Authentication failed, try again.\n"
        + SUDO_PROMPT + "\nsudo: maximum 3 incorrect authentication attempts\n"
    )  # fmt: skip
    assert result.exit_status == 1
    assert [d for d in delays(sink) if 1.7 <= d <= 2.7] == delays(sink)
    assert len(delays(sink)) == 3
    logged = events(result, "mirage.prompt.password")
    assert [(e["password"], e["accepted"], e["attempt"]) for e in logged] == [
        ("a", False, 1),
        ("b", False, 2),
        ("", False, 3),
    ]


async def test_sudo_wrong_then_right(engine):
    result, _, _ = await run(shell(engine), "sudo whoami", "nope", PASSWORD)
    assert result.text.endswith(
        "sudo: Authentication failed, try again.\n" + SUDO_PROMPT + "\nroot\n"
    )


async def test_sudo_ctrl_c_ctrl_d_and_timeout(engine):
    sh = shell(engine)
    result, _, _ = await run(sh, "sudo id; echo after", LineInput("interrupt"))
    assert result.interrupted and not result.interrupt_echo  # no "^C": echo was off
    assert result.exit_status == 130
    assert result.text == SUDO_PROMPT + "\n\n"
    result, _, _ = await run(sh, "sudo id", LineInput("eof"))
    assert result.text == SUDO_PROMPT + "\nsudo: Authentication required but not attempted\n"
    assert result.exit_status == 1
    result, _, _ = await run(sh, "sudo id", LineInput("timeout"))
    assert result.text == SUDO_PROMPT + "\nsudo: timed out\n"
    assert result.exit_status == 1
    assert events(result, "mirage.prompt.password") == []


async def test_sudo_without_a_terminal(engine):
    sh = shell(engine, mode="exec")
    result = await sh.run("sudo id")
    assert result.text == "sudo: A terminal is required to authenticate\n"
    assert result.exit_status == 1
    result = await shell(engine).run("sudo -n id")
    assert result.text == "sudo: interactive authentication is required\n"


async def test_sudo_stdin_password(engine):
    sh = shell(engine)
    _, terminal, sink = await run(sh, f"echo {PASSWORD} | sudo -S id -un")
    assert screen(sink) == SUDO_PROMPT + "\nroot\n"
    assert terminal.requests == []  # -S reads the pipe, not the terminal
    _, _, sink = await run(shell(engine), "echo wrong | sudo -S id")
    assert screen(sink) == (
        SUDO_PROMPT + "\nsudo: Authentication failed, try again.\n"
        + SUDO_PROMPT + "\nsudo: Authentication required but not attempted\n"
    )  # fmt: skip


async def test_a_wrong_password_in_a_pipe_shows_in_order(engine):
    sh = shell(engine)
    _, _, sink = await run(
        sh, "sudo id -un | cat; x=$(sudo -k whoami); echo $x", "no", PASSWORD, "no", PASSWORD
    )
    assert screen(sink) == (
        SUDO_PROMPT + "\nsudo: Authentication failed, try again.\n" + SUDO_PROMPT + "\nroot\n"
        + SUDO_PROMPT + "\nsudo: Authentication failed, try again.\n" + SUDO_PROMPT + "\nroot\n"
    )  # fmt: skip
    kinds = [fd for fd, text in sink.chunks if fd == DELAY or "try again" in text]
    assert kinds == [DELAY, STDERR, DELAY, STDERR]  # the wait, then the message


async def test_sudo_messages_measured_before_any_prompt(engine):
    sh = shell(engine)
    assert (await sh.run("sudo -V")).text == "sudo-rs 0.2.13-0ubuntu1.3\n"
    result = await sh.run("sudo")
    assert result.text == privilege.SUDO_NO_ACTION + privilege.SUDO_USAGE
    assert (await sh.run("sudo --bogus")).text.startswith("invalid option provided\nusage: sudo")
    assert (await sh.run("sudo -u nosuch id")).text == "sudo: user 'nosuch' not found\n"
    assert (await sh.run("sudo -h")).text.startswith("sudo - run commands as another user\n")


async def test_only_the_login_password_opens_sudo(engine, persona):
    # another account's password, or a honeytoken: refused, the token use logged
    token = persona.honeytoken("db_shopfront").value
    result, _, _ = await run(
        shell(engine, password="something-else"), "sudo id", PASSWORD, token, "x"
    )
    assert result.exit_status == 1
    [use] = [e for e in events(result, "mirage.honeytoken.triggered")]
    assert (use["token"], use["how"], use["accepted"], use["user"]) == (
        "db_shopfront",
        "sudo",
        False,
        "deploy",
    )


async def test_a_user_outside_the_sudo_group_is_refused_before_the_password(engine, persona):
    assert not privilege.is_sudoer(
        engine_state(shell(engine, user="www-data")), persona.user("www-data")
    )
    # measured (runuser -u nobody -- sudo id): no prompt, -n alike
    for line in ("sudo id", "sudo -n true"):
        result, terminal, _ = await run(shell(engine, user="www-data", password="pw"), line)
        assert result.text == "sudo: I'm sorry www-data. I'm afraid I can't do that\n"
        assert result.exit_status == 1 and terminal.requests == []


async def test_sudo_list_as_measured(engine):
    sh = shell(engine)
    sh.state.sudo_until = float("inf")
    heading = "User deploy may run the following commands on web-prod-02:\n"
    assert (await sh.run("sudo -l")).text == heading + "    (ALL : ALL) ALL\n"
    assert (await sh.run("sudo -ll")).text == (
        heading + "\nSudoers entry:\n    RunAsUsers: ALL\n    RunAsGroups: ALL\n"
        "    Commands:\n\tALL\n"
    )
    assert (await sh.run("sudo -l -U nobody")).text == (
        "User nobody is not allowed to run sudo on web-prod-02.\n"
    )
    assert (await sh.run("sudo -l id")).text == "/usr/bin/id\n"


def engine_state(sh):
    return sh.state


async def test_root_needs_no_password(engine):
    result, terminal, _ = await run(
        shell(engine, user="root", password="toor"), "sudo -u deploy id -un"
    )
    assert result.text == "deploy\n" and terminal.requests == []


async def test_sudo_environment(engine):
    sh = shell(engine)
    result, _, _ = await run(sh, "sudo env", PASSWORD)
    env = dict(line.split("=", 1) for line in result.text.splitlines()[1:])
    assert env["USER"] == env["LOGNAME"] == "root"
    assert env["HOME"] == "/root"
    assert env["SUDO_USER"] == "deploy" and env["SUDO_UID"] == "1000"
    # measured: the resolved path, sudo-rs's SUDO_HOME, no MAIL
    assert env["SUDO_COMMAND"] == "/usr/bin/env"
    assert env["SUDO_HOME"] == "/home/deploy" and "MAIL" not in env
    assert env["PATH"] == sh.state.persona.sudo.secure_path


async def test_the_shell_of_sudo_i_and_su_runs_a_command_as_measured(engine):
    sh = shell(engine)
    result, _, _ = await run(sh, "cd /tmp; sudo -i env", PASSWORD)
    env = dict(line.split("=", 1) for line in result.text.splitlines()[1:])
    assert env["SUDO_COMMAND"] == "/usr/bin/bash -c env"
    assert (env["PWD"], env["SHLVL"]) == ("/root", "0")
    assert env["DEBUGINFOD_URLS"] == "https://debuginfod.ubuntu.com "  # profile.d
    result, _, _ = await run(sh, "sudo -s env")
    env = dict(line.split("=", 1) for line in result.text.splitlines())
    assert (env["PWD"], env["SHLVL"]) == ("/tmp", "0") and "DEBUGINFOD_URLS" not in env
    result, _, _ = await run(sh, "sudo su -c env")
    env = dict(line.split("=", 1) for line in result.text.splitlines())
    # su's PAM: /etc/environment's PATH, MAIL; the SUDO_* stay
    assert env["PATH"] == sh.state.persona.system.path
    assert env["MAIL"] == "/var/mail/root" and env["SUDO_USER"] == "deploy"
    result, _, _ = await run(sh, "sudo su - -c env")
    env = dict(line.split("=", 1) for line in result.text.splitlines())
    assert "SUDO_USER" not in env and (env["PWD"], env["SHLVL"]) == ("/root", "0")


async def test_sudo_l(engine):
    result, _, _ = await run(shell(engine), "sudo -l", PASSWORD)
    assert (
        "User deploy may run the following commands on web-prod-02:\n    (ALL : ALL) ALL\n"
        in result.text
    )


# --- nested shells --------------------------------------------------------------------------


async def test_sudo_i_is_a_root_login_shell_until_exit(engine):
    sh = shell(engine)
    await run(sh, "cd /tmp")
    result, _, _ = await run(sh, "sudo -i", PASSWORD)
    assert result.text == SUDO_PROMPT + "\n"
    assert sh.prompt().endswith("root@web-prod-02:~# ")
    result = await sh.run("id -un; pwd; echo $SHLVL $SUDO_USER; alias ll")
    assert result.text.splitlines()[:3] == ["root", "/root", "1 deploy"]
    result = await sh.run("exit")
    assert result.text == "logout\n" and not result.end_session
    assert (await sh.run("id -un; pwd")).text == "deploy\n/tmp\n"


async def test_sudo_s_keeps_the_directory_and_says_exit(engine):
    sh = shell(engine)
    await run(sh, "sudo -s", PASSWORD)
    assert sh.prompt().endswith("root@web-prod-02:/home/deploy# ")
    assert (await sh.run("logout")).text == "bash: logout: not login shell: use `exit'\n"
    result = await sh.run("exit 4")
    assert result.text == "exit\n" and result.exit_status == 4 and not result.end_session
    assert (await sh.run("echo $?; id -un")).text == "4\ndeploy\n"


async def test_sudo_su_dash_and_nested_bash(engine):
    sh = shell(engine)
    await run(sh, "sudo su -", PASSWORD)
    assert (await sh.run("id -un; pwd")).text == "root\n/root\n"
    await sh.run("bash")  # one more level: its exit goes back to root's login shell
    assert (await sh.run("echo $SHLVL")).text == "2\n"
    assert (await sh.run("exit")).text == "exit\n"
    assert (await sh.run("id -un")).text == "root\n"
    assert (await sh.run("exit")).text == "logout\n"
    assert (await sh.run("id -un")).text == "deploy\n"
    result = await sh.run("exit")
    assert result.end_session


async def test_ctrl_d_leaves_a_nested_shell(engine):
    sh = shell(engine)
    await run(sh, "sudo -i", PASSWORD)
    assert sh.leave() == "logout"
    assert sh.leave() is None  # the login shell: the SSH layer ends the session
    assert sh.state.user.name == "deploy"


async def test_the_nesting_is_bounded(engine):
    sh = shell(engine, user="root", password="toor")
    for _ in range(identity.MAX_FRAMES + 3):
        await sh.run("bash")
    assert len(sh.state.frames) == identity.MAX_FRAMES


# --- su -------------------------------------------------------------------------------------


async def test_su_to_root_always_fails_as_measured(engine):
    sh = shell(engine)
    result, terminal, sink = await run(sh, "su -", PASSWORD)
    assert result.text == "Password: \nsu: Authentication failure\n"
    assert result.exit_status == 1
    assert terminal.requests[0].echo == "hidden"
    assert terminal.requests[0].timeout is None  # su has no prompt timeout
    assert 2.7 <= delays(sink)[0] <= 3.0
    [logged] = events(result, "mirage.prompt.password")
    assert (logged["program"], logged["user"], logged["accepted"]) == ("su", "root", False)


async def test_su_ctrl_c_and_ctrl_d(engine):
    sh = shell(engine)
    result, _, _ = await run(sh, "su", LineInput("interrupt"))
    assert result.text == "Password: \n" and result.exit_status == 130
    assert not result.interrupt_echo
    result, _, sink = await run(sh, "su", LineInput("eof"))
    assert result.text == "Password: \nsu: Authentication failure\n"
    assert delays(sink) == [1.0]


async def test_su_without_a_terminal_reads_stdin(engine):
    result = await shell(engine, mode="exec").run("su -c id root")
    assert result.text == "Password: su: Authentication failure\n"
    _, terminal, sink = await run(shell(engine), "echo x | su -c id root")
    assert screen(sink) == "Password: su: Authentication failure\n"
    assert terminal.requests == []


async def test_su_to_ones_own_account_works(engine):
    sh = shell(engine)
    result, _, _ = await run(sh, "su - deploy", PASSWORD)
    assert result.text == "Password: \n"
    assert len(sh.state.frames) == 1
    assert (await sh.run("exit")).text == "logout\n"


async def test_su_unknown_user_and_root_needs_nothing(engine):
    sh = shell(engine)
    result, terminal, _ = await run(sh, "su nosuch")
    assert result.text == (
        "su: user nosuch does not exist or the user entry does not contain all the required "
        "fields\n"
    )
    assert terminal.requests == []
    root = shell(engine, user="root", password="toor")
    result, terminal, _ = await run(root, "su - deploy -c 'id -un; pwd'")
    assert result.text == "deploy\n/home/deploy\n" and terminal.requests == []
    result = await root.run("su www-data")
    assert result.text == "This account is currently not available.\n"
    assert not root.state.frames


# --- review fixes (M6b independent review) ---------------------------------------------------


@pytest.mark.parametrize(
    "line",
    ["(sudo -i)", "x=$(sudo -i)", "sudo -i | cat", "bash -c 'sudo -s'", "echo | sudo -s"],
)
async def test_no_nested_shell_from_a_subshell_pipe_or_script(engine, line):
    # the shell would read a pipe or die with the subshell: no root prompt is left behind
    sh = shell(engine)
    await run(sh, line, PASSWORD)
    assert not sh.state.frames
    assert (await sh.run("id -un; echo $HOME; pwd")).text == "deploy\n/home/deploy\n/home/deploy\n"


async def test_stdin_is_the_shells_script(engine):
    result, _, _ = await run(shell(engine), "echo 'id -un; echo $SUDO_USER' | sudo -s", PASSWORD)
    assert result.text.endswith("root\ndeploy\n")


async def test_eval_may_start_a_nested_shell(engine):
    sh = shell(engine)
    await run(sh, "eval sudo -i", PASSWORD)  # the same shell, not a subshell
    assert sh.state.user.name == "root"


async def test_kill_9_ends_only_the_nested_shell(engine):
    sh = shell(engine)
    await run(sh, "sudo -i", PASSWORD)
    result = await sh.run("kill -9 $$")
    assert not result.end_session and result.exit_status == 137
    assert (await sh.run("echo $?; id -un")).text == "137\ndeploy\n"


async def test_no_shell_for_a_nologin_account(engine):
    sh = shell(engine, user="root", password="toor")
    for line in ("sudo -u www-data -i", "sudo -s -u nobody"):
        result = await sh.run(line)
        assert result.text == "This account is currently not available.\n"
        assert result.exit_status == 1 and not sh.state.frames


async def test_sudoers_comes_from_the_sudo_facts(engine, persona):
    sh = shell(engine)
    assert (await sh.run("cat /etc/sudoers")).text == "cat: /etc/sudoers: Permission denied\n"
    assert (await sh.run("ls /etc/sudoers.d")).text == "README\n"  # 0755 (measured)
    root = shell(engine, user="root", password="toor")
    text = (await root.run("cat /etc/sudoers")).text
    assert f'Defaults\tsecure_path="{persona.sudo.secure_path}"\n' in text
    assert f"%{persona.sudo.group}\tALL=(ALL:ALL) ALL\n" in text
    assert "@includedir /etc/sudoers.d\n" in text
    # the measured file, byte for byte (1800 bytes), and its date
    assert len(text.encode()) == 1800 and "https://bugs.kde.org/" in text
    listing = (await root.run("ls -l /etc/sudoers /etc/sudoers.d")).text
    assert "-r--r----- 1 root root 1800 Jan 21  2026 /etc/sudoers\n" in listing
    assert "-r--r----- 1 root root 863 Jan 14  2026 README\n" in listing


async def test_out_lets_go_of_what_reached_the_terminal():
    # a long mysql> session: its prompts are not cut after MAX_OUTPUT_CHARS
    sink = Sink()
    line = Out(sink=sink)
    child = Out(parent=line)
    for _ in range(4):
        child.out("x" * (MAX_OUTPUT_CHARS // 2))
        await child.flush()
        child.release()
    child.out("mysql> ")
    await child.flush()
    assert screen(sink).endswith("mysql> ")
    assert len(screen(sink)) == 4 * (MAX_OUTPUT_CHARS // 2) + len("mysql> ")
    held = sum(len(text) for _, text in line.chunks) + sum(len(t) for _, t in child.chunks)
    assert held <= 2 * MAX_OUTPUT_CHARS  # memory stays bounded


async def test_without_a_terminal_nothing_is_let_go():
    out = Out()  # a pipe or $(...): its text is the next command's input
    out.out("x" * MAX_OUTPUT_CHARS)
    out.release()
    assert len(out.stdout) == MAX_OUTPUT_CHARS
