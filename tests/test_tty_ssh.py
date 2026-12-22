# ruff: noqa: F811 - pytest fixtures imported from test_ssh_server
"""A program reads the terminal over a real SSH PTY (docs/SPEC.md §11 M6b): the echo
measured on ref-ubuntu, Ctrl+C / Ctrl+D, and the keys of a password never logged as
mirage.input.raw (R2 must not mistake them for typed commands).
"""

import asyncio

from tests.conftest import wait_for_event
from tests.test_ssh_server import (  # noqa: F401 - fixtures
    connect,
    events_of,
    host_key_dir,
    make_honeypot,
    read_until,
)

PASSWORD = "Deploy-Pw-42"
PROMPT = "deploy@web-prod-02:~$ "
CREDENTIALS = {"credentials": [{"username": "deploy", "password": PASSWORD}]}


async def open_shell(make_honeypot):
    hp, log = await make_honeypot(engine=True, auth=CREDENTIALS)
    conn = await connect(hp.port, username="deploy", password=PASSWORD)
    proc = await conn.create_process(term_type="xterm", term_size=(120, 40))
    await read_until(proc.stdout, PROMPT)
    return hp, log, conn, proc


async def test_sudo_password_stars_and_no_raw_input(make_honeypot):
    _, log, conn, proc = await open_shell(make_honeypot)
    async with conn:
        proc.stdin.write("sudo id\r")
        await read_until(proc.stdout, "[sudo: authenticate] Password: ")
        for chunk in (PASSWORD[:5], PASSWORD[5:], "\x7f", PASSWORD[-1]):  # typed, one fix
            proc.stdin.write(chunk)
            await asyncio.sleep(0.05)
        proc.stdin.write("\r")
        out = await read_until(proc.stdout, PROMPT)
        n = len(PASSWORD)
        # a star per key, backspace erases one, Enter erases them all, then the new line
        assert out.startswith("*" * n + "\b \b" + "*" + "\b \b" * n + "\r\n")
        assert "uid=0(root) gid=0(root) groups=0(root)\r\n" in out
        assert PASSWORD not in out
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, "logout")
    await wait_for_event(log, "cowrie.session.closed")
    raw = events_of(log, "mirage.input.raw")
    assert sum(e["len"] for e in raw) == len("sudo id\r") + len("exit\r")
    [prompt] = events_of(log, "mirage.prompt.password")
    assert (prompt["password"], prompt["accepted"], prompt["program"]) == (PASSWORD, True, "sudo")
    inputs = [e["input"] for e in events_of(log, "cowrie.command.input")]
    assert inputs == ["sudo id", "exit"]  # the password is not a command


async def test_ctrl_c_at_the_sudo_prompt_prints_no_caret(make_honeypot):
    _, _, conn, proc = await open_shell(make_honeypot)
    async with conn:
        proc.stdin.write("sudo id; echo next\r")
        await read_until(proc.stdout, "Password: ")
        proc.stdin.write("ab\x03")
        out = await read_until(proc.stdout, PROMPT)
        assert out.startswith("**\r\n\r\n")  # sudo's new line, then bash's
        assert "^C" not in out and "next" not in out
        proc.stdin.write("echo $?\r")
        assert "130\r\n" in await read_until(proc.stdout, PROMPT)


async def test_a_pasted_password_is_not_echoed_or_run(make_honeypot):
    _, log, conn, proc = await open_shell(make_honeypot)
    async with conn:
        proc.stdin.write(f"sudo whoami\r{PASSWORD}\recho after\r")  # one chunk
        out = await read_until(proc.stdout, "after\r\n")
        assert "root\r\n" in out and PASSWORD not in out
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, "logout")
    await wait_for_event(log, "cowrie.session.closed")
    inputs = [e["input"] for e in events_of(log, "cowrie.command.input")]
    assert inputs == ["sudo whoami", "echo after", "exit"]


async def test_sudo_i_then_ctrl_d_twice(make_honeypot):
    _, _, conn, proc = await open_shell(make_honeypot)
    async with conn:
        proc.stdin.write("sudo -i\r")
        await read_until(proc.stdout, "Password: ")
        proc.stdin.write(PASSWORD + "\r")
        await read_until(proc.stdout, "root@web-prod-02:~# ")
        proc.stdin.write("\x04")  # the root shell ends: back to deploy
        out = await read_until(proc.stdout, PROMPT)
        assert "logout\r\n" in out
        proc.stdin.write("\x04")  # the login shell ends: the session
        assert "logout" in await read_until(proc.stdout, "logout")
        await asyncio.wait_for(proc.wait_closed(), 5)


async def test_mysql_password_ignores_ctrl_c_and_the_monitor_runs(make_honeypot):
    hp, log, conn, proc = await open_shell(make_honeypot)
    token = hp.persona.honeytoken("db_shopfront").value
    async with conn:
        proc.stdin.write("mysql -u shopfront -p\r")
        await read_until(proc.stdout, "Enter password: ")
        proc.stdin.write("\x03")  # ignored, nothing shown
        await asyncio.sleep(0.05)
        proc.stdin.write(token + "\r")
        out = await read_until(proc.stdout, "mysql> ")
        assert out.startswith("\r\nWelcome to the MySQL monitor.")
        assert token not in out
        proc.stdin.write("show databases;\r")
        out = await read_until(proc.stdout, "mysql> ")
        assert out.startswith("show databases;\r\n+--------------------+\r\n")
        proc.stdin.write("sel\x03")  # ^C at the mysql> prompt: the line is dropped
        out = await read_until(proc.stdout, "mysql> ")
        assert out == "sel^C\r\nmysql> "
        proc.stdin.write("exit\r")
        out = await read_until(proc.stdout, PROMPT)
        assert out.startswith("exit\r\nBye\r\n")
    await wait_for_event(log, "cowrie.session.closed")
    typed = [e["input"] for e in events_of(log, "mirage.program.input")]
    assert typed == ["show databases;", "exit"]
    raw = events_of(log, "mirage.input.raw")
    assert all(e["len"] != len(token) + 1 for e in raw)  # the password's keys: not logged


# --- review fixes (M6b independent review) ---------------------------------------------------


async def run_lines(make_honeypot, *chunks, until=PROMPT):
    """Send each chunk (waiting for ``until`` after the last); the log after logout."""
    _, log, conn, proc = await open_shell(make_honeypot)
    async with conn:
        out = ""
        for chunk in chunks:
            proc.stdin.write(chunk)
            await asyncio.sleep(0.1)
        out += await read_until(proc.stdout, until)
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, "logout")
    await wait_for_event(log, "cowrie.session.closed")
    return out, log


async def test_a_password_split_across_chunks_never_becomes_a_command(make_honeypot):
    # the first keys come with the command: they are the password's, not the next line's
    out, log = await run_lines(
        make_honeypot, "sudo id\r" + PASSWORD[:4], PASSWORD[4:] + "\r", "echo hi\r", until="hi\r\n"
    )
    assert "uid=0(root)" in out and "command not found" not in out
    inputs = [e["input"] for e in events_of(log, "cowrie.command.input")]
    assert inputs == ["sudo id", "echo hi", "exit"]
    [prompt] = events_of(log, "mirage.prompt.password")
    assert prompt["password"] == PASSWORD and prompt["accepted"]


async def test_a_password_edited_in_the_same_chunk(make_honeypot):
    out, log = await run_lines(make_honeypot, f"sudo id\r{PASSWORD[:-1]}X\x7f{PASSWORD[-1]}\r")
    assert "uid=0(root)" in out
    [prompt] = events_of(log, "mirage.prompt.password")
    assert prompt["password"] == PASSWORD


async def test_cr_lf_is_one_enter_at_the_sudo_prompt(make_honeypot):
    out, log = await run_lines(make_honeypot, "sudo id\r\n", PASSWORD + "\r\n")
    assert "uid=0(root)" in out
    assert len(events_of(log, "mirage.prompt.password")) == 1
    assert [e["input"] for e in events_of(log, "cowrie.command.input")] == ["sudo id", "exit"]


async def test_cr_lf_is_one_enter_at_the_mysql_prompt(make_honeypot):
    hp, _, conn, proc = await open_shell(make_honeypot)
    token = hp.persona.honeytoken("db_shopfront").value
    async with conn:
        proc.stdin.write("mysql -u shopfront -p\r\n")
        await read_until(proc.stdout, "Enter password: ")
        proc.stdin.write(token + "\r\n")
        await read_until(proc.stdout, "mysql> ")
        proc.stdin.write("select 1;\r\n")
        out = await read_until(proc.stdout, "mysql> ")
        await asyncio.sleep(0.2)  # an empty line would print a second prompt
        proc.stdin.write("exit\r\n")
        out += await read_until(proc.stdout, PROMPT)
        assert out.count("mysql> ") == 1
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, "logout")


async def test_ctrl_c_during_the_wait_drops_the_keys_typed_ahead(make_honeypot):
    _, _, conn, proc = await open_shell(make_honeypot)
    async with conn:
        proc.stdin.write("sudo id\r")
        await read_until(proc.stdout, "Password: ")
        proc.stdin.write("wrong\rjunkcmd")  # junkcmd waits in the tty buffer
        await asyncio.sleep(0.3)
        proc.stdin.write("\x03")  # sudo dies in pam's delay: the tty buffer is flushed
        out = await read_until(proc.stdout, PROMPT)
        proc.stdin.write("echo $?\r")
        out += await read_until(proc.stdout, PROMPT)
        assert "junkcmd" not in out and "130\r\n" in out


async def test_every_mysql_line_is_logged_when_typed(make_honeypot):
    hp, log, conn, proc = await open_shell(make_honeypot)
    token = hp.persona.honeytoken("db_shopfront").value
    async with conn:
        proc.stdin.write("mysql -u shopfront -p\r")
        await read_until(proc.stdout, "Enter password: ")
        proc.stdin.write(token + "\r")
        await read_until(proc.stdout, "mysql> ")
        for n in range(100):
            proc.stdin.write(f"select {n};\r")
            await read_until(proc.stdout, "mysql> ")
        # logged while mysql still runs, not when it ends
        await wait_for_event(log, "mirage.program.input", input="select 99;")
        started = await wait_for_event(log, "cowrie.command.input", input="mysql -u shopfront -p")
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, PROMPT)
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, "logout")
    await wait_for_event(log, "cowrie.session.closed")
    typed = [e["input"] for e in events_of(log, "mirage.program.input")]
    assert typed == [f"select {n};" for n in range(100)] + ["exit"]
    inputs = [e["input"] for e in events_of(log, "cowrie.command.input")]
    assert inputs.count("mysql -u shopfront -p") == 1  # logged once, early
    first = events_of(log, "mirage.program.input")[0]
    assert started["timestamp"] <= first["timestamp"]


async def test_ctrl_d_at_the_mysql_prompt_as_measured(make_honeypot):
    hp, _, conn, proc = await open_shell(make_honeypot)
    token = hp.persona.honeytoken("db_shopfront").value
    async with conn:
        proc.stdin.write("mysql -u shopfront -p\r")
        await read_until(proc.stdout, "Enter password: ")
        proc.stdin.write(token + "\r")
        await read_until(proc.stdout, "mysql> ")
        proc.stdin.write("sel\x04")  # text on the line: libedit rings twice and keeps it
        out = await read_until(proc.stdout, "\a\a")
        proc.stdin.write("\x15\x04")  # an empty line: "^DBye"
        out += await read_until(proc.stdout, PROMPT)
        assert "sel\a\a" in out and "^DBye\r\n" in out
        proc.stdin.write("exit\r")
        await read_until(proc.stdout, "logout")
