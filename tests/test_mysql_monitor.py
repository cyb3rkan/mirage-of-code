"""mysql -p and the mysql> monitor (docs/SPEC.md §11 M6b). The prompt texts are
ref-ubuntu measurements; the monitor's texts are MySQL 8.4 knowledge (no account on ref).
"""

import pytest

from mirage.engine.handlers import mysql
from mirage.engine.router import Engine
from mirage.models import LineInput, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR
from tests.test_privilege import Terminal, events, with_read_events


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture(scope="module")
def engine(persona):
    return Engine(persona)


@pytest.fixture(scope="module")
def token(persona):
    return persona.honeytoken("db_shopfront").value


def shell(engine, mode="interactive"):
    return engine.open_shell(ShellContext("deploy", mode, "198.51.100.7", 4, "127.0.0.1"))


async def run(sh, line, *typed):
    terminal = Terminal(*typed)
    result = await sh.run(line, reader=terminal)
    return with_read_events(result, terminal), terminal


async def test_password_prompt_is_hidden_and_ignores_ctrl_c(engine, token):
    result, terminal = await run(shell(engine), "mysql -u shopfront -p -e 'select 1'", token)
    assert result.text.startswith("Enter password: \n")
    assert "mysql: [Warning]" not in result.text  # not on the command line
    request = terminal.requests[0]
    assert (request.echo, request.interrupt, request.timeout) == ("hidden", "ignore", None)
    [logged] = events(result, "mirage.prompt.password")
    assert (logged["program"], logged["user"], logged["accepted"]) == ("mysql", "shopfront", True)
    [use] = events(result, "mirage.honeytoken.triggered")
    assert (use["how"], use["accepted"]) == ("mysql", True)


async def test_ctrl_d_at_the_password_prompt_as_measured(engine):
    result, _ = await run(shell(engine), "mysql -u shopfront -p", LineInput("eof"))
    # the error follows the prompt on its line; no password at all
    assert result.text.startswith(
        "Enter password: ERROR 1045 (28000): Access denied for user 'shopfront'@'localhost' "
        "(using password: NO)\n"
    )
    assert events(result, "mirage.prompt.password") == []


async def test_a_wrong_password_rings_the_bell_at_the_terminal(engine):
    result, _ = await run(shell(engine), "mysql -u shopfront -p", "nope")
    assert result.text == (
        "Enter password: \nERROR 1045 (28000): Access denied for user 'shopfront'@'localhost' "
        "(using password: YES)\n\a"
    )
    assert result.exit_status == 1
    # -e is batch mode: no bell
    result, _ = await run(shell(engine), "mysql -u shopfront -p -e 'select 1'", "nope")
    assert not result.text.endswith("\a")


async def test_the_monitor(engine, token):
    typed = [
        token,
        "show databases;",
        "select table_name from information_schema.tables",
        "  where table_schema = 'shopfront' limit 2;",
        "select * from shopfront.nosuch;",
        "insert into shopfront.orders values (1);",
        "select 1 from shopfront.orders;",
        "use shopfront",
        ";",
        "exit",
    ]
    result, terminal = await run(shell(engine), "mysql -u shopfront -p", *typed)
    text = result.text
    assert "Welcome to the MySQL monitor.  Commands end with ; or \\g.\n" in text
    assert "Server version: 8.4.13-0ubuntu0.26.04.1 (Ubuntu)\n" in text
    assert "mysql> +--------------------+\n| Database           |\n" in text
    assert "| shopfront          |\n+--------------------+\n3 rows in set (0.00 sec)\n\n" in text
    assert "mysql>     -> +------------+\n| table_name |\n" in text
    assert "| cart_items |\n| categories |\n+------------+\n2 rows in set (0.00 sec)\n" in text
    # errors have no "at line N" at the prompt, and ring the bell
    assert "mysql> ERROR 1146 (42S02): Table 'shopfront.nosuch' doesn't exist\n\amysql> " in text
    assert "Query OK, 0 rows affected (0.00 sec)\n\nmysql> " in text
    assert "Empty set (0.00 sec)\n\nmysql> " in text
    assert "    -> Reading table information" in text
    assert "Database changed\nmysql> Bye\n" in text
    assert result.exit_status == 0
    assert [r.echo for r in terminal.requests] == ["hidden"] + ["line"] * 9
    inputs = [e["input"] for e in events(result, "mirage.program.input")]
    assert inputs == typed[1:]


async def test_quotes_continue_and_c_clears(engine):
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 4, "127.0.0.1"))
    result, _ = await run(sh, "mysql", "select 'a", "b';", "select 2 \\c", "quit")
    assert "mysql>     '> " in result.text
    assert "mysql> mysql> Bye\n" in result.text  # \c: nothing ran


async def test_ctrl_c_and_ctrl_d_at_the_mysql_prompt(engine):
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 4, "127.0.0.1"))
    result, _ = await run(sh, "mysql", "select 1", LineInput("interrupt"), LineInput("eof"))
    assert result.text.endswith("mysql>     -> \nmysql> Bye\n")  # ^C: the statement is gone
    assert result.exit_status == 0


async def test_no_terminal_keeps_the_old_answer(engine):
    # exec without a PTY: no prompt can be shown
    result = await shell(engine, mode="exec").run("mysql -u shopfront -p")
    assert result.route in ("pending", "unmodelled")
    assert "Enter password" not in result.text


async def test_information_schema_agrees_with_show(engine, token):
    sh = shell(engine)
    result, _ = await run(
        sh,
        "mysql -u shopfront -p -N -e 'show databases; "
        "select schema_name from information_schema.schemata'",
        token,
    )
    lines = result.text.splitlines()[1:]
    half = len(lines) // 2
    assert lines[:half] == lines[half:]
    assert "mysql" not in lines  # shopfront cannot see it in either


def test_scan_keeps_what_follows_the_last_terminator():
    found, rest, quote, comment = mysql._scan("select 1; select 'a")
    assert [f[0] for f in found] == ["select 1"]
    assert rest == " select 'a" and quote == "'" and not comment
    assert mysql._scan("select /* x")[3] is True
