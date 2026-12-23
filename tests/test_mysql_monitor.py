"""mysql -p and the mysql> monitor (docs/SPEC.md §11 M6b). The texts are ref-ubuntu
measurements (the monitor's: as root, scripts/measure_m6b.sh).
"""

import time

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


async def test_count_with_a_where_is_one_row_at_the_monitor(engine, token):
    typed = [token, "SELECT COUNT(*) AS total_active FROM shopfront.products WHERE status = 'x';"]
    result, _ = await run(shell(engine), "mysql -u shopfront -p", *typed, "exit")
    assert (
        "mysql> +--------------+\n| total_active |\n+--------------+\n|            0 |\n"
        "+--------------+\n1 row in set (0.00 sec)\n"
    ) in result.text


async def test_the_monitor(engine, token):
    typed = [
        token,
        "show databases;",
        "select table_name from information_schema.tables",
        "  where table_schema = 'shopfront' limit 2;",
        "select * from shopfront.nosuch;",
        "insert into shopfront.orders values (1);",
        "select 1 from shopfront.orders;",
        "use shopfront",  # a client command: no ; needed (measured)
        "exit",
    ]
    result, terminal = await run(shell(engine), "mysql -u shopfront -p", *typed)
    text = result.text
    assert "Welcome to the MySQL monitor.  Commands end with ; or \\g.\n" in text
    assert "Server version: 8.4.13-0ubuntu0.26.04.1 (Ubuntu)\n" in text
    assert "mysql> +--------------------+\n| Database           |\n" in text
    assert "| shopfront          |\n+--------------------+\n3 rows in set (0.00 sec)\n\n" in text
    assert "mysql>     -> +------------+\n| TABLE_NAME |\n" in text  # measured: upper case
    assert "| cart_items |\n| categories |\n+------------+\n2 rows in set (0.00 sec)\n" in text
    # errors have no "at line N" at the prompt, and ring the bell
    assert "mysql> ERROR 1146 (42S02): Table 'shopfront.nosuch' doesn't exist\n\amysql> " in text
    assert "Query OK, 0 rows affected (0.00 sec)\n\nmysql> " in text
    assert "Empty set (0.00 sec)\n\nmysql> " in text
    assert "mysql> Reading table information" in text
    assert "Database changed\nmysql> Bye\n" in text
    assert result.exit_status == 0
    assert [r.echo for r in terminal.requests] == ["hidden"] + ["line"] * 8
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


def test_scanner_keeps_what_follows_the_last_terminator():
    scanner = mysql._Scanner()
    scanner.feed("select 1; select 'a")
    assert [f[0] for f in scanner.take()] == ["select 1"]
    assert scanner.text == " select 'a" and scanner.quote == "'" and not scanner.in_comment
    scanner = mysql._Scanner()
    scanner.feed("select /* x")
    assert scanner.in_comment


@pytest.mark.parametrize(
    "text",
    [
        "select 1;\nselect 'a;\nb';\nselect 2\\G\n",
        'select /* a;\n b */ 1;\nselect "x\\";";\n',
        "# c;\nselect 1 -- d;\n;\nselect `a\nb`;\n",
    ],
)
def test_scanning_line_by_line_finds_the_same_statements(text):
    whole = mysql._Scanner()
    whole.feed(text)
    pieces = mysql._Scanner()
    found = []
    for line in text.splitlines(keepends=True):
        pieces.feed(line)
        found += pieces.take()
    assert found == whole.take()
    assert (pieces.quote, pieces.in_comment) == (whole.quote, whole.in_comment)


async def test_a_long_open_quote_is_read_in_linear_time(engine):
    # each line is scanned once: 3000 lines in an open quote (about 64K kept) stay fast
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 4, "127.0.0.1"))
    lines = ["select 'a", *(["x" * 100] * 3000), "';", "quit"]
    started = time.process_time()
    result, _ = await run(sh, "mysql", *lines)
    assert time.process_time() - started < 5
    assert result.text.count("    '> ") == 3001  # the quote stays open to the end
    assert result.text.endswith("Bye\n")


async def test_every_monitor_line_is_logged_and_scanned_for_tokens(engine, token):
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 4, "127.0.0.1"))
    lines = [*(["select 1;"] * 1200), f"select '{token}';", "quit"]
    result, _ = await run(sh, "mysql", *lines)
    assert len(events(result, "mirage.program.input")) == len(lines)
    [used] = events(result, "mirage.honeytoken.triggered")
    assert used["program"] == "mysql"


async def test_client_commands_as_measured(engine):
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 4, "127.0.0.1"))
    result, _ = await run(sh, "mysql", "use information_schema", "help", "status", "\\q")
    text = result.text
    # use: a client command (no ;); every database with tables is read for completion
    assert "mysql> Reading table information for completion" in text
    assert "Database changed\nmysql> \nFor information about MySQL products" in text
    assert "use       (\\u) Use another database. Takes database name as argument.\n" in text
    assert "For server side help, type 'help contents'\n\nmysql> --------------\n" in text
    assert "Current database:\tinformation_schema\nCurrent user:\t\troot@localhost\n" in text
    assert "Db     characterset:\tutf8mb3\n" in text
    assert "Connection:\t\tLocalhost via UNIX socket\n" in text
    assert "\nThreads: 2  Questions: " in text and "--------------\n\nmysql> Bye\n" in text


async def test_results_as_measured(engine):
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 4, "127.0.0.1"))
    lines = [
        "select 1 as a, 2 as b\\G",
        "select count(*) from information_schema.schemata;",
        "select schema_name from information_schema.schemata limit 2;",
        "quit",
    ]
    result, _ = await run(sh, "mysql", *lines)
    text = result.text
    assert "*************************** 1. row ***************************\na: 1\nb: 2\n" in text
    assert "| count(*) |\n+----------+\n|        5 |\n" in text  # numbers: right-aligned
    assert "| SCHEMA_NAME        |\n+--------------------+\n| mysql              |\n" in text
    assert "| information_schema |\n+--------------------+\n2 rows in set" in text
