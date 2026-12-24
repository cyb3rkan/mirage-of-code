"""Local honeytokens (docs/SPEC.md §11 M6a): values, persona baits, the real system's
answers (SSH login, mysql) and the events."""

from __future__ import annotations

import json
import os
import re
import shutil
import time

import asyncssh
import pytest
from typer.testing import CliRunner

from mirage import honeytokens
from mirage.cli import app
from mirage.engine.router import Engine
from mirage.models import EventId, Route, ShellContext
from mirage.persona.loader import PersonaError, load_persona
from tests.conftest import PERSONA_DIR, wait_for_event
from tests.test_ssh_server import connect, events_of, host_key_dir, make_honeypot  # noqa: F401

WANTED = {"mysql_debian": "debian_cnf", "db_shopfront": "db_password", "shop_api_key": "api_key"}
WARNING = "mysql: [Warning] Using a password on the command line interface can be insecure.\n"


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona)


def token(persona, name):
    return persona.honeytoken(name).value


def shell(engine, user="root", mode="exec"):
    return engine.open_shell(ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1"))


async def run(engine, line, user="root", mode="exec"):
    return await shell(engine, user, mode).run(line)


def triggered(result):
    return [f for e, f in result.events if e == EventId.HONEYTOKEN_TRIGGERED]


def reads(result):
    return [f for e, f in result.events if e == EventId.HONEYTOKEN_READ]


# --- values --------------------------------------------------------------------------------


def test_values_have_real_formats_and_differ_per_installation():
    one, two = honeytokens.generate(WANTED), honeytokens.generate(WANTED)
    for name, kind in WANTED.items():
        assert honeytokens.KINDS[kind][1].match(one[name])
        assert one[name] != two[name]
    assert re.fullmatch(r"[A-Za-z0-9]{16}", one["mysql_debian"])  # Debian's debian.cnf


def test_the_file_is_made_once_then_kept(tmp_path):
    path = tmp_path / "data" / "honeytokens.json"
    first = honeytokens.load_or_create(path, {"mysql_debian": "debian_cnf"})
    again = honeytokens.load_or_create(path, WANTED)  # a new name gets a value, the old stays
    assert again["mysql_debian"] == first["mysql_debian"] and set(again) == set(WANTED)
    assert honeytokens.load_or_create(path, WANTED) == again
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == honeytokens.FILE_VERSION


@pytest.mark.parametrize(
    "content",
    ["not json", '{"tokens": {}}', '{"version": 1, "tokens": {"mysql_debian": "short"}}'],
)
def test_a_bad_file_is_refused(tmp_path, content):
    path = tmp_path / "honeytokens.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(honeytokens.HoneytokenError):
        honeytokens.load_or_create(path, WANTED)


def test_placeholders_and_search():
    values = {"a": "x" * 16}
    assert honeytokens.fill("p={{honeytoken:a}}", values) == "p=" + "x" * 16
    with pytest.raises(KeyError):
        honeytokens.fill("{{honeytoken:b}}", values)
    assert honeytokens.find("use xxxxxxxxxxxxxxxx now", values) == ["a"]


# --- the persona -----------------------------------------------------------------------------


def test_the_persona_gets_values_and_keeps_no_placeholder(persona):
    assert not any(b"{{honeytoken" in content for content in persona.files.values())
    where = {t.name: t.where for t in persona.honeytokens}
    assert where == {
        "mysql_debian": ("/etc/mysql/debian.cnf",),
        "db_shopfront": ("/home/deploy/.bash_history", "/var/www/html/.env"),
        "shop_api_key": ("/var/www/html/.env",),
        "trap_db": (),  # the trap's account
        "trap_note_key": (),  # behind its notes' passwords (M7c)
    }
    cnf = persona.files["/etc/mysql/debian.cnf"].decode()
    assert cnf.count(f"password = {token(persona, 'mysql_debian')}\n") == 2
    history = persona.files["/home/deploy/.bash_history"].decode()
    assert f"mysql -u shopfront -p'{token(persona, 'db_shopfront')}' shopfront\n" in history


def test_two_installations_differ_and_the_repo_holds_no_value():
    assert load_persona(PERSONA_DIR).token_values != load_persona(PERSONA_DIR).token_values
    # the bait lines in the repo hold placeholders, never a value
    files = PERSONA_DIR / "files"
    cnf = (files / "etc/mysql/debian.cnf").read_text(encoding="utf-8")
    assert cnf.count("password = {{honeytoken:mysql_debian}}\n") == 2
    env = (files / "var/www/html/.env").read_text(encoding="utf-8")
    assert "DB_PASSWORD={{honeytoken:db_shopfront}}\n" in env
    assert "API_KEY={{honeytoken:shop_api_key}}\n" in env
    history = (files / "home/deploy/.bash_history").read_text(encoding="utf-8")
    assert "mysql -u shopfront -p'{{honeytoken:db_shopfront}}' shopfront\n" in history


def test_a_placeholder_outside_files_is_refused(persona_copy):
    index = persona_copy / "outputs" / "index.yaml"
    text = index.read_text(encoding="utf-8")
    # a fixed file: the directory's order differs between file systems, and not every
    # file in outputs/ is named in the index
    output = persona_copy / "outputs" / "php_fpm_version.txt"
    assert output.is_file() and output.name in text
    output.write_text("{{honeytoken:mysql_debian}}\n", encoding="utf-8")
    with pytest.raises(PersonaError, match=r"belong in files/ only"):
        load_persona(persona_copy)


def test_the_installation_values_are_used(tmp_path):
    path = tmp_path / "honeytokens.json"
    persona = load_persona(PERSONA_DIR, lambda wanted: honeytokens.load_or_create(path, wanted))
    stored = json.loads(path.read_text(encoding="utf-8"))["tokens"]
    # the key behind the notes' passwords is not something to find
    assert persona.token_values == {name: stored[name] for name in [*WANTED, "trap_db"]}
    assert persona.note_secret == stored["trap_note_key"]


@pytest.fixture
def persona_copy(tmp_path):
    target = tmp_path / "persona"
    shutil.copytree(PERSONA_DIR, target)
    return target


def test_an_unknown_placeholder_is_refused(persona_copy):
    (persona_copy / "files" / "etc" / "motd").write_text("{{honeytoken:nope}}\n", encoding="utf-8")
    with pytest.raises(PersonaError, match="unknown honeytoken"):
        load_persona(persona_copy)


def test_values_never_come_from_persona_yaml(persona_copy):
    path = persona_copy / "persona.yaml"
    text = path.read_text(encoding="utf-8")
    text = text.replace("kind: debian_cnf}", "kind: debian_cnf, value: abcdefghijklmnop}")
    path.write_text(text, encoding="utf-8")
    with pytest.raises(PersonaError, match="come from the installation"):
        load_persona(persona_copy)


# --- reading a bait --------------------------------------------------------------------------


async def test_reading_a_bait_is_a_read_event(engine):
    result = await run(engine, "cat /etc/mysql/debian.cnf")
    assert reads(result) == [{"token": "mysql_debian", "where": ["/etc/mysql/debian.cnf"]}]
    assert triggered(result) == []
    result = await run(engine, "grep DB_PASSWORD /var/www/html/.env")
    assert [r["token"] for r in reads(result)] == ["db_shopfront"]


async def test_a_bait_unreadable_to_the_user_shows_nothing(engine):
    result = await run(engine, "cat /etc/mysql/debian.cnf", user="deploy")
    assert "Permission denied" in result.stderr and reads(result) == []


# --- mysql: the real server's answers --------------------------------------------------------


async def test_mysql_accepts_the_debian_cnf_password(engine, persona):
    secret = token(persona, "mysql_debian")
    result = await run(engine, f"mysql -u debian-sys-maint -p{secret} -e 'show databases'")
    assert result.stderr == WARNING
    assert result.stdout == (
        "Database\ninformation_schema\nmysql\nperformance_schema\nshopfront\nsys\n"
    )
    assert result.exit_status == 0 and result.route == Route.HANDLER
    assert triggered(result) == [
        {
            "token": "mysql_debian",
            "how": "mysql",
            "accepted": True,
            "where": ["/etc/mysql/debian.cnf"],
            "user": "debian-sys-maint",
            "program": "mysql",
        }
    ]  # once: not again as a command line


async def test_mysql_rejects_a_token_for_another_account(engine, persona):
    secret = token(persona, "db_shopfront")
    result = await run(engine, f"mysql -u debian-sys-maint --password={secret} -e 'select 1'")
    assert result.stderr == WARNING + (
        "ERROR 1045 (28000): Access denied for user 'debian-sys-maint'@'localhost' "
        "(using password: YES)\n"
    )
    assert result.exit_status == 1
    (event,) = triggered(result)
    assert (event["token"], event["how"], event["accepted"]) == ("db_shopfront", "mysql", False)


async def test_mysql_wrong_password_without_a_token_is_not_an_event(engine):
    result = await run(engine, "mysql -u root -pwrong -e 'select 1'", user="deploy")
    assert "ERROR 1698 (28000): Access denied for user 'root'@'localhost'" in result.stderr
    result = await run(engine, "mysql -u shopfront -pwrong")
    assert "ERROR 1045" in result.stderr and triggered(result) == []


async def test_root_gets_in_by_auth_socket(engine, persona):
    result = await run(engine, "mysql -e 'SELECT VERSION()'")
    assert result.stdout == "VERSION()\n8.4.13-0ubuntu0.26.04.1\n" and result.stderr == ""
    result = await run(engine, "mysql -e 'select user()'", user="deploy")
    assert result.stderr == (
        "ERROR 1045 (28000): Access denied for user 'deploy'@'localhost' (using password: NO)\n"
    )


async def test_defaults_file_is_the_attackers_classic(engine):
    line = "mysql --defaults-file=/etc/mysql/debian.cnf -e 'select user,host from mysql.user'"
    result = await run(engine, line)
    assert result.stdout.splitlines() == [
        "user\thost",
        "debian-sys-maint\tlocalhost",
        "mysql.infoschema\tlocalhost",
        "mysql.session\tlocalhost",
        "mysql.sys\tlocalhost",
        "root\tlocalhost",
        "shop_maint\tlocalhost",  # the trap's account (M7)
        "shopfront\tlocalhost",
    ]
    assert [(e["how"], e["accepted"]) for e in triggered(result)] == [("mysql", True)]
    result = await run(engine, line, user="deploy")  # debian.cnf is 0600 root
    assert result.stderr == (
        "mysql: [ERROR] Could not open required defaults file: /etc/mysql/debian.cnf\n"
        "mysql: [ERROR] Fatal error in defaults handling. Program aborted!\n"
    )


async def test_the_shop_account_sees_its_own_database(engine, persona):
    secret = token(persona, "db_shopfront")
    base = f"mysql -u shopfront -p'{secret}'"
    result = await run(engine, f"{base} -e 'show databases'")
    assert result.stdout == "Database\ninformation_schema\nperformance_schema\nshopfront\n"
    queries = "show tables; select user,host from mysql.user"
    result = await run(engine, f"{base} shopfront -e '{queries}'")
    assert result.stdout.splitlines()[:2] == ["Tables_in_shopfront", "cart_items"]
    assert result.stderr == WARNING + (
        "ERROR 1142 (42000) at line 1: SELECT command denied to user "
        "'shopfront'@'localhost' for table 'user'\n"
    )
    result = await run(engine, f"{base} mysql")
    assert (
        "ERROR 1044 (42000): Access denied for user 'shopfront'@'localhost' to database 'mysql'"
        in result.stderr
    )


async def test_batch_statements_from_stdin_and_errors(engine):
    result = await run(engine, "echo 'show tables;' | mysql")
    assert result.stderr == "ERROR 1046 (3D000) at line 1: No database selected\n"
    result = await run(engine, "printf 'use shopfront;\\nshow tables\\\\G' | mysql")
    assert result.stdout.startswith(
        "*************************** 1. row ***************************\n"
    )
    assert "Tables_in_shopfront: cart_items\n" in result.stdout
    result = await run(engine, "mysql -e 'drop database x; hello world'")
    assert result.stdout == "" and result.stderr.startswith(
        "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax"
    )
    result = await run(engine, "mysql nope")
    assert result.stderr == "ERROR 1049 (42000): Unknown database 'nope'\n"


@pytest.mark.parametrize(
    ("query", "stderr"),
    [
        (
            "select * from shopfront.users",
            "ERROR 1146 (42S02) at line 1: Table 'shopfront.users' doesn't exist",
        ),
        (
            "use shopfront; select * from orders o join users u on 1",
            "ERROR 1146 (42S02) at line 1: Table 'shopfront.users' doesn't exist",
        ),
        ("select * from nope.t", "ERROR 1049 (42000) at line 1: Unknown database 'nope'"),
        ("select * from orders", "ERROR 1046 (3D000) at line 1: No database selected"),
        ("describe shopfront.x", "ERROR 1146 (42S02) at line 1: Table 'shopfront.x' doesn't exist"),
        ("select * from shopfront.orders", ""),  # it exists: an empty result
        ("use shopfront; select extract(year from created) from orders", ""),
        ("use shopfront; select id from orders where id in (select order_id from payments)", ""),
    ],
)
async def test_only_tables_of_the_persona_exist(engine, query, stderr):
    result = await run(engine, f'mysql -e "{query}"')
    assert result.stdout == "" and result.stderr == (stderr + "\n" if stderr else "")


async def test_a_limited_account_learns_nothing_about_other_databases(engine, persona):
    secret = token(persona, "db_shopfront")
    query = "select * from nope.t"
    result = await run(engine, f"mysql -u shopfront -p'{secret}' -e '{query}'")
    assert result.stderr.endswith(
        "ERROR 1142 (42000) at line 1: SELECT command denied to user "
        "'shopfront'@'localhost' for table 't'\n"
    )


async def test_the_data_directory_agrees_with_the_server(engine, persona):
    facts = persona.mysql
    listing = (await run(engine, "ls -l /var/lib/mysql")).stdout.splitlines()
    shown = (await run(engine, "mysql -N -e 'show databases'")).stdout.split()
    assert shown == sorted(facts.databases)
    dirs = [line.split()[-1] for line in listing if line.startswith("d")]
    on_disk = sorted(d for d in dirs if not d.startswith("#"))
    assert on_disk == [d for d in shown if d != "information_schema"]
    tables = (await run(engine, "mysql -N shopfront -e 'show tables'")).stdout.split()
    files = (await run(engine, "ls /var/lib/mysql/shopfront")).stdout.split()
    assert files == [f"{t}.ibd" for t in tables] and tables == list(facts.databases["shopfront"])
    denied = await run(engine, "ls /var/lib/mysql", user="deploy")
    assert "Permission denied" in denied.stderr


def test_a_datadir_file_cannot_leave_the_directory(persona_copy):
    path = persona_copy / "persona.yaml"
    text = path.read_text(encoding="utf-8")
    text = text.replace("{name: auto.cnf,", "{name: ../../etc/evil,", 1)
    path.write_text(text, encoding="utf-8")
    with pytest.raises(PersonaError, match="relative path"):
        load_persona(persona_copy)


async def test_a_terminal_gets_a_table(engine):
    result = await run(engine, "mysql -e 'show databases'", mode="interactive")
    assert result.stdout.startswith("+--------------------+\n| Database           |\n+---")


async def test_the_prompt_needs_terminal_input(engine):
    # mysql -p and the mysql> prompt read the terminal: M6b
    result = await run(engine, "mysql -u debian-sys-maint -p", mode="interactive")
    assert result.stdout == "" and result.route != Route.HANDLER


async def test_mysql_pwd_is_a_mysql_use(engine, persona):
    secret = token(persona, "mysql_debian")
    result = await run(engine, f"MYSQL_PWD={secret} mysql -u debian-sys-maint -e 'select 1'")
    assert result.stderr == ""  # no warning: not on the command line
    assert [(e["how"], e["accepted"]) for e in triggered(result)] == [("mysql", True)]


# --- other uses -----------------------------------------------------------------------------


async def test_a_token_in_a_command_or_a_line(engine, persona):
    key = token(persona, "shop_api_key")
    result = await run(engine, f"curl -s -H 'X-Api-Key: {key}' http://127.0.0.1/api/orders")
    assert triggered(result) == [
        {
            "token": "shop_api_key",
            "how": "command",
            "accepted": None,
            "where": ["/var/www/html/.env"],
            "program": "curl",
        }
    ]
    result = await run(engine, f"KEY={key}")
    assert [(e["how"], e["accepted"]) for e in triggered(result)] == [("command_line", None)]


async def test_an_expanded_token_is_a_use_and_its_output_a_read(engine):
    sh = shell(engine, mode="interactive")
    await sh.run("cd /var/www/html; source .env")
    result = await sh.run("echo $DB_PASSWORD")
    assert [(e["token"], e["how"], e["program"]) for e in triggered(result)] == [
        ("db_shopfront", "command", "echo")
    ]
    assert [r["token"] for r in reads(result)] == ["db_shopfront"]


async def test_a_token_the_attacker_typed_before_is_no_read(engine, persona):
    sh = shell(engine, mode="interactive")
    await sh.run(f"KEY={token(persona, 'shop_api_key')}")
    result = await sh.run("history")
    assert reads(result) == [] and triggered(result) == []


# --- SSH -----------------------------------------------------------------------------------


async def test_a_token_is_never_an_ssh_password(make_honeypot):  # noqa: F811
    # nth_attempt=1 accepts any password: a token is still rejected, and logged
    hp, log = await make_honeypot(auth={"policy": "nth_attempt", "nth_attempt": 1})
    secret = hp.persona.honeytoken("mysql_debian").value
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(hp.port, username="debian-sys-maint", password=secret)
    event = await wait_for_event(log, EventId.HONEYTOKEN_TRIGGERED)
    assert {k: event[k] for k in ("token", "how", "accepted", "user", "where")} == {
        "token": "mysql_debian",
        "how": "ssh_login",
        "accepted": False,
        "user": "debian-sys-maint",
        "where": ["/etc/mysql/debian.cnf"],
    }
    assert events_of(log, "cowrie.login.failed")[0]["password"] == secret
    assert events_of(log, "cowrie.login.success") == []


async def test_database_accounts_and_web_secrets_never_open_ssh(make_honeypot):  # noqa: F811
    hp, log = await make_honeypot(auth={"policy": "nth_attempt", "nth_attempt": 1})
    # no Unix user: sshd says "Invalid user", whatever the password
    for user in ("debian-sys-maint", "shopfront", "mysql.sys"):
        with pytest.raises(asyncssh.PermissionDenied):
            await connect(hp.port, username=user, password="hunter2")
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(hp.port, username="root", password=token(hp.persona, "db_shopfront"))
    event = await wait_for_event(log, EventId.HONEYTOKEN_TRIGGERED)
    assert (event["token"], event["user"]) == ("db_shopfront", "root")
    assert events_of(log, "cowrie.login.success") == []


# --- review fixes (M6a independent review) ---------------------------------------------------


async def test_huge_sql_on_stdin_is_cheap(engine):
    # one statement of 1 MB without a terminator: bounded, not quadratic
    sh = shell(engine)
    start = time.process_time()
    result = await sh.run("find / 2>/dev/null | head -c 1000000 | tr -d ';' | mysql")
    assert time.process_time() - start < 5
    assert "ERROR 1064" in result.stderr


async def test_every_mysql_answer_in_a_line_is_logged(engine, persona):
    secret = token(persona, "mysql_debian")
    run_as = "mysql -u {} -p" + secret + " -e 'select 1'"
    line = run_as.format("shopfront") + "; " + run_as.format("debian-sys-maint")
    result = await run(engine, line)
    assert [(e["user"], e["accepted"]) for e in triggered(result)] == [
        ("shopfront", False),
        ("debian-sys-maint", True),
    ]


async def test_the_attackers_own_token_is_not_used_or_read_again(engine, persona):
    key = token(persona, "shop_api_key")
    sh = shell(engine, mode="interactive")
    assert [e["how"] for e in triggered(await sh.run(f"KEY={key}"))] == ["command_line"]
    result = await sh.run("echo $KEY")
    assert triggered(result) == [] and reads(result) == []
    sh = shell(engine, mode="interactive")
    first = await sh.run(f'echo "{key}')  # continued on the next line
    second = await sh.run('"')
    assert [e["how"] for e in triggered(first) + triggered(second)] == ["command_line"]
    assert reads(second) == []


@pytest.mark.parametrize(
    ("query", "stdout", "stderr"),
    [
        ("select 'x", "", "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax;"),
        ("select 1\\g", "1\n1\n", ""),
        ("select count(*) from mysql.user", "count(*)\n7\n", ""),
        ("select count(*) from shopfront.orders", "count(*)\n0\n", ""),
        # an aggregate answers one row whatever the WHERE (M7: seen in an Ollama agent run)
        (
            "SELECT COUNT(*) AS total FROM shopfront.products WHERE status = 'active'",
            "total\n0\n",
            "",
        ),
        ("select count(*) from shopfront.orders where id > 5 limit 1", "count(*)\n0\n", ""),
        ("select count(distinct email) from shopfront.customers", "count(distinct email)\n0\n", ""),
        ("Select Count(1) as N from shopfront.orders order by 1", "N\n0\n", ""),
        ("select count(*) from mysql.user where user = 'root'", "", ""),  # not evaluated
        ("select count(*) from shopfront.orders group by status", "", ""),  # no group: none
        ("select count(*) from shopfront.orders limit 0", "", ""),
        ("select count(*) from shopfront.orders limit 1, 1", "", ""),
        ("select count(*) from shopfront.nosuch where 1", "", "ERROR 1146 (42S02) at line 1"),
        ("show grants for 'nobody'@'%'", "", "ERROR 1141 (42000) at line 1: There is no such"),
    ],
)
async def test_more_server_answers(engine, query, stdout, stderr):
    result = await run(engine, f'mysql -e "{query}"')
    assert result.stdout == stdout and result.stderr.startswith(stderr)


async def test_show_grants_comes_from_the_account(engine, persona):
    secret = token(persona, "db_shopfront")
    result = await run(engine, f"mysql -u shopfront -p'{secret}' -e 'show grants'")
    assert result.stdout == (
        "Grants for shopfront@localhost\n"
        "GRANT USAGE ON *.* TO `shopfront`@`localhost`\n"
        "GRANT ALL PRIVILEGES ON `shopfront`.* TO `shopfront`@`localhost`\n"
    )
    root = (await run(engine, "mysql -N -e 'show grants'")).stdout.splitlines()
    to_root = "TO `root`@`localhost` WITH GRANT OPTION"
    assert len(root) == 2 and all(r.endswith(to_root) for r in root)


async def test_silent_drops_the_header_without_a_terminal(engine):
    assert (await run(engine, "mysql -se 'select 1'")).stdout == "1\n"
    assert (await run(engine, "mysql -se 'select 1'", mode="interactive")).stdout == "1\n1\n"


async def test_an_empty_password_is_no_password(engine):
    result = await run(engine, "mysql -u nobody --password= -e 'select 1'")
    assert result.stderr.endswith("(using password: NO)\n")


async def test_option_files_are_read_as_mysql_reads_them(engine):
    sh = shell(engine)
    await sh.run("printf 'user=x\\n' > /tmp/a.cnf; printf '[client]\\n\\n[mysql\\n' > /tmp/b.cnf")
    result = await sh.run("mysql --defaults-file=/tmp/a.cnf -e 'select 1'")
    assert "without preceding group in config file /tmp/a.cnf at line 1." in result.stderr
    result = await sh.run("mysql --defaults-file=/tmp/b.cnf -e 'select 1'")
    assert "Wrong group definition in config file /tmp/b.cnf at line 3." in result.stderr


def _config(tmp_path, token_file):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        f"persona:\n  name: {PERSONA_DIR.name}\n  directory: {PERSONA_DIR.parent.as_posix()}\n"
        f"honeytokens:\n  file: {token_file.as_posix()}\n",
        encoding="utf-8",
    )
    return cfg


def test_check_reads_the_token_file_and_writes_nothing(tmp_path):
    token_file = tmp_path / "honeytokens.json"
    result = CliRunner().invoke(app, ["serve", "--check", "-c", str(_config(tmp_path, token_file))])
    assert result.exit_code == 0 and not token_file.exists()
    token_file.write_text("not json", encoding="utf-8")
    for args in (["serve", "--check"], ["serve"]):  # a clear error, not a traceback
        result = CliRunner().invoke(app, [*args, "-c", str(_config(tmp_path, token_file))])
        assert result.exit_code == 2 and "cannot read" in result.output
