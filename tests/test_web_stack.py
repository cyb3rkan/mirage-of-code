"""The persona's web stack (nginx, MySQL, PHP-FPM) as measured on ref-ubuntu
(data/raw/ref3, 2026-12-12)."""

import pytest

from mirage.engine.router import Engine
from mirage.models import Route, ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

MYSQL = "Ver 8.4.13-0ubuntu0.26.04.1 for Linux on x86_64 ((Ubuntu))"
SOCK = "/run/php/php8.5-fpm.sock"


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona)


def shell(engine, user="root", mode="exec"):
    return engine.open_shell(ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1"))


async def run(engine, line, user="root"):
    return await shell(engine, user).run(line)


async def test_php_fpm_runs_under_its_master(engine):
    lines = (await run(engine, "ps -ef | grep php-fpm")).stdout.splitlines()
    assert lines[0].split()[:3] == ["root", "1095", "1"]
    assert lines[0].endswith("php-fpm: master process (/etc/php/8.5/fpm/php-fpm.conf)")
    pools = [line.split() for line in lines if "pool www" in line]
    assert [p[:3] for p in pools] == [["www-data", "1180", "1095"], ["www-data", "1181", "1095"]]


async def test_nginx_workers_belong_to_the_master(engine):
    lines = (await run(engine, "ps -ef")).stdout.splitlines()
    rows = [r.split() for r in lines if "nginx: worker" in r]
    assert {(r[0], r[2]) for r in rows} == {("www-data", "1251")}


async def test_killing_php_fpm_master_stops_the_pool(engine):
    sh = shell(engine)
    assert (await sh.run("pkill -f 'php-fpm: master'")).exit_status == 0
    assert "php-fpm" not in (await sh.run("ps aux")).stdout


@pytest.mark.parametrize(
    ("line", "stdout", "stderr", "status"),
    [
        ("nginx -v", "", "nginx version: nginx/1.28.3 (Ubuntu)\n", 0),
        ("/usr/sbin/nginx -v", "", "nginx version: nginx/1.28.3 (Ubuntu)\n", 0),
        ("mysql --version", f"mysql  {MYSQL}\n", "", 0),
        ("mysqld --version", f"/usr/sbin/mysqld  {MYSQL}\n", "", 0),
        ("php /nope; echo $?", "1\n", "Could not open input file: /nope\n", 0),
        ("php -f /nope", "", "Could not open input file: /nope\n", 1),
        ("php -r 'system(\"id\");'; echo $?", "0\n", "", 0),
        ("echo '<?php system(\"id\");' | php; echo $?", "0\n", "", 0),
        ("cat /run/php/php8.5-fpm.sock", "", f"cat: {SOCK}: No such device or address\n", 1),
    ],
)  # fmt: skip
async def test_web_stack_commands(engine, line, stdout, stderr, status):
    result = await run(engine, line)
    assert (result.stdout, result.stderr, result.exit_status) == (stdout, stderr, status)


async def test_php_version_is_the_cli_build(engine):
    result = await run(engine, "php -v")
    assert result.stdout.startswith("PHP 8.5.4 (cli) (built: Dec  6 2026 23:31:12) (NTS)\n")
    assert result.route == Route.BLOCKED  # an interpreter: never the LLM (security rule 8)


async def test_php_is_no_longer_missing(engine):
    sh = engine.open_shell(ShellContext("root", "interactive", "198.51.100.7", 1, "127.0.0.1"))
    assert "not found" not in (await sh.run("php -v")).stderr


async def test_runtime_sockets_look_like_ref(engine):
    listing = (await run(engine, "ls -la /run/php")).stdout
    assert "srw-rw----  1 www-data www-data    0 Dec 10 19:45 php8.5-fpm.sock" in listing
    assert "php-fpm.sock -> /etc/alternatives/php-fpm.sock" in listing
    assert (await run(engine, "cat /run/php/php8.5-fpm.pid")).stdout == "1095\n"
    assert "mysqld.sock" in (await run(engine, "ls /run/mysqld")).stdout


async def test_mysql_secrets_are_root_only(engine):
    assert "debian-sys-maint" in (await run(engine, "cat /etc/mysql/debian.cnf")).stdout
    result = await run(engine, "cat /etc/mysql/debian.cnf", user="deploy")
    assert result.stderr == "cat: /etc/mysql/debian.cnf: Permission denied\n"


async def test_default_site_serves_php(engine):
    site = (await run(engine, "cat /etc/nginx/sites-enabled/default")).stdout
    assert "\tindex index.php index.html" in site
    assert "\tlocation ~ \\.php$ {\n\t\tinclude snippets/fastcgi-php.conf;" in site
    assert "fastcgi_pass unix:/run/php/php8.5-fpm.sock;" in site


async def test_mysql_user_matches_ref(engine):
    assert (await run(engine, "getent passwd mysql")).stdout in (
        "mysql:x:104:107:MySQL Server:/nonexistent:/bin/false\n",
        "",  # getent may not be modelled; /etc/passwd below is
    )
    assert (
        "mysql:x:104:107:MySQL Server:/nonexistent:/bin/false\n"
        in (await run(engine, "cat /etc/passwd")).stdout
    )


async def test_alternatives_links(engine):
    line = "ls -l /usr/bin/php /etc/alternatives/php /etc/mysql/my.cnf"
    listing = (await run(engine, line)).stdout
    assert "/etc/mysql/my.cnf -> /etc/alternatives/my.cnf" in listing
    assert "/usr/bin/php -> /etc/alternatives/php" in listing
    assert "/etc/alternatives/php -> /usr/bin/php8.5" in listing
    assert "!includedir /etc/mysql/conf.d/" in (await run(engine, "cat /etc/mysql/my.cnf")).stdout


@pytest.mark.parametrize(
    "line", ["php -h", "php --foo", "php -d x=1 -r 'system(1);'", "php8.5 -x", "/usr/bin/php -v"]
)
async def test_php_never_reaches_the_fallback(engine, line):
    """Security rule 8: an interpreter's options stay blocked, never pending (LLM)."""
    assert (await run(engine, line)).route == Route.BLOCKED
