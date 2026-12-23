r"""mysql, the MySQL client (docs/SPEC.md §11 M6): logins and a few recon queries.

The persona's ``mysql`` section is the server. Its accounts decide who gets in: Ubuntu's
root by auth_socket (the Unix root, no password), debian-sys-maint with the debian.cnf
password, the shop's account with the .env password; those passwords are honeytokens,
and every one typed here is logged with the server's answer (mirage.engine.tokenwatch).

Statements come from ``-e`` or stdin (batch mode). A handful of recon queries get the
persona's answers; any other statement gets what a real server prints in batch mode:
nothing for one it accepts (DDL and DML print nothing; a query we do not model gives an
empty result), an error for what the account may not do or for what is not SQL. Never
the LLM (an interpreter: docs/SPEC.md §5.4).

With a terminal (M6b), ``-p`` without a value asks "Enter password: " (echo off, Ctrl+C
ignored, as measured on ref-ubuntu) and no statements start the ``mysql>`` monitor: a
banner, results as tables with "N rows in set", "Query OK", "Database changed", errors
with a bell, "Bye" on exit, quit, \q or Ctrl+D; use, help and status as client
commands. Each line typed there is logged (mirage.program.input). The texts were
measured on ref-ubuntu as root (``sudo mysql``, scripts/measure_m6b.sh).
"""

from __future__ import annotations

import asyncio
import random
import re
from dataclasses import dataclass, field

from mirage import honeytokens
from mirage.engine import tokenwatch
from mirage.engine.handlers import Unhandled, mysql_schema
from mirage.engine.state import Out, ShellState
from mirage.engine.tty import read_line
from mirage.engine.vfs import FSError, SessionFS, normalize
from mirage.models import EventId, ReadRequest
from mirage.persona import facts as persona_facts
from mirage.persona.loader import MysqlAccount, MysqlFacts

MAX_STATEMENTS = 200
MAX_SQL_CHARS = 64 * 1024  # SQL read from -e or stdin; the rest is ignored
WARNING = "mysql: [Warning] Using a password on the command line interface can be insecure.\n"
PASSWORD_PROMPT = "Enter password: "  # noqa: S105 - the prompt text
MAX_LOGGED_INPUT = 4096
MAX_BUFFER_CHARS = 64 * 1024  # a statement typed over several lines
BELL = "\a"  # mysql rings after an error at the terminal (--no-beep: not modelled)
COPYRIGHT = "Copyright (c) 2000, 2026, Oracle and/or its affiliates."
_LOCAL = ("localhost", "127.0.0.1", "::1")
_SYSTEM_DATABASES = ("information_schema", "performance_schema")  # every account sees them

# options that take a value (short form)
_SHORT_VALUES = "uhPDeSp"
_LONG = {
    "user": "user",
    "host": "host",
    "port": "port",
    "database": "database",
    "execute": "execute",
    "socket": "socket",
    "protocol": "protocol",
    "default-character-set": "charset",
    "init-command": "init",
    "connect-timeout": "timeout",
}
_FLAGS = {
    "batch": "B",
    "silent": "s",
    "skip-column-names": "N",
    "table": "t",
    "vertical": "E",
    "force": "f",
    "no-auto-rehash": "A",
    "skip-auto-rehash": "A",
    "verbose": "v",
    "raw": "r",
    "unbuffered": "n",
    "compress": "C",
}


@dataclass
class _Options:
    user: str | None = None
    password: str | None = None  # the value
    password_on_cli: bool = False
    password_prompt: bool = False  # -p / --password without a value
    host: str | None = None
    database: str | None = None
    execute: str | None = None
    flags: list[str] = field(default_factory=list)
    defaults_file: str | None = None
    version: bool = False


class _Abort(Exception):
    """Print this on stderr and exit 1 (a client-side error)."""


def _parse(args: list[str]) -> _Options:
    opts = _Options()
    positional: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg.startswith("--") and len(arg) > 2:
            name, eq, value = arg[2:].partition("=")
            if name in ("defaults-file", "defaults-extra-file"):
                if i != 1 or not eq:
                    raise Unhandled  # mysql wants it first, with "="
                opts.defaults_file = value
            elif name == "password":
                if eq:
                    opts.password, opts.password_on_cli = value, True
                else:
                    opts.password_prompt = True
            elif name in _LONG:
                if not eq:
                    if i >= len(args):
                        raise Unhandled
                    value, i = args[i], i + 1
                setattr(opts, _LONG[name], value) if hasattr(opts, _LONG[name]) else None
            elif name in _FLAGS and not eq:
                opts.flags.append(_FLAGS[name])
            elif name == "version" and not eq:
                opts.version = True
            else:
                raise Unhandled  # --help, options we do not model
        elif arg.startswith("-") and len(arg) > 1:
            j = 1
            while j < len(arg):
                letter = arg[j]
                rest = arg[j + 1 :]
                if letter == "p":
                    if rest:
                        opts.password, opts.password_on_cli = rest, True
                    else:
                        opts.password_prompt = True
                    break
                if letter in _SHORT_VALUES:
                    if not rest:
                        if i >= len(args):
                            raise Unhandled
                        rest, i = args[i], i + 1
                    key = {"u": "user", "h": "host", "D": "database", "e": "execute"}.get(letter)
                    if key is not None:
                        setattr(opts, key, rest)
                    break
                if letter == "V":
                    opts.version = True
                elif letter in "BsNtEfAvrnC":
                    opts.flags.append(letter)
                else:
                    raise Unhandled
                j += 1
        else:
            positional.append(arg)
    if len(positional) > 1:
        raise Unhandled  # mysql prints its usage
    if positional and opts.database is None:
        opts.database = positional[0]
    return opts


def _defaults(state: ShellState, path: str, opts: _Options) -> None:
    """``--defaults-file``: user/password/host from [client] and [mysql] (the
    command line wins). The attacker's classic: --defaults-file=/etc/mysql/debian.cnf."""
    try:
        _, node = state.fs.lookup(normalize(path, state.cwd))
        readable = not node.is_dir and SessionFS.allowed(node, state.uid, state.gids, 4)
        text = state.fs.text(node) if readable else None
    except FSError:
        text = None
    if text is None:
        raise _Abort(
            f"mysql: [ERROR] Could not open required defaults file: {path}\n"
            "mysql: [ERROR] Fatal error in defaults handling. Program aborted!\n"
        )
    groups = _option_file(text, path)
    for section in ("client", "mysql"):
        values = groups.get(section, {})
        if opts.user is None and values.get("user"):
            opts.user = values["user"]
        if opts.password is None and values.get("password") is not None:
            opts.password = values["password"]
        if opts.host is None and values.get("host"):
            opts.host = values["host"]


def _option_file(text: str, path: str) -> dict[str, dict[str, str]]:
    """An option file read as mysys does: one ``[group]`` or ``option[=value]`` per line,
    leading and trailing space and ``#``/``;`` comment lines ignored, an option before
    any group an error (with its line, as the real client says it)."""
    fatal = "mysql: [ERROR] Fatal error in defaults handling. Program aborted!\n"
    groups: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for number, raw in enumerate(text[:65536].split("\n"), 1):
        line = raw.strip()
        if not line or line[0] in "#;" or line.startswith("!"):  # !include: not followed
            continue
        if line.startswith("["):
            end = line.find("]")
            if end < 0:
                raise _Abort(
                    f"mysql: [ERROR] Wrong group definition in config file {path} at line "
                    f"{number}.\n{fatal}"
                )
            current = groups.setdefault(line[1:end].strip().lower(), {})
            continue
        if current is None:
            raise _Abort(
                f"mysql: [ERROR] Found option without preceding group in config file {path} "
                f"at line {number}.\n{fatal}"
            )
        key, sep, value = line.partition("=")
        value = value.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        current[key.strip().lower().replace("_", "-")] = value if sep else ""
    return groups


# --- the server --------------------------------------------------------------------------


@dataclass
class _Session:
    facts: MysqlFacts
    account: MysqlAccount
    database: str | None = None

    @property
    def who(self) -> str:
        return f"'{self.account.user}'@'localhost'"

    def visible(self) -> list[str]:
        names = list(self.facts.databases)
        if "*" in self.account.databases:
            return sorted(names)
        return sorted(n for n in names if n in _SYSTEM_DATABASES or n in self.account.databases)

    def access(self, database: str) -> str | None:
        """The error for using ``database``, or None."""
        if database not in self.facts.databases:
            return f"ERROR 1049 (42000): Unknown database '{database}'"
        if database not in self.visible():
            return f"ERROR 1044 (42000): Access denied for user {self.who} to database '{database}'"
        return None


def _login(state: ShellState, facts: MysqlFacts, opts: _Options) -> tuple[_Session | None, str]:
    """The server's answer to the connection: a session, or the error line."""
    user = opts.user if opts.user is not None else state.user.name
    host = opts.host or "localhost"
    if host not in _LOCAL:
        return None, f"ERROR 2003 (HY000): Can't connect to MySQL server on '{host}:3306' (110)"
    using = "YES" if opts.password else "NO"  # an empty password is no password
    denied = (
        f"ERROR 1045 (28000): Access denied for user '{user}'@'localhost' (using password: {using})"
    )
    account = facts.account(user)
    if account is None:
        return None, denied
    if account.auth == "locked":
        return (
            None,
            f"ERROR 3118 (HY000): Access denied for user '{user}'@'localhost'. Account is locked.",
        )
    if account.auth == "auth_socket":
        # the server asks the kernel who is on the socket: the Unix user, not a password
        if host != "localhost" or state.user.name != account.user:
            return None, f"ERROR 1698 (28000): Access denied for user '{user}'@'localhost'"
        return _Session(facts, account), ""
    fact = state.persona.honeytoken(account.password or "")
    if fact is None or opts.password != fact.value:
        return None, denied
    return _Session(facts, account), ""


# --- statements --------------------------------------------------------------------------


def _statements(text: str) -> list[tuple[str, bool, int, bool]]:
    """(statement, vertical (\\G), line it starts on, quotes closed): split at ;, \\g and
    \\G outside quotes and comments."""
    scanner = _Scanner()
    scanner.feed(text[:MAX_SQL_CHARS])
    found = scanner.take()
    statement = scanner.text.strip()
    if statement and len(found) < MAX_STATEMENTS:
        # an unclosed quote: the server gets the statement and answers a syntax error
        found.append((statement, False, scanner.start, scanner.quote is None))
    return found


class _Scanner:
    """Splits SQL at ;, \\g and \\G outside quotes and comments. Text may come in pieces
    (the mysql> monitor feeds each line with its new line): a quote or a /* comment goes on
    into the next piece, and every character is read once (linear in what was typed)."""

    def __init__(self, limit: int = MAX_SQL_CHARS) -> None:
        self.limit = limit  # characters kept for the statement being typed
        self.found: list[tuple[str, bool, int, bool]] = []
        self.current: list[str] = []
        self.size = 0
        self.quote: str | None = None
        self.in_comment = False  # inside /* ... */
        self.line = self.start = 1
        self.started = False  # a non-space character since the last terminator

    @property
    def text(self) -> str:
        """The statement typed so far (after the last terminator)."""
        return "".join(self.current)

    def take(self) -> list[tuple[str, bool, int, bool]]:
        found, self.found = self.found, []
        return found

    def _keep(self, chars: str) -> None:
        if self.size < self.limit:
            chars = chars[: self.limit - self.size]
            self.current.append(chars)
            self.size += len(chars)

    def feed(self, text: str) -> None:
        i = 0
        while i < len(text) and len(self.found) < MAX_STATEMENTS:
            ch = text[i]
            if self.in_comment:
                end = text.find("*/", i)
                stop = len(text) if end < 0 else end + 2
                self.line += text.count("\n", i, stop)
                self.in_comment = end < 0
                i = stop
                continue
            if self.quote is not None:
                self._keep(ch)
                if ch == "\\" and i + 1 < len(text):
                    self._keep(text[i + 1])
                    self.line += text[i + 1] == "\n"
                    i += 1
                elif ch == self.quote:
                    self.quote = None
            elif ch in "'\"`":
                if not self.started:
                    self.start, self.started = self.line, True
                self.quote = ch
                self._keep(ch)
            elif ch == "#" or text.startswith(("-- ", "--\n"), i):
                end = text.find("\n", i)
                i = len(text) if end < 0 else end
                continue
            elif text.startswith("/*", i):
                self.in_comment = True
                i += 2
                continue
            elif ch == ";" or text.startswith(("\\G", "\\g"), i):
                statement = self.text.strip()
                if statement:
                    self.found.append((statement, text.startswith("\\G", i), self.start, True))
                self.current, self.size, self.started = [], 0, False
                i += 1 if ch == ";" else 2
                continue
            else:
                if not self.started and not ch.isspace():
                    self.start, self.started = self.line, True
                self._keep(ch)
            if ch == "\n":
                self.line += 1
            i += 1


_KEYWORDS = frozenset(
    {"select", "insert", "update", "delete", "replace", "create", "drop", "alter", "grant",
     "revoke", "show", "describe", "desc", "explain", "set", "flush", "truncate", "rename",
     "load", "call", "lock", "unlock", "start", "begin", "commit", "rollback", "analyze",
     "optimize", "check", "repair", "install", "uninstall", "kill", "shutdown", "do",
     "handler", "with", "table", "values", "help", "prepare", "execute", "deallocate",
     "savepoint", "release", "xa", "purge", "reset", "change", "checksum", "cache", "binlog"}
)  # fmt: skip
_USER_ADMIN = re.compile(r"^(create|drop|alter|rename)\s+user\b|^revoke\b")
_DATABASE_DDL = re.compile(
    r"^(create|drop)\s+(database|schema)\s+(if\s+(not\s+)?exists\s+)?`?(\w+)"
)
_TABLE_NAME = re.compile(r"\b(?:from|into|update|join)\s+(?:`?(\w+)`?\s*\.\s*)?`?(\w+)`?")
# statements that read or change rows of named tables (existence and privileges checked)
_DATA_WORDS = frozenset(
    {"select", "insert", "update", "delete", "replace", "with", "describe", "desc", "explain"}
)
_MAX_TABLE_REFS = 32
# SELECT COUNT(...) [AS alias] FROM [db.]table [WHERE ...] [ORDER BY ...] [LIMIT ...]:
# an aggregate without GROUP BY answers one row, also when no row matches (M7 review)
_COUNT = re.compile(
    r"select (count\(\s*(?:distinct\s+)?(?:\*|1|`?\w+`?)\s*\))"
    r"(?:\s+(?:as\s+)?(`\w+`|'[^']*'|\"[^\"]*\"|\w+))?"
    r"\s+from\s+`?(?:(\w+)`?\s*\.\s*`?)?(\w+)`?"
    r"(?:\s+((?:where|order\s+by|limit)\b.*))?",
    re.IGNORECASE,
)
# what turns the one row into none: groups, a HAVING, a LIMIT 0 or an offset
_COUNT_NO_ROW = re.compile(
    r"\bgroup\s+by\b|\bhaving\b|\bunion\b|\blimit\s+0\b|\blimit\s+\d+\s*,|\boffset\s+[1-9]",
    re.IGNORECASE,
)
# MySQL 8.4's privileges of an administrative account (SHOW GRANTS for root)
_STATIC_PRIVILEGES = (
    "SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, RELOAD, SHUTDOWN, PROCESS, FILE, "
    "REFERENCES, INDEX, ALTER, SHOW DATABASES, SUPER, CREATE TEMPORARY TABLES, LOCK TABLES, "
    "EXECUTE, REPLICATION SLAVE, REPLICATION CLIENT, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, "
    "ALTER ROUTINE, CREATE USER, EVENT, TRIGGER, CREATE TABLESPACE, CREATE ROLE, DROP ROLE"
)
_DYNAMIC_PRIVILEGES = (
    "APPLICATION_PASSWORD_ADMIN,AUDIT_ABORT_EXEMPT,AUDIT_ADMIN,AUTHENTICATION_POLICY_ADMIN,"
    "BACKUP_ADMIN,BINLOG_ADMIN,BINLOG_ENCRYPTION_ADMIN,CLONE_ADMIN,CONNECTION_ADMIN,"
    "ENCRYPTION_KEY_ADMIN,FIREWALL_EXEMPT,FLUSH_OPTIMIZER_COSTS,FLUSH_PRIVILEGES,FLUSH_STATUS,"
    "FLUSH_TABLES,FLUSH_USER_RESOURCES,GROUP_REPLICATION_ADMIN,GROUP_REPLICATION_STREAM,"
    "INNODB_REDO_LOG_ARCHIVE,INNODB_REDO_LOG_ENABLE,OPTIMIZE_LOCAL_TABLE,"
    "PASSWORDLESS_USER_ADMIN,PERSIST_RO_VARIABLES_ADMIN,REPLICATION_APPLIER,"
    "REPLICATION_SLAVE_ADMIN,RESOURCE_GROUP_ADMIN,RESOURCE_GROUP_USER,ROLE_ADMIN,"
    "SENSITIVE_VARIABLES_OBSERVER,SERVICE_CONNECTION_ADMIN,SESSION_VARIABLES_ADMIN,"
    "SET_ANY_DEFINER,SHOW_ROUTINE,SYSTEM_USER,SYSTEM_VARIABLES_ADMIN,TABLE_ENCRYPTION_ADMIN,"
    "TELEMETRY_LOG_ADMIN,TRANSACTION_GTID_TAG,XA_RECOVER_ADMIN"
)
_LITERAL = re.compile(r"""-?\d+(?:\.\d+)?|'([^'\\]*)'|"([^"\\]*)\"""")
# one item of a select list of literals: the literal, an optional alias, then , or the end
_LITERAL_ITEM = re.compile(
    r"""\s*(-?\d{1,20}(?:\.\d{1,20})?|'([^'\\]*)'|"([^"\\]*)")"""
    r"""(?:\s+as\s+(?:(\w{1,64})|`([^`]{1,64})`|'([^']{1,64})'|"([^"]{1,64})"))?\s*(,|$)""",
    re.IGNORECASE,
)
MAX_LITERALS = 64
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
_USER_HOST = re.compile(r"^select\s+(user|host)\s*,\s*(user|host)\s+from\s+mysql\s*\.\s*user$")


@dataclass
class _Result:
    header: list[str]
    rows: list[list[str]]


def _literals(expression: str) -> _Result | None:
    """``select 1, 'x' as b``: one row of literals, each headed by its alias or by the
    value (the text of a string). None for anything else."""
    header: list[str] = []
    row: list[str] = []
    pos = 0
    while pos < len(expression) and len(row) < MAX_LITERALS:
        match = _LITERAL_ITEM.match(expression, pos)
        if match is None or match.end() == pos:
            return None
        number, single, double, *alias, comma = match.groups()
        value = next(v for v in (single, double, number) if v is not None)
        row.append(value)
        header.append(next((a for a in alias if a is not None), value))
        pos = match.end()
        if not comma:
            return _Result(header, [row]) if pos >= len(expression) else None
    return None


def _execute(state: ShellState, s: _Session, statement: str) -> _Result | str | None:
    """A result set, an error message (without "ERROR ..." line prefix fields), or None
    (accepted, nothing to print)."""
    norm = " ".join(statement.split())
    low = norm.lower()
    if low.startswith("show grants"):
        return _grants(s, low)
    if low in ("show databases", "show schemas"):
        return _Result(["Database"], [[d] for d in s.visible()])
    match = re.fullmatch(r"show (full )?tables(?: (?:from|in) `?(\w+)`?)?", low)
    if match:
        database = match.group(2) or s.database
        if database is None:
            return "ERROR 1046 (3D000): No database selected"
        error = s.access(database)
        if error is not None:
            return error
        tables = s.facts.databases.get(database) or ()
        return _Result([f"Tables_in_{database}"], [[t] for t in tables])
    if low.startswith("select "):
        schema = mysql_schema.answer(s.facts, s.visible(), s.database, norm)
        if isinstance(schema, tuple):
            return _Result(*schema)
        if schema is not None:
            return schema
        expression = norm[7:].strip()
        value = _function(state, s, expression.lower())
        if value is not None:
            return _Result([expression], [[value]])
        literals = _literals(expression)
        if literals is not None:  # select 1, select 'x' as a: the value or alias names it
            return literals
        match = _USER_HOST.match(low)
        if match:
            if not s.account.admin:
                return f"ERROR 1142 (42000): SELECT command denied to user {s.who} for table 'user'"
            header = [norm[7:].split(",")[0].strip(), norm.split(",", 1)[1].split()[0].strip()]
            rows = [
                [a.user, a.host] for a in sorted(s.facts.accounts, key=lambda a: (a.host, a.user))
            ]
            if match.group(1) == "host":
                rows = [list(reversed(r)) for r in rows]
            return _Result(header, rows)
    word = low.split(" ", 1)[0]
    if word == "use":
        database = norm.split(" ", 1)[1].strip("`") if " " in norm else ""
        error = s.access(database) if database else "ERROR 1046 (3D000): No database selected"
        if error is None:
            s.database = database
        return error
    if word not in _KEYWORDS:
        return _syntax_error(norm)
    if not s.account.admin:
        if _USER_ADMIN.match(low):
            return (
                "ERROR 1227 (42000): Access denied; you need (at least one of) the CREATE USER "
                "privilege(s) for this operation"
            )
        ddl = _DATABASE_DDL.match(low)
        if ddl and ddl.group(5) not in s.account.databases:
            return (
                f"ERROR 1044 (42000): Access denied for user {s.who} to database '{ddl.group(5)}'"
            )
        if word in ("flush", "shutdown", "kill", "purge", "reset", "install", "uninstall"):
            privilege = {"flush": "RELOAD", "shutdown": "SHUTDOWN"}.get(word, "SUPER")
            return (
                f"ERROR 1227 (42000): Access denied; you need (at least one of) the {privilege} "
                "privilege(s) for this operation"
            )
    if word in _DATA_WORDS:
        error = _tables_exist(s, low, word)
        if error is not None:
            return error
        count = _count(s, norm)
        if count is not None:
            return count
    return None  # accepted: nothing to print in batch mode (or an empty result)


def _count(s: _Session, norm: str) -> _Result | None:
    """COUNT(...) over one table: one row, the measured header (the expression as typed,
    or its alias). The shop's tables are empty (0); mysql.user counts the accounts, but a
    WHERE on it is not evaluated (None: no answer modelled)."""
    match = _COUNT.fullmatch(norm)
    if match is None:
        return None
    expression, alias, database, table, rest = match.groups()
    rest = rest or ""
    if _COUNT_NO_ROW.search(rest):
        return None
    database = (database or s.database or "").lower()
    if (database, table.lower()) == ("mysql", "user"):
        if rest.lower().startswith("where"):
            return None
        rows = len(s.facts.accounts)
    else:
        rows = 0
    header = alias.strip("`'\"") if alias else expression
    return _Result([header], [[str(rows)]])


def _grants(s: _Session, low: str) -> _Result | str:
    """SHOW GRANTS [FOR CURRENT_USER | FOR 'user'@'host'], from the account facts."""
    target = re.fullmatch(r"show grants(?: for (.+))?", low)
    who = (target.group(1) or "").strip() if target else ""
    account = s.account
    if who and who.replace(" ", "") not in ("current_user", "current_user()"):
        named = re.fullmatch(r"['`\"]?([\w.\-]+)['`\"]?(?:@['`\"]?([\w.%\-]+)['`\"]?)?", who)
        if named is None:
            return _syntax_error(who)
        if not account.admin:
            return f"ERROR 1044 (42000): Access denied for user {s.who} to database 'mysql'"
        user, host = named.group(1), named.group(2) or "%"
        found = s.facts.account(user)
        if found is None or found.host != host:
            return (
                f"ERROR 1141 (42000): There is no such grant defined for user '{user}' "
                f"on host '{host}'"
            )
        account = found
    to = f"`{account.user}`@`{account.host}`"
    if account.admin:
        rows = [
            f"GRANT {_STATIC_PRIVILEGES} ON *.* TO {to} WITH GRANT OPTION",
            f"GRANT {_DYNAMIC_PRIVILEGES} ON *.* TO {to} WITH GRANT OPTION",
        ]
    elif account.auth == "locked":
        rows = [f"GRANT USAGE ON *.* TO {to}"]
    else:
        rows = [f"GRANT USAGE ON *.* TO {to}"] + [
            f"GRANT ALL PRIVILEGES ON `{d}`.* TO {to}" for d in account.databases
        ]
    return _Result([f"Grants for {account.user}@{account.host}"], [[r] for r in rows])


def _table_refs(low: str) -> list[tuple[str | None, str]]:
    """(database, table) after FROM/JOIN/INTO/UPDATE; inside parentheses only in a
    subquery (``extract(year from d)`` names no table)."""
    refs: list[tuple[str | None, str]] = []
    described = re.match(r"(?:describe|desc|explain)\s+(?:`?(\w+)`?\s*\.\s*)?`?(\w+)`?$", low)
    if described is not None and described.group(2) != "select":
        return [(described.group(1), described.group(2))]
    depth, scanned = 0, 0  # parenthesis depth up to `scanned`: one pass over the text
    for number, match in enumerate(_TABLE_NAME.finditer(low)):
        if number >= _MAX_TABLE_REFS:
            break
        depth += low.count("(", scanned, match.start()) - low.count(")", scanned, match.start())
        scanned = match.start()
        if depth > 0 and "select" not in low[low.rfind("(", 0, scanned) : scanned]:
            continue
        database, table = match.group(1), match.group(2)
        if table != "dual":
            refs.append((database, table))
    return refs


def _tables_exist(s: _Session, low: str, word: str) -> str | None:
    """The server's answer to a statement on tables: the account's privileges first
    (a limited account learns nothing about other databases), then existence."""
    verb = word.upper() if word in ("select", "insert", "update", "delete") else "SELECT"
    for database, table in _table_refs(low):
        database = database or s.database
        if database is None:
            return "ERROR 1046 (3D000): No database selected"
        if not s.account.admin and database not in s.visible():
            return f"ERROR 1142 (42000): {verb} command denied to user {s.who} for table '{table}'"
        if database not in s.facts.databases:
            return f"ERROR 1049 (42000): Unknown database '{database}'"
        tables = s.facts.databases[database]
        if tables is not None and table not in tables:
            return f"ERROR 1146 (42S02): Table '{database}.{table}' doesn't exist"
    return None


def _syntax_error(statement: str) -> str:
    near = " ".join(statement.split())[:80]
    return (
        "ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that "
        "corresponds to your MySQL server version for the right syntax to use near "
        f"'{near}' at line 1"
    )


def _function(state: ShellState, s: _Session, expression: str) -> str | None:
    if expression in ("version()", "@@version"):
        return s.facts.version
    if expression in ("user()", "session_user()", "system_user()"):
        return f"{s.account.user}@localhost"
    if expression in ("current_user()", "current_user"):
        return f"{s.account.user}@{s.account.host}"
    if expression == "database()":
        return s.database or "NULL"
    if expression == "@@hostname":
        return state.persona.hostname
    return None


# --- output ------------------------------------------------------------------------------


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


def _format(result: _Result, style: str, header: bool) -> str:
    if not result.rows:
        return ""  # an empty result prints nothing in batch mode
    if style == "vertical":
        width = max(len(h) for h in result.header)
        lines = []
        for n, row in enumerate(result.rows, 1):
            lines.append(f"{'*' * 27} {n}. row {'*' * 27}")
            lines += [f"{h:>{width}}: {v}" for h, v in zip(result.header, row, strict=True)]
        return "\n".join(lines) + "\n"
    if style == "table":
        widths = [
            max(len(h), *(len(r[i]) for r in result.rows)) for i, h in enumerate(result.header)
        ]
        rule = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
        # mysql right-aligns numeric columns (measured: count(*)); without column types a
        # column whose every value is a number counts as numeric
        numeric = [
            all(_NUMBER.fullmatch(r[i]) or r[i] == "NULL" for r in result.rows)
            and any(r[i] != "NULL" for r in result.rows)
            for i in range(len(widths))
        ]

        def row(cells: list[str], align: list[bool]) -> str:
            padded = (
                c.rjust(w) if right else c.ljust(w)
                for c, w, right in zip(cells, widths, align, strict=True)
            )
            return "| " + " | ".join(padded) + " |"

        lines = [rule]
        if header:
            lines += [row(result.header, [False] * len(widths)), rule]
        lines += [row(r, numeric) for r in result.rows] + [rule]
        return "\n".join(lines) + "\n"
    lines = ["\t".join(result.header)] if header else []
    lines += ["\t".join(_escape(v) for v in r) for r in result.rows]
    return "\n".join(lines) + "\n"


# --- the program -------------------------------------------------------------------------


async def mysql(state: ShellState, args: list[str], out: Out) -> int:
    facts = state.persona.mysql
    if facts is None:
        raise Unhandled
    opts = _parse(args)
    if opts.version:
        out.out(f"mysql  Ver {facts.version} for Linux on x86_64 ((Ubuntu))\n")
        return 0
    try:
        if opts.defaults_file is not None:
            _defaults(state, opts.defaults_file, opts)
    except _Abort as exc:
        out.err(str(exc))
        return 1
    if opts.password is None and not opts.password_prompt:
        opts.password = state.env.get("MYSQL_PWD") or None
    typed: str | None = None
    if opts.password_prompt:
        if state.reader is None or state.mode != "interactive":
            raise Unhandled  # no terminal to ask on
        # ref-ubuntu: echo off, Ctrl+C ignored; Ctrl+D leaves the error on the prompt's line
        request = ReadRequest("hidden", interrupt="ignore")
        got = await read_line(state, out, PASSWORD_PROMPT, request)
        if got.end == "line":
            out.err("\n")
            typed = got.text
        opts.password = typed or None  # an empty password is no password
    statements = opts.execute if opts.execute is not None else out.stdin
    if statements is None and state.mode != "interactive":
        statements = ""  # exec without a PTY: stdin is the channel, at its end
    if opts.password_on_cli:
        out.err(WARNING)
    session, error = _login(state, facts, opts)
    _note(state, opts, session)
    if typed is not None:
        state.emit(
            EventId.PROMPT_PASSWORD,
            program="mysql",
            user=(opts.user if opts.user is not None else state.user.name)[:256],
            password=typed[:256],
            accepted=session is not None,
            attempt=1,
        )
    monitor = statements is None and state.reader is not None
    if session is None:
        out.err(error + "\n")
        if monitor:
            out.out(BELL)
        return 1
    if opts.database is not None:
        error = session.access(opts.database)
        if error is not None:
            out.err(error + "\n")
            return 1
        session.database = opts.database
    if statements is None:
        if not monitor:
            raise Unhandled  # no terminal for the mysql> prompt
        return await _monitor(state, session, opts, out)
    return _run(state, session, statements, opts, out)


def _note(state: ShellState, opts: _Options, session: _Session | None) -> None:
    """Every honeytoken given as the password, with the server's answer."""
    if opts.password is None:
        return
    user = opts.user if opts.user is not None else state.user.name
    for name in honeytokens.find(opts.password, state.persona.token_values):
        accepted = session is not None and session.account.password == name
        tokenwatch.note_used(state, name, "mysql", accepted=accepted, user=user, program="mysql")


def _run(state: ShellState, session: _Session, text: str, opts: _Options, out: Out) -> int:
    flags = opts.flags
    batch = opts.execute is None or "B" in flags or "s" in flags
    style = "table" if "t" in flags or (not batch and state.tty) else "tab"
    if "E" in flags:
        style = "vertical"
    # mysql.cc: opt_silent starts at 1 when stdin or stdout is not a terminal; each -s adds
    # one; at 2 the column names go
    silent = flags.count("s") + (0 if state.tty and out.stdin is None else 1)
    header = "N" not in flags and silent < 2
    status = 0
    for statement, vertical, line, closed in _statements(text):
        if statement.lower() in ("exit", "quit", "\\q"):
            break
        result = _execute(state, session, statement) if closed else _syntax_error(statement)
        if isinstance(result, str):
            code, _, message = result.partition(": ")
            out.err(f"{code} at line {line}: {message}\n")
            status = 1
            if "f" not in flags:
                break
        elif result is not None:
            out.out(_format(result, "vertical" if vertical else style, header))
    return status


# --- the mysql> monitor ----------------------------------------------------------------------

_SELECT_LIKE = frozenset({"select", "show", "describe", "desc", "explain", "table", "with"})
_CONTINUATION = {"'": "    '> ", '"': '    "> ', "`": "    `> "}


def _banner(state: ShellState, s: _Session, opts: _Options) -> str:
    state.mysql_connection = (
        state.mysql_connection + 1
        if state.mysql_connection
        else (
            random.randint(9, 60)  # noqa: S311 - a connection id, not a secret
        )
    )
    lines = []
    if _rehash(s, opts):
        lines += [_REHASH, ""]
    lines += [
        "Welcome to the MySQL monitor.  Commands end with ; or \\g.",
        f"Your MySQL connection id is {state.mysql_connection}",
        f"Server version: {s.facts.version} (Ubuntu)",
        "",
        COPYRIGHT,
        "",
        "Oracle is a registered trademark of Oracle Corporation and/or its",
        "affiliates. Other names may be trademarks of their respective",
        "owners.",
        "",
        "Type 'help;' or '\\h' for help. Type '\\c' to clear the current input statement.",
        "",
    ]
    return "\n".join(lines) + "\n"


_REHASH = (
    "Reading table information for completion of table and column names\n"
    "You can turn off this feature to get a quicker startup with -A"
)


def _rehash(s: _Session, opts: _Options) -> bool:
    """mysql reads the table names for completion when it enters a database (not with
    -A). Measured for mysql and information_schema; a database without tables: no."""
    if s.database is None or s.database not in s.facts.databases or "A" in opts.flags:
        return False
    tables = s.facts.databases[s.database]
    return tables is None or len(tables) > 0  # None: not modelled, but there are tables


def _rows(count: int) -> str:
    return f"{count} row{'' if count == 1 else 's'} in set (0.00 sec)\n\n"


def _answer(
    state: ShellState, s: _Session, statement: str, vertical: bool, out: Out, opts: _Options
) -> None:
    result = _execute(state, s, statement)
    word = " ".join(statement.split()).lower().split(" ", 1)[0]
    if isinstance(result, str):
        out.err(result + "\n")
        out.out(BELL)
    elif result is not None and result.rows:
        out.out(_format(result, "vertical" if vertical else "table", True))
        out.out(_rows(len(result.rows)))
    elif result is not None or word in _SELECT_LIKE:
        out.out("Empty set (0.00 sec)\n\n")
    elif word == "use":
        if _rehash(s, opts):
            out.out(_REHASH + "\n\n")
        out.out("Database changed\n")
    else:
        out.out("Query OK, 0 rows affected (0.00 sec)\n\n")


def _client_command(line: str) -> tuple[str, str] | None:
    """mysql's own commands, first on a line (a ; may end them): exit/quit/\\q,
    help/\\h/?, status/\\s, use/\\u db; \\c (clear) at the end of any line."""
    text = line.strip().rstrip(";").strip()
    word, _, rest = text.partition(" ")
    word = word.lower()
    if text.lower() in ("exit", "quit", "\\q"):
        return "quit", ""
    if text.lower() in ("help", "\\h", "?", "\\?"):
        return "help", ""
    if text.lower() in ("status", "\\s"):
        return "status", ""
    if word in ("use", "\\u") and rest.strip() and " " not in rest.strip():
        return "use", rest.strip().strip("`")
    if line.rstrip().endswith("\\c"):
        return "clear", ""
    return None


async def _monitor(state: ShellState, s: _Session, opts: _Options, out: Out) -> int:
    """The mysql> prompt: statements read line by line until exit, quit, \\q or Ctrl+D."""
    out.out(_banner(state, s, opts))
    scanner = _Scanner(limit=MAX_BUFFER_CHARS)
    while True:
        await asyncio.sleep(0)  # a pasted flood of lines: other sessions still run
        if scanner.quote is not None:
            prompt = _CONTINUATION[scanner.quote]
        elif scanner.in_comment:
            prompt = "   /*> "
        else:
            prompt = "    -> " if scanner.started else "mysql> "
        got = await read_line(state, out, prompt, ReadRequest("line"))
        if got.end in ("eof", "timeout"):
            out.out("Bye\n")
            return 0
        if got.end == "interrupt":  # mysql 8.4: ^C (the tty) clears the statement
            out.out("\n")
            scanner = _Scanner(limit=MAX_BUFFER_CHARS)
            continue
        line = got.text
        if line.strip():
            # every line is logged: the event log's own byte budget bounds the session
            state.emit(EventId.PROGRAM_INPUT, program="mysql", input=line[:MAX_LOGGED_INPUT])
            tokenwatch.scan_argv(state, ["mysql", line])
        plain = scanner.quote is None and not scanner.in_comment
        command, argument = (_client_command(line) if plain else None) or ("", "")
        if command == "clear":
            scanner = _Scanner(limit=MAX_BUFFER_CHARS)
            continue
        if command and not scanner.started:  # named commands: only on an empty buffer
            if command == "quit":
                out.out("Bye\n")
                return 0
            if command == "help":
                out.out(_HELP)
            elif command == "status":
                out.out(_status(state, s))
            else:
                _answer(state, s, f"use {argument}", False, out, opts)
            continue
        scanner.feed(line + "\n")
        for statement, vertical, _, _ in scanner.take():
            if statement.lower() in ("exit", "quit", "\\q"):
                out.out("Bye\n")
                return 0
            _answer(state, s, statement, vertical, out, opts)


# mysql 8.4's client help (measured on ref-ubuntu)
_HELP = """
For information about MySQL products and services, visit:
   http://www.mysql.com/
For developer information, including the MySQL Reference Manual, visit:
   http://dev.mysql.com/
To buy MySQL Enterprise support, training, or other products, visit:
   https://shop.mysql.com/

List of all MySQL commands:
Note that all text commands must be first on line and end with ';'
?         (\\?) Synonym for `help'.
clear     (\\c) Clear the current input statement.
connect   (\\r) Reconnect to the server. Optional arguments are db and host.
delimiter (\\d) Set statement delimiter.
edit      (\\e) Edit command with $EDITOR.
ego       (\\G) Send command to mysql server, display result vertically.
exit      (\\q) Exit mysql. Same as quit.
go        (\\g) Send command to mysql server.
help      (\\h) Display this help.
nopager   (\\n) Disable pager, print to stdout.
notee     (\\t) Don't write into outfile.
pager     (\\P) Set PAGER [to_pager]. Print the query results via PAGER.
print     (\\p) Print current command.
prompt    (\\R) Change your mysql prompt.
quit      (\\q) Quit mysql.
rehash    (\\#) Rebuild completion hash.
source    (\\.) Execute an SQL script file. Takes a file name as an argument.
status    (\\s) Get status information from the server.
system    (\\!) Execute a system shell command, if enabled
tee       (\\T) Set outfile [to_outfile]. Append everything into given outfile.
use       (\\u) Use another database. Takes database name as argument.
charset   (\\C) Switch to another charset. Might be needed for processing binlog with \
multi-byte charsets.
warnings  (\\W) Show warnings after every statement.
nowarning (\\w) Don't show warnings after every statement.
resetconnection(\\x) Clean session context.
query_attributes Sets string parameters (name1 value1 name2 value2 ...) for the next query \
to pick up.
ssl_session_data_print Serializes the current SSL session data to stdout or file

For server side help, type 'help contents'

"""


def _nice_time(seconds: int) -> str:
    """mysql's uptime: "1 day 2 hours 43 min 31 sec" (leading zero units left out)."""
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if days:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    if days or hours:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if days or hours or minutes:
        parts.append(f"{minutes} min")
    parts.append(f"{secs} sec")
    return " ".join(parts)


def _status(state: ShellState, s: _Session) -> str:
    """``status`` (\\s) as measured for a socket connection; the counters are made from
    the server's uptime (the measured server: 337 questions in 26.7 hours)."""
    uptime = int(persona_facts.uptime_seconds(state.persona, state.fs.now()))
    questions = 50 + uptime * 337 // 96211
    database = s.database or ""
    db_charset = "utf8mb3" if database == "information_schema" else "utf8mb4"
    version = s.facts.version
    return (
        "--------------\n"
        f"mysql  Ver {version} for Linux on x86_64 ((Ubuntu))\n\n"
        f"Connection id:\t\t{state.mysql_connection}\n"
        f"Current database:\t{database}\n"
        f"Current user:\t\t{s.account.user}@localhost\n"
        "SSL:\t\t\tNot in use\n"
        "Current pager:\t\tstdout\n"
        "Using outfile:\t\t''\n"
        "Using delimiter:\t;\n"
        f"Server version:\t\t{version} (Ubuntu)\n"
        "Protocol version:\t10\n"
        "Connection:\t\tLocalhost via UNIX socket\n"
        "Server characterset:\tutf8mb4\n"
        f"Db     characterset:\t{db_charset}\n"
        "Client characterset:\tutf8mb4\n"
        "Conn.  characterset:\tutf8mb4\n"
        "UNIX socket:\t\t/var/run/mysqld/mysqld.sock\n"
        "Binary data as:\t\tHexadecimal\n"
        f"Uptime:\t\t\t{_nice_time(uptime)}\n\n"
        f"Threads: 2  Questions: {questions}  Slow queries: 0  Opens: 313  Flush tables: 3  "
        f"Open tables: 232  Queries per second avg: {questions / max(uptime, 1):.3f}\n"
        "--------------\n\n"
    )
