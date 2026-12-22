"""information_schema.SCHEMATA and information_schema.TABLES for the fake mysql client.

The rows come from the same persona facts as SHOW DATABASES and SHOW TABLES
(``MysqlFacts.databases`` and the account's visible databases), so the two never
disagree: a database the account cannot see is in neither, and a database whose tables
are not modelled (None: information_schema, performance_schema, sys) has no TABLES rows.

``answer()`` is a pure function over one statement. It parses a small SELECT grammar
with a hand-written tokenizer (no regex, so no backtracking) and returns None for any
shape it does not model; the caller then falls back to its own logic.

Measured on ref-ubuntu (MySQL 8.4.13, scripts/measure_m6b.sh):

- Without ORDER BY, SCHEMATA comes in the data dictionary's order: mysql,
  information_schema, performance_schema, sys, then the databases as created. TABLES
  follows the same schema order, each schema's tables by name (assumption).
- A column without an alias is headed by its upper-case name (``select table_name``:
  TABLE_NAME); an alias and ``count(...)`` are headed as typed.
- Character sets: utf8mb3 / utf8mb3_general_ci for information_schema only; utf8mb4 /
  utf8mb4_0900_ai_ci for every other database, performance_schema included.

Assumptions (MySQL 8.4 on Linux, lower_case_table_names=0):

- SCHEMA_NAME, TABLE_SCHEMA and TABLE_NAME compare case-sensitively (the data dictionary
  uses a binary collation when names are case-sensitive on disk); the other columns
  compare case-insensitively. ``=`` and ``IN`` ignore trailing spaces (PAD SPACE).
- Every modelled table is an InnoDB BASE TABLE.
- ``SELECT *`` on TABLES and the TABLES columns we do not model (TABLE_ROWS,
  CREATE_TIME, ...) return None.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from mirage.persona.loader import MysqlFacts

MAX_TOKENS = 4096
MAX_IN_LIST = 256
MAX_CONDITIONS = 8
MAX_ORDER_KEYS = 8
MAX_SELECT_ITEMS = 64
_MAX_NUMBER_DIGITS = 20

_NULL = "NULL"
_SCHEMATA = (
    "CATALOG_NAME",
    "SCHEMA_NAME",
    "DEFAULT_CHARACTER_SET_NAME",
    "DEFAULT_COLLATION_NAME",
    "SQL_PATH",
    "DEFAULT_ENCRYPTION",
)
_TABLES = ("TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE", "ENGINE")
# real TABLES columns whose values we do not model: a query on them is not answered here
_TABLES_UNMODELLED = frozenset(
    {
        "version", "row_format", "table_rows", "avg_row_length", "data_length",
        "max_data_length", "index_length", "data_free", "auto_increment", "create_time",
        "update_time", "check_time", "table_collation", "checksum", "create_options",
        "table_comment",
    }
)  # fmt: skip
# columns compared case-sensitively (identifiers on a case-sensitive file system)
_NAME_COLUMNS = frozenset({"schema_name", "table_schema", "table_name"})
_UTF8MB3 = frozenset({"information_schema"})
# the data dictionary's schema order (SCHEMATA without ORDER BY), measured
_DD_ORDER = ("mysql", "information_schema", "performance_schema", "sys")
# words that end a FROM clause instead of naming an alias
_CLAUSE_WORDS = frozenset(
    {
        "where", "order", "limit", "group", "having", "join", "inner", "left", "right",
        "cross", "natural", "straight_join", "union", "on", "using", "for", "lock", "into",
        "procedure", "window", "as", "offset",
    }
)  # fmt: skip

Answer = tuple[list[str], list[list[str]]] | str | None


class _NotOurs(Exception):
    """A statement shape this module does not model: the caller answers it."""


class _SqlError(Exception):
    """The server's error line for the statement."""


@dataclass(frozen=True)
class _Token:
    kind: str  # "id" (bare word), "qid" (`quoted`), "str", "num", "op"
    value: str
    start: int
    end: int

    def word(self, *words: str) -> bool:
        return self.kind == "id" and self.value.lower() in words

    def op(self, *ops: str) -> bool:
        return self.kind == "op" and self.value in ops


def _tokens(text: str) -> list[_Token]:
    """One linear pass; anything we cannot tokenize is not ours."""
    found: list[_Token] = []
    i, n = 0, len(text)
    while i < n:
        if len(found) >= MAX_TOKENS:
            raise _NotOurs
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        start = i
        if ch.isalnum() or ch in "_$" or ord(ch) >= 128:
            while i < n and (text[i].isalnum() or text[i] in "_$" or ord(text[i]) >= 128):
                i += 1
            word = text[start:i]
            kind = "num" if word.isascii() and word.isdigit() else "id"
            found.append(_Token(kind, word, start, i))
            continue
        if ch == "`":
            value, i = _quoted(text, i, "`", escapes=False)
            found.append(_Token("qid", value, start, i))
            continue
        if ch in "'\"":
            value, i = _quoted(text, i, ch, escapes=True)
            found.append(_Token("str", value, start, i))
            continue
        for op in ("<=>", "!=", "<>", "<=", ">="):
            if text.startswith(op, i):
                break
        else:
            op = ch
        i += len(op)
        found.append(_Token("op", op, start, i))
    return found


_ESCAPES = {"0": "\0", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a"}


def _quoted(text: str, i: int, quote: str, *, escapes: bool) -> tuple[str, int]:
    """The value of the quoted token at ``i`` and the index after it. Strings keep
    ``\\%`` and ``\\_`` (LIKE sees the backslash), as MySQL does."""
    out: list[str] = []
    i += 1
    n = len(text)
    while i < n:
        ch = text[i]
        if escapes and ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            out.append("\\" + nxt if nxt in "%_" else _ESCAPES.get(nxt, nxt))
            i += 2
            continue
        if ch == quote:
            if i + 1 < n and text[i + 1] == quote:  # doubled: one literal quote
                out.append(quote)
                i += 2
                continue
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise _NotOurs  # unclosed: the caller's splitter answers a syntax error


# --- the parsed statement ----------------------------------------------------------------


@dataclass
class _Column:
    qualifier: str | None
    name: str  # as typed, without backticks
    text: str  # as typed, for error messages ("t.x")


@dataclass
class _Item:
    kind: str  # "star", "column", "count"
    header: str  # as typed (the alias, or the column's name)
    column: _Column | None = None  # column, or count(column)
    aliased: bool = False  # the header is an alias


@dataclass
class _Condition:
    column: _Column
    op: str  # "=", "!=", "in", "not in", "like", "not like", "is null", "is not null"
    values: list[str | None]  # None: NULL (database() without a database)


@dataclass
class _OrderKey:
    column: _Column | None
    position: int | None
    descending: bool


@dataclass
class _Query:
    items: list[_Item]
    distinct: bool
    table: str  # "schemata" or "tables"
    names: tuple[str, ...]  # what may qualify a column: the alias or the table name
    conditions: list[_Condition]
    order: list[_OrderKey]
    offset: int
    limit: int | None


class _Parser:
    def __init__(self, statement: str, database: str | None) -> None:
        self.text = statement
        self.database = database
        self.tokens = _tokens(statement)
        self.i = 0

    def peek(self, ahead: int = 0) -> _Token | None:
        j = self.i + ahead
        return self.tokens[j] if j < len(self.tokens) else None

    def next(self) -> _Token:
        token = self.peek()
        if token is None:
            raise _NotOurs
        self.i += 1
        return token

    def accept_word(self, *words: str) -> bool:
        token = self.peek()
        if token is not None and token.word(*words):
            self.i += 1
            return True
        return False

    def accept_op(self, *ops: str) -> str | None:
        token = self.peek()
        if token is not None and token.op(*ops):
            self.i += 1
            return token.value
        return None

    def expect_op(self, op: str) -> None:
        if self.accept_op(op) is None:
            raise _NotOurs

    def identifier(self) -> _Token:
        token = self.next()
        if token.kind not in ("id", "qid"):
            raise _NotOurs
        return token

    # SELECT [DISTINCT] items FROM table [alias] [WHERE ...] [ORDER BY ...] [LIMIT ...]
    def query(self) -> _Query:
        if not self.accept_word("select"):
            raise _NotOurs
        distinct = self.accept_word("distinct")
        items = self.items()
        if not self.accept_word("from"):
            raise _NotOurs
        table, names = self.table()
        conditions = self.where() if self.accept_word("where") else []
        order: list[_OrderKey] = []
        if self.accept_word("order"):
            if not self.accept_word("by"):
                raise _NotOurs
            order = self.order()
        offset, limit = self.limit() if self.accept_word("limit") else (0, None)
        if self.peek() is not None:
            raise _NotOurs  # GROUP BY, joins, UNION ...: not modelled
        return _Query(items, distinct, table, names, conditions, order, offset, limit)

    def items(self) -> list[_Item]:
        if self.accept_op("*"):
            return [_Item("star", "*")]
        items = [self.item()]
        while self.accept_op(","):
            if len(items) >= MAX_SELECT_ITEMS:
                raise _NotOurs
            items.append(self.item())
        if any(item.kind == "count" for item in items) and len(items) > 1:
            raise _NotOurs  # an aggregate next to columns needs GROUP BY: not modelled
        return items

    def item(self) -> _Item:
        token = self.peek()
        after = self.peek(1)
        if token is not None and token.word("count") and after is not None and after.op("("):
            self.i += 2
            column = None
            inner = self.next()
            if inner.op("*") or inner.kind == "num":
                pass
            elif inner.kind in ("id", "qid") and not inner.word("distinct", "all"):
                self.i -= 1
                column = self.column()
            else:
                raise _NotOurs
            closing = self.next()
            if not closing.op(")"):
                raise _NotOurs
            header = self.text[token.start : closing.end]
            return _Item("count", self.alias() or header, column)
        column = self.column()
        alias = self.alias()
        return _Item("column", alias or column.name, column, aliased=alias is not None)

    def column(self) -> _Column:
        first = self.identifier()
        if self.accept_op("."):
            second = self.identifier()
            return _Column(first.value, second.value, f"{first.value}.{second.value}")
        if first.kind == "id" and first.value.lower() in ("from", "select", "where"):
            raise _NotOurs
        return _Column(None, first.value, first.value)

    def alias(self) -> str | None:
        explicit = self.accept_word("as")
        token = self.peek()
        if token is None or not (
            token.kind in ("qid", "str") or (token.kind == "id" and not token.word("from"))
        ):
            if explicit:
                raise _NotOurs
            return None
        self.i += 1
        return token.value

    def table(self) -> tuple[str, tuple[str, ...]]:
        first = self.identifier()
        if self.accept_op("."):
            if first.value.lower() != "information_schema":
                raise _NotOurs
            name = self.identifier()
        else:
            if (self.database or "").lower() != "information_schema":
                raise _NotOurs
            name = first
        table = name.value.lower()
        if table not in ("schemata", "tables"):
            raise _NotOurs
        explicit = self.accept_word("as")
        token = self.peek()
        if token is not None and (
            token.kind == "qid" or (token.kind == "id" and token.value.lower() not in _CLAUSE_WORDS)
        ):
            self.i += 1
            return table, (token.value,)
        if explicit:
            raise _NotOurs
        return table, (name.value,)

    def where(self) -> list[_Condition]:
        conditions = [self.condition()]
        while self.accept_word("and"):
            if len(conditions) >= MAX_CONDITIONS:
                raise _NotOurs
            conditions.append(self.condition())
        return conditions

    def condition(self) -> _Condition:
        column = self.column()
        if self.accept_word("is"):
            negated = self.accept_word("not")
            if not self.accept_word("null"):
                raise _NotOurs
            return _Condition(column, "is not null" if negated else "is null", [])
        op = self.accept_op("=", "!=", "<>")
        if op is not None:
            return _Condition(column, "=" if op == "=" else "!=", [self.value()])
        negated = self.accept_word("not")
        if self.accept_word("in"):
            self.expect_op("(")
            values = [self.value()]
            while self.accept_op(","):
                if len(values) >= MAX_IN_LIST:
                    raise _NotOurs
                values.append(self.value())
            self.expect_op(")")
            return _Condition(column, "not in" if negated else "in", values)
        if self.accept_word("like"):
            pattern = self.next()
            if pattern.kind != "str":
                raise _NotOurs
            return _Condition(column, "not like" if negated else "like", [pattern.value])
        raise _NotOurs

    def value(self) -> str | None:
        token = self.next()
        if token.kind == "str":
            return token.value
        if token.word("database", "schema"):
            self.expect_op("(")
            self.expect_op(")")
            return self.database
        raise _NotOurs  # numbers, other functions, subqueries: not modelled

    def order(self) -> list[_OrderKey]:
        keys = [self.order_key()]
        while self.accept_op(","):
            if len(keys) >= MAX_ORDER_KEYS:
                raise _NotOurs
            keys.append(self.order_key())
        return keys

    def order_key(self) -> _OrderKey:
        token = self.peek()
        if token is not None and token.kind == "num":
            self.i += 1
            key = _OrderKey(None, _number(token.value), False)
        else:
            key = _OrderKey(self.column(), None, False)
        if self.accept_word("desc"):
            key.descending = True
        else:
            self.accept_word("asc")
        return key

    def limit(self) -> tuple[int, int | None]:
        first = self.next()
        if first.kind != "num":
            raise _NotOurs
        if self.accept_op(","):
            second = self.next()
            if second.kind != "num":
                raise _NotOurs
            return _number(first.value), _number(second.value)
        if self.accept_word("offset"):
            second = self.next()
            if second.kind != "num":
                raise _NotOurs
            return _number(second.value), _number(first.value)
        return 0, _number(first.value)


def _number(text: str) -> int:
    if len(text) > _MAX_NUMBER_DIGITS:
        raise _NotOurs
    return int(text)


# --- evaluation --------------------------------------------------------------------------

_Row = list[str | None]  # None: NULL


def _rows(facts: MysqlFacts, visible: Sequence[str], table: str) -> list[_Row]:
    created = list(facts.databases)  # the persona's order: as the databases were made
    shown = sorted(
        (d for d in set(visible) if d in facts.databases),
        key=lambda d: (_DD_ORDER.index(d) if d in _DD_ORDER else len(_DD_ORDER), created.index(d)),
    )
    rows: list[_Row] = []
    if table == "schemata":
        for name in shown:
            if name in _UTF8MB3:
                charset, collation = "utf8mb3", "utf8mb3_general_ci"
            else:
                charset, collation = "utf8mb4", "utf8mb4_0900_ai_ci"
            rows.append(["def", name, charset, collation, None, "NO"])
        return rows
    for name in shown:
        for table_name in sorted(facts.databases[name] or ()):
            rows.append(["def", name, table_name, "BASE TABLE", "InnoDB"])
    return rows


def _resolve(query: _Query, column: _Column, clause: str) -> int:
    """The column's index in the table's rows, or the server's error."""
    columns = _SCHEMATA if query.table == "schemata" else _TABLES
    name = column.name.lower()
    qualifier = column.qualifier
    # an alias is case-sensitive; without an alias the table's own name qualifies (any case)
    if (
        qualifier is None
        or qualifier == query.names[0]
        or (query.names[0].lower() == query.table and qualifier.lower() == query.table)
    ):
        for index, known in enumerate(columns):
            if known.lower() == name:
                return index
        if query.table == "tables" and name in _TABLES_UNMODELLED:
            raise _NotOurs
    raise _SqlError(f"ERROR 1054 (42S22): Unknown column '{column.text}' in '{clause}'")


_ANY = None  # %
_ONE = ""  # _


def _compile_like(pattern: str) -> tuple[list[str | None], int]:
    """LIKE's elements (% collapsed; \\ escapes the next character) and how many
    characters a match needs at least."""
    elements: list[str | None] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            elements.append(pattern[i + 1])
            i += 2
            continue
        if ch == "%":
            if not elements or elements[-1] is not _ANY:
                elements.append(_ANY)
        else:
            elements.append(_ONE if ch == "_" else ch)
        i += 1
    return elements, sum(1 for e in elements if e is not _ANY)


def _like(compiled: tuple[list[str | None], int], value: str) -> bool:
    """A dynamic program over the pattern's elements: O(pattern x value), and a pattern
    that needs more characters than the value has stops at once."""
    elements, needed = compiled
    if needed > len(value):
        return False
    reachable = [True] + [False] * len(value)  # reachable[j]: value[:j] matched so far
    for element in elements:
        if element is _ANY:
            for j in range(1, len(value) + 1):
                reachable[j] = reachable[j] or reachable[j - 1]
        else:
            for j in range(len(value), 0, -1):
                reachable[j] = reachable[j - 1] and (element == _ONE or element == value[j - 1])
            reachable[0] = False
    return reachable[len(value)]


@dataclass
class _Test:
    """A WHERE condition bound to its column."""

    op: str
    index: int
    fold: bool  # compare case-insensitively
    values: list[str | None]
    like: tuple[list[str | None], int] | None = None

    def __call__(self, row: _Row) -> bool:
        value = row[self.index]
        if self.op == "is null":
            return value is None
        if self.op == "is not null":
            return value is not None
        if value is None:
            return False  # NULL compared to anything is NULL: not true
        if self.fold:
            value = value.lower()
        if self.like is not None:
            return _like(self.like, value) == (self.op == "like")
        padded = value.rstrip(" ")
        equal = [None if v is None else v.rstrip(" ") == padded for v in self.values]
        if self.op == "=":
            return equal[0] is True
        if self.op == "!=":
            return equal[0] is False
        if self.op == "in":
            return True in equal
        return True not in equal and None not in equal  # NOT IN with a NULL: NULL


def _test(query: _Query, condition: _Condition) -> _Test:
    index = _resolve(query, condition.column, "where clause")
    columns = _SCHEMATA if query.table == "schemata" else _TABLES
    fold = columns[index].lower() not in _NAME_COLUMNS
    values = [v.lower() if fold and v is not None else v for v in condition.values]
    like = None
    if condition.op in ("like", "not like"):
        like = _compile_like(values[0] or "")  # the parser gives LIKE a string
    return _Test(condition.op, index, fold, values, like)


def _order_keys(query: _Query, picks: list[int]) -> list[tuple[int, bool]]:
    """(table column index, descending) per ORDER BY key: a position, then a select-list
    name or alias, then a table column (the server's lookup order)."""
    keys: list[tuple[int, bool]] = []
    for key in query.order:
        column = key.column
        if column is None:
            position = key.position or 0
            if not 1 <= position <= len(picks):
                raise _SqlError(
                    f"ERROR 1054 (42S22): Unknown column '{position}' in 'order clause'"
                )
            index = picks[position - 1]
        else:
            named = [
                picks[n]
                for n, item in enumerate(query.items)
                if column.qualifier is None
                and item.kind == "column"
                and item.header.lower() == column.name.lower()
            ]
            index = named[0] if named else _resolve(query, column, "order clause")
        if index >= 0:  # COUNT(...): one row, nothing to order
            keys.append((index, key.descending))
    return keys


def _sort_key(row: _Row, index: int, fold: bool) -> tuple[int, str]:
    value = row[index]
    if value is None:
        return (0, "")  # NULL first
    return (1, value.lower() if fold else value)


def _evaluate(facts: MysqlFacts, visible: Sequence[str], query: _Query) -> Answer:
    columns = _SCHEMATA if query.table == "schemata" else _TABLES
    # field list first, then the where clause, then the order clause (the server's order)
    if query.items[0].kind == "star":
        if query.table == "tables":
            raise _NotOurs  # 21 columns, most of them not modelled
        picks = list(range(len(columns)))
        header = list(columns)
    else:
        picks = [
            -1 if item.column is None else _resolve(query, item.column, "field list")
            for item in query.items
        ]
        header = [
            columns[pick] if item.kind == "column" and not item.aliased else item.header
            for item, pick in zip(query.items, picks, strict=True)
        ]
    tests = [_test(query, c) for c in query.conditions]
    keys = _order_keys(query, picks)

    rows = [row for row in _rows(facts, visible, query.table) if all(t(row) for t in tests)]
    if query.items[0].kind == "count":
        index = picks[0]
        counted = sum(1 for row in rows if index < 0 or row[index] is not None)
        result = [[str(counted)]]
    else:
        for index, descending in reversed(keys):  # stable: the first key decides last
            fold = columns[index].lower() not in _NAME_COLUMNS
            rows.sort(key=lambda row, i=index, f=fold: _sort_key(row, i, f), reverse=descending)
        result = [[_NULL if row[i] is None else row[i] for i in picks] for row in rows]
        if query.distinct:
            seen: set[tuple[str, ...]] = set()
            unique = []
            for out in result:
                if tuple(out) not in seen:
                    seen.add(tuple(out))
                    unique.append(out)
            result = unique
    end = None if query.limit is None else query.offset + query.limit
    return header, result[query.offset : end]


def answer(
    facts: MysqlFacts, visible: Sequence[str], database: str | None, statement: str
) -> tuple[list[str], list[list[str]]] | str | None:
    """The server's answer to ``statement`` if it is a SELECT on
    information_schema.SCHEMATA or information_schema.TABLES: ``(header, rows)`` or an
    error line ("ERROR 1054 (42S22): ..."); None for any other statement or any shape
    not modelled here.

    ``visible`` are the databases the account sees (SHOW DATABASES); ``database`` the
    current one (database()); ``statement`` one statement, whitespace normalised,
    without its terminator."""
    low = statement[:7].lower()
    if low != "select " and low != "select\t":
        return None
    in_schema = (database or "").lower() == "information_schema"
    if not in_schema and "information_schema" not in statement.lower():
        return None
    try:
        query = _Parser(statement, database).query()
        return _evaluate(facts, visible, query)
    except _NotOurs:
        return None
    except _SqlError as error:
        return str(error)
