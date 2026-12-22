"""information_schema.SCHEMATA / TABLES in the fake mysql client: the rows come from the
same persona facts as SHOW DATABASES and SHOW TABLES."""

from __future__ import annotations

import time

import pytest

from mirage.engine.handlers.mysql_schema import MAX_IN_LIST, answer
from mirage.persona.loader import MysqlFacts, load_persona
from tests.conftest import PERSONA_DIR


@pytest.fixture(scope="module")
def facts() -> MysqlFacts:
    mysql = load_persona(PERSONA_DIR).mysql
    assert mysql is not None
    return mysql


@pytest.fixture(scope="module")
def admin(facts: MysqlFacts) -> list[str]:
    return sorted(facts.databases)


@pytest.fixture(scope="module")
def limited() -> list[str]:
    # what the shop's account sees (mysql.py _Session.visible)
    return ["information_schema", "performance_schema", "shopfront"]


DD_ORDER = ("mysql", "information_schema", "performance_schema", "sys")


def dd(names) -> list[str]:
    """SCHEMATA's order without ORDER BY (measured): the system schemas in the data
    dictionary's order, then the databases as created."""
    names = list(names)
    return [n for n in DD_ORDER if n in names] + [n for n in names if n not in DD_ORDER]


def column(result, index: int = 0) -> list[str]:
    assert isinstance(result, tuple), result
    return [row[index] for row in result[1]]


def known_tables(facts: MysqlFacts, visible: list[str]) -> list[tuple[str, str]]:
    return sorted((d, t) for d in visible for t in facts.databases[d] or ())


# --- SCHEMATA ------------------------------------------------------------------------------


def test_schemata_matches_show_databases(facts, admin):
    result = answer(facts, admin, None, "SELECT schema_name FROM information_schema.schemata")
    # measured: the column is headed by its upper-case name, rows in dictionary order
    assert result == (["SCHEMA_NAME"], [[d] for d in dd(facts.databases)])


def test_schemata_star_has_mysql_columns_and_charsets(facts, admin):
    header, rows = answer(facts, admin, None, "select * from INFORMATION_SCHEMA.SCHEMATA")
    assert header == [
        "CATALOG_NAME",
        "SCHEMA_NAME",
        "DEFAULT_CHARACTER_SET_NAME",
        "DEFAULT_COLLATION_NAME",
        "SQL_PATH",
        "DEFAULT_ENCRYPTION",
    ]
    by_name = {row[1]: row for row in rows}
    assert list(by_name) == dd(facts.databases)
    assert by_name["shopfront"] == [
        "def", "shopfront", "utf8mb4", "utf8mb4_0900_ai_ci", "NULL", "NO",
    ]  # fmt: skip
    assert by_name["mysql"][2:4] == ["utf8mb4", "utf8mb4_0900_ai_ci"]
    assert by_name["sys"][2:4] == ["utf8mb4", "utf8mb4_0900_ai_ci"]
    assert by_name["performance_schema"][2:4] == ["utf8mb4", "utf8mb4_0900_ai_ci"]  # measured
    assert by_name["information_schema"][2:4] == ["utf8mb3", "utf8mb3_general_ci"]


def test_limited_account_does_not_see_other_databases(facts, limited):
    result = answer(facts, limited, None, "select schema_name from information_schema.schemata")
    assert column(result) == dd(limited)
    result = answer(
        facts, limited, None, "select distinct table_schema from information_schema.tables"
    )
    assert column(result) == ["shopfront"]  # no mysql tables leak
    result = answer(
        facts,
        limited,
        None,
        "select table_name from information_schema.tables where table_schema='mysql'",
    )
    assert result == (["TABLE_NAME"], [])


# --- TABLES --------------------------------------------------------------------------------


def test_tables_match_show_tables(facts, admin):
    result = answer(
        facts,
        admin,
        None,
        "select table_name from information_schema.tables where table_schema = 'shopfront'",
    )
    assert column(result) == list(facts.databases["shopfront"])


def test_tables_only_for_modelled_databases(facts, admin):
    result = answer(
        facts, admin, None, "select table_schema, table_name from information_schema.tables"
    )
    pairs = [tuple(row) for row in result[1]]
    assert pairs == known_tables(facts, admin)
    assert {d for d, _ in pairs} == {"mysql", "shopfront"}  # None: not invented


def test_tables_fixed_columns(facts, admin):
    result = answer(
        facts,
        admin,
        None,
        "select table_catalog, table_type, engine from information_schema.tables limit 1",
    )
    assert result == (["TABLE_CATALOG", "TABLE_TYPE", "ENGINE"], [["def", "BASE TABLE", "InnoDB"]])


def test_database_function_and_plain_name_in_information_schema(facts, admin):
    query = "select table_name from information_schema.tables where table_schema = database()"
    assert column(answer(facts, admin, "shopfront", query)) == list(facts.databases["shopfront"])
    assert answer(facts, admin, None, query) == (["TABLE_NAME"], [])  # database() is NULL
    # USE information_schema; then the bare table names work
    plain = answer(facts, admin, "information_schema", "select schema_name from schemata")
    assert column(plain) == dd(facts.databases)
    assert answer(facts, admin, "shopfront", "select schema_name from schemata") is None


def test_case_insensitive_keywords_and_backticks(facts, admin):
    expected = list(facts.databases["shopfront"])
    for query in (
        "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA='shopfront'",
        "select `table_name` from `information_schema`.`tables` where `table_schema`='shopfront'",
        'Select Table_Name From Information_Schema . Tables Where Table_Schema = "shopfront"',
    ):
        assert column(answer(facts, admin, None, query)) == expected, query
    header, _ = answer(facts, admin, None, "select `Table_Name` from information_schema.tables")
    assert header == ["TABLE_NAME"]  # measured: the column's own name, whatever the case
    header, _ = answer(
        facts, admin, None, "select table_name as `Table_Name` from information_schema.tables"
    )
    assert header == ["Table_Name"]  # an alias: as typed


def test_alias_on_table_and_column(facts, admin):
    result = answer(
        facts,
        admin,
        None,
        "select t.table_name as name from information_schema.tables as t "
        "where t.table_schema = 'shopfront' limit 2",
    )
    assert result == (["name"], [["cart_items"], ["categories"]])
    result = answer(facts, admin, None, "select x.table_name from information_schema.tables t")
    assert result == "ERROR 1054 (42S22): Unknown column 'x.table_name' in 'field list'"


# --- WHERE ---------------------------------------------------------------------------------


IS, PS = "information_schema", "performance_schema"


@pytest.mark.parametrize(
    ("where", "expected"),
    [
        ("schema_name = 'mysql'", ["mysql"]),
        ("schema_name = 'MYSQL'", []),  # case-sensitive names (Linux)
        ("schema_name != 'mysql'", [IS, PS, "sys", "shopfront"]),
        ("schema_name <> 'sys' and schema_name <> 'mysql'", [IS, PS, "shopfront"]),
        ("schema_name in ('sys', 'shopfront', 'nope')", ["sys", "shopfront"]),
        (f"schema_name not in ('{IS}','mysql','{PS}','sys')", ["shopfront"]),
        ("schema_name like '%schema'", [IS, PS]),
        ("schema_name like 's_s'", ["sys"]),
        ("schema_name not like '%schema%'", ["mysql", "sys", "shopfront"]),
        ("default_character_set_name = 'UTF8MB3'", [IS]),  # measured
        ("sql_path is null and schema_name like 'm%'", ["mysql"]),
        ("sql_path is not null", []),
        ("sql_path = 'x'", []),
    ],
)  # fmt: skip
def test_where_on_schemata(facts, admin, where, expected):
    # not SQL for a database: a string the fake client parses
    query = f"select schema_name from information_schema.schemata where {where}"  # noqa: S608
    assert column(answer(facts, admin, None, query)) == expected


def test_where_schema_and_table(facts, admin):
    result = answer(
        facts,
        admin,
        None,
        "select table_name from information_schema.tables "
        "where table_schema = 'shopfront' and table_name like '%order%'",
    )
    assert column(result) == ["order_items", "orders"]
    result = answer(
        facts,
        admin,
        None,
        "select table_schema from information_schema.tables where table_name = 'user'",
    )
    assert column(result) == ["mysql"]


def test_like_escape(facts, admin):
    query = "select table_name from information_schema.tables where table_name like 'order\\_%'"
    assert column(answer(facts, admin, None, query)) == ["order_items"]


def test_unknown_where_shapes_are_not_ours(facts, admin):
    base = "select table_name from information_schema.tables where "
    for where in (
        "table_schema = 'x' or 1=1",
        "table_schema = 1",
        "table_schema = (select 'shopfront')",
        "table_schema regexp 'shop'",
        "upper(table_schema) = 'SHOPFRONT'",
        "table_schema in (" + ", ".join(["'a'"] * (MAX_IN_LIST + 1)) + ")",
    ):
        assert answer(facts, admin, None, base + where) is None, where


def test_unknown_column(facts, admin):
    assert (
        answer(facts, admin, None, "select nope from information_schema.tables")
        == "ERROR 1054 (42S22): Unknown column 'nope' in 'field list'"
    )
    assert (
        answer(
            facts,
            admin,
            None,
            "select schema_name from information_schema.schemata where nope = 'x'",
        )
        == "ERROR 1054 (42S22): Unknown column 'nope' in 'where clause'"
    )
    assert (
        answer(
            facts, admin, None, "select schema_name from information_schema.schemata order by nope"
        )
        == "ERROR 1054 (42S22): Unknown column 'nope' in 'order clause'"
    )
    assert (
        answer(facts, admin, None, "select schema_name from information_schema.schemata order by 2")
        == "ERROR 1054 (42S22): Unknown column '2' in 'order clause'"
    )
    # a real TABLES column we do not model: not answered here (never a false 1054)
    assert answer(facts, admin, None, "select table_rows from information_schema.tables") is None


# --- ORDER BY, LIMIT, COUNT ----------------------------------------------------------------


def test_order_by_and_limit(facts, admin):
    base = "select schema_name from information_schema.schemata"
    everything = sorted(facts.databases)
    assert (
        column(answer(facts, admin, None, base + " order by schema_name desc")) == everything[::-1]
    )
    assert (
        column(answer(facts, admin, None, base + " order by 1 desc limit 2"))
        == everything[::-1][:2]
    )
    natural = dd(facts.databases)  # without ORDER BY: the dictionary's order
    assert column(answer(facts, admin, None, base + " limit 2")) == natural[:2]
    assert column(answer(facts, admin, None, base + " limit 1, 2")) == natural[1:3]
    assert column(answer(facts, admin, None, base + " limit 2 offset 3")) == natural[3:5]
    assert column(answer(facts, admin, None, base + " limit 0")) == []
    result = answer(
        facts,
        admin,
        None,
        "select table_name n from information_schema.tables where table_schema='shopfront' "
        "order by n desc limit 3",
    )
    assert column(result) == sorted(facts.databases["shopfront"], reverse=True)[:3]
    result = answer(
        facts,
        admin,
        None,
        "select table_name from information_schema.tables "
        "order by table_schema desc, table_name limit 1",
    )
    assert column(result) == [sorted(facts.databases["shopfront"])[0]]


def test_count(facts, admin, limited):
    query = "SELECT COUNT(*) FROM information_schema.tables"
    assert answer(facts, admin, None, query) == (
        ["COUNT(*)"],
        [[str(len(known_tables(facts, admin)))]],
    )
    assert answer(facts, limited, None, query) == (
        ["COUNT(*)"],
        [[str(len(facts.databases["shopfront"]))]],
    )
    result = answer(
        facts,
        admin,
        None,
        "select count(*) as n from information_schema.tables where table_schema in ('mysql')",
    )
    assert result == (["n"], [[str(len(facts.databases["mysql"]))]])
    result = answer(facts, admin, None, "select count(*) from information_schema.schemata")
    assert result == (["count(*)"], [[str(len(facts.databases))]])
    assert answer(
        facts, admin, None, "select count(sql_path) from information_schema.schemata"
    ) == (
        ["count(sql_path)"],
        [["0"]],
    )


# --- not ours --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statement",
    [
        "show databases",
        "select 1",
        "select version()",
        "select * from shopfront.customers",
        "select user, host from mysql.user",
        "select * from information_schema.columns",
        "select * from information_schema.tables",  # too many unmodelled columns
        "select table_schema, count(*) from information_schema.tables group by table_schema",
        "select table_name from information_schema.tables union select 1",
        "select a.table_name from information_schema.tables a join information_schema.schemata b",
        "select table_name from information_schema.tables where",
        "delete from information_schema.tables",
        "select table_name from information_schema.tables where table_schema = 'unclosed",
    ],
)
def test_other_statements_are_not_ours(facts, admin, statement):
    assert answer(facts, admin, None, statement) is None


def test_hostile_input_is_fast(facts, admin):
    budget = 64 * 1024
    base = "select table_name from information_schema.tables where table_name like '"
    hostile = [
        base + "%a" * ((budget - len(base)) // 2 - 1) + "'",
        base + "%" * (budget - len(base) - 1) + "'",
        base + ("%_" * 60 + "%x") * 400 + "'",
        "select " + "table_name," * 5000 + "table_name from information_schema.tables",
        "select table_name from information_schema.tables where table_schema in ("
        + "'a'," * 15000
        + "'a')",
        "select table_name from information_schema.tables where " + "(" * 30000,
        "select " + "`" * 60000,
        "select table_name from information_schema.tables where table_schema = '" + "\\'" * 30000,
    ]
    for statement in hostile:
        started = time.process_time()
        answer(facts, admin, None, statement[:budget])
        assert time.process_time() - started < 1.0
