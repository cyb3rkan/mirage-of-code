"""Honeytokens in the offline report (docs/SPEC.md section 11 M6a): the two events read
from the log, the ``honeytoken`` flag, the report section, sessions linked by a shared
token (text, JSON and ``--list``), escaping, and hostile events.

Logs are synthetic, built with the helpers of test_analysis.py. No honeypot runs here.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from mirage.analysis import classifier as c
from mirage.analysis.features import (
    MAX_WHERE,
    READ,
    USED,
    build_sessions,
    honeytoken_sessions,
    read_events,
    token_index,
)
from mirage.analysis.report import (
    dumps,
    list_rows,
    related_sessions,
    render_list,
    render_text,
    to_dict,
)
from mirage.cli import app
from tests.test_analysis import COWRIE_SAMPLE, bot_events, ev, iso, line, write_log

A, B, C, D = "a0a0a0a0a0a0", "b1b1b1b1b1b1", "c2c2c2c2c2c2", "d3d3d3d3d3d3"
IP_A, IP_B, IP_C = "198.51.100.7", "203.0.113.77", "192.0.2.44"
DEBIAN_CNF = "/etc/mysql/debian.cnf"
MYSQL = "mysql -u debian-sys-maint -pXXXX -e 'SHOW DATABASES'"


def shell(session: str, t: float, ip: str) -> list[dict]:
    return [
        ev("cowrie.session.connect", t, session, src_ip=ip, protocol="ssh"),
        ev("cowrie.client.version", t + 0.01, session, src_ip=ip,
           version="SSH-2.0-OpenSSH_10.0p2 Debian-5"),
        ev("cowrie.login.success", t + 1, session, src_ip=ip, username="root",
           password="123456"),
        ev("mirage.channel.open", t + 1.1, session, src_ip=ip, channel_id=0,
           channel_type="shell", pty_requested=True, term_type="xterm", term_size=[80, 24],
           command=None),
    ]  # fmt: skip


def reader_events() -> list[dict]:
    """Session A reads the token: cat /etc/mysql/debian.cnf."""
    return [
        *shell(A, 0, IP_A),
        *line(5, 0, f"cat {DEBIAN_CNF}", 3, session=A),
        ev("mirage.honeytoken.read", 5.003, A, src_ip=IP_A, channel_id=0,
           token="mysql_debian", where=[DEBIAN_CNF]),
        ev("cowrie.session.closed", 9, A, src_ip=IP_A, duration=9.0),
    ]  # fmt: skip


def ssh_login_events() -> list[dict]:
    """Session B, another IP: logs in with the token as debian-sys-maint (rejected)."""
    return [
        ev("cowrie.session.connect", 100, B, src_ip=IP_B, protocol="ssh"),
        ev("cowrie.client.version", 100.01, B, src_ip=IP_B, version="SSH-2.0-Go"),
        ev("mirage.honeytoken.triggered", 100.5, B, src_ip=IP_B, token="mysql_debian",
           how="ssh_login", accepted=False, where=[DEBIAN_CNF], user="debian-sys-maint"),
        ev("cowrie.login.failed", 100.5, B, src_ip=IP_B, username="debian-sys-maint",
           password="XXXX"),
        ev("cowrie.session.closed", 101, B, src_ip=IP_B, duration=1.0),
    ]  # fmt: skip


def mysql_events() -> list[dict]:
    """Session C, a third IP: gives the token to mysql (accepted)."""
    return [
        *shell(C, 200, IP_C),
        *line(210, 0, MYSQL, 4, session=C),
        ev("mirage.honeytoken.triggered", 210.004, C, src_ip=IP_C, channel_id=0,
           token="mysql_debian", how="mysql", accepted=True, where=[DEBIAN_CNF],
           user="debian-sys-maint"),
        ev("cowrie.session.closed", 220, C, src_ip=IP_C, duration=20.0),
    ]  # fmt: skip


def all_events() -> list[dict]:
    return reader_events() + ssh_login_events() + mysql_events() + bot_events(D)


def all_sessions():
    return build_sessions(all_events())


def invoke(*args: str):
    return CliRunner().invoke(app, ["report", *args, "--config", "missing-config.yaml"])


# --- parsing and the flag ------------------------------------------------------------------


def test_events_are_parsed_into_the_session():
    sessions = all_sessions()
    (read,) = sessions[A].honeytokens
    assert (read.kind, read.token, read.where, read.channel) == (
        READ, "mysql_debian", (DEBIAN_CNF,), 0
    )  # fmt: skip
    assert read.how is None and read.accepted is None and read.user is None
    (login,) = sessions[B].honeytokens
    assert (login.kind, login.how, login.accepted, login.user, login.channel) == (
        USED, "ssh_login", False, "debian-sys-maint", None
    )  # fmt: skip
    (used,) = sessions[C].honeytokens
    assert (used.how, used.accepted, used.channel) == ("mysql", True, 0)
    assert sessions[D].honeytokens == []


def test_honeytoken_flag_only_when_a_token_is_used():
    sessions = all_sessions()
    assert "honeytoken" not in c.classify(sessions[A]).flags  # read only
    assert c.classify(sessions[B]).flags == ("auth_only", "honeytoken")
    assert "honeytoken" in c.classify(sessions[C]).flags
    assert "honeytoken" not in c.classify(sessions[D]).flags


def test_command_line_token_without_judgement():
    events = [
        *shell(A, 0, IP_A),
        *line(3, 0, "curl -u shop:XXXX https://example.test/", 2, session=A),
        ev("mirage.honeytoken.triggered", 3.002, A, channel_id=0, token="shop_api_key",
           how="command", accepted=None, where=["/var/www/html/.env"], program="curl"),
    ]  # fmt: skip
    (event,) = build_sessions(events)[A].honeytokens
    assert (event.how, event.accepted, event.program) == ("command", None, "curl")
    text = render_text(build_sessions(events)[A])
    assert "program curl" in text and " - " in text.split("shop_api_key", 1)[1]


# --- the report section and linked sessions -------------------------------------------------


def test_related_sessions_link_reader_and_users_both_ways():
    sessions = all_sessions()
    index = token_index(sessions.values())
    related = {sid: [o.id for o, _ in related_sessions(sessions[sid], index)] for sid in (A, B, C)}
    assert related == {A: [B, C], B: [A, C], C: [A, B]}  # oldest first
    assert related_sessions(sessions[D], index) == []


def test_text_section():
    sessions = all_sessions()
    text = render_text(sessions[C], index=token_index(sessions.values()))
    attack_at, tokens_at = text.index("ATT&CK"), text.index("Honeytokens (1 event(s), 1 token(s))")
    assert attack_at < tokens_at < text.index("Commands (")
    row = next(x for x in text.splitlines() if x.startswith("  +10.0"))
    assert "used" in row and "mysql_debian" in row and " mysql " in row and " yes " in row
    assert "user debian-sys-maint" in row and f"where {DEBIAN_CNF}" in row
    assert "Other sessions with the same token (2)" in text
    reader = next(x for x in text.splitlines() if x.startswith(f"  {A}"))
    assert IP_A in reader and "1970" not in reader and reader.endswith("mysql_debian: read")
    login = next(x for x in text.splitlines() if x.startswith(f"  {B}"))
    assert IP_B in login and login.endswith("mysql_debian: used ssh_login (rejected)")
    assert "Flags: honeytoken" in text


def test_text_section_rejected_login_and_no_related():
    sessions = build_sessions(ssh_login_events())
    text = render_text(sessions[B], index=token_index(sessions.values()))
    row = next(x for x in text.splitlines() if "ssh_login" in x)
    assert row.split()[:2] == ["+0.50s", "-"] and " no " in row
    assert "Other sessions with the same token: none in this log" in text
    # without an index the report does not claim anything about other sessions
    assert "Other sessions" not in render_text(sessions[B])


def test_no_section_without_honeytokens():
    sessions = all_sessions()
    assert "Honeytokens" not in render_text(sessions[D], index=token_index(sessions.values()))


def test_json_shape():
    sessions = all_sessions()
    data = json.loads(dumps(to_dict(sessions[A], index=token_index(sessions.values()))))
    tokens = data["honeytokens"]
    assert tokens["events"] == [
        {
            "timestamp": iso(5.003),
            "kind": "read",
            "token": "mysql_debian",
            "how": None,
            "accepted": None,
            "where": [DEBIAN_CNF],
            "user": None,
            "program": None,
            "channel_id": 0,
            "note": None,
        }
    ]
    assert [r["session"] for r in tokens["related"]] == [B, C]
    login = tokens["related"][0]
    assert login["src_ip"] == IP_B and login["start"].endswith("Z")
    assert [(e["kind"], e["how"], e["accepted"]) for e in login["events"]] == [
        ("used", "ssh_login", False)
    ]
    assert tokens["related"][1]["events"][0]["accepted"] is True
    # not linked without the log's index; nothing to link without tokens
    assert to_dict(sessions[A])["honeytokens"]["related"] is None
    assert to_dict(sessions[D])["honeytokens"] == {"events": [], "related": []}


# --- the list -----------------------------------------------------------------------------


def test_list_marks_linked_sessions():
    sessions = all_sessions()
    rows = list_rows(list(sessions.values()))
    by_id = {row["session"]: row for row in rows}
    assert by_id[A]["honeytokens"] == ["mysql_debian"]
    assert by_id[A]["links"] == [{"token": "mysql_debian", "sessions": 3}]
    assert by_id[D]["links"] == [] and by_id[D]["honeytokens"] == []
    assert "honeytoken" in by_id[B]["flags"]
    listed = render_list(rows)
    lines = {x.split()[0]: x for x in listed.splitlines()[1:] if x[:1] != " "}
    header = listed.splitlines()[0]
    assert "links" in header
    column = header.index("links")
    for sid in (A, B, C):
        assert lines[sid][column:].startswith("T1 "), lines[sid]
    assert lines[D][column:].startswith("- ")
    assert "links (same honeytoken): T1 mysql_debian (3 sessions)" in listed
    assert "honeytoken" in lines[B][column:]


def test_list_without_shared_token_has_no_marker():
    sessions = build_sessions(reader_events() + bot_events(D))
    rows = list_rows(list(sessions.values()))
    assert all(row["links"] == [] for row in rows)
    assert "links (same honeytoken)" not in render_list(rows)


def test_cli_links_over_the_whole_log(tmp_path):
    log = write_log(tmp_path / "m.json", all_events())
    result = invoke(A[:6], "--log", str(log))
    assert result.exit_code == 0, result.output
    assert "Other sessions with the same token (2)" in result.output
    assert B in result.output and C in result.output and D not in result.output
    data = json.loads(invoke(C, "--json", "--log", str(log)).output)
    assert [r["session"] for r in data["honeytokens"]["related"]] == [A, B]
    # --limit 1 lists only C (the most recent with a token), still linked to the log
    listed = invoke("--list", "--limit", "2", "--log", str(log))
    assert listed.exit_code == 0 and "T1 mysql_debian (3 sessions)" in listed.output
    rows = json.loads(invoke("--list", "--json", "--log", str(log)).output)
    assert {r["session"] for r in rows if r["links"]} == {A, B, C}


def test_honeytoken_sessions_light_pass(tmp_path):
    log = write_log(tmp_path / "m.json", all_events())
    found = {s.id: s for s in honeytoken_sessions(read_events(log))}
    assert set(found) == {A, B, C}
    full = all_sessions()
    for sid in (A, B, C):
        assert (found[sid].src_ip, found[sid].start) == (full[sid].src_ip, full[sid].start)
        assert found[sid].honeytokens == full[sid].honeytokens


# --- hostile logs ---------------------------------------------------------------------------

HOSTILE = "\x1b[2J\x1b]0;pwn\x07"


def test_attacker_text_is_escaped(tmp_path):
    events = [
        *shell(A, 0, IP_A),
        ev("mirage.honeytoken.triggered", 2, A, channel_id=0, token=f"tok{HOSTILE}",
           how=f"command{HOSTILE}", accepted=None, where=[f"/tmp/{HOSTILE}"],
           user=f"root{HOSTILE}", program=f"curl{HOSTILE}"),
        ev("mirage.honeytoken.read", 3, B, src_ip=f"203.0.113.1{HOSTILE}",
           token=f"tok{HOSTILE}", where=[f"/x{HOSTILE}"]),
    ]  # fmt: skip
    sessions = build_sessions(events)
    index = token_index(sessions.values())
    text = render_text(sessions[A], index=index) + render_text(sessions[B], index=index)
    listed = render_list(list_rows(list(sessions.values())))
    for out in (text, listed, dumps(to_dict(sessions[A], index=index))):
        assert "\x1b" not in out and "\x07" not in out
    assert "\\x1b[2J" in text and "user root\\x1b" in text and "program curl\\x1b" in text
    assert "where /tmp/\\x1b" in text and "tok\\x1b" in listed
    log = write_log(tmp_path / "h.json", events)
    for args in ((A, "--log", str(log)), ("--list", "--log", str(log))):
        result = invoke(*args)
        assert result.exit_code == 0 and "\x1b" not in result.output, result.output


def test_malformed_events_do_not_crash(tmp_path):
    bad = [
        {"token": 123},
        {"token": None},
        {"token": {"a": [1, 2]}},
        {"token": ""},
        {},
        {"token": "t" * 10_000, "where": [f"/p{i}" for i in range(5000)], "how": "x" * 999},
        {"token": "w", "where": "/single/path", "accepted": "yes", "how": ["x"], "user": 5,
         "program": {"p": 1}, "channel_id": "abc"},
        {"token": "w", "where": [1, None, {"a": 1}, "/ok"], "accepted": 1},
    ]  # fmt: skip
    events = [*shell(A, 0, IP_A)]
    for i, fields in enumerate(bad):
        kind = "mirage.honeytoken.triggered" if i % 2 else "mirage.honeytoken.read"
        events.append(ev(kind, 1 + i, A, **fields))
    events.append(ev("mirage.honeytoken.read", 20, A, token="x", timestamp="not a time"))
    log = write_log(tmp_path / "bad.json", events)
    session = build_sessions(read_events(log))[A]
    tokens = [e.token for e in session.honeytokens]
    assert tokens == ["t" * 128, "w", "w"]  # no name: nothing to link, skipped
    long, single, mixed = session.honeytokens
    assert len(long.where) == MAX_WHERE and len(long.how or "") <= 32
    assert single.where == ("/single/path",) and single.accepted is None
    assert single.how is None and single.user is None and single.program is None
    assert mixed.where == ("/ok",) and mixed.accepted is None
    index = token_index([session])
    assert render_text(session, index=index) and dumps(to_dict(session, index=index))
    assert render_list(list_rows([session]))
    assert len(honeytoken_sessions(read_events(log))[0].honeytokens) == 3
    assert invoke(A, "--log", str(log)).exit_code == 0


def test_readers_alone_are_not_linked():
    # every bot that runs `cat /etc/mysql/debian.cnf` reads the same token
    events = [
        ev("mirage.honeytoken.read", i, f"s{i:011d}", token="shared", where=["/f"])
        for i in range(3)
    ]
    sessions = build_sessions(events)
    index = token_index(sessions.values())
    assert index == {}
    assert all(row["links"] == [] for row in list_rows(list(sessions.values()), index=index))


def test_related_list_is_bounded():
    events = [
        ev("mirage.honeytoken.triggered", 0, "s00000000000", token="shared", how="mysql",
           accepted=True, where=["/f"])
    ]  # fmt: skip
    for i in range(1, 300):
        sid = f"s{i:011d}"
        events.append(ev("mirage.honeytoken.read", i, sid, token="shared", where=["/f"]))
    sessions = build_sessions(events)
    index = token_index(sessions.values())
    first = sessions["s00000000000"]
    assert len(related_sessions(first, index)) == 299
    text = render_text(first, index=index)
    assert "Other sessions with the same token (299)" in text and "... 99 more" in text


# --- Cowrie logs ----------------------------------------------------------------------------


def test_cowrie_fixture_is_unaffected():
    sessions = build_sessions(read_events(COWRIE_SAMPLE))
    index = token_index(sessions.values())
    assert index == {}
    for session in sessions.values():
        assert session.honeytokens == []
        assert "honeytoken" not in c.classify(session).flags
        assert "Honeytokens" not in render_text(session, index=index)
        assert to_dict(session, index=index)["honeytokens"] == {"events": [], "related": []}
    rows = list_rows(list(sessions.values()))
    assert all(row["links"] == [] for row in rows)
    assert "links (same honeytoken)" not in render_list(rows)
    assert honeytoken_sessions(read_events(COWRIE_SAMPLE)) == []
