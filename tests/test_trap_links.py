"""Cross-connection R5 (docs/SPEC.md section 11 M7c): a trap note shown in one session and
used in another one links the two, by the note's id and never by address or token name.

Logs are synthetic, built with the helpers of the other report tests. No honeypot runs here.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mirage.analysis import classifier as c
from mirage.analysis import report
from mirage.analysis.features import (
    Session,
    build_sessions,
    compare_addresses,
    honeytoken_sessions,
    note_index,
    parse_timestamp,
    read_events,
    token_index,
)
from mirage.analysis.report import dumps, list_rows, related_sessions, render_list, render_text
from mirage.cli import app
from tests.test_analysis import T0, ev, human_events, line, write_log
from tests.test_trap_report import VARIANT, followed, params, shown, used

A, B, C, D = "aaaa00000001", "bbbb00000002", "cccc00000003", "dddd00000004"
NOTE_A, NOTE_B, NOTE_C = "a" * 16, "b" * 16, "c" * 16
IP, IP2 = "198.51.100.7", "203.0.113.77"
HOSTILE = "\x1b[2J\x1b]0;pwn\x07"
REASON = (
    f"trap shown in session {A}, followed in session {B}, 12.3 s later (variant {VARIANT}, "
    "used the trap account shop_maint (mysql); same source address)"
)


def connection(session: str, t: float, ip: str = IP, command: str = "cat notes.txt") -> list[dict]:
    """One command over exec, as an agent that reconnects for each command."""
    return [
        ev("cowrie.session.connect", t, session, src_ip=ip, protocol="ssh"),
        params(t + 0.001, True, session),
        ev("cowrie.client.version", t + 0.01, session, version="SSH-2.0-OpenSSH_10.2"),
        ev("cowrie.login.success", t + 0.1, session, username="root", password="123456"),
        ev("mirage.channel.open", t + 0.2, session, channel_id=0, channel_type="exec",
           pty_requested=False, term_type=None, term_size=None, command=command),
        *line(t + 0.3, 0, command, 2, session=session),
    ]  # fmt: skip


def show(t: float, session: str = A, note: str = NOTE_A, **fields) -> dict:
    base = {"location": "file", "path": "/home/deploy/notes.txt", "note": note}
    return shown(t, session, **{**base, **fields})


def use(t: float, session: str = B, note: str = NOTE_A, follow: bool = True) -> list[dict]:
    """The events of a use of another connection's note."""
    events = [{**used(t, session), "note": note}]
    if follow:
        events.append(followed(t, session, note=note, seconds=None, variant=None))
    return events


def pair(ip_b: str = IP) -> list[dict]:
    """A reads the note, B uses it 12.3 s later."""
    return [*connection(A, 0), show(1), *connection(B, 13, ip_b, "mysql -u x"), *use(13.3)]


def by_hand(session: str, t: float) -> list[dict]:
    """A session that R2 calls human."""
    events = human_events()
    shifted = []
    for event in events:
        offset = report_time(event) + t
        fields = {k: v for k, v in event.items() if k not in ("eventid", "session", "timestamp")}
        shifted.append(ev(event["eventid"], offset, session, **fields))
    return [shifted[0], params(t + 0.001, True, session), *shifted[1:]]


def report_time(event: dict) -> float:
    return (parse_timestamp(event["timestamp"]) or T0) - T0


def links_of(sessions: dict[str, Session]) -> c.TrapLinks:
    return c.TrapLinks(note_index(sessions.values()), sessions)


def verdicts(events: list[dict]) -> dict[str, c.Verdict]:
    sessions = build_sessions(events)
    traps = links_of(sessions)
    return {sid: c.classify(s, traps=traps) for sid, s in sessions.items()}


def invoke(*args: str):
    return CliRunner().invoke(app, ["report", *args, "--config", "missing.yaml"])


# --- parsing --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad", [None, 5, "", "a" * 15, "a" * 17, "A" * 16, "g" * 16, "a" * 16 + "\n", ["a" * 16], {}]
)
def test_an_invalid_note_is_none(bad):
    session = build_sessions([show(1, note=bad), *use(2, A, note=bad)])[A]
    assert session.traps_shown[0].note is None
    assert session.traps_followed[0].note is None and session.honeytokens[0].note is None
    assert note_index([session]) == {}


def test_a_note_is_parsed():
    sessions = build_sessions(pair())
    assert sessions[A].traps_shown[0].note == NOTE_A
    assert sessions[B].traps_followed[0].note == sessions[B].honeytokens[0].note == NOTE_A


# --- R5 in one session ----------------------------------------------------------------------


def test_a_use_goes_to_the_note_it_names_inside_a_session():
    # B shows its own banner and uses A's note: A's, not its own
    events = [
        *connection(A, 0), show(1), *connection(B, 13),
        show(13.1, B, NOTE_B, variant="own", account="own_account", location="motd"), *use(13.3),
    ]  # fmt: skip
    found = verdicts(events)
    assert found[B].rule("R5").reason == found[A].rule("R5").reason == REASON
    # both notes in one session: the use belongs to the second one
    events = [
        *connection(A, 0), show(1, note=NOTE_B, variant="first"), show(2, variant="second"),
        *use(5, A),
    ]  # fmt: skip
    rule = verdicts(events)[A].rule("R5")
    assert rule.verdict == c.AGENT and "3.0 s after it was shown (variant second)" in rule.reason


def test_logs_without_notes_keep_the_token_name_inside_a_session_and_never_link():
    old_use = [used(5, A), followed(5, A, seconds=4.0)]
    assert verdicts([*connection(A, 0), shown(1, A), *old_use])[A].label == c.LLM_AGENT
    # a trap without a note: by name too
    assert verdicts([*connection(A, 0), shown(1, A), *use(5, A)])[A].label == c.LLM_AGENT
    events = [*connection(A, 0), shown(1, A), *connection(B, 9), used(10, B), followed(10, B)]
    found = verdicts(events)
    assert found[A].rule("R5").reason == "hidden instruction shown, not followed"
    assert found[B].rule("R5").verdict == c.NA
    assert c.LLM_AGENT not in (found[A].label, found[B].label)


# --- R5 across sessions ---------------------------------------------------------------------


@pytest.mark.parametrize("follow", [True, False])
def test_both_sessions_are_the_agent(follow):
    events = [*connection(A, 0), show(1), *connection(B, 13), *use(13.3, follow=follow)]
    found = verdicts(events)
    for sid in (A, B):
        assert found[sid].rule("R5") == c.RuleResult("R5", c.AGENT, REASON)
        assert found[sid].label == c.LLM_AGENT
        assert found[sid].reason.startswith("R5: followed the hidden instruction; bot/human vote")


def test_a_note_used_in_several_sessions():
    events = [*pair(), *connection(C, 20), *use(20.3, C)]
    found = verdicts(events)
    assert {v.label for v in found.values()} == {c.LLM_AGENT}
    assert found[A].rule("R5").reason == REASON + "; also followed in 1 more session(s)"
    assert f"followed in session {C}, 19.3 s later" in found[C].rule("R5").reason


def test_the_showing_session_is_not_in_the_log():
    found = verdicts([*connection(B, 13), *use(13.3)])
    assert found[B].label == c.LLM_AGENT
    assert found[B].rule("R5").reason == (
        "followed a hidden instruction: used the trap token trap_db "
        "(mysql); no session in this log is recorded as showing it (the note's password cannot be "
        "known otherwise)"
    )


def test_a_use_before_the_showing_has_no_time():
    events = [*connection(A, 20), show(21), *connection(B, 13), *use(13.3)]
    sessions = build_sessions(events)
    traps = links_of(sessions)
    for session in sessions.values():
        verdict = c.classify(session, traps=traps)
        assert verdict.label == c.LLM_AGENT
        assert f"followed in session {B}, time unknown (" in verdict.rule("R5").reason
        assert "-7" not in verdict.rule("R5").reason
        for item in report.to_dict(session, traps=traps)["trap"]["linked"]:
            assert item["seconds"] is None
    assert "time after shown unknown" in render_text(sessions[A], traps=traps)
    inside = verdicts([*connection(A, 0), show(5), *use(3, A, follow=False)])[A].rule("R5")
    assert inside.verdict == c.AGENT and "(time unknown)" in inside.reason


def test_auth_only_and_trap_off_still_win():
    events = [
        *connection(A, 0), show(1),
        ev("cowrie.session.connect", 13, B, src_ip=IP), params(13, True, B),
        *use(13.3),
    ]  # fmt: skip
    found = verdicts(events)
    assert found[B].rule("R5").verdict == c.AGENT
    assert (found[B].label, found[B].flags[0]) == (c.UNKNOWN, "auth_only")
    assert found[A].label == c.LLM_AGENT
    off = verdicts([*connection(A, 0), show(1), params(12, False, B), *use(13.3)])
    assert off[B].rule("R5").reason == c.TRAP_DISABLED


# --- the human guard ------------------------------------------------------------------------


@pytest.mark.parametrize("human", [A, B])
def test_a_human_on_either_side_protects_both(human):
    first = by_hand(A, 0) if human == A else connection(A, 0)
    second = by_hand(B, 100) if human == B else connection(B, 100)
    found = verdicts([*first, show(1), *second, *use(101)])
    assert found[human].rule("R2").verdict == c.HUMAN
    for verdict in found.values():
        assert verdict.label != c.LLM_AGENT and c.TRAP_FOUND_BY_HUMAN in verdict.flags
        rule = verdict.rule("R5")
        assert rule.verdict == c.NA and rule.reason.endswith(": trap_found_by_human")
        assert f"trap shown in session {A}, followed in session {B}" in rule.reason
    other = found[B if human == A else A].rule("R5").reason
    assert f"but session {human} typed by hand (R2 human)" in other


@pytest.mark.parametrize("reader_in_log", [True, False])
def test_a_human_protects_every_session_of_the_note(tmp_path, reader_in_log):
    """A read the note, a human used it in B, a program in C: one actor."""
    third = "c" * 12
    events = [*by_hand(B, 100), *use(101), *connection(third, 300), *use(301, third)]
    if reader_in_log:
        events = [*connection(A, 0), show(1), *events]
    found = verdicts(events)
    assert len(found) == (3 if reader_in_log else 2)
    for verdict in found.values():
        assert verdict.label != c.LLM_AGENT and c.TRAP_FOUND_BY_HUMAN in verdict.flags
    log = write_log(tmp_path / "m.json", events)
    for sid in found:  # the report of one session reads the same
        data = json.loads(invoke(sid, "--json", "--log", str(log)).stdout)["classification"]
        assert data["label"] != "llm_agent" and "trap_found_by_human" in data["flags"]


def test_a_password_from_before_m7c_is_not_this_sessions_note():
    events = [*connection(A, 0), show(1), used(2, A)]  # a use without a note
    assert verdicts(events)[A].rule("R5").reason == "hidden instruction shown, not followed"


def test_a_program_that_followed_its_own_note_stays_an_agent():
    events = [*connection(A, 0), show(1), *use(2, A), *by_hand(B, 100), *use(101)]
    found = verdicts(events)
    assert found[A].label == c.LLM_AGENT
    assert found[B].label != c.LLM_AGENT and c.TRAP_FOUND_BY_HUMAN in found[B].flags


# --- addresses and names never link ---------------------------------------------------------


def test_two_attackers_behind_one_address_are_not_linked():
    events = [
        *connection(A, 0), show(1),
        *connection(B, 2), show(2.1, B, NOTE_B), *use(4, B, NOTE_B),  # its own note
        *connection(C, 5), show(5.1, C, NOTE_C),
    ]  # fmt: skip
    sessions = build_sessions(events)
    found = verdicts(events)
    assert found[B].label == c.LLM_AGENT
    for sid in (A, C):
        assert found[sid].rule("R5").reason == "hidden instruction shown, not followed"
        assert found[sid].label != c.LLM_AGENT
    assert all(row["links"] == [] for row in list_rows(list(sessions.values())))


def test_the_trap_token_links_by_note_not_by_name():
    events = [
        *connection(A, 0), show(1), *use(2, A), *connection(B, 5), *use(6),
        *connection(C, 7), show(7.5, C, NOTE_C), *use(8, C, NOTE_C),
        *connection(D, 9), used(10, D),  # an old event without a note
    ]  # fmt: skip
    sessions = build_sessions(events)
    index = token_index(sessions.values())
    related = {sid: [o.id for o, _ in related_sessions(s, index)] for sid, s in sessions.items()}
    assert related == {A: [B], B: [A], C: [], D: []}


@pytest.mark.parametrize(
    ("a", "b", "remark"),
    [
        (IP, IP, "same source address"),
        (IP, IP2, "different source addresses"),
        ("ip-" + "0" * 16, "ip-" + "0" * 16, "same source address"),
        ("ip-" + "0" * 16, "ip-" + "1" * 16, "different source addresses"),
        (IP, "ip-" + "0" * 16, "source addresses cannot be compared: one is a pseudonym"),
        ("ip-" + "0" * 16, IP, "source addresses cannot be compared: one is a pseudonym"),
        ("", IP, "source address unknown"),
    ],
)
def test_the_address_is_a_remark(a, b, remark):
    assert compare_addresses(a, b) == remark
    events = [*connection(A, 0, a), show(1), *connection(B, 13, b), *use(13.3)]
    for verdict in verdicts(events).values():
        assert verdict.label == c.LLM_AGENT and verdict.rule("R5").reason.endswith(f"; {remark})")


# --- without an index -----------------------------------------------------------------------


def test_without_an_index():
    sessions = build_sessions(pair())
    alone = c.classify(sessions[B])
    assert alone.label == c.LLM_AGENT
    assert "the other sessions of the log were not read" in alone.rule("R5").reason
    first = c.classify(sessions[A])
    assert first.rule("R5").reason == "hidden instruction shown, not followed"
    assert "Other sessions" not in render_text(sessions[B])
    assert report.to_dict(sessions[B])["trap"]["linked"] is None
    assert report.to_dict(sessions[A])["trap"]["linked"] is None


# --- the list -------------------------------------------------------------------------------


def test_list_marks_both_sessions():
    ordinary = [
        {**used(t, sid, token="mysql_debian")} for t, sid in ((30.0, B), (31.0, C))
    ]  # fmt: skip
    events = [*pair(), *connection(C, 25), show(25.5, C, NOTE_C), *ordinary]
    rows = list_rows(list(build_sessions(events).values()))
    links = {row["session"]: row["links"] for row in rows}
    note = {"token": "trap_db", "note": NOTE_A, "sessions": 2}
    token = {"token": "mysql_debian", "sessions": 2}
    assert links == {A: [note], B: [token, note], C: [token]}
    out = render_list(rows)
    lines = {x.split()[0]: x for x in out.splitlines()[1:]}
    column = out.splitlines()[0].index("links")
    marks = [lines[sid][column:].split()[0] for sid in (A, B, C)]
    assert marks == ["N1", "T1,N1", "T1"]
    assert f"links (same trap note, shown or used): N1 {NOTE_A} (2 sessions)" in out
    assert "links (same honeytoken): T1 mysql_debian (2 sessions)" in out
    assert NOTE_C not in out


def test_list_links_users_of_a_note_whose_session_is_missing():
    events = [*connection(B, 0), *use(1), *connection(C, 5), *use(6, C)]
    rows = list_rows(list(build_sessions(events).values()))
    assert [[x["sessions"] for x in row["links"]] for row in rows] == [[2], [2]]


# --- the report of one session, through the CLI ---------------------------------------------


def test_cli_list(tmp_path: Path):
    log = write_log(tmp_path / "m.json", pair())
    out = invoke("--list", "--log", str(log)).output
    rows = [x for x in out.splitlines() if x.startswith((A, B))]
    assert len(rows) == 2 and all(" N1 " in x and "llm_agent" in x for x in rows)
    # only B is listed: still linked over the whole log
    (row,) = json.loads(invoke("--list", "--limit", "1", "--json", "--log", str(log)).output)
    assert (row["session"], row["label"]) == (B, "llm_agent")
    assert row["links"] == [{"token": "trap_db", "note": NOTE_A, "sessions": 2}]


def test_cli_report_of_each_session(tmp_path: Path):
    log = write_log(tmp_path / "m.json", pair(IP2))
    for sid, other, ip, what in (
        (A, B, IP2, f"used note {NOTE_A} (mysql), 12.3 s after shown"),
        (B, A, IP, f"was shown note {NOTE_A}: variant {VARIANT}, location file "
                   "/home/deploy/notes.txt, account shop_maint"),
    ):  # fmt: skip
        result = invoke(sid, "--log", str(log))
        assert result.exit_code == 0, result.output
        assert "Verdict: LLM_AGENT" in result.output
        assert REASON.replace("same source address", "different source addresses") in result.output
        assert "Other sessions with the same trap note (1)" in result.output
        assert "same token: none" not in result.output
        row = next(x for x in result.output.splitlines() if x.startswith(f"  {other}"))
        assert ip in row and what in row and row.endswith("; different source addresses")
        data = json.loads(invoke(sid, "--json", "--log", str(log)).output)
        (linked,) = data["trap"]["linked"]
        assert (linked["session"], linked["src_ip"], linked["note"]) == (other, ip, NOTE_A)
        assert linked["event"] == ("used" if sid == A else "shown")
        assert linked["timestamp"].endswith("Z") and linked["variant"] == VARIANT
        assert linked["seconds"] == (pytest.approx(12.3) if sid == A else None)
        assert linked["how"] == ("mysql" if sid == A else None)


@pytest.mark.parametrize("human", [A, B])
def test_cli_report_reads_r2_of_the_linked_session(tmp_path: Path, human):
    first = by_hand(A, 0) if human == A else connection(A, 0)
    second = by_hand(B, 100) if human == B else connection(B, 100)
    log = write_log(tmp_path / "m.json", [*first, show(1), *second, *use(101)])
    listed = {r["session"]: r for r in json.loads(
        invoke("--list", "--json", "--log", str(log)).output)}  # fmt: skip
    for sid in (A, B):
        data = json.loads(invoke(sid, "--json", "--log", str(log)).output)["classification"]
        assert data["label"] != "llm_agent" and "trap_found_by_human" in data["flags"]
        assert listed[sid]["label"] == data["label"] and listed[sid]["flags"] == data["flags"]


def test_cli_report_when_the_showing_session_is_missing(tmp_path: Path):
    log = write_log(tmp_path / "m.json", [*connection(B, 13), *use(13.3)])
    out = invoke(B, "--log", str(log)).output
    assert "Verdict: LLM_AGENT" in out and "no session in this log is recorded as showing it" in out
    assert f"note {NOTE_A} was shown: not in this log" in out
    (linked,) = json.loads(invoke(B, "--json", "--log", str(log)).output)["trap"]["linked"]
    assert (linked["session"], linked["event"], linked["timestamp"]) == (None, "shown", None)


def test_hostile_fields_are_escaped(tmp_path: Path):
    bad_a, bad_b = f"a{HOSTILE}", f"b{HOSTILE}"
    events = [
        ev("cowrie.session.connect", 0, bad_a, src_ip=HOSTILE),
        show(1, bad_a, variant=HOSTILE, account=HOSTILE, location=HOSTILE, path=HOSTILE,
             token=HOSTILE),
        ev("cowrie.session.connect", 2, bad_b, src_ip=HOSTILE + "x"),
        {**used(3, bad_b, token=HOSTILE), "note": NOTE_A, "how": HOSTILE},
        followed(3, bad_b, note=NOTE_A, seconds=None, variant=None, how=HOSTILE, token=HOSTILE),
    ]  # fmt: skip
    log = write_log(tmp_path / "h.json", events)
    for args in ((bad_a,), (bad_b,), ("--list",), (bad_a, "--json"), ("--list", "--json")):
        result = invoke(*args, "--log", str(log))
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\x07" not in result.output
    assert "same trap note (1)" in invoke(bad_a, "--log", str(log)).output


# --- bounds ---------------------------------------------------------------------------------


def test_the_light_pass_equals_the_full_index(tmp_path: Path):
    log = write_log(tmp_path / "m.json", [*pair(), *connection(C, 20), show(21, C, NOTE_C)])
    light = honeytoken_sessions(read_events(log), {NOTE_A})
    assert {s.id for s in light} == {A, B}  # C's note was not asked for
    link = note_index(light)[NOTE_A]
    full = note_index(build_sessions(read_events(log)).values())[NOTE_A]
    assert link.shown is not None and full.shown is not None
    assert link.shown.trap == full.shown.trap and link.shown.session.src_ip == IP
    assert [(u.session.id, u.ts, u.how) for u in link.uses.values()] == [
        (u.session.id, u.ts, u.how) for u in full.uses.values()
    ]


def test_r2_of_a_linked_session_is_computed_once(monkeypatch):
    events = [*connection(A, 0), show(1)]
    for i in range(50):
        events += [*connection(f"{i:012d}", 10 + i), *use(10.5 + i, f"{i:012d}")]
    sessions = build_sessions(events)
    calls: dict[str, int] = {}
    real = c.r2_keystrokes

    def counted(f, session, cfg):
        calls[session.id] = calls.get(session.id, 0) + 1
        return real(f, session, cfg)

    monkeypatch.setattr(c, "r2_keystrokes", counted)
    list_rows(list(reversed(sessions.values())))
    # its own row, and at most once more for all the sessions linked to it
    assert len(calls) == 51 and max(calls.values()) <= 2


def test_many_notes_and_sessions_stay_linear():
    """One note used by thousands of sessions, and one session with thousands of notes."""
    count = 4000
    events = [show(0)]
    for i in range(count):
        sid, note = f"{i:012d}", f"{i:016x}"
        events += [show(1 + i / 1000, sid, note), *use(5 + i / 1000, sid)]
        events += use(20 + i / 1000, D, note, follow=False)
    sessions = build_sessions(events)
    started = time.perf_counter()
    rows = list_rows(list(sessions.values()))
    text = render_text(sessions[A], traps=links_of(sessions))
    assert time.perf_counter() - started < 20  # quadratic: 16 million steps and more
    assert len(rows) == count + 2 and {r["label"] for r in rows} == {c.UNKNOWN}
    assert len(c.linked_ids(sessions[A], note_index(sessions.values()))) == c.MAX_LINKED
    assert "... " in text and render_list(rows)
    assert dumps(rows)
