"""Password prompts in the offline report (docs/SPEC.md section 11 M6b): the
``mirage.prompt.password`` event read from the log, the ``privilege_attempt`` flag, the
report section and its JSON form, escaping, truncation and hostile events. Also the
``mirage.program.input`` event (lines typed at the ``mysql>`` prompt) and its section.

Logs are synthetic, built with the helpers of test_analysis.py. No honeypot runs here.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from mirage.analysis import classifier as c
from mirage.analysis.features import (
    MAX_ITEMS,
    MAX_PROGRAM_INPUT,
    MAX_PROGRAM_NAME,
    MAX_PROMPT_PASSWORD,
    ProgramInput,
    PromptEvent,
    build_sessions,
    extract,
    read_events,
)
from mirage.analysis.report import MAX_SHOWN, dumps, render_text, to_dict
from mirage.cli import app
from mirage.render import ELLIPSIS
from tests.test_analysis import (
    COWRIE_SAMPLE,
    T0,
    bot_events,
    ev,
    human_events,
    iso,
    line,
    write_log,
)

A, D = "a0a0a0a0a0a0", "d3d3d3d3d3d3"
PROMPT = "mirage.prompt.password"


def shell(session: str, t: float = 0.0) -> list[dict]:
    return [
        ev("cowrie.session.connect", t, session, protocol="ssh"),
        ev("cowrie.client.version", t + 0.01, session, version="SSH-2.0-OpenSSH_10.0p2 Debian-5"),
        ev("cowrie.login.success", t + 1, session, username="deploy", password="deploy"),
        ev("mirage.channel.open", t + 1.1, session, channel_id=0, channel_type="shell",
           pty_requested=True, term_type="xterm", term_size=[80, 24], command=None),
    ]  # fmt: skip


def prompt(t: float, program: str, user: str, password: str, accepted: bool, attempt: int,
           session: str = A, **extra) -> dict:  # fmt: skip
    return ev(PROMPT, t, session, channel_id=0, program=program, user=user, password=password,
              accepted=accepted, attempt=attempt, **extra)  # fmt: skip


def prompt_events() -> list[dict]:
    """sudo: a wrong password, then the right one; su root: wrong; mysql: accepted."""
    return [
        *shell(A),
        *line(5, 0, "sudo -i", 4000, session=A),
        prompt(7, "sudo", "deploy", "hunter2", False, 1),
        prompt(9, "sudo", "deploy", "deploy", True, 2),
        *line(20, 0, "su root", 3000, session=A),
        prompt(22, "su", "root", "toor", False, 1),
        *line(30, 0, "mysql -u root -p", 2000, session=A),
        prompt(31, "mysql", "root", "", True, 1),
        ev("cowrie.session.closed", 40, A, duration=40.0),
    ]


def session_a():
    return build_sessions(prompt_events())[A]


def invoke(*args: str):
    return CliRunner().invoke(app, ["report", *args, "--config", "missing-config.yaml"])


def rows_of(text: str) -> list[str]:
    section = text.split("Password prompts (", 1)[1].split("\n\n", 1)[0]
    return [x for x in section.splitlines() if x.startswith("  +")]


# --- parsing ------------------------------------------------------------------------------


def test_events_are_parsed_into_the_session():
    session = session_a()
    assert session.prompts == [
        PromptEvent(T0 + 7, "sudo", "deploy", "hunter2", False, 1, 0),
        PromptEvent(T0 + 9, "sudo", "deploy", "deploy", True, 2, 0),
        PromptEvent(T0 + 22, "su", "root", "toor", False, 1, 0),
        PromptEvent(T0 + 31, "mysql", "root", "", True, 1, 0),
    ]
    assert build_sessions(bot_events(D))[D].prompts == []


def test_malformed_fields_become_none(tmp_path):
    bad = [
        {},
        {"program": ["sudo"], "user": 5, "password": 123, "accepted": "yes", "attempt": "abc"},
        {"program": "", "user": {"a": 1}, "password": None, "accepted": 1, "attempt": 0},
        {"program": "s" * 500, "user": "u" * 5000, "password": "p" * 10_000, "attempt": -3},
        {"program": "sudo", "attempt": True, "channel_id": "abc", "password": ["x"]},
        {"program": "su", "attempt": 2**60, "accepted": None},
    ]
    events = [*shell(A)]
    for i, fields in enumerate(bad):
        events.append(ev(PROMPT, 2 + i, A, **fields))
    events.append(ev(PROMPT, 20, A, program="sudo", password="x", timestamp="not a time"))
    log = write_log(tmp_path / "bad.json", events)
    session = build_sessions(read_events(log))[A]
    assert len(session.prompts) == len(bad)  # the event without a valid time is skipped
    empty, wrong_types, falsy, long, odd, huge = session.prompts
    assert (empty.program, empty.user, empty.password, empty.accepted, empty.attempt) == (
        None, None, None, None, None
    )  # fmt: skip
    assert wrong_types == PromptEvent(wrong_types.ts, None, None, None, None, None, None)
    assert (falsy.program, falsy.user, falsy.accepted, falsy.attempt) == (None, None, None, None)
    assert len(long.program or "") == 32 and len(long.user or "") == 256
    assert long.password == "p" * MAX_PROMPT_PASSWORD and long.attempt is None
    assert (odd.program, odd.attempt, odd.channel, odd.password) == ("sudo", None, None, None)
    assert huge.attempt is None and huge.accepted is None
    # nothing crashes downstream
    assert render_text(session) and dumps(to_dict(session))
    assert c.classify(session).flags.count("privilege_attempt") == 1
    result = invoke(A, "--log", str(log))
    assert result.exit_code == 0, result.output
    assert invoke(A, "--json", "--log", str(log)).exit_code == 0


# --- the report section ---------------------------------------------------------------------


def test_text_section():
    text = render_text(session_a())
    assert "Password prompts (4 attempt(s))" in text
    assert text.index("Flags:") < text.index("Password prompts") < text.index("Commands (")
    summary = text.split("Password prompts (4 attempt(s))\n", 1)[1].splitlines()[0]
    assert summary == (
        "  sudo: 2 attempt(s), 1 accepted; su: 1 attempt(s), none accepted; "
        "mysql: 1 attempt(s), 1 accepted"
    )
    rows = rows_of(text)
    assert [r.split()[:6] for r in rows] == [
        ["+7.00s", "0", "sudo", "deploy", "1", "no"],
        ["+9.00s", "0", "sudo", "deploy", "2", "yes"],
        ["+22.00s", "0", "su", "root", "1", "no"],
        ["+31.00s", "0", "mysql", "root", "1", "yes"],
    ]
    assert rows[0].endswith(" hunter2") and rows[2].endswith(" toor")
    assert rows[3].endswith(" (empty)")  # only Enter was pressed


def test_section_after_honeytokens():
    events = [
        *prompt_events(),
        ev("mirage.honeytoken.triggered", 9.001, A, channel_id=0, token="deploy_password",
           how="sudo", accepted=True, where=["/home/deploy/notes.txt"], user="deploy"),
    ]  # fmt: skip
    session = build_sessions(events)[A]
    (token,) = session.honeytokens
    assert (token.how, token.accepted, token.user) == ("sudo", True, "deploy")
    text = render_text(session)
    assert text.index("Honeytokens (") < text.index("Password prompts (") < text.index("Commands")
    row = next(x for x in text.splitlines() if "deploy_password" in x)
    assert " sudo " in row and " yes " in row
    assert to_dict(session)["honeytokens"]["events"][0]["how"] == "sudo"


def test_no_section_without_prompts():
    session = build_sessions(bot_events(D))[D]
    assert "Password prompts" not in render_text(session)
    assert to_dict(session)["prompts"] == []


def test_json_shape():
    data = json.loads(dumps(to_dict(session_a())))
    assert data["prompts"][:2] == [
        {
            "timestamp": iso(7),
            "channel_id": 0,
            "program": "sudo",
            "user": "deploy",
            "attempt": 1,
            "accepted": False,
            "password": "hunter2",
        },
        {
            "timestamp": iso(9),
            "channel_id": 0,
            "program": "sudo",
            "user": "deploy",
            "attempt": 2,
            "accepted": True,
            "password": "deploy",
        },
    ]
    assert [p["program"] for p in data["prompts"]] == ["sudo", "sudo", "su", "mysql"]
    assert data["prompts"][3]["password"] == ""
    assert "privilege_attempt" in data["classification"]["flags"]


def test_long_password_is_truncated_in_text_only():
    password = "A" * 100
    events = [*shell(A), prompt(3, "sudo", "deploy", password, False, 1)]
    session = build_sessions(events)[A]
    (row,) = rows_of(render_text(session))
    assert row.endswith(" " + "A" * 40 + ELLIPSIS) and "A" * 41 not in row
    assert to_dict(session)["prompts"][0]["password"] == password  # JSON keeps it all


# --- hostile logs ---------------------------------------------------------------------------

HOSTILE = "\x1b[2J\x1b]0;pwn\x07"


def test_attacker_text_is_escaped(tmp_path):
    events = [
        *shell(A),
        prompt(3, f"sudo{HOSTILE}", f"root{HOSTILE}\nFAKE", f"pw{HOSTILE}\r\nVerdict: HUMAN",
               True, 1),
    ]  # fmt: skip
    session = build_sessions(events)[A]
    text = render_text(session)
    out = dumps(to_dict(session))
    for rendered in (text, out):
        assert "\x1b" not in rendered and "\x07" not in rendered and "\r" not in rendered
    assert "\nVerdict: HUMAN" not in text and "\nFAKE" not in text
    (row,) = rows_of(text)
    assert "sudo\\x1b" in row and "root\\x1b" in row and "pw\\x1b" in row
    assert "sudo\\x1b" in text.split("Password prompts (1 attempt(s))\n", 1)[1].splitlines()[0]
    assert json.loads(out)["prompts"][0]["password"] == f"pw{HOSTILE}\r\nVerdict: HUMAN"
    log = write_log(tmp_path / "h.json", events)
    for args in ((A, "--log", str(log)), (A, "--json", "--log", str(log))):
        result = invoke(*args)
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\x07" not in result.output


def test_prompt_list_is_bounded():
    events = [*shell(A)]
    events += [prompt(2 + i / 100, "sudo", "deploy", f"p{i}", False, 1 + i % 3)
               for i in range(MAX_ITEMS + 500)]  # fmt: skip
    session = build_sessions(events)[A]
    assert len(session.prompts) == MAX_ITEMS
    text = render_text(session)
    assert f"Password prompts ({MAX_ITEMS} attempt(s))" in text
    assert f"... {MAX_ITEMS - 200} more" in text
    assert len(to_dict(session)["prompts"]) == MAX_ITEMS


def test_summary_of_many_programs_is_bounded():
    events = [*shell(A)]
    events += [prompt(2 + i, f"prog{i}", "u", "p", False, 1) for i in range(12)]
    text = render_text(build_sessions(events)[A])
    summary = text.split("Password prompts (12 attempt(s))\n", 1)[1].splitlines()[0]
    assert summary.count("attempt(s)") == 8 and summary.endswith("; +4 more program(s)")


# --- the flag -------------------------------------------------------------------------------


def test_privilege_attempt_flag():
    assert "privilege_attempt" in c.classify(session_a()).flags
    for program, flagged in (("sudo", True), ("su", True), ("mysql", False)):
        events = [*shell(A), prompt(3, program, "root", "x", False, 1)]
        session = build_sessions(events)[A]
        assert extract(session).privilege_attempt is flagged
        assert ("privilege_attempt" in c.classify(session).flags) is flagged
    assert "privilege_attempt" not in c.classify(build_sessions(bot_events(D))[D]).flags


def test_prompts_do_not_change_label_or_rules():
    # a human session with keystrokes (R2 human): prompt events change nothing but the flag
    base = human_events()
    with_prompts = [
        *base,
        *[ev(PROMPT, 30 + i, channel_id=0, program="sudo", user="root", password="p" * 50,
             accepted=False, attempt=i + 1) for i in range(3)],
    ]  # fmt: skip
    plain = c.classify(build_sessions(base)["s1"])
    flagged = c.classify(build_sessions(with_prompts)["s1"])
    assert flagged.label == plain.label and flagged.rules == plain.rules
    assert flagged.scores == plain.scores
    assert flagged.rule("R2") == plain.rule("R2") and plain.rule("R2").verdict == c.HUMAN
    assert flagged.flags == (*plain.flags, "privilege_attempt")
    before, after = extract(build_sessions(base)["s1"]), extract(build_sessions(with_prompts)["s1"])
    assert (after.typed_chars, after.small_chars, after.backspaces) == (
        before.typed_chars, before.small_chars, before.backspaces
    )  # fmt: skip


# --- Cowrie logs ----------------------------------------------------------------------------


def test_cowrie_fixture_is_unaffected():
    sessions = build_sessions(read_events(COWRIE_SAMPLE))
    assert sessions
    for session in sessions.values():
        assert session.prompts == []
        assert "privilege_attempt" not in c.classify(session).flags
        assert "Password prompts" not in render_text(session)
        assert to_dict(session)["prompts"] == []
        assert session.program_inputs == []
        assert "Program input" not in render_text(session)
        assert to_dict(session)["program_inputs"] == []


# --- program input (mysql>) -----------------------------------------------------------------

PROGRAM_INPUT = "mirage.program.input"


def program_line(t: float, text: str, program: str = "mysql", session: str = A) -> dict:
    return ev(PROGRAM_INPUT, t, session, channel_id=0, program=program, input=text)


def mysql_events() -> list[dict]:
    """``mysql -u root -p`` accepted, then three lines typed at the ``mysql>`` prompt."""
    return [
        *shell(A),
        *line(30, 0, "mysql -u root -p", 2000, session=A),
        prompt(31, "mysql", "root", "", True, 1),
        program_line(33, "show databases;"),
        program_line(35.5, "use shopfront;"),
        program_line(38, "select * from users;"),
        ev("cowrie.session.closed", 40, A, duration=40.0),
    ]


def program_rows(text: str) -> list[str]:
    section = text.split("Program input (", 1)[1].split("\n\n", 1)[0]
    return [x for x in section.splitlines() if x.startswith("  +")]


def test_program_input_is_parsed():
    session = build_sessions(mysql_events())[A]
    assert session.program_inputs == [
        ProgramInput(T0 + 33, 0, "mysql", "show databases;"),
        ProgramInput(T0 + 35.5, 0, "mysql", "use shopfront;"),
        ProgramInput(T0 + 38, 0, "mysql", "select * from users;"),
    ]
    assert [x.input for x in session.commands] == ["mysql -u root -p"]


def test_program_input_malformed_and_bounded(tmp_path):
    bad = [
        {},
        {"program": ["mysql"], "input": 5},
        {"program": "", "input": ""},
        {"program": "m" * 500, "input": "x" * 10_000},
        {"program": "mysql", "input": {"a": 1}, "channel_id": "abc"},
    ]
    events = [*shell(A)]
    for i, fields in enumerate(bad):
        events.append(ev(PROGRAM_INPUT, 2 + i, A, **fields))
    events.append(ev(PROGRAM_INPUT, 20, A, program="mysql", input="x", timestamp="not a time"))
    log = write_log(tmp_path / "bad.json", events)
    session = build_sessions(read_events(log))[A]
    assert len(session.program_inputs) == len(bad)  # the event without a valid time is skipped
    empty, wrong_types, falsy, long, odd = session.program_inputs
    assert (empty.program, empty.input) == (None, None)
    assert (wrong_types.program, wrong_types.input) == (None, None)
    assert (falsy.program, falsy.input) == (None, None)
    assert long.program == "m" * MAX_PROGRAM_NAME == "m" * 64
    assert long.input == "x" * MAX_PROGRAM_INPUT == "x" * 4096
    assert (odd.program, odd.input, odd.channel) == ("mysql", None, None)
    # nothing crashes downstream
    text = render_text(session)
    assert "Program input (5 line(s))" in text and dumps(to_dict(session))
    assert any(r.endswith(" ?> ") or r.endswith(" ?>") for r in program_rows(text))
    for args in ((A, "--log", str(log)), (A, "--json", "--log", str(log))):
        result = invoke(*args)
        assert result.exit_code == 0, result.output


def test_program_input_list_is_bounded():
    events = [*shell(A)]
    events += [program_line(2 + i / 100, f"select {i};") for i in range(MAX_ITEMS + 500)]
    session = build_sessions(events)[A]
    assert len(session.program_inputs) == MAX_ITEMS
    text = render_text(session)
    assert f"Program input ({MAX_ITEMS} line(s))" in text
    assert len(program_rows(text)) == MAX_SHOWN
    assert f"... {MAX_ITEMS - MAX_SHOWN} more" in text
    assert len(to_dict(session)["program_inputs"]) == MAX_ITEMS


def test_program_input_text_section():
    text = render_text(build_sessions(mysql_events())[A])
    assert "Program input (3 line(s))" in text
    assert text.index("Password prompts (") < text.index("Program input (")
    assert text.index("Program input (") < text.index("Commands (")
    rows = program_rows(text)
    assert [r.split()[:2] for r in rows] == [["+33.00s", "0"], ["+35.50s", "0"], ["+38.00s", "0"]]
    assert rows[0].endswith(" mysql> show databases;")
    assert rows[2].endswith(" mysql> select * from users;")


def test_program_input_long_line_is_truncated_in_text_only():
    query = "select " + "A" * 300
    session = build_sessions([*shell(A), program_line(3, query)])[A]
    (row,) = program_rows(render_text(session))
    assert row.endswith(ELLIPSIS) and "A" * 300 not in row
    assert to_dict(session)["program_inputs"][0]["input"] == query  # JSON keeps it all


def test_program_input_is_escaped(tmp_path):
    events = [*shell(A), program_line(3, f"select 1;{HOSTILE}\r\nVerdict: HUMAN", f"my{HOSTILE}")]
    session = build_sessions(events)[A]
    text = render_text(session)
    out = dumps(to_dict(session))
    for rendered in (text, out):
        assert "\x1b" not in rendered and "\x07" not in rendered and "\r" not in rendered
    assert "\nVerdict: HUMAN" not in text
    (row,) = program_rows(text)
    assert "my\\x1b" in row and "select 1;\\x1b[2J" in row
    data = json.loads(out)["program_inputs"][0]
    assert data["input"] == f"select 1;{HOSTILE}\r\nVerdict: HUMAN"
    assert data["program"] == f"my{HOSTILE}"
    log = write_log(tmp_path / "h.json", events)
    for args in ((A, "--log", str(log)), (A, "--json", "--log", str(log))):
        result = invoke(*args)
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\x07" not in result.output


def test_program_input_json_shape():
    data = json.loads(dumps(to_dict(build_sessions(mysql_events())[A])))
    assert data["program_inputs"] == [
        {"timestamp": iso(33), "channel_id": 0, "program": "mysql", "input": "show databases;"},
        {"timestamp": iso(35.5), "channel_id": 0, "program": "mysql", "input": "use shopfront;"},
        {"timestamp": iso(38), "channel_id": 0, "program": "mysql",
         "input": "select * from users;"},
    ]  # fmt: skip
    assert list(data).index("prompts") + 1 == list(data).index("program_inputs")


def test_program_input_is_not_a_command():
    with_lines = mysql_events()
    without = [e for e in with_lines if e["eventid"] != PROGRAM_INPUT]
    before = extract(build_sessions(without)[A])
    after = extract(build_sessions(with_lines)[A])
    assert after.commands == before.commands == 1
    assert after == before
    assert c.classify(build_sessions(with_lines)[A]) == c.classify(build_sessions(without)[A])
    assert to_dict(build_sessions(with_lines)[A])["features"]["commands"] == 1
