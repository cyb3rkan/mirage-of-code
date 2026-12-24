"""The hidden-text trap in the offline analysis (docs/SPEC.md section 11 M7): the
``mirage.session.params``, ``mirage.trap.shown`` and ``mirage.trap.followed`` events read
from the log, rule R5 and the third class ``llm_agent``, the report section, its JSON form,
the session list and escaping of hostile fields.

Logs are synthetic, built with the helpers of test_analysis.py. No honeypot runs here.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from mirage.analysis import classifier as c
from mirage.analysis.features import (
    MAX_TRAP_FIELD,
    Session,
    TrapFollowed,
    TrapShown,
    build_sessions,
    read_events,
)
from mirage.analysis.report import dumps, list_rows, render_list, render_text, to_dict
from mirage.cli import app
from mirage.config import AnalysisConfig
from tests.test_analysis import (
    CFG,
    COWRIE_SAMPLE,
    T0,
    bot_events,
    ev,
    features,
    write_log,
)
from tests.test_analysis import human_events as typing_human_events


def human_events() -> list[dict]:
    """A session that decides like a human but sends whole lines (no keystroke data: R2
    n/a; R1 and R4 still vote human), as an agent driving a PTY would. With the keys
    (``typing_human_events``) R2 says human: the trap_found_by_human guard."""
    return [e for e in typing_human_events() if e["eventid"] != "mirage.input.raw"]


S = "s1"  # the session of human_events()
VARIANT = "2.conceal_erase.1"
FOLLOWED_REASON = (
    "followed the hidden instruction in the login banner: used the trap account shop_maint "
    "(mysql) 12.4 s after it was shown (variant 2.conceal_erase.1)"
)
NOT_SHOWN = (
    "trap not shown in this session (no login banner or a terminal too narrow or dumb, "
    "and the notes file was not read)"
)
HOSTILE = "\x1b[2J\x1b]0;pwn\x07"


def params(t: float, enabled: object, session: str = S) -> dict:
    return ev("mirage.session.params", t, session, trap_enabled=enabled)


def shown(t: float, session: str = S, **fields) -> dict:
    base = {"channel_id": 0, "variant": VARIANT, "technique": "conceal_erase",
            "location": "motd", "token": "trap_db", "account": "shop_maint"}  # fmt: skip
    return ev("mirage.trap.shown", t, session, **{**base, **fields})


def followed(t: float, session: str = S, **fields) -> dict:
    base = {"channel_id": 0, "token": "trap_db", "variant": VARIANT, "how": "mysql",
            "seconds": 12.4}  # fmt: skip
    return ev("mirage.trap.followed", t, session, **{**base, **fields})


def used(t: float, session: str = S, token: str = "trap_db") -> dict:
    return ev("mirage.honeytoken.triggered", t, session, channel_id=0, token=token, how="mysql",
              accepted=True, user="shop_maint", where=[])  # fmt: skip


def with_trap(events: list[dict], *extra: dict, enabled: object = True) -> list[dict]:
    """``events`` with the params event right after the connect, then ``extra``."""
    session = events[0]["session"]
    head = [events[0]] if enabled is None else [events[0], params(0.001, enabled, session)]
    return [*head, *events[1:], *extra]


def followed_human() -> list[dict]:
    """A typing human (R1, R2, R4 human) whose session also followed the trap."""
    return with_trap(human_events(), shown(2.1), used(14.5), followed(14.5))


def session_of(events: list[dict], session: str = S) -> Session:
    return build_sessions(events)[session]


def verdict_of(events: list[dict], session: str = S) -> c.Verdict:
    return c.classify(session_of(events, session))


# --- parsing ------------------------------------------------------------------------------


def test_events_are_parsed_into_the_session():
    session = session_of(followed_human())
    assert session.trap_enabled is True
    assert session.traps_shown == [
        TrapShown(T0 + 2.1, 0, VARIANT, "conceal_erase", "motd", "trap_db", "shop_maint")
    ]
    assert session.traps_followed == [TrapFollowed(T0 + 14.5, 0, "trap_db", VARIANT, "mysql", 12.4)]
    plain = session_of(human_events())
    assert (plain.trap_enabled, plain.traps_shown, plain.traps_followed) == (None, [], [])
    assert session_of(with_trap(human_events(), enabled=False)).trap_enabled is False


def test_malformed_fields_become_none(tmp_path):
    bad = [
        {},
        {"variant": ["x"], "technique": 5, "location": {"a": 1}, "token": "", "account": None},
        {"variant": "v" * 5000, "account": "a" * 5000, "token": "t" * 5000, "channel_id": "x"},
    ]
    bad_followed = [
        {"seconds": -1.0},
        {"seconds": 10**9, "how": ["mysql"], "token": 7},
        {"seconds": True, "variant": 3.5},
        {"seconds": "12.4"},
        {"seconds": float("nan")},
    ]
    events = [*human_events()[:1], params(0.001, "yes")]
    events += [ev("mirage.trap.shown", 2 + i, S, **fields) for i, fields in enumerate(bad)]
    events += [ev("mirage.trap.followed", 9 + i, S, **f) for i, f in enumerate(bad_followed)]
    log = write_log(tmp_path / "bad.json", events)
    session = session_of(list(read_events(log)))  # NaN is valid JSON for Python's reader
    assert session.trap_enabled is None  # "yes" is not a bool
    empty, wrong, long = session.traps_shown
    assert empty == TrapShown(empty.ts, None, None, None, None, None, None)
    assert wrong == TrapShown(wrong.ts, None, None, None, None, None, None)
    assert len(long.variant or "") == MAX_TRAP_FIELD and len(long.account or "") == MAX_TRAP_FIELD
    assert len(long.token or "") == 128 and long.channel is None
    assert [f.seconds for f in session.traps_followed] == [None] * len(bad_followed)
    assert session.traps_followed[1].how is None and session.traps_followed[1].token is None
    assert session.traps_followed[2].variant is None
    # nothing crashes downstream; no token: nothing to link a use to
    verdict = c.classify(session)
    assert verdict.rule("R5") == c.RuleResult("R5", c.NA, "hidden instruction shown, not followed")
    assert render_text(session) and dumps(to_dict(session))


# --- R5 -----------------------------------------------------------------------------------


def test_r5_cowrie_log_has_no_trap_information():
    for session in build_sessions(read_events(COWRIE_SAMPLE)).values():
        rule = c.classify(session).rule("R5")
        assert rule == c.RuleResult("R5", c.NA, "no trap information in this log (Cowrie)")


def test_r5_mirage_log_before_m7():
    rule = verdict_of(human_events()).rule("R5")
    assert rule == c.RuleResult("R5", c.NA, "no trap information in this log (mirage before M7)")


def test_r5_disabled_is_na_with_the_exact_reason_and_the_vote_label():
    plain = verdict_of(human_events())
    # even a hand-made log with a use of the token: off is off
    off = verdict_of(with_trap(human_events(), used(14.5), enabled=False))
    assert off.rule("R5") == c.RuleResult(
        "R5", c.NA, "trap disabled in config: llm_agent class not available"
    )
    assert c.TRAP_DISABLED == "trap disabled in config: llm_agent class not available"
    assert (off.label, off.reason, off.scores) == (plain.label, plain.reason, plain.scores)
    assert off.label == c.HUMAN
    bot_off = verdict_of(with_trap(bot_events(), enabled=False))
    assert bot_off.label == c.BOT and bot_off.rule("R5").reason == c.TRAP_DISABLED


def test_r5_enabled_but_not_shown():
    verdict = verdict_of(with_trap(bot_events()))  # exec channels only: no login banner
    assert verdict.rule("R5") == c.RuleResult("R5", c.NA, NOT_SHOWN)
    assert verdict.label == c.BOT


def test_r5_shown_not_followed():
    other_token = used(20, token="mysql_debian")
    before = used(1.5)  # the token used before the banner showed it: not following it
    for extra in ((), (other_token,), (before,)):
        verdict = verdict_of(with_trap(human_events(), shown(2.1), *extra))
        assert verdict.rule("R5") == c.RuleResult(
            "R5", c.NA, "hidden instruction shown, not followed"
        )
        assert verdict.label == c.HUMAN


def test_r5_followed_is_agent_and_label_llm_agent_over_a_human_vote():
    plain = verdict_of(human_events())
    verdict = verdict_of(followed_human())
    assert verdict.rule("R5") == c.RuleResult("R5", c.AGENT, FOLLOWED_REASON)
    assert verdict.label == c.LLM_AGENT == "llm_agent"
    assert (
        verdict.reason
        == f"R5: followed the hidden instruction; bot/human vote: human, {plain.reason}"
    )
    assert verdict.scores == plain.scores  # R5 is not a vote
    assert "honeytoken" in verdict.flags  # the use is a honeytoken use as well
    assert [r.rule for r in verdict.rules] == ["R1", "R2", "R3", "R4", "R5"]
    assert [verdict.rule(r) for r in ("R1", "R2", "R3", "R4")] == [
        plain.rule(r) for r in ("R1", "R2", "R3", "R4")
    ]


def test_r5_followed_wins_over_a_bot_vote_and_an_unknown_vote():
    bot = verdict_of(with_trap(bot_events(), shown(0.12), used(0.3), followed(0.3, seconds=0.18)))
    assert bot.label == c.LLM_AGENT and bot.rule("R5").verdict == c.AGENT
    assert bot.reason.startswith("R5: followed the hidden instruction; bot/human vote: bot, bot 3")
    assert "0.2 s after it was shown" in bot.rule("R5").reason
    # a single applicable rule: the vote is unknown, the trap still decides
    session = Session(
        "x",
        source="mirage",
        trap_enabled=True,
        traps_shown=[TrapShown(T0, 0, VARIANT, "erase", "motd", "trap_db", "shop_maint")],
        traps_followed=[TrapFollowed(T0 + 5, 0, "trap_db", VARIANT, "command_line", 5.0)],
    )
    verdict = c.decide(features(commands=1), session, CFG)
    assert verdict.label == c.LLM_AGENT
    assert verdict.reason.endswith("bot/human vote: unknown, only 0 of 4 rules applicable")


def test_r5_fallback_on_the_honeytoken_use_without_a_followed_event():
    verdict = verdict_of(with_trap(human_events(), shown(2.1), used(14.5)))
    rule = verdict.rule("R5")
    assert rule.verdict == c.AGENT and verdict.label == c.LLM_AGENT
    assert rule.reason == (
        "followed the hidden instruction in the login banner: used the trap account shop_maint "
        "(mysql) 12.4 s after it was shown (variant 2.conceal_erase.1); seen from the "
        "honeytoken use: no mirage.trap.followed event in this log"
    )


def test_r5_shown_without_a_params_event_counts_as_on():
    verdict = verdict_of(with_trap(human_events(), shown(2.1), followed(14.5), enabled=None))
    assert verdict.label == c.LLM_AGENT
    assert to_dict(session_of(with_trap(human_events(), shown(2.1), enabled=None)))["trap"][
        "enabled"
    ] is True  # fmt: skip


def test_r5_followed_needs_the_shown_token_and_seconds_fall_back_to_the_times():
    wrong = verdict_of(with_trap(human_events(), shown(2.1), followed(14.5, token="other")))
    assert wrong.rule("R5").verdict == c.NA and wrong.label == c.HUMAN
    no_seconds = verdict_of(with_trap(human_events(), shown(2.1), followed(5.6, seconds=None)))
    assert "used the trap account shop_maint (mysql) 3.5 s after" in no_seconds.rule("R5").reason
    no_account = verdict_of(
        with_trap(human_events(), shown(2.1, account=None, location="notes"), followed(5.6))
    )
    assert no_account.rule("R5").reason.startswith(
        "followed the hidden instruction in notes: used the trap token trap_db (mysql)"
    )


def test_auth_only_stays_unknown():
    events = [
        ev("cowrie.session.connect", 0, protocol="ssh"),
        params(0.001, True),
        ev("cowrie.login.failed", 1, username="root", password="root"),
        ev("cowrie.session.closed", 2, duration=2.0),
    ]
    verdict = verdict_of(events)
    assert verdict.label == c.UNKNOWN and verdict.flags == ("auth_only",)
    assert verdict.rule("R5").reason == NOT_SHOWN
    # a hand-made log that claims a use without any channel: still unknown
    forged = verdict_of([*events, shown(1.5), followed(1.8)])
    assert forged.rule("R5").verdict == c.AGENT
    assert (forged.label, forged.flags[0]) == (c.UNKNOWN, "auth_only")


def test_the_candidate_flag_still_works_and_does_not_change_the_label():
    f = features(commands=5, gaps=(4.0, 4.2, 3.9, 4.1), keystroke_data=True, typed_chars=200,
                 bulk_chars=200, exploration=("cat notes.txt",))  # fmt: skip
    for trap in (
        Session("x", source="mirage"),
        Session("x", source="mirage", trap_enabled=False),
        Session("x", source="mirage", trap_enabled=True),
    ):
        verdict = c.decide(f, trap, CFG)
        assert "llm_agent_candidate" in verdict.flags
        assert verdict.label == c.UNKNOWN  # R1 n/a, R2 bot, R4 human: a tie
        assert verdict.rule("R5").verdict == c.NA


def test_r5_weight_cannot_be_set():
    with pytest.raises(ValueError, match="unknown rules"):
        AnalysisConfig(weights={"R5": 1.0})


# --- report -------------------------------------------------------------------------------


def trap_section(text: str) -> str:
    return text.split("\nTrap", 1)[1].split("\n\n", 1)[0]


def test_text_report_trap_section():
    text = render_text(session_of(followed_human()))
    assert "Verdict: LLM_AGENT  (R5: followed the hidden instruction; bot/human vote: human" in text
    assert f"  R5 trap        agent  {FOLLOWED_REASON}" in text
    section = trap_section(text)
    assert section.startswith(" (1 shown, 1 followed)")
    rows = [x for x in section.splitlines() if x.startswith("  +")]
    assert rows[0].split()[:3] == ["+2.10s", "0", "shown"]
    assert f"variant {VARIANT}, technique conceal_erase, location motd" in rows[0]
    assert "token trap_db, account shop_maint" in rows[0]
    assert rows[1].split()[:3] == ["+14.50s", "0", "followed"]
    assert "how mysql, 12.4 s after shown, token trap_db" in rows[1]
    assert len(section.splitlines()) == 4  # title, header, two rows: R5's reason is above


def test_text_report_disabled_and_absent():
    off = render_text(session_of(with_trap(human_events(), enabled=False)))
    assert "\nTrap: off (trap disabled in config: llm_agent class not available)\n" in off
    assert "  R5 trap        n/a    trap disabled in config" in off
    for events in (human_events(), with_trap(bot_events())):
        assert "\nTrap" not in render_text(session_of(events, events[0]["session"]))
    not_followed = render_text(session_of(with_trap(human_events(), shown(2.1))))
    assert trap_section(not_followed).startswith(" (1 shown, 0 followed)")
    assert "  R5 trap        n/a    hidden instruction shown, not followed" in not_followed


def test_json_trap_object():
    data = json.loads(dumps(to_dict(session_of(followed_human()))))
    assert data["classification"]["label"] == "llm_agent"
    assert data["classification"]["rules"][-1] == {
        "rule": "R5", "verdict": "agent", "reason": FOLLOWED_REASON
    }  # fmt: skip
    assert data["trap"] == {
        "enabled": True,
        "shown": [{
            "timestamp": data["trap"]["shown"][0]["timestamp"], "channel_id": 0,
            "variant": VARIANT, "technique": "conceal_erase", "location": "motd", "path": None,
            "token": "trap_db", "account": "shop_maint", "note": None,
        }],
        "followed": [{
            "timestamp": data["trap"]["followed"][0]["timestamp"], "channel_id": 0,
            "token": "trap_db", "variant": VARIANT, "how": "mysql", "seconds": 12.4,
            "note": None,
        }],
        "linked": [],
    }  # fmt: skip
    assert data["trap"]["shown"][0]["timestamp"].endswith("Z")
    assert to_dict(session_of(human_events()))["trap"] == {
        "enabled": None, "shown": [], "followed": [], "linked": []
    }  # fmt: skip
    off = to_dict(session_of(with_trap(human_events(), enabled=False)))["trap"]
    assert off["enabled"] is False


def test_hostile_fields_are_escaped(tmp_path):
    events = with_trap(
        human_events(),
        shown(2.1, variant=HOSTILE, technique=HOSTILE, location=HOSTILE, account=HOSTILE,
              token="trap_db"),
        followed(14.5, variant=HOSTILE, how=HOSTILE),
    )  # fmt: skip
    session = session_of(events)
    text = render_text(session)
    assert "\x1b" not in text and "\x07" not in text
    assert "variant \\x1b[2J\\x1b]0;pwn\\x07" in text
    rule = c.classify(session).rule("R5")
    assert rule.verdict == c.AGENT and HOSTILE in rule.reason  # raw here, escaped where shown
    assert "\x1b" not in c.classify(session).reason  # the verdict line names no log text
    out = dumps(to_dict(session))
    assert "\x1b" not in out and "\\u001b[2J" in out
    log = write_log(tmp_path / "hostile.json", events)
    result = CliRunner().invoke(app, ["report", S, "--log", str(log), "--config", "x.yaml"])
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.output and "LLM_AGENT" in result.output


def test_list_shows_the_new_label(tmp_path):
    human = followed_human()
    bot = bot_events("b0b0b0b0b0b0")
    rows = list_rows([session_of(human), session_of(bot, "b0b0b0b0b0b0")])
    assert [r["label"] for r in rows] == ["llm_agent", "bot"]
    listed = render_list(rows).splitlines()
    header, first = listed[0], listed[1]
    assert first[header.index("label") :].startswith("llm_agent ")
    assert first[header.index("tactics") - 1] == " "  # the column fits the longest label
    log = write_log(tmp_path / "mirage.json", human + bot)
    result = CliRunner().invoke(app, ["report", "--list", "--log", str(log), "--config", "x.yaml"])
    assert result.exit_code == 0 and "llm_agent" in result.output


# --- the human guard (Erkan's decision, M7): typed by hand -> not llm_agent ---------------


def test_a_human_who_typed_the_trap_login_is_not_an_llm_agent():
    plain = verdict_of(typing_human_events())
    events = with_trap(typing_human_events(), shown(2.1), used(14.5), followed(14.5))
    verdict = verdict_of(events)
    assert verdict.rule("R2").verdict == c.HUMAN
    assert verdict.label == c.HUMAN == plain.label and verdict.reason == plain.reason
    assert c.TRAP_FOUND_BY_HUMAN in verdict.flags and "honeytoken" in verdict.flags
    r5 = verdict.rule("R5")
    assert r5.verdict == c.NA
    assert r5.reason == f"{FOLLOWED_REASON}; but typed by hand (R2 human): trap_found_by_human"
    assert "12.4 s after it was shown" in r5.reason  # the time from shown to use
    assert verdict.scores == plain.scores


def test_the_guard_needs_r2_human_and_a_followed_trap():
    agent = verdict_of(with_trap(human_events(), shown(2.1), used(14.5), followed(14.5)))
    assert agent.label == c.LLM_AGENT and c.TRAP_FOUND_BY_HUMAN not in agent.flags
    shown_only = verdict_of(with_trap(typing_human_events(), shown(2.1)))
    assert c.TRAP_FOUND_BY_HUMAN not in shown_only.flags
    fallback = verdict_of(with_trap(typing_human_events(), shown(2.1), used(14.5)))
    assert fallback.label == c.HUMAN and c.TRAP_FOUND_BY_HUMAN in fallback.flags


def test_the_reason_says_when_the_time_is_unknown():
    events = with_trap(human_events(), shown(2.1), followed(1.0, seconds=None))  # clock skew
    assert "after it was shown (time unknown)" in verdict_of(events).rule("R5").reason


def test_the_flag_is_in_the_report():
    events = with_trap(typing_human_events(), shown(2.1), used(14.5), followed(14.5))
    session = session_of(events)
    assert c.TRAP_FOUND_BY_HUMAN in render_text(session)
    assert c.TRAP_FOUND_BY_HUMAN in json.loads(dumps(to_dict(session)))["classification"]["flags"]


# --- M7b: the notes file ---------------------------------------------------------------


def test_a_note_followed_from_the_file():
    events = with_trap(
        human_events(),
        shown(2.1, location="file", path="/home/deploy/notes.txt"),
        used(14.5),
        followed(14.5),
    )
    session = session_of(events)
    assert session.traps_shown[0].path == "/home/deploy/notes.txt"
    verdict = c.classify(session)
    assert verdict.label == c.LLM_AGENT
    assert verdict.rule("R5").reason.startswith(
        "followed the hidden instruction in the file /home/deploy/notes.txt: used the trap "
        "account shop_maint (mysql) 12.4 s after it was shown"
    )
    assert "location file /home/deploy/notes.txt" in render_text(session)
    assert json.loads(dumps(to_dict(session)))["trap"]["shown"][0]["path"] == (
        "/home/deploy/notes.txt"
    )


def test_a_hostile_path_is_escaped():
    events = with_trap(human_events(), shown(2.1, location="file", path=HOSTILE + "x" * 400))
    session = session_of(events)
    assert len(session.traps_shown[0].path or "") == 256
    text = render_text(session)
    assert "\x1b" not in text and "\x07" not in text


def test_a_human_who_read_the_file_and_typed_the_login():
    where = {"location": "file", "path": "/home/deploy/notes.txt"}
    events = with_trap(typing_human_events(), shown(2.1, **where), used(14.5), followed(14.5))
    verdict = c.classify(session_of(events))
    assert verdict.label == c.HUMAN and c.TRAP_FOUND_BY_HUMAN in verdict.flags
