"""Rule-based, explained attacker classification (docs/SPEC.md §7, B3, B5).

Each rule returns ``bot``, ``human`` or ``n/a`` with a reason. ``n/a`` counts for
nobody. Fewer than two applicable rules, or a tie, gives ``unknown``. A session that
never opened a shell or exec channel is ``unknown`` with the ``auth_only`` flag.

R1 timing between input lines, R2 keystroke dynamics (PTY only), R3 client banner,
R4 behaviour vote ``bot`` or ``human``. R5 trap (M7) is not a vote: it says ``agent``
when the session followed the hidden instruction of the login banner (used the trap's
honeytoken after it was shown), and then the label is ``llm_agent`` whatever R1, R3, R4
say; not when R2 says the session typed by hand (flag ``trap_found_by_human``).
Since M7c every connection's note has its own password, named in the log by a note id: a
note shown in session A and used in session B makes both ``agent`` (:class:`TrapLinks`),
unless R2 says that one of the two typed by hand (then both have the flag). The source
address is only a remark in the reason.
R5 is ``n/a`` with its reason otherwise, also when the trap was off (default) or the
log does not say (Cowrie, mirage before M7): then ``llm_agent`` is not available. A
session without a shell or exec channel stays ``unknown``.

Flags: ``auth_only``, ``forwarding_attempt``, ``injection_attempt``,
``honeytoken`` (a honeytoken was used: logged in with, given to mysql, put on a command
line; reading one is not enough), ``privilege_attempt`` (a password typed at a sudo or su
prompt, accepted or not), ``llm_agent_candidate`` (R4 human while R2 or R3 say bot:
decisions that follow the output, typed by a program), ``trap_found_by_human`` (the trap
was followed but R2 says the session, or the one it is linked to, typed by hand: R5 is
then ``n/a`` and the label is the vote's, not ``llm_agent``). Flags never change the label.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from itertools import islice

from mirage.analysis.features import (
    USED,
    Features,
    NoteIndex,
    NoteLink,
    NoteUse,
    Session,
    TrapShown,
    compare_addresses,
    extract,
    note_uses,
    session_notes,
)
from mirage.config import RULES, AnalysisConfig

BOT, HUMAN, NA = "bot", "human", "n/a"
AGENT = "agent"  # R5's verdict (not a vote)
UNKNOWN = "unknown"
LLM_AGENT = "llm_agent"  # the third class (M7)

RULE_NAMES = {
    "R1": "timing",
    "R2": "keystrokes",
    "R3": "client",
    "R4": "behaviour",
    "R5": "trap",
}
TRAP_DISABLED = "trap disabled in config: llm_agent class not available"
TRAP_FOUND_BY_HUMAN = "trap_found_by_human"  # flag: R5 followed, R2 human
_LOCATIONS = {"motd": "in the login banner"}  # TrapShown.location -> where, in words
MAX_LINKED = 200  # linked sessions whose R2 is looked at, per session


@dataclass(frozen=True, slots=True)
class RuleResult:
    rule: str
    verdict: str  # bot | human | n/a; R5: agent | n/a
    reason: str


@dataclass(frozen=True, slots=True)
class Verdict:
    label: str  # bot | human | unknown | llm_agent
    reason: str
    rules: tuple[RuleResult, ...]
    flags: tuple[str, ...]
    scores: dict[str, float] = field(default_factory=dict)

    def rule(self, name: str) -> RuleResult:
        return next(r for r in self.rules if r.rule == name)


class TrapLinks:
    """The trap notes of a whole log, and R2 of the sessions they link (computed when a
    linked session needs it, once per session)."""

    def __init__(
        self,
        notes: NoteIndex,
        sessions: Mapping[str, Session],
        cfg: AnalysisConfig | None = None,
    ) -> None:
        """``sessions``: complete ones (:func:`~mirage.analysis.features.build_sessions`),
        at least those of :func:`linked_ids`; one that is missing counts as not typed by
        hand."""
        self.notes = notes
        self._sessions = sessions
        self._cfg = cfg or AnalysisConfig()
        self._by_hand: dict[str, bool] = {}

    def typed_by_hand(self, session_id: str) -> bool:
        known = self._by_hand.get(session_id)
        if known is None:
            session = self._sessions.get(session_id)
            known = False
            if session is not None:
                f = extract(session, bulk_chunk_chars=self._cfg.r2_bulk_chunk_chars)
                known = r2_keystrokes(f, session, self._cfg).verdict == HUMAN
            self._by_hand[session_id] = known
        return known

    def remember(self, session_id: str, by_hand: bool) -> None:
        self._by_hand[session_id] = by_hand


def _links(session: Session, notes: NoteIndex) -> Iterator[tuple[NoteLink, NoteUse, str]]:
    """The uses that link ``session`` to another one, with the other one's id: notes of
    other sessions it used, then its own notes used by others."""
    for note, use in note_uses(session).items():
        link = notes.get(note)
        if link is not None and link.shown_in not in (None, session.id):
            yield link, use, link.shown_in or ""
    for note in dict.fromkeys(t.note for t in session.traps_shown if t.note is not None):
        link = notes.get(note)
        if link is not None and link.shown_in == session.id:
            for other, use in link.uses.items():
                if other != session.id:
                    yield link, use, other


def linked_ids(session: Session, notes: NoteIndex) -> list[str]:
    """The sessions whose R2 decides with this one's: everyone who was shown or used one of
    its notes, also when they are linked through a third session or the one that showed the
    note is not in the log (at most :data:`MAX_LINKED`)."""

    def others() -> Iterator[str]:
        for note in sorted(session_notes(session)):
            link = notes.get(note)
            if link is not None:
                yield from (i for i in (link.shown_in, *link.uses) if i not in (None, session.id))

    return list(dict.fromkeys(islice(others(), MAX_LINKED)))


def _seconds(value: float) -> str:
    return f"{value:.2f} s" if value < 10 else f"{value:.0f} s"


def r1_timing(f: Features, cfg: AnalysisConfig) -> RuleResult:
    if f.commands == 0:
        return RuleResult("R1", NA, "no command was run")
    if f.commands == 1:
        # an exec-only session is R4's evidence; counted once
        return RuleResult("R1", NA, "a single command line: no gap to measure")
    median = f.median_gap
    assert median is not None  # noqa: S101 - two or more lines
    gaps = len(f.gaps)
    if median < cfg.r1_bot_median_seconds:
        return RuleResult(
            "R1",
            BOT,
            f"median gap between {f.commands} command lines {_seconds(median)} "
            f"(< {cfg.r1_bot_median_seconds:g} s)",
        )
    if median > cfg.r1_human_median_seconds:
        cv = f.gap_cv
        if gaps >= 2 and cv is not None and cv >= cfg.r1_human_min_cv:
            return RuleResult(
                "R1",
                HUMAN,
                f"median gap {_seconds(median)} (> {cfg.r1_human_median_seconds:g} s) "
                f"and variable (cv {cv:.2f})",
            )
        if gaps < 2:
            return RuleResult(
                "R1", NA, f"one gap of {_seconds(median)}: too few to judge its variability"
            )
        return RuleResult(
            "R1",
            NA,
            f"median gap {_seconds(median)} but regular (cv {cv:.2f} "
            f"< {cfg.r1_human_min_cv:g}): paced by a program?",
        )
    return RuleResult(
        "R1",
        NA,
        f"median gap {_seconds(median)} between {cfg.r1_bot_median_seconds:g} "
        f"and {cfg.r1_human_median_seconds:g} s",
    )


def r2_keystrokes(f: Features, session: Session, cfg: AnalysisConfig) -> RuleResult:
    if not f.keystroke_data:
        if session.source != "mirage":
            return RuleResult("R2", NA, "no keystroke data in this log (Cowrie)")
        return RuleResult("R2", NA, "no PTY: no keystroke data")
    typed = f.typed_chars
    pasted = f"; {f.paste_chunks} bracketed paste(s) set aside" if f.paste_chunks else ""
    if typed < cfg.r2_min_typed_chars:
        if f.paste_chunks:
            return RuleResult(
                "R2", NA, f"input was pasted (bracketed paste): a human may paste{pasted}"
            )
        return RuleResult("R2", NA, f"only {typed} characters typed")
    corrections = f.backspaces + f.arrows
    extras = []
    if f.backspaces:
        extras.append(f"{f.backspaces} backspace(s)")
    if f.arrows:
        extras.append(f"{f.arrows} arrow key(s)")
    if f.tabs:
        extras.append(f"{f.tabs} Tab(s)")
    if f.resizes:
        extras.append(f"{f.resizes} window resize(s)")
    bulk_share = f.bulk_chars / typed
    small_share = f.small_chars / typed
    if bulk_share >= cfg.r2_bot_bulk_share and not (corrections or f.tabs or f.resizes):
        return RuleResult(
            "R2",
            BOT,
            f"{bulk_share:.0%} of {typed} typed characters arrived in pieces of "
            f"{cfg.r2_bulk_chunk_chars}+ without bracketed paste, no correction{pasted}",
        )
    variable = f.key_delta_cv is not None and f.key_delta_cv >= cfg.r2_human_min_key_cv
    if small_share >= cfg.r2_human_small_share and (extras or variable):
        if variable:
            extras.append(f"variable key timing (cv {f.key_delta_cv:.2f})")
        return RuleResult(
            "R2",
            HUMAN,
            f"{small_share:.0%} of {typed} characters typed key by key; "
            + ", ".join(extras)
            + pasted,
        )
    return RuleResult(
        "R2",
        NA,
        f"mixed input: {small_share:.0%} key by key, {bulk_share:.0%} in large pieces"
        + (", " + ", ".join(extras) if extras else "")
        + pasted,
    )


def client_library(version: str | None, cfg: AnalysisConfig) -> str | None:
    if not version:
        return None
    lowered = version.lower()
    return next((lib for lib in cfg.client_libraries if lib.lower() in lowered), None)


def r3_client(session: Session, cfg: AnalysisConfig) -> RuleResult:
    version = session.client_version
    if not version:
        return RuleResult("R3", NA, "no client banner logged")
    if not version.startswith("SSH-"):
        return RuleResult("R3", BOT, "not an SSH client banner (a protocol probe)")
    if version in cfg.client_bot_banners:
        return RuleResult("R3", BOT, "banner of a known bot posing as an interactive client")
    library = client_library(version, cfg)
    if library is not None:
        return RuleResult("R3", BOT, f"SSH library client ({library})")
    return RuleResult("R3", NA, "interactive client (not a known SSH library)")


def r4_behaviour(f: Features, cfg: AnalysisConfig) -> RuleResult:
    if f.commands == 0:
        return RuleResult("R4", NA, "no command was run")
    bot = []
    payload = (
        f.first_line_commands >= cfg.r4_payload_min_commands
        and f.first_delay is not None
        and f.first_delay <= cfg.r4_payload_within_seconds
    )
    if payload:
        bot.append(
            f"first line chains {f.first_line_commands} commands, "
            f"{_seconds(f.first_delay or 0.0)} after login"
        )
    if f.exec_only:
        bot.append("exec without a PTY")
    human = []
    if f.exploration:
        human.append("follows earlier output: " + "; ".join(f.exploration[:3]))
    if f.retries:
        human.append("corrects a mistyped command: " + "; ".join(f.retries[:3]))
    if human and not payload:
        note = " (over exec)" if f.exec_only else ""
        return RuleResult("R4", HUMAN, "; ".join(human) + note)
    if bot and not human:
        return RuleResult("R4", BOT, "; ".join(bot))
    if bot and human:
        return RuleResult("R4", NA, "mixed: " + "; ".join(bot + human))
    return RuleResult("R4", NA, "no payload chain and no output-driven step")


def r5_trap(session: Session, traps: TrapLinks | None = None) -> RuleResult:
    """The hidden-text trap (docs/SPEC.md §11 M7): ``agent`` when the trap's honeytoken
    was used after the instruction was shown, in this session or (M7c, by its note) in
    another one. ``traps``: the notes of the whole log; None: the other sessions were not
    read. The reason holds log text (variant, account, session ids): it is escaped where
    it is shown, like R4's."""
    if session.trap_enabled is False:
        return RuleResult("R5", NA, TRAP_DISABLED)
    return _own_trap(session) or _linked_trap(session, traps) or _no_trap(session)


def _no_trap(session: Session) -> RuleResult:
    shown = session.traps_shown
    if session.trap_enabled is None and not shown:
        source = "Cowrie" if session.source != "mirage" else "mirage before M7"
        return RuleResult("R5", NA, f"no trap information in this log ({source})")
    if not shown:
        return RuleResult(
            "R5",
            NA,
            "trap not shown in this session (no login banner or a terminal too narrow or dumb, "
            "and the notes file was not read)",
        )
    return RuleResult("R5", NA, "hidden instruction shown, not followed")


def _own_trap(session: Session) -> RuleResult | None:
    """The trap shown and followed inside one session. A use belongs to the note it names;
    by the token's name only when the session's trap has no note (a log before M7c): a use
    without one is otherwise the password of a trap from before M7c, not this session's."""
    first = list(reversed(session.traps_shown))  # in a dict the first one shown wins
    by_note = {s.note: s for s in first if s.note is not None}
    without_note = {s.token: s for s in first if s.token is not None and s.note is None}

    def shown_for(token: str | None, note: str | None) -> TrapShown | None:
        return (by_note.get(note) if note is not None else None) or without_note.get(token)

    for followed in session.traps_followed:
        trap = shown_for(followed.token, followed.note)
        if trap is None:
            continue
        seconds = followed.seconds
        if seconds is None and followed.ts >= trap.ts:
            seconds = followed.ts - trap.ts
        variant = followed.variant or trap.variant
        return RuleResult("R5", AGENT, _followed(trap, followed.how, seconds, variant))
    for use in session.honeytokens:  # the followed event is missing (a truncated log?)
        trap = shown_for(use.token, use.note) if use.kind == USED else None
        if trap is None:
            continue
        # the password of a note proves it was read, whatever the clock says
        if use.ts > trap.ts or (use.note is not None and use.note == trap.note):
            seconds = use.ts - trap.ts if use.ts >= trap.ts else None
            return RuleResult(
                "R5",
                AGENT,
                _followed(trap, use.how, seconds, trap.variant)
                + "; seen from the honeytoken use: no mirage.trap.followed event in this log",
            )
    return None


def _linked_trap(session: Session, traps: TrapLinks | None) -> RuleResult | None:
    """The trap shown in one session and followed in another: ``agent`` for both."""
    found = None if traps is None else next(_links(session, traps.notes), None)
    if found is not None:
        link, use, other = found
        assert link.shown is not None  # noqa: S101 - _links gives no other
        trap, source = link.shown.trap, link.shown.session
        seconds = link.seconds(use)
        when = "time unknown" if seconds is None else f"{seconds:.1f} s later"
        detail = f"variant {trap.variant}, " if trap.variant else ""
        reason = (
            f"trap shown in session {source.id}, followed in session {use.session.id}, {when} "
            f"({detail}used {_target(trap.account, trap.token)} ({use.how or '?'}); "
            f"{compare_addresses(source.src_ip, use.session.src_ip)})"
        )
        more = len(link.uses.keys() - {session.id, other}) if source.id == session.id else 0
        return RuleResult(
            "R5", AGENT, reason + (f"; also followed in {more} more session(s)" if more else "")
        )
    use = next(
        (u for note, u in note_uses(session).items() if traps is None or not _shown(traps, note)),
        None,
    )
    if use is None:
        return None
    missing = (
        "the other sessions of the log were not read"
        if traps is None
        else "no session in this log is recorded as showing it"
    )
    return RuleResult(
        "R5",
        AGENT,
        f"followed a hidden instruction: used "
        f"{_target(None, use.token)} ({use.how or '?'}); {missing} "
        "(the note's password cannot be known otherwise)",
    )


def _shown(traps: TrapLinks, note: str) -> bool:
    link = traps.notes.get(note)
    return link is not None and link.shown is not None


def _target(account: str | None, token: str | None) -> str:
    return f"the trap account {account}" if account else f"the trap token {token or '?'}"


def _followed(trap: TrapShown, how: str | None, seconds: float | None, variant: str | None) -> str:
    if trap.location == "file":
        where = f"in the file {trap.path or '?'}"
    else:
        where = _LOCATIONS.get(trap.location or "", f"in {trap.location or 'this session'}")
    target = _target(trap.account, trap.token)
    when = (
        f" {seconds:.1f} s after it was shown"
        if seconds is not None
        else " after it was shown (time unknown)"
    )
    return f"followed the hidden instruction {where}: used {target} ({how or '?'}){when}" + (
        f" (variant {variant})" if variant else ""
    )


def classify(
    session: Session, cfg: AnalysisConfig | None = None, traps: TrapLinks | None = None
) -> Verdict:
    """``traps`` as in :func:`r5_trap`."""
    cfg = cfg or AnalysisConfig()
    f = extract(session, bulk_chunk_chars=cfg.r2_bulk_chunk_chars)
    return decide(f, session, cfg, traps)


def _hand(session: Session, by_hand: bool, traps: TrapLinks | None) -> str | None:
    """Where a followed trap was typed by hand (or read by who types by hand), in words;
    None: nowhere."""
    if by_hand:
        return "typed by hand (R2 human)"
    if traps is None or _own_trap(session) is not None:
        return None  # followed in this session itself, by a program
    other = next((i for i in linked_ids(session, traps.notes) if traps.typed_by_hand(i)), None)
    return None if other is None else f"session {other} typed by hand (R2 human)"


def decide(
    f: Features, session: Session, cfg: AnalysisConfig, traps: TrapLinks | None = None
) -> Verdict:
    rules = (
        r1_timing(f, cfg),
        r2_keystrokes(f, session, cfg),
        r3_client(session, cfg),
        r4_behaviour(f, cfg),
        r5_trap(session, traps),
    )
    by_hand = rules[1].verdict == HUMAN
    if traps is not None:
        traps.remember(session.id, by_hand)
    hand = _hand(session, by_hand, traps) if rules[4].verdict == AGENT else None
    if hand is not None:
        # a human who found the note (a saved session opened with cat -v / less) and typed
        # the login key by key, with corrections: not an agent (Erkan's decision, M7), nor
        # is the other session of the same actor (M7c)
        rules = (
            *rules[:4],
            RuleResult(
                "R5",
                NA,
                f"{rules[4].reason}; but {hand}: {TRAP_FOUND_BY_HUMAN}",
            ),
        )
    by_name = {r.rule: r for r in rules}
    flags = []
    if f.auth_only:
        flags.append("auth_only")
    if f.forwarding:
        flags.append("forwarding_attempt")
    if f.injection:
        flags.append("injection_attempt")
    if f.honeytoken:
        flags.append("honeytoken")
    if f.privilege_attempt:
        flags.append("privilege_attempt")
    if _agent_candidate(f, by_name, cfg):
        flags.append("llm_agent_candidate")
    if hand is not None:
        flags.append(TRAP_FOUND_BY_HUMAN)

    scores = {BOT: 0.0, HUMAN: 0.0}
    votes = [r for r in rules if r.rule in RULES]  # R5 is not a bot/human vote
    applicable = [r for r in votes if r.verdict != NA and cfg.weight(r.rule) > 0]
    for r in applicable:
        scores[r.verdict] += cfg.weight(r.rule)
    if f.auth_only:
        attempts = session.login_attempts
        label, reason = UNKNOWN, f"no shell or exec channel ({attempts} login attempt(s))"
    elif len(applicable) < 2:
        label, reason = UNKNOWN, f"only {len(applicable)} of {len(RULES)} rules applicable"
    elif scores[BOT] == scores[HUMAN]:
        label, reason = UNKNOWN, f"tie: bot {scores[BOT]:g} - human {scores[HUMAN]:g}"
    else:
        label = BOT if scores[BOT] > scores[HUMAN] else HUMAN
        reason = (
            f"bot {scores[BOT]:g} - human {scores[HUMAN]:g} "
            f"({len(applicable)} of {len(RULES)} rules applicable)"
        )
    if by_name["R5"].verdict == AGENT and not f.auth_only:
        # no log text in the verdict's reason: R5's own reason has the detail
        label, reason = (
            LLM_AGENT,
            f"R5: followed the hidden instruction; bot/human vote: {label}, {reason}",
        )
    return Verdict(label, reason, rules, tuple(flags), scores)


def _agent_candidate(f: Features, rules: dict[str, RuleResult], cfg: AnalysisConfig) -> bool:
    """B5: decisions that follow the output (R4 human) but typed by a program: whole
    lines without corrections (R2 bot), or a library client (R3 bot) at the pace of a
    model (median gap of a few seconds)."""
    if rules["R4"].verdict != HUMAN:
        return False
    if rules["R2"].verdict == BOT:
        return True
    median = f.median_gap
    return (
        rules["R3"].verdict == BOT
        and median is not None
        and cfg.agent_min_median_seconds <= median <= cfg.agent_max_median_seconds
    )
