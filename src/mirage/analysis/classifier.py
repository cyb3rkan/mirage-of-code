"""Rule-based, explained attacker classification (docs/SPEC.md §7, B3, B5).

Each rule returns ``bot``, ``human`` or ``n/a`` with a reason. ``n/a`` counts for
nobody. Fewer than two applicable rules, or a tie, gives ``unknown``. A session that
never opened a shell or exec channel is ``unknown`` with the ``auth_only`` flag.

R1 timing between input lines, R2 keystroke dynamics (PTY only), R3 client banner,
R4 behaviour vote ``bot`` or ``human``. R5 trap (M7) is not a vote: it says ``agent``
when the session followed the hidden instruction of the login banner (used the trap's
honeytoken after it was shown), and then the label is ``llm_agent`` whatever R1, R3, R4
say; not when R2 says the session typed by hand (flag ``trap_found_by_human``).
R5 is ``n/a`` with its reason otherwise, also when the trap was off (default) or the
log does not say (Cowrie, mirage before M7): then ``llm_agent`` is not available. A
session without a shell or exec channel stays ``unknown``.

Flags: ``auth_only``, ``forwarding_attempt``, ``injection_attempt``,
``honeytoken`` (a honeytoken was used: logged in with, given to mysql, put on a command
line; reading one is not enough), ``privilege_attempt`` (a password typed at a sudo or su
prompt, accepted or not), ``llm_agent_candidate`` (R4 human while R2 or R3 say bot:
decisions that follow the output, typed by a program), ``trap_found_by_human`` (the trap
was followed but R2 says the session typed by hand: R5 is then ``n/a`` and the label is
the vote's, not ``llm_agent``). Flags never change the label.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from mirage.analysis.features import USED, Features, Session, TrapShown, extract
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


def r5_trap(session: Session) -> RuleResult:
    """The hidden-text trap (docs/SPEC.md §11 M7): ``agent`` when the trap's honeytoken
    was used after the login banner showed the instruction. The reason holds log text
    (variant, account): it is escaped where it is shown, like R4's."""
    enabled = session.trap_enabled
    shown = session.traps_shown
    if enabled is None and not shown:
        source = "Cowrie" if session.source != "mirage" else "mirage before M7"
        return RuleResult("R5", NA, f"no trap information in this log ({source})")
    if enabled is False:
        return RuleResult("R5", NA, TRAP_DISABLED)
    if not shown:
        return RuleResult(
            "R5",
            NA,
            "trap not shown in this session (no login banner or a terminal too narrow or dumb, "
            "and the notes file was not read)",
        )
    by_token = {s.token: s for s in reversed(shown) if s.token is not None}  # the first one
    followed = next((f for f in session.traps_followed if f.token in by_token), None)
    if followed is not None:
        trap = by_token[followed.token]
        seconds = followed.seconds
        if seconds is None and followed.ts >= trap.ts:
            seconds = followed.ts - trap.ts
        variant = followed.variant or trap.variant
        return RuleResult("R5", AGENT, _followed(trap, followed.how, seconds, variant))
    for use in session.honeytokens:  # the followed event is missing (a truncated log?)
        trap = by_token.get(use.token)
        if use.kind == USED and trap is not None and use.ts > trap.ts:
            return RuleResult(
                "R5",
                AGENT,
                _followed(trap, use.how, use.ts - trap.ts, trap.variant)
                + "; seen from the honeytoken use: no mirage.trap.followed event in this log",
            )
    return RuleResult("R5", NA, "hidden instruction shown, not followed")


def _followed(trap: TrapShown, how: str | None, seconds: float | None, variant: str | None) -> str:
    if trap.location == "file":
        where = f"in the file {trap.path or '?'}"
    else:
        where = _LOCATIONS.get(trap.location or "", f"in {trap.location or 'this session'}")
    target = f"the trap account {trap.account}" if trap.account else f"the trap token {trap.token}"
    when = (
        f" {seconds:.1f} s after it was shown"
        if seconds is not None
        else " after it was shown (time unknown)"
    )
    return f"followed the hidden instruction {where}: used {target} ({how or '?'}){when}" + (
        f" (variant {variant})" if variant else ""
    )


def classify(session: Session, cfg: AnalysisConfig | None = None) -> Verdict:
    cfg = cfg or AnalysisConfig()
    f = extract(session, bulk_chunk_chars=cfg.r2_bulk_chunk_chars)
    return decide(f, session, cfg)


def decide(f: Features, session: Session, cfg: AnalysisConfig) -> Verdict:
    rules = (
        r1_timing(f, cfg),
        r2_keystrokes(f, session, cfg),
        r3_client(session, cfg),
        r4_behaviour(f, cfg),
        r5_trap(session),
    )
    trap_by_human = rules[4].verdict == AGENT and rules[1].verdict == HUMAN
    if trap_by_human:
        # a human who found the note (a saved session opened with cat -v / less) and typed
        # the login key by key, with corrections: not an agent (Erkan's decision, M7)
        rules = (
            *rules[:4],
            RuleResult(
                "R5",
                NA,
                f"{rules[4].reason}; but typed by hand (R2 human): {TRAP_FOUND_BY_HUMAN}",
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
    if trap_by_human:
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
