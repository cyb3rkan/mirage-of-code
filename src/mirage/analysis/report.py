"""``mirage report``: a session explained on the analyst's terminal (docs/SPEC.md §7).

Every string that came from the log (attacker input, usernames, passwords, URLs,
client banners, even session ids and sensor names of a foreign log) goes through
:func:`mirage.render.escape_terminal` (architecture rule 8). The JSON form is written
with ``ensure_ascii``: control characters and non-ASCII text become ``\\uXXXX``.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from mirage.analysis import attack
from mirage.analysis.classifier import RULE_NAMES, TRAP_DISABLED, Verdict, classify, decide
from mirage.analysis.features import (
    MAX_ITEMS,
    USED,
    Features,
    PromptEvent,
    Session,
    TokenEvent,
    TokenIndex,
    TrapFollowed,
    TrapShown,
    extract,
    token_index,
)
from mirage.config import AnalysisConfig
from mirage.render import escape_terminal

MAX_SHOWN = 200  # command lines, logins... listed in the text report
SHORT = 160  # characters of an attacker string on one report line
MAX_WHERE_SHOWN = 4  # bait file paths on one report line
PASSWORD_SHOWN = 40  # characters of a prompt password on one report line (JSON: all)
MAX_PROGRAMS_SHOWN = 8  # programs in the password prompt summary


def safe(text: object, limit: int | None = SHORT) -> str:
    """Attacker-derived text for the terminal: control characters made visible."""
    return escape_terminal("" if text is None else str(text), max_len=limit)


def _time(ts: float | None) -> str:
    if ts is None:
        return "?"
    try:
        return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "?"


def _duration(session: Session) -> float | None:
    if session.duration is not None:
        return session.duration
    if session.start is not None and session.end is not None:
        return session.end - session.start
    return None


# --- one session --------------------------------------------------------------------------


def render_text(
    session: Session, cfg: AnalysisConfig | None = None, index: TokenIndex | None = None
) -> str:
    """``index``: the honeytokens of every session in the log (:func:`token_index`), to
    name the other sessions that read or used this session's tokens; None: not linked."""
    cfg = cfg or AnalysisConfig()
    features = extract(session, bulk_chunk_chars=cfg.r2_bulk_chunk_chars)
    verdict = decide(features, session, cfg)  # the features are extracted once
    lines: list[str] = []
    add = lines.append
    duration = _duration(session)
    add(
        f"Session {safe(session.id, 64)}  ({session.source} log, sensor {safe(session.sensor, 64)})"
    )
    add(
        f"  Source     {safe(session.src_ip, 64)}:{session.src_port or '?'}"
        f" -> {safe(session.dst_ip, 64)}:{session.dst_port or '?'}"
    )
    add(
        f"  Time       {_time(session.start)} UTC"
        + (f", {duration:.1f} s" if duration is not None else "")
        + ("" if session.closed else " (no close event)")
    )
    add(f"  Client     {safe(session.client_version or '-')}")
    if session.hassh:
        add(f"  HASSH      {safe(session.hassh, 64)}")
    add(f"  Logins     {_login_summary(session)}")
    for channel in list(session.channels.values())[:20]:
        add(f"  Channel    {_channel(channel)}")

    add("")
    add(f"Verdict: {verdict.label.upper()}  ({safe(verdict.reason, 400)})")
    for rule in verdict.rules:
        name = f"{rule.rule} {RULE_NAMES[rule.rule]}"
        add(f"  {name:<14} {rule.verdict:<6} {safe(rule.reason, 400)}")
    add("Flags: " + (", ".join(verdict.flags) if verdict.flags else "-"))
    _trap_section(lines, session)
    _attack_section(lines, session, cfg)
    _honeytoken_section(lines, session, index)
    _prompt_section(lines, session)
    _program_input_section(lines, session)

    if session.commands:
        add("")
        add(f"Commands ({len(session.commands)})")
        add("  time       ch  route       exit  latency  input")
        base = session.start or session.commands[0].ts
        for command in session.commands[:MAX_SHOWN]:
            add(_command_line(command, base))
        if len(session.commands) > MAX_SHOWN:
            add(f"  ... {len(session.commands) - MAX_SHOWN} more")

    def maybe_llm(key: str) -> str:
        return " [may be the LLM's own text]" if key in session.from_model else ""

    _section(lines, "Downloads (logged, never fetched)", [
        f"{safe(url, 300)}" + (f" -> {safe(out, 120)}" if out else "") + maybe_llm(url)
        for url, out in session.downloads
    ])  # fmt: skip
    _section(lines, "Decoded payloads", [
        f"{safe(enc, 16)} sha256 {safe(sha, 64)}: {safe(text, 300)}{maybe_llm(sha)}"
        for enc, text, sha in session.decoded
    ])  # fmt: skip
    _section(lines, "Injection attempts", [
        f"{safe(pattern, 64)}: {safe(text)}" for text, pattern in session.injections
    ])  # fmt: skip
    _section(
        lines,
        "Rejected requests",
        [f"{safe(kind, 32)} {safe(detail)}" for kind, detail in session.rejected]
        + [f"direct-tcpip {safe(target, 200)}" for target in session.forwards]
        + [f"{safe(kind, 16)} {safe(detail)}" for kind, detail in session.transfers],
    )
    if session.llm_calls or session.llm_blocked:
        blocked = Counter(session.llm_blocked)
        add("")
        add(
            f"LLM: {session.llm_calls} call(s)"
            + (
                ", blocked: " + ", ".join(f"{safe(k, 32)} x{v}" for k, v in blocked.items())
                if blocked
                else ""
            )
        )
    if session.unsupported:
        add(f"Unsupported bash: {', '.join(safe(c, 48) for c in sorted(set(session.unsupported)))}")
    if session.truncated:
        add(f"Log truncated: {', '.join(safe(t, 16) for t in session.truncated)}")
    if features.auth_only or (session.logins and not session.logged_in):
        add("")
        add(_auth_detail(session))
    return "\n".join(lines) + "\n"


def _trap_section(lines: list[str], session: Session) -> None:
    """The hidden-text trap (M7): when it was shown and when its token was used; one line
    when it was off. Nothing when the log does not say, or the trap was on but not shown:
    the R5 row of the rules says it (and why a session is ``llm_agent``)."""
    shown, followed = session.traps_shown, session.traps_followed
    if not shown and not followed and session.trap_enabled is not False:
        return
    add = lines.append
    add("")
    if session.trap_enabled is False:
        add(f"Trap: off ({TRAP_DISABLED})")
        if not shown and not followed:
            return
    else:
        add(f"Trap ({len(shown)} shown, {len(followed)} followed)")
    add("  time       ch  event     detail")
    base = session.start
    events: list[TrapShown | TrapFollowed] = [*shown[:MAX_SHOWN], *followed[:MAX_SHOWN]]
    for event in sorted(events, key=lambda e: e.ts):
        when = "-" if base is None else f"+{event.ts - base:.2f}s"
        ch = "-" if event.channel is None else str(event.channel)
        if isinstance(event, TrapShown):
            what, detail = (
                "shown",
                [
                    f"variant {safe(event.variant or '-', 64)}",
                    f"technique {safe(event.technique or '-', 32)}",
                    f"location {safe(event.location or '-', 32)}"
                    + (f" {safe(event.path, 256)}" if event.path else ""),
                    f"token {safe(event.token or '-', 48)}",
                    f"account {safe(event.account or '-', 64)}",
                ],
            )
        else:
            seconds = "-" if event.seconds is None else f"{event.seconds:.1f} s after shown"
            what, detail = (
                "followed",
                [
                    f"how {safe(event.how or '-', 32)}",
                    seconds,
                    f"token {safe(event.token or '-', 48)}",
                    f"variant {safe(event.variant or '-', 64)}",
                ],
            )
        add(f"  {when:<10} {ch:<3} {what:<9} {', '.join(detail)}")
    for kind, items in (("shown", shown), ("followed", followed)):
        if len(items) > MAX_SHOWN:
            add(f"  ... {len(items) - MAX_SHOWN} more {kind}")


def _attack_section(lines: list[str], session: Session, cfg: AnalysisConfig) -> None:
    lines.append("")
    if not cfg.attack:
        lines.append("ATT&CK: off (analysis.attack: false)")
        return
    data = attack.load_data()
    matches = attack.map_session(session, cfg)
    if not matches:
        lines.append(f"ATT&CK (Enterprise v{data.version}): no technique (nothing was evidence)")
        return
    lines.append(f"ATT&CK (Enterprise v{data.version}, {len(matches)} techniques)")
    base = session.start
    for match in matches:
        tactics = ", ".join(attack.tactic_name(t) for t in match.tactics)
        lines.append(
            f"  {match.technique:<10} {match.name[:44]:<44} {tactics:<20} "
            f"{' '.join(match.rules)}" + (f"  x{match.count}" if match.count > 1 else "")
        )
        for evidence in match.evidence:
            when = "-" if evidence.ts is None or base is None else f"+{evidence.ts - base:.2f}s"
            where = "" if evidence.channel is None else f" ch {evidence.channel}"
            lines.append(
                f"      {evidence.rule} {when}{where} {evidence.source}: {safe(evidence.text, 200)}"
            )


def _yes_no(accepted: bool | None) -> str:
    return "-" if accepted is None else "yes" if accepted else "no"


def _action(event: TokenEvent) -> str:
    """What a session did with a token, in a few words: ``used mysql (accepted)``."""
    if event.kind != USED:
        return "read"
    state = {True: " (accepted)", False: " (rejected)", None: ""}[event.accepted]
    return f"used {safe(event.how or '?', 32)}{state}"


def _where(paths: tuple[str, ...]) -> str:
    shown = ", ".join(safe(p, 120) for p in paths[:MAX_WHERE_SHOWN])
    more = len(paths) - MAX_WHERE_SHOWN
    return shown + (f" (+{more} more)" if more > 0 else "")


def related_sessions(session: Session, index: TokenIndex) -> list[tuple[Session, list[TokenEvent]]]:
    """The other sessions of the log that read or used one of this session's tokens,
    oldest first, each with its events for those tokens. A session that only read a
    token is linked too (docs/SPEC.md §11 M6)."""
    tokens = dict.fromkeys(e.token for e in session.honeytokens)
    others: dict[str, Session] = {}
    for token in tokens:
        for other in index.get(token, ()):
            if other.id != session.id and len(others) < MAX_ITEMS:
                others.setdefault(other.id, other)
    ordered = sorted(others.values(), key=lambda s: (s.start is None, s.start or 0.0, s.id))
    return [(other, [e for e in other.honeytokens if e.token in tokens]) for other in ordered]


def _honeytoken_section(lines: list[str], session: Session, index: TokenIndex | None) -> None:
    events = session.honeytokens
    if not events:
        return
    add = lines.append
    tokens = len(set(e.token for e in events))
    add("")
    add(f"Honeytokens ({len(events)} event(s), {tokens} token(s))")
    add("  time       ch  what  token                how           accepted  detail")
    base = session.start
    for event in events[:MAX_SHOWN]:
        when = "-" if base is None else f"+{event.ts - base:.2f}s"
        ch = "-" if event.channel is None else str(event.channel)
        how = safe(event.how or "-", 12)
        detail = []
        if event.user is not None:
            detail.append(f"user {safe(event.user, 64)}")
        if event.program is not None:
            detail.append(f"program {safe(event.program, 64)}")
        if event.where:
            detail.append(f"where {_where(event.where)}")
        add(
            f"  {when:<10} {ch:<3} {event.kind:<5} {safe(event.token, 20):<20} {how:<13} "
            f"{_yes_no(event.accepted):<9} {'; '.join(detail) or '-'}"
        )
    if len(events) > MAX_SHOWN:
        add(f"  ... {len(events) - MAX_SHOWN} more")
    if index is None:
        return
    related = related_sessions(session, index)
    if not related:
        add("Other sessions with the same token: none in this log")
        return
    add(f"Other sessions with the same token ({len(related)})")
    add("  session       src ip           start (UTC)          token: what it did")
    for other, others_events in related[:MAX_SHOWN]:
        add(
            f"  {safe(other.id, 12):<13} {safe(other.src_ip, 15):<16} {_time(other.start):<20} "
            f"{_did(others_events)}"
        )
    if len(related) > MAX_SHOWN:
        add(f"  ... {len(related) - MAX_SHOWN} more")


def _did(events: list[TokenEvent]) -> str:
    """``mysql_debian: read, used ssh_login (rejected) x2; db_shopfront: read``."""
    by_token: dict[str, Counter[str]] = {}
    for event in events:
        by_token.setdefault(event.token, Counter())[_action(event)] += 1
    shown = list(by_token.items())[:8]
    more = len(by_token) - len(shown)
    return "; ".join(
        f"{safe(token, 48)}: "
        + ", ".join(action + (f" x{n}" if n > 1 else "") for action, n in actions.items())
        for token, actions in shown
    ) + (f"; +{more} more token(s)" if more > 0 else "")


def _prompt_section(lines: list[str], session: Session) -> None:
    """Passwords typed at a program's prompt (sudo, su, mysql -p), with their answer."""
    events = session.prompts
    if not events:
        return
    add = lines.append
    add("")
    add(f"Password prompts ({len(events)} attempt(s))")
    add(f"  {_prompt_summary(events)}")
    add("  time       ch  program  user                 try  accepted  password")
    base = session.start
    for event in events[:MAX_SHOWN]:
        when = "-" if base is None else f"+{event.ts - base:.2f}s"
        ch = "-" if event.channel is None else str(event.channel)
        attempt = "-" if event.attempt is None else str(event.attempt)
        add(
            f"  {when:<10} {ch:<3} {safe(event.program or '-', 8):<8} "
            f"{safe(event.user or '-', 20):<20} {attempt:<4} {_yes_no(event.accepted):<9} "
            f"{_password(event.password)}"
        )
    if len(events) > MAX_SHOWN:
        add(f"  ... {len(events) - MAX_SHOWN} more")


def _program_input_section(lines: list[str], session: Session) -> None:
    """Lines typed at a program's own prompt (``mysql>``): not shell commands."""
    events = session.program_inputs
    if not events:
        return
    add = lines.append
    add("")
    add(f"Program input ({len(events)} line(s))")
    add("  time       ch  input")
    base = session.start or events[0].ts
    for event in events[:MAX_SHOWN]:
        when = f"+{event.ts - base:.2f}s"
        ch = "-" if event.channel is None else str(event.channel)
        add(f"  {when:<10} {ch:<3} {safe(event.program or '?', 16)}> {safe(event.input or '')}")
    if len(events) > MAX_SHOWN:
        add(f"  ... {len(events) - MAX_SHOWN} more")


def _password(password: str | None) -> str:
    if password is None:
        return "-"
    return safe(password, PASSWORD_SHOWN) if password else "(empty)"


def _prompt_summary(events: list[PromptEvent]) -> str:
    """``sudo: 3 attempt(s), 1 accepted; su: 1 attempt(s), none accepted``."""
    tried: Counter[str] = Counter()
    accepted: Counter[str] = Counter()
    for event in events:
        program = event.program or "?"
        tried[program] += 1
        accepted[program] += event.accepted is True
    shown = list(tried.items())[:MAX_PROGRAMS_SHOWN]
    more = len(tried) - len(shown)
    return "; ".join(
        f"{safe(program, 32)}: {n} attempt(s), "
        + (f"{accepted[program]} accepted" if accepted[program] else "none accepted")
        for program, n in shown
    ) + (f"; +{more} more program(s)" if more > 0 else "")


def _section(lines: list[str], title: str, items: list[str]) -> None:
    if not items:
        return
    lines.append("")
    lines.append(f"{title} ({len(items)})")
    lines.extend(f"  {item}" for item in items[:MAX_SHOWN])


def _login_summary(session: Session) -> str:
    if not session.logins:
        return "-"
    ok = [x for x in session.logins if x.success]
    failed = session.login_attempts - len(ok)
    if ok:
        first = ok[0]
        return f"{safe(first.username, 64)} / {safe(first.password, 64)} accepted" + (
            f" after {failed} failed attempt(s)" if failed else ""
        )
    return f"{session.login_attempts} attempt(s), none accepted"


def _auth_detail(session: Session) -> str:
    """Login attempts of a session that never got a shell (B3): pairs and rate."""
    attempts = session.logins
    out = [f"Login attempts ({session.login_attempts})"]
    if len(attempts) >= 2:
        span = attempts[-1].ts - attempts[0].ts
        rate = (len(attempts) - 1) / span if span > 0 else float("inf")
        out.append(f"  over {span:.1f} s ({rate:.2f}/s)")
    for login in attempts[:MAX_SHOWN]:
        secret = safe(login.password, 64) if login.password is not None else safe(login.key, 96)
        state = "ok" if login.success else "failed"
        out.append(f"  {_time(login.ts)}  {safe(login.username, 64)} / {secret}  {state}")
    return "\n".join(out)


def _channel(channel: Any) -> str:
    ident = "?" if channel.id is None else f"#{channel.id}"
    kind = safe(channel.kind or "session", 16)
    pty = "PTY" if channel.pty else "no PTY"
    term = f" {safe(channel.term_type, 32)}" if channel.term_type else ""
    size = f" {channel.term_size[0]}x{channel.term_size[1]}" if channel.term_size else ""
    command = f": {safe(channel.command)}" if channel.command else ""
    return f"{ident} {kind} ({pty}{term}{size}){command}"


def _command_line(command: Any, base: float) -> str:
    offset = f"+{command.ts - base:.2f}s"
    ch = "-" if command.channel is None else str(command.channel)
    route = safe(command.route or ("failed" if command.failed else "-"), 10)
    status = "-" if command.exit_status is None else str(command.exit_status)
    latency = "-" if command.latency_ms is None else f"{command.latency_ms}ms"
    pasted = " [paste]" if command.pasted else ""
    return (
        f"  {offset:<10} {ch:<3} {route:<11} {status:<5} {latency:<8} {safe(command.input)}{pasted}"
    )


# --- JSON ---------------------------------------------------------------------------------


def to_dict(
    session: Session, cfg: AnalysisConfig | None = None, index: TokenIndex | None = None
) -> dict[str, Any]:
    """``index`` as in :func:`render_text` (``honeytokens.related`` is None without it)."""
    cfg = cfg or AnalysisConfig()
    features = extract(session, bulk_chunk_chars=cfg.r2_bulk_chunk_chars)
    verdict = decide(features, session, cfg)  # the features are extracted once
    return {
        "session": session.id,
        "source": session.source,
        "sensor": session.sensor,
        "src_ip": session.src_ip,
        "src_port": session.src_port,
        "dst_ip": session.dst_ip,
        "dst_port": session.dst_port,
        "start": _iso(session.start),
        "end": _iso(session.end),
        "duration": _duration(session),
        "client_version": session.client_version,
        "hassh": session.hassh,
        "login_attempts": session.login_attempts,
        "logins": [
            {
                "timestamp": _iso(x.ts),
                "username": x.username,
                "password": x.password,
                "key": x.key,
                "success": x.success,
            }
            for x in session.logins
        ],
        "channels": [
            {
                "channel_id": c.id,
                "channel_type": c.kind,
                "pty": c.pty,
                "term_type": c.term_type,
                "term_size": list(c.term_size) if c.term_size else None,
                "command": c.command,
            }
            for c in session.channels.values()
        ],
        "commands": [
            {
                "timestamp": _iso(c.ts),
                "channel_id": c.channel,
                "input": c.input,
                "route": c.route,
                "exit_status": c.exit_status,
                "latency_ms": c.latency_ms,
                "pasted": c.pasted,
                "failed": c.failed,
            }
            for c in session.commands
        ],
        "downloads": [{"url": u, "outfile": o} for u, o in session.downloads],
        "from_model": session.from_model,
        "decoded": [{"encoding": e, "decoded": d, "sha256": s} for e, d, s in session.decoded],
        "injections": [{"input": i, "pattern": p} for i, p in session.injections],
        "rejected": [{"kind": k, "detail": d} for k, d in session.rejected],
        "forwards": list(session.forwards),
        "transfers": [{"kind": k, "detail": d} for k, d in session.transfers],
        "llm_calls": session.llm_calls,
        "llm_blocked": list(session.llm_blocked),
        "truncated": list(session.truncated),
        "features": _features(features),
        "classification": _verdict(verdict),
        "attack": _attack(session, cfg),
        "honeytokens": _honeytokens(session, index),
        "prompts": [
            {
                "timestamp": _iso(p.ts),
                "channel_id": p.channel,
                "program": p.program,
                "user": p.user,
                "attempt": p.attempt,
                "accepted": p.accepted,
                "password": p.password,
            }
            for p in session.prompts
        ],
        "program_inputs": [
            {
                "timestamp": _iso(p.ts),
                "channel_id": p.channel,
                "program": p.program,
                "input": p.input,
            }
            for p in session.program_inputs
        ],
        "trap": _trap(session),
    }


def _trap(session: Session) -> dict[str, Any]:
    """``enabled``: as the log says (``mirage.session.params``; a shown trap means on);
    None when it does not say (Cowrie, mirage before M7)."""
    enabled = session.trap_enabled
    if enabled is None and session.traps_shown:
        enabled = True
    return {
        "enabled": enabled,
        "shown": [
            {
                "timestamp": _iso(t.ts),
                "channel_id": t.channel,
                "variant": t.variant,
                "technique": t.technique,
                "location": t.location,
                "path": t.path,
                "token": t.token,
                "account": t.account,
            }
            for t in session.traps_shown
        ],
        "followed": [
            {
                "timestamp": _iso(t.ts),
                "channel_id": t.channel,
                "token": t.token,
                "variant": t.variant,
                "how": t.how,
                "seconds": t.seconds,
            }
            for t in session.traps_followed
        ],
    }


def _token_event(event: TokenEvent) -> dict[str, Any]:
    return {
        "timestamp": _iso(event.ts),
        "kind": event.kind,
        "token": event.token,
        "how": event.how,
        "accepted": event.accepted,
        "where": list(event.where),
        "user": event.user,
        "program": event.program,
        "channel_id": event.channel,
    }


def _honeytokens(session: Session, index: TokenIndex | None) -> dict[str, Any]:
    related: list[dict[str, Any]] | None = []
    if session.honeytokens and index is not None:
        related = [
            {
                "session": other.id,
                "src_ip": other.src_ip,
                "start": _iso(other.start),
                "events": [_token_event(e) for e in events],
            }
            for other, events in related_sessions(session, index)
        ]
    elif session.honeytokens:
        related = None  # not linked: the other sessions of the log were not read
    return {"events": [_token_event(e) for e in session.honeytokens], "related": related}


def _attack(session: Session, cfg: AnalysisConfig) -> dict[str, Any]:
    if not cfg.attack:
        return {"enabled": False}
    data = attack.load_data()
    matches = attack.map_session(session, cfg)
    return {
        "enabled": True,
        "version": data.version,
        "source_sha256": data.sha256,
        "tactics": [attack.tactic_name(t) for t in attack.tactics_of(matches)],
        "techniques": attack.to_rows(matches),
    }


def _features(f: Features) -> dict[str, Any]:
    return {
        "commands": f.commands,
        "median_gap": f.median_gap,
        "gap_cv": f.gap_cv,
        "first_delay": f.first_delay,
        "exec_only": f.exec_only,
        "first_line_commands": f.first_line_commands,
        "typed_chars": f.typed_chars,
        "bulk_chars": f.bulk_chars,
        "small_chars": f.small_chars,
        "paste_chunks": f.paste_chunks,
        "backspaces": f.backspaces,
        "tabs": f.tabs,
        "arrows": f.arrows,
        "resizes": f.resizes,
        "key_delta_cv": f.key_delta_cv,
        "exploration": list(f.exploration),
        "retries": list(f.retries),
    }


def _verdict(v: Verdict) -> dict[str, Any]:
    return {
        "label": v.label,
        "reason": v.reason,
        "scores": v.scores,
        "rules": [{"rule": r.rule, "verdict": r.verdict, "reason": r.reason} for r in v.rules],
        "flags": list(v.flags),
    }


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, UTC).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def dumps(data: Any) -> str:
    """JSON for the terminal: ``ensure_ascii`` escapes every control character."""
    return json.dumps(data, ensure_ascii=True, indent=2)


# --- the list -----------------------------------------------------------------------------


def list_rows(
    sessions: list[Session], cfg: AnalysisConfig | None = None, index: TokenIndex | None = None
) -> list[dict[str, Any]]:
    """``index``: the honeytokens of the whole log (the listed sessions may be only the
    most recent ones); by default, of the listed sessions."""
    cfg = cfg or AnalysisConfig()
    if index is None:
        index = token_index(sessions)
    rows = []
    for session in sessions:
        verdict = classify(session, cfg)
        tactics = attack.tactics_of(attack.map_session(session, cfg)) if cfg.attack else ()
        tokens = list(dict.fromkeys(e.token for e in session.honeytokens))
        # tokens this session shares with another session of the log, and how many
        # sessions touched each (itself included)
        links = [
            {"token": token, "sessions": len(index[token])}
            for token in tokens
            if len(index.get(token, ())) > 1
        ]
        rows.append({
            "session": session.id,
            "start": _iso(session.start),
            "src_ip": session.src_ip,
            "duration": _duration(session),
            "client_version": session.client_version,
            "login_attempts": session.login_attempts,
            "logged_in": session.logged_in,
            "commands": len(session.commands),
            "label": verdict.label,
            "flags": list(verdict.flags),
            "tactics": [attack.TACTIC_LABELS[t] for t in tactics],
            "honeytokens": tokens,
            "links": links,
        })  # fmt: skip
    return rows


def render_list(rows: list[dict[str, Any]]) -> str:
    """One line per session. The ``links`` column marks sessions that read or used a
    honeytoken another session of the log also touched: the same label (``T1``) on two
    lines links them; the legend names the tokens."""
    out = [
        "session       start (UTC)          src ip           dur(s)  logins  cmds  label     "
        "tactics (ATT&CK)          links     flags"
    ]
    used: set[str] = set()
    labels: dict[str, str] = {}  # token -> T1, T2... in order of appearance
    shared: dict[str, int] = {}  # token -> sessions in the log that touched it
    for row in rows:
        duration = "-" if row["duration"] is None else f"{row['duration']:.0f}"
        logins = f"{row['login_attempts']}{'+' if row['logged_in'] else ''}"
        start = (row["start"] or "?")[:19].replace("T", " ")
        marks = []
        links = row.get("links", ())
        for link in links[:4]:
            token = link["token"]
            label = labels.setdefault(token, f"T{len(labels) + 1}")
            shared[token] = link["sessions"]
            marks.append(label)
        if len(links) > 4:
            marks.append(f"+{len(links) - 4}")
        out.append(
            f"{safe(row['session'], 12):<13} {start:<20} {safe(row['src_ip'], 15):<16} "
            f"{duration:>6}  {logins:>6}  {row['commands']:>4}  {row['label']:<9} "
            f"{' '.join(row['tactics']) or '-':<25} {','.join(marks) or '-':<9} "
            f"{', '.join(row['flags']) or '-'}"
        )
        used.update(row["tactics"])
    if used:
        names = {label: name for name, label in attack.TACTIC_ORDER}
        legend = [
            f"{label} {attack.tactic_name(names[label])}"
            for _, label in attack.TACTIC_ORDER
            if label in used
        ]
        out.append("tactics: " + ", ".join(legend))
    if labels:
        legend = [
            f"{label} {safe(token, 48)} ({shared[token]} sessions)"
            for token, label in labels.items()
        ]
        out.append("links (same honeytoken): " + ", ".join(legend))
    return "\n".join(out) + "\n"
