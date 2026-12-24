"""Command line interface: ``mirage serve``, ``mirage report``, ``mirage logs``."""

from __future__ import annotations

import asyncio
import logging
import math
import secrets
import shutil
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import typer

from mirage import __version__, honeytokens
from mirage.analysis import report as report_view
from mirage.analysis.classifier import TrapLinks, linked_ids
from mirage.analysis.features import (
    MAX_SESSIONS,
    READ_ERRORS,
    build_sessions,
    honeytoken_sessions,
    note_index,
    read_events,
    read_series,
    session_notes,
    token_index,
)
from mirage.config import ConfigError, MirageConfig, load_config
from mirage.engine.llm import LLMService
from mirage.engine.ollama import OllamaBackend
from mirage.engine.router import Engine
from mirage.persona.loader import Persona, PersonaError, load_persona
from mirage.persona.provider import load_provider
from mirage.render import SafeFormatter, escape_terminal
from mirage.sources import SourceTable
from mirage.ssh.server import FingerprintError, Honeypot, fingerprint_problems
from mirage.storage import rotation
from mirage.storage.events import EventLog, LogLimits

app = typer.Typer(
    name="mirage",
    help="mirage-of-code: LLM-assisted SSH honeypot.",
    no_args_is_help=True,
    add_completion=False,
)

logs_app = typer.Typer(
    help="Retention of the rotated event logs (never the active one).", no_args_is_help=True
)
app.add_typer(logs_app, name="logs")

ConfigOption = Annotated[
    Path,
    typer.Option("--config", "-c", help="Path to the YAML configuration file."),
]


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"mirage {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """mirage-of-code: LLM-assisted SSH honeypot."""


def _load(path: Path) -> MirageConfig:
    try:
        return load_config(path)
    except ConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


def log_limits(cfg: MirageConfig) -> LogLimits:
    return LogLimits(
        raw_bytes=cfg.limits.log_raw_limit_bytes,
        session_bytes=cfg.limits.log_session_limit_bytes,
        critical_bytes=cfg.limits.log_critical_limit_bytes,
    )


def _setup_logging(level: str) -> None:
    handler = logging.StreamHandler()
    # Records may contain attacker text (rule 8): always escape before the console.
    handler.setFormatter(SafeFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=level, handlers=[handler], force=True)
    # AsyncSSH is chatty at INFO (and logs usernames); keep it quiet unless debugging.
    logging.getLogger("asyncssh").setLevel(logging.DEBUG if level == "DEBUG" else logging.WARNING)
    # httpx2 logs every Ollama request at INFO.
    logging.getLogger("httpx2").setLevel(logging.DEBUG if level == "DEBUG" else logging.WARNING)


HEARTBEAT_SECONDS = 5.0
HEARTBEAT_MAX_AGE = 30.0


def _beat(file: Path) -> OSError | None:
    try:
        file.write_text(f"{time.time():.0f}\n", encoding="ascii")
    except OSError as exc:
        return exc
    return None


async def _run(heartbeat: Path | None) -> None:
    """Until cancelled; the event loop itself touches the heartbeat file, so a stuck loop
    is noticed."""
    if heartbeat is None:
        await asyncio.Event().wait()
        return
    failed = False
    while True:
        error = _beat(heartbeat)
        if error is not None and not failed:  # once: the health check says the rest
            logging.getLogger(__name__).error("cannot write the heartbeat file: %s", error)
        failed = error is not None
        await asyncio.sleep(HEARTBEAT_SECONDS)


async def _serve(cfg: MirageConfig, persona: Persona) -> None:
    # one entry per source address: its connections and its LLM budget (M8a)
    sources = SourceTable(cfg.limits.max_sources)
    llm = None
    if cfg.llm.enabled:
        llm = LLMService(OllamaBackend.from_config(cfg.llm), cfg.llm, persona, sources=sources)
    try:
        async with EventLog(
            cfg.logging.event_log,
            sensor=cfg.server.sensor,
            limits=log_limits(cfg),
            rotate_max_bytes=cfg.logging.rotate_max_bytes,
            rotate_daily=cfg.logging.rotate_daily,
        ) as events:
            engine = Engine.from_config(persona, cfg.limits, llm, cfg.trap)
            honeypot = Honeypot(cfg, persona, events, engine, sources)
            if llm is not None:
                # Load the model and its fixed prompt before anyone connects: an attacker's
                # first command would wait for it and time out.
                typer.echo(f"loading {cfg.llm.model} ...")
                await llm.warmup()
            await honeypot.start()
            typer.echo(
                f"mirage listening on {cfg.server.host}:{honeypot.port} "
                f"(persona {persona.hostname}, events -> {cfg.logging.event_log})"
            )
            try:
                await _run(cfg.server.heartbeat_file)
            finally:
                await honeypot.stop()
    finally:
        if llm is not None:
            await llm.backend.aclose()


def _load_persona(cfg: MirageConfig, *, create: bool) -> Persona:
    """The persona with the installation's honeytokens: made on the first start, then kept.
    Without ``create`` the file is read if there is one, and nothing is written."""
    try:
        provider = load_provider(cfg.persona.provider_path, cfg.persona.address, cfg.persona.mac)
        return load_persona(
            cfg.persona.path,
            lambda wanted: honeytokens.load_or_create(cfg.honeytokens.file, wanted, create=create),
            provider,
        )
    except PersonaError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc


@app.command()
def serve(
    config: ConfigOption = Path("config.yaml"),
    check: Annotated[
        bool, typer.Option("--check", help="Validate config and persona, then exit.")
    ] = False,
) -> None:
    """Run the SSH honeypot."""
    cfg = _load(config)
    # --check, and a start that strict_fingerprint may still refuse, write nothing
    persona = _load_persona(cfg, create=not check and not cfg.server.strict_fingerprint)
    typer.echo(
        f"config OK: listen {cfg.server.host}:{cfg.server.port}, "
        f"persona {persona.hostname}, provider {persona.provider or 'not selected'}, "
        f"LLM {cfg.llm.model or 'disabled'}"
    )
    problems = fingerprint_problems(persona)
    for problem in problems:
        typer.echo(
            f"{'error' if cfg.server.strict_fingerprint else 'warning'}: {problem}", err=True
        )
    if problems and cfg.server.strict_fingerprint:
        raise typer.Exit(code=3)
    if check:
        return
    if cfg.server.strict_fingerprint:
        persona = _load_persona(cfg, create=True)
    _setup_logging(cfg.logging.level)
    try:
        asyncio.run(_serve(cfg, persona))
    except KeyboardInterrupt:
        typer.echo("stopped")
    except FingerprintError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=3) from exc


@app.command()
def health(config: ConfigOption = Path("config.yaml")) -> None:
    """Exit 0 if the running server's heartbeat file is fresh, 1 if not (health checks)."""
    path = _load(config).server.heartbeat_file
    if path is None:
        typer.echo("error: server.heartbeat_file is not set", err=True)
        raise typer.Exit(code=2)
    try:
        age = time.time() - path.stat().st_mtime
    except OSError as exc:
        typer.echo(f"unhealthy: {_reason(exc)}", err=True)
        raise typer.Exit(code=1) from None
    if age > HEARTBEAT_MAX_AGE:
        typer.echo(f"unhealthy: last heartbeat {age:.0f} s ago", err=True)
        raise typer.Exit(code=1)
    typer.echo("healthy")


@app.command()
def disk(config: ConfigOption = Path("config.yaml")) -> None:
    """Exit 0 if the event log's disk has room, 10 from the warning level on, 11 from the
    critical level on (logging.disk_*_percent)."""
    logs = _load(config).logging
    folder = logs.event_log.parent
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent  # nothing logged yet
    try:
        usage = shutil.disk_usage(folder)
    except OSError as exc:
        typer.echo(f"error: cannot check the disk: {_reason(exc)}", err=True)
        raise typer.Exit(code=1) from None
    # like df: without the blocks reserved for root, rounded up
    percent = math.ceil(100 * usage.used / max(usage.used + usage.free, 1))
    text = f"the event log's disk is {percent}% full, {usage.free // 1_000_000} MB left"
    if percent >= logs.disk_critical_percent:
        typer.echo(f"critical: {text} (limit {logs.disk_critical_percent}%)")
        raise typer.Exit(code=11)
    if percent >= logs.disk_warning_percent:
        typer.echo(f"warning: {text} (limit {logs.disk_warning_percent}%)")
        raise typer.Exit(code=10)
    typer.echo(text)


def _shown(file: Path) -> str:
    return escape_terminal(file.name)


def _reason(exc: Exception) -> str:
    return escape_terminal(str(exc), max_len=200)


def _listed(files: Callable[[Path], list[Path]], path: Path) -> list[Path]:
    try:
        return files(path)
    except OSError as exc:
        typer.echo(f"error: cannot list the logs: {_reason(exc)}", err=True)
        raise typer.Exit(code=2) from None


@app.command()
def report(
    session_id: Annotated[
        str | None, typer.Argument(help="Session id (or a unique prefix of it).")
    ] = None,
    list_: Annotated[
        bool, typer.Option("--list", help="List the most recent sessions instead.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    log: Annotated[
        Path | None,
        typer.Option(
            "--log",
            help="Event log to read (mirage or Cowrie JSONL, .gz too), with its rotated "
            "files. A rotated file is read alone.",
        ),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", min=1, help="Sessions in --list.")] = 20,
    config: ConfigOption = Path("config.yaml"),
) -> None:
    """Explain a recorded session: who was the attacker and what happened."""
    # Offline (architecture rule 3): reads the log, never the running honeypot.
    cfg = _load(config) if config.exists() else MirageConfig()
    path = log if log is not None else cfg.logging.event_log
    alone = path.suffix == ".gz" or rotation.rotated_at(path) is not None
    if not path.is_file() and (alone or not _listed(rotation.series, path)):
        typer.echo(f"error: no event log at {escape_terminal(str(path))}", err=True)
        raise typer.Exit(code=2)
    session_id = session_id or None  # "" is no id (it would match any session)
    if list_ == (session_id is not None):
        typer.echo("error: give a session id or --list", err=True)
        raise typer.Exit(code=2)
    damaged: set[Path] = set()

    def note_damaged(file: Path, exc: Exception) -> None:
        if file not in damaged:  # the log may be read twice
            damaged.add(file)
            typer.echo(f"note: {_shown(file)} was not read to its end: {_reason(exc)}", err=True)

    def events() -> Iterator[dict[str, Any]]:
        return read_events(path) if alone else read_series(path, note_damaged)

    def cannot_read(exc: Exception) -> typer.Exit:
        typer.echo(f"error: cannot read {escape_terminal(str(path))}: {_reason(exc)}", err=True)
        return typer.Exit(code=2)

    try:
        sessions = build_sessions(events(), prefix=session_id or "")
    except READ_ERRORS as exc:
        raise cannot_read(exc) from None
    if len(sessions) >= MAX_SESSIONS:
        typer.echo(f"note: only the most recent {MAX_SESSIONS} sessions were kept", err=True)
    if list_:
        recent = sorted(sessions.values(), key=lambda s: s.start or 0.0, reverse=True)[:limit]
        # honeytoken and trap links over the whole log, not only the listed sessions
        index = token_index(sessions.values())
        traps = TrapLinks(note_index(sessions.values()), sessions, cfg.analysis)
        rows = report_view.list_rows(recent, cfg.analysis, index, traps)
        typer.echo(report_view.dumps(rows) if as_json else report_view.render_list(rows), nl=False)
        return
    assert session_id is not None  # noqa: S101 - checked above
    match = sessions.get(session_id)
    if match is None and len(sessions) == 1:
        match = next(iter(sessions.values()))
    if match is None:
        problem = "is ambiguous" if sessions else "not found"
        typer.echo(f"error: session {escape_terminal(session_id)} {problem}", err=True)
        raise typer.Exit(code=1)
    linked = None
    traps = TrapLinks({}, {}, cfg.analysis)
    if match.honeytokens or session_notes(match):
        # the other sessions that read or used its tokens, or share its trap note: a
        # second, light pass over the whole log (the first one built only the sessions
        # with this prefix)
        try:
            light = honeytoken_sessions(events(), session_notes(match))
            linked = token_index(light)
            notes = note_index(light)
            # a third one for the sessions whose keystrokes decide with this one's (R2)
            others = set(linked_ids(match, notes))
            full = build_sessions(events(), only=others) if others else {}
            traps = TrapLinks(notes, full, cfg.analysis)
        except READ_ERRORS as exc:
            raise cannot_read(exc) from None
    if as_json:
        typer.echo(report_view.dumps(report_view.to_dict(match, cfg.analysis, linked, traps)))
    else:
        typer.echo(report_view.render_text(match, cfg.analysis, linked, traps), nl=False)


OlderThanOption = Annotated[
    int | None,
    typer.Option(
        "--older-than",
        min=0,
        max=36_500,
        metavar="DAYS",
        help="Only files rotated more than DAYS days ago (default: logging.retention_days).",
    ),
]
DryRunOption = Annotated[
    bool, typer.Option("--dry-run", help="Say what would be done and change nothing.")
]


def _old_logs(cfg: MirageConfig, days: int | None) -> list[Path]:
    days = cfg.logging.retention_days if days is None else days
    before = datetime.now(UTC) - timedelta(days=days)
    files = _listed(lambda path: rotation.older_than(path, before), cfg.logging.event_log)
    if not files:
        typer.echo(f"no rotated log older than {days} days")
    return files


@logs_app.command("prune")
def logs_prune(
    older_than: OlderThanOption = None,
    dry_run: DryRunOption = False,
    config: ConfigOption = Path("config.yaml"),
) -> None:
    """Delete old rotated event logs."""
    cfg = _load(config)  # no defaults: a mistyped path must not touch other logs
    files = _old_logs(cfg, older_than)
    verb = "would delete" if dry_run else "deleted"
    count = total = 0
    for file in files:
        try:
            size = file.stat().st_size
            if not dry_run:
                rotation.delete(file)
        except OSError as exc:
            typer.echo(f"error: cannot delete {_shown(file)}: {_reason(exc)}", err=True)
            continue
        count, total = count + 1, total + size
        typer.echo(f"{verb} {_shown(file)} ({size} bytes)")
    if files:
        typer.echo(f"{verb} {count} files, {total} bytes")
    if count < len(files):
        raise typer.Exit(code=1)


def _warn_new_key(key_file: Path, files: list[Path]) -> None:
    """The key is missing: say so if logs were already changed with it."""
    for file in files:
        try:
            found = rotation.holds_pseudonyms(file)
        except READ_ERRORS:
            continue  # damaged: reported when it is its turn
        if found:
            typer.echo(
                f"warning: the pseudonym key {_shown(key_file)} is missing, but {_shown(file)} "
                "already holds pseudonyms made with it. A new key gives the same address "
                "another pseudonym: old and new records will not match. To keep them "
                "matching, stop and restore the old key file.",
                err=True,
            )
            return


@logs_app.command("pseudonymize")
def logs_pseudonymize(
    older_than: OlderThanOption = None,
    dry_run: DryRunOption = False,
    config: ConfigOption = Path("config.yaml"),
) -> None:
    """Replace the attackers' addresses in old rotated event logs by stable pseudonyms."""
    cfg = _load(config)  # no defaults: a mistyped path must not touch other logs
    files = _old_logs(cfg, older_than)
    waiting = {file for file in files if not rotation.is_compressed(file)}
    ready = [f for f in files if rotation.is_compressed(f) and f.with_suffix("") not in waiting]
    for file in sorted(waiting):
        typer.echo(f"skipped {_shown(file)}: not compressed yet (mirage serve does that)")
    if not ready:
        return
    key_file = cfg.logging.pseudonym_secret
    try:
        secret = rotation.load_secret(key_file, create=False)
        if secret is None:
            _warn_new_key(key_file, _listed(rotation.rotated_files, cfg.logging.event_log))
            if not dry_run:
                secret = rotation.load_secret(key_file, create=True)
    except rotation.SecretError as exc:
        typer.echo(f"error: {_reason(exc)}", err=True)
        raise typer.Exit(code=2) from None
    # a dry run without a secret only counts: any key will do
    pseudonymizer = rotation.Pseudonymizer(secret or secrets.token_bytes(32))
    verb = "would change" if dry_run else "changed"
    changed = events = failed = 0
    for file in ready:
        try:
            result = rotation.pseudonymize(file, pseudonymizer, dry_run=dry_run)
        except READ_ERRORS as exc:
            failed += 1
            typer.echo(f"error: {_shown(file)} left unchanged: {_reason(exc)}", err=True)
            continue
        changed, events = changed + bool(result.events), events + result.events
        typer.echo(f"{_shown(file)}: {verb} {result.events} events")
        if result.unparsed:
            typer.echo(
                f"note: {_shown(file)}: {result.unparsed} lines are not events and were kept "
                "as they are; they may hold an address",
                err=True,
            )
    typer.echo(f"{verb} {events} events in {changed} of {len(ready)} files")
    if failed:
        raise typer.Exit(code=1)
