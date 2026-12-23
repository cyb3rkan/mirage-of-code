"""Command line interface: ``mirage serve``, ``mirage report``, ``mirage --version``."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import zlib
from pathlib import Path
from typing import Annotated

import typer

from mirage import __version__, honeytokens
from mirage.analysis import report as report_view
from mirage.analysis.features import (
    MAX_SESSIONS,
    build_sessions,
    honeytoken_sessions,
    read_events,
    token_index,
)
from mirage.config import ConfigError, MirageConfig, load_config
from mirage.engine.llm import LLMService
from mirage.engine.ollama import OllamaBackend
from mirage.engine.router import Engine
from mirage.persona.loader import Persona, PersonaError, load_persona
from mirage.render import SafeFormatter, escape_terminal
from mirage.ssh.server import FingerprintError, Honeypot
from mirage.storage.events import EventLog, LogLimits

app = typer.Typer(
    name="mirage",
    help="mirage-of-code: LLM-assisted SSH honeypot.",
    no_args_is_help=True,
    add_completion=False,
)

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


async def _serve(cfg: MirageConfig, persona: Persona) -> None:
    llm = None
    if cfg.llm.enabled:
        llm = LLMService(OllamaBackend.from_config(cfg.llm), cfg.llm, persona)
    warmup: asyncio.Task[bool] | None = None
    try:
        async with EventLog(
            cfg.logging.event_log, sensor=cfg.server.sensor, limits=log_limits(cfg)
        ) as events:
            engine = Engine.from_config(persona, cfg.limits, llm, cfg.trap)
            honeypot = Honeypot(cfg, persona, events, engine)
            await honeypot.start()
            typer.echo(
                f"mirage listening on {cfg.server.host}:{honeypot.port} "
                f"(persona {persona.hostname}, events -> {cfg.logging.event_log})"
            )
            if llm is not None:
                # Load the model and its fixed prompt now, not while an attacker waits.
                warmup = asyncio.create_task(llm.warmup())
            try:
                await asyncio.Event().wait()
            finally:
                await honeypot.stop()
    finally:
        if warmup is not None:
            warmup.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await warmup
        if llm is not None:
            await llm.backend.aclose()


@app.command()
def serve(
    config: ConfigOption = Path("config.yaml"),
    check: Annotated[
        bool, typer.Option("--check", help="Validate config and persona, then exit.")
    ] = False,
) -> None:
    """Run the SSH honeypot."""
    cfg = _load(config)
    try:
        # the installation's honeytokens: made on the first start, then kept
        # (--check reads the file if there is one and writes nothing)
        persona = load_persona(
            cfg.persona.path,
            lambda wanted: honeytokens.load_or_create(
                cfg.honeytokens.file, wanted, create=not check
            ),
        )
    except PersonaError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(
        f"config OK: listen {cfg.server.host}:{cfg.server.port}, "
        f"persona {persona.hostname}, LLM {cfg.llm.model or 'disabled'}"
    )
    if check:
        return
    _setup_logging(cfg.logging.level)
    try:
        asyncio.run(_serve(cfg, persona))
    except KeyboardInterrupt:
        typer.echo("stopped")
    except FingerprintError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=3) from exc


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
        typer.Option("--log", help="Event log to read (mirage or Cowrie JSONL, .gz too)."),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", min=1, help="Sessions in --list.")] = 20,
    config: ConfigOption = Path("config.yaml"),
) -> None:
    """Explain a recorded session: who was the attacker and what happened."""
    # Offline (architecture rule 3): reads the log, never the running honeypot.
    cfg = _load(config) if config.exists() else MirageConfig()
    path = log if log is not None else cfg.logging.event_log
    if not path.is_file():
        typer.echo(f"error: no event log at {escape_terminal(str(path))}", err=True)
        raise typer.Exit(code=2)
    session_id = session_id or None  # "" is no id (it would match any session)
    if list_ == (session_id is not None):
        typer.echo("error: give a session id or --list", err=True)
        raise typer.Exit(code=2)
    read_errors = (OSError, EOFError, zlib.error)  # unreadable, a broken .gz

    def cannot_read(exc: Exception) -> typer.Exit:
        typer.echo(
            f"error: cannot read {escape_terminal(str(path))}: "
            f"{escape_terminal(str(exc), max_len=200)}",
            err=True,
        )
        return typer.Exit(code=2)

    try:
        sessions = build_sessions(read_events(path), prefix=session_id or "")
    except read_errors as exc:
        raise cannot_read(exc) from None
    if len(sessions) >= MAX_SESSIONS:
        typer.echo(f"note: only the first {MAX_SESSIONS} sessions of the log were read", err=True)
    if list_:
        recent = sorted(sessions.values(), key=lambda s: s.start or 0.0, reverse=True)[:limit]
        # honeytoken links over the whole log, not only the listed sessions
        index = token_index(sessions.values())
        rows = report_view.list_rows(recent, cfg.analysis, index)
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
    if match.honeytokens:
        # the other sessions that read or used its tokens: a second, light pass over
        # the whole log (the first one built only the sessions with this prefix)
        try:
            linked = token_index(honeytoken_sessions(read_events(path)))
        except read_errors as exc:
            raise cannot_read(exc) from None
    if as_json:
        typer.echo(report_view.dumps(report_view.to_dict(match, cfg.analysis, linked)))
    else:
        typer.echo(report_view.render_text(match, cfg.analysis, linked), nl=False)
