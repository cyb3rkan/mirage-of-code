"""Command line interface: ``mirage serve``, ``mirage report``, ``mirage --version``."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Annotated

import typer

from mirage import __version__
from mirage.config import ConfigError, MirageConfig, load_config
from mirage.engine.router import Engine
from mirage.persona.loader import PersonaError, load_persona
from mirage.render import SafeFormatter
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


async def _serve(cfg: MirageConfig) -> None:
    persona = load_persona(cfg.persona.path)
    async with EventLog(
        cfg.logging.event_log, sensor=cfg.server.sensor, limits=log_limits(cfg)
    ) as events:
        honeypot = Honeypot(cfg, persona, events, Engine.from_config(persona, cfg.limits))
        await honeypot.start()
        typer.echo(
            f"mirage listening on {cfg.server.host}:{honeypot.port} "
            f"(persona {persona.hostname}, events -> {cfg.logging.event_log})"
        )
        try:
            await asyncio.Event().wait()
        finally:
            await honeypot.stop()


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
        persona = load_persona(cfg.persona.path)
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
        asyncio.run(_serve(cfg))
    except KeyboardInterrupt:
        typer.echo("stopped")
    except FingerprintError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=3) from exc


@app.command()
def report(
    session_id: Annotated[str | None, typer.Argument(help="Session id to report on.")] = None,
) -> None:
    """Explain a recorded session: who was the attacker and what happened."""
    typer.echo("Reporting is not implemented yet (milestone M4).", err=True)
    raise typer.Exit(code=1)
