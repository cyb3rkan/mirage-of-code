"""Command line interface: ``mirage serve``, ``mirage report``, ``mirage --version``."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from mirage import __version__
from mirage.config import ConfigError, MirageConfig, load_config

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


@app.command()
def serve(config: ConfigOption = Path("config.yaml")) -> None:
    """Run the SSH honeypot."""
    cfg = _load(config)
    typer.echo(
        f"config OK: listen {cfg.server.host}:{cfg.server.port}, "
        f"persona {cfg.persona.name}, LLM {cfg.llm.model or 'disabled'}"
    )
    typer.echo("The SSH server is not implemented yet (milestone M1).", err=True)
    raise typer.Exit(code=1)


@app.command()
def report(
    session_id: Annotated[str | None, typer.Argument(help="Session id to report on.")] = None,
) -> None:
    """Explain a recorded session: who was the attacker and what happened."""
    typer.echo("Reporting is not implemented yet (milestone M4).", err=True)
    raise typer.Exit(code=1)
