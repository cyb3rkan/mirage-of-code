"""The interface between the SSH layer and whatever answers commands.

M1 ships :class:`EchoHandler` (the line is written back). M2 replaces it with
the engine, which implements the same Protocol without importing ``ssh/``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from mirage.models import Route


@dataclass(frozen=True, slots=True)
class CommandResult:
    output: str
    exit_status: int
    route: Route


class CommandHandler(Protocol):
    async def run(self, line: str, *, username: str) -> CommandResult: ...


class EchoHandler:
    """M1 placeholder: echo the command line back."""

    async def run(self, line: str, *, username: str) -> CommandResult:
        return CommandResult(output=line + "\n", exit_status=0, route=Route.ECHO)
