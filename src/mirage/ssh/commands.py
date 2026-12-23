"""The interface between the SSH layer and whatever answers commands.

The engine (``mirage.engine``) implements these Protocols without importing
``ssh/``. :class:`EchoShell` is a tiny stand-in used by the SSH layer's own
tests, so they do not depend on the engine.
"""

from __future__ import annotations

from typing import Protocol

from mirage.models import STDOUT, CommandResult, Reader, Route, ShellContext, Sink


class Shell(Protocol):
    """One attacker shell (one SSH channel)."""

    async def run(
        self, line: str, sink: Sink | None = None, reader: Reader | None = None
    ) -> CommandResult:
        """Run one line. With a ``sink`` the output goes there while the line runs
        (pauses included; the sink raises Interrupted on Ctrl+C); the result keeps
        all of it for the log. A ``reader`` gives a running program a line typed
        at the terminal (sudo's password prompt, ``mysql>``)."""
        ...

    def cancelled(self) -> CommandResult | None:
        """What the last line did before a disconnect cancelled it (for the log)."""
        ...

    def precmd(self) -> str:
        """Bytes bash prints before the prompt (PROMPT_COMMAND), e.g. OSC 3008."""
        ...

    def prompt(self) -> str:
        """The rendered PS1 (without the bracketed-paste switch)."""
        ...

    def motd(self) -> str:
        """The login banner printed before the first prompt (empty: none)."""
        ...

    def opened(self) -> tuple[tuple[str, dict[str, object]], ...]:
        """Events of the banner just printed (``mirage.trap.shown``), for the log."""
        ...

    def finish(self) -> CommandResult | None:
        """End of input: report an incomplete command (unclosed quote), if any."""
        ...

    def interrupted(self) -> None:
        """Ctrl+C at the prompt: bash sets $? to 130."""
        ...

    def leave(self) -> str | None:
        """Ctrl+D at the prompt of a nested shell (``sudo -i``, ``su``): back to the
        shell that started it; returns what bash prints ("logout" / "exit").
        None: this is the login shell, the session ends."""
        ...

    def resize(self, width: int, height: int) -> None: ...


class ShellFactory(Protocol):
    def open_shell(self, ctx: ShellContext) -> Shell: ...


class EchoShell:
    """Test stand-in: echo the line back; ``exit``/``logout`` end the session."""

    def __init__(self, ctx: ShellContext) -> None:
        self.ctx = ctx

    async def run(
        self, line: str, sink: Sink | None = None, reader: Reader | None = None
    ) -> CommandResult:
        words = line.split()
        if words and words[0] in ("exit", "logout"):
            return CommandResult((), 0, Route.BUILTIN, end_session=True)
        if sink is not None:
            await sink(STDOUT, line + "\n")
        return CommandResult(((STDOUT, line + "\n"),), 0, Route.ECHO)

    def cancelled(self) -> CommandResult | None:
        return None

    def precmd(self) -> str:
        return ""

    def motd(self) -> str:
        return ""

    def opened(self) -> tuple[tuple[str, dict[str, object]], ...]:
        return ()

    def prompt(self) -> str:
        sigil = "#" if self.ctx.username == "root" else "$"
        return f"{self.ctx.username}@web-prod-02:~{sigil} "

    def finish(self) -> CommandResult | None:
        return None

    def interrupted(self) -> None:
        pass

    def leave(self) -> str | None:
        return None

    def resize(self, width: int, height: int) -> None:
        pass


class EchoShellFactory:
    def open_shell(self, ctx: ShellContext) -> EchoShell:
        return EchoShell(ctx)
