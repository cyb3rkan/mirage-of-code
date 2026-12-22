"""A running program reads a line from the terminal (docs/SPEC.md §11 M6b).

sudo, su and ``mysql -p`` ask for a password; ``mysql>`` reads statements. The prompt
goes to the terminal (like ``/dev/tty``: also when stdout is a pipe), then the SSH
session reads keys until Enter, Ctrl+C, Ctrl+D or the program's timeout, echoing as
the request says (nothing, ``*`` per key, or the line itself). The keys of a hidden
line are never logged as ``mirage.input.raw``: the program logs what it got in its
own event (``mirage.prompt.password``).
"""

from __future__ import annotations

from dataclasses import replace

from mirage.engine.state import Out, ShellState
from mirage.models import DELAY, STDERR, LineInput, ReadRequest

MAX_LINE_CHARS = 4096  # a line read for a program (the tty's canonical buffer)


def _leads_to_terminal(out: Out) -> bool:
    while out.parent is not None:
        out = out.parent
    return out.sink is not None


async def read_line(state: ShellState, out: Out, prompt: str, request: ReadRequest) -> LineInput:
    """Show ``prompt`` and read one line. Without a terminal (exec, a script): EOF."""
    if state.reader is None:
        return LineInput("eof")
    await show(state, out, prompt)
    out.release()
    request = replace(request, events=tuple(state.events))
    state.events.clear()
    got = await state.reader(request)
    if len(got.text) > MAX_LINE_CHARS:
        got = LineInput(got.end, got.text[:MAX_LINE_CHARS])
    return got


async def show(state: ShellState, out: Out, text: str) -> None:
    """Write ``text`` on the terminal now, as a program does on /dev/tty or on its
    stderr: in order with what the command printed when its output goes to the
    terminal, else straight there (``sudo id | cat``, ``$(sudo id)``)."""
    if _leads_to_terminal(out) or state.terminal is None:
        out.err(text)
        await out.flush()
    else:
        await state.terminal(STDERR, text)


async def wait(state: ShellState, out: Out, seconds: float) -> None:
    """The program waits (pam_unix after a wrong password) before it goes on."""
    if _leads_to_terminal(out) or state.terminal is None:
        out.delay(seconds)
        await out.flush()
    else:
        await state.terminal(DELAY, repr(seconds))
