"""One SSH session channel: interactive shell (with or without PTY) or exec.

All input is processed by a single consumer task per channel, so commands run
in order and typed-ahead input waits like in a real terminal.
"""

from __future__ import annotations

import asyncio
import codecs
import math
import shlex
import time
from collections import deque
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

import asyncssh

from mirage.models import (
    DELAY,
    RAW,
    STDERR,
    WATCH,
    CommandResult,
    EventId,
    Interrupted,
    LineInput,
    ReadRequest,
    Route,
    ShellContext,
)
from mirage.ssh.commands import Shell
from mirage.ssh.line_discipline import (
    ERASE_EOL,
    Bell,
    ChunkStats,
    ClearScreen,
    Echo,
    EndOfFile,
    Interrupt,
    Line,
    LineDiscipline,
    Redraw,
)

if TYPE_CHECKING:
    from mirage.ssh.server import MirageServer

MAX_ENV_LOGGED = 64
MAX_PENDING = 65536  # unterminated input kept in non-PTY mode
MAX_READ_LINE = 4096  # a line a program reads (the tty's canonical buffer)
MAX_TYPEAHEAD = 4096  # keys kept while a command runs (Linux N_TTY buffer)
_QUEUE_PAUSE = 64
_QUEUE_RESUME = 16
_EOF = object()

# bash 5.x with readline: bracketed paste is enabled while the prompt is shown.
BRACKETED_PASTE_ON = "\x1b[?2004h"
BRACKETED_PASTE_OFF = "\x1b[?2004l\r"
CLEAR_SCREEN = "\x1b[H\x1b[2J"
PS2 = "> "  # bash's default continuation prompt (Ubuntu does not change it)
INTERRUPT_ECHO = "^C" + BRACKETED_PASTE_OFF + BRACKETED_PASTE_ON + BRACKETED_PASTE_OFF + "\r\n"


def _to_tty(text: str) -> str:
    """Translate LF to CR LF like a tty with ``onlcr``."""
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def _tty_echo(text: str) -> str:
    """What the tty echoes for keys typed while a command runs (echo, echoctl, icrnl)."""
    shown = []
    for ch in text:
        if ch in "\r\n":
            shown.append("\r\n")
        elif ch == "\x7f":
            shown.append("^?")
        elif ch < " " and ch != "\t":
            shown.append("^" + chr(ord(ch) + 64))
        else:
            shown.append(ch)
    return "".join(shown)


class MirageSession(asyncssh.SSHServerSession[bytes]):
    def __init__(self, server: MirageServer, channel_id: int) -> None:
        self._server = server
        self._channel_id = channel_id
        self._chan: asyncssh.SSHServerChannel[bytes] | None = None
        self._pty = False
        self._term_type: str | None = None
        self._term_size: tuple[int, int] | None = None
        self._command: str | None = None
        self._kind = "shell"
        self._inbox: asyncio.Queue[Any] = asyncio.Queue()
        self._held: deque[Any] = deque()  # typed ahead while a command ran
        self._rest = ""  # keys after the line just read (decoded, already counted)
        self._line_now: tuple[str, bool] | None = None  # the line being run
        self._input_logged = False  # its cowrie.command.input is written already
        self._paused = False
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._ld = LineDiscipline()
        self._runner: asyncio.Task[None] | None = None
        self._shell: Shell | None = None
        self._last_status = 0
        self._continuation = False  # the last line was incomplete (PS2 shown)
        self._last_input: float | None = None

    # --- asyncssh callbacks -----------------------------------------------------

    def connection_made(self, chan: asyncssh.SSHServerChannel[bytes]) -> None:  # type: ignore[override]
        self._chan = chan

    def pty_requested(
        self, term_type: str, term_size: tuple[int, int, int, int], term_modes: Mapping[int, int]
    ) -> bool:
        self._pty = True
        self._term_type = term_type
        self._term_size = (term_size[0], term_size[1])
        return True

    def terminal_size_changed(self, width: int, height: int, pixwidth: int, pixheight: int) -> None:
        self._term_size = (width, height)
        if self._shell is not None:
            self._shell.resize(width, height)
        self._server.spawn(
            self._server.emit(
                EventId.CLIENT_SIZE, channel_id=self._channel_id, width=width, height=height
            )
        )

    def shell_requested(self) -> bool:
        self._kind = "shell"
        return True

    def exec_requested(self, command: str) -> bool:
        self._kind = "exec"
        self._command = command
        return True

    def subsystem_requested(self, subsystem: str) -> bool:
        if subsystem == "sftp":
            coro = self._server.emit(
                EventId.TRANSFER_REJECTED,
                channel_id=self._channel_id,
                kind="sftp",
                detail=subsystem,
            )
        else:
            coro = self._server.emit(
                EventId.REQUEST_REJECTED,
                channel_id=self._channel_id,
                kind="subsystem",
                detail=subsystem,
            )
        self._server.spawn(coro)
        return False

    def session_started(self) -> None:
        self._shell = self._server.shells.open_shell(self._context())
        self._runner = self._server.spawn(self._run())

    def data_received(self, data: bytes, datatype: asyncssh.DataType) -> None:
        self._server.touch()
        self._inbox.put_nowait((data, time.monotonic()))
        if not self._paused and self._inbox.qsize() >= _QUEUE_PAUSE and self._chan is not None:
            self._chan.pause_reading()
            self._paused = True

    def eof_received(self) -> bool:
        self._inbox.put_nowait(_EOF)
        # Stay half-open: returning False would make AsyncSSH send EOF at once,
        # dropping the output of the commands still queued. We close via exit().
        return True

    def connection_lost(self, exc: Exception | None) -> None:
        if self._runner is not None and not self._runner.done():
            self._runner.cancel()

    # --- helpers ------------------------------------------------------------------

    @property
    def _username(self) -> str:
        return self._server.username or "root"

    def _context(self) -> ShellContext:
        info = self._server.info
        mode = "exec" if self._kind == "exec" else ("interactive" if self._pty else "login")
        width, height = self._term_size or (80, 24)
        return ShellContext(
            username=self._username,
            mode=mode,
            src_ip=info.src_ip if info else "0.0.0.0",  # noqa: S104
            src_port=info.src_port if info else 0,
            dst_ip=info.dst_ip if info else "0.0.0.0",  # noqa: S104
            term=self._term_type if self._pty else None,
            width=width or 80,
            height=height or 24,
            connection=info.session if info else None,
            password=self._server.password,
        )

    @property
    def shell(self) -> Shell:
        assert self._shell is not None  # noqa: S101 - set in session_started
        return self._shell

    def _write(self, text: str) -> None:
        if self._chan is None or self._chan.is_closing():
            return
        if self._pty:
            text = _to_tty(text)
        self._chan.write(text.encode("utf-8"))

    def _write_raw(self, text: str) -> None:
        if self._chan is not None and not self._chan.is_closing():
            self._chan.write(text.encode("utf-8"))

    def _write_stderr(self, text: str) -> None:
        if self._chan is not None and not self._chan.is_closing():
            self._chan.write_stderr(text.encode("utf-8"))

    def _prompt(self, *, precmd: bool = True) -> None:
        """bash: PROMPT_COMMAND output, bracketed paste on, then PS1 (ref-ubuntu order)."""
        before = self.shell.precmd() if precmd else ""
        self._write_raw(before + BRACKETED_PASTE_ON + self.shell.prompt())

    def _redraw(self, action: Redraw) -> None:
        """readline redisplay after a highlighted paste: back to the prompt line, plain text."""
        line = action.text.replace("\n", "\r\n\r")
        self._write_raw("\x1b[A" * action.lines_up + "\r" + self.shell.prompt() + line)

    def _exit(self, status: int) -> None:
        if self._chan is not None and not self._chan.is_closing():
            self._chan.exit(status)

    def _exit_signal(self, name: str) -> None:
        """The shell was killed: sshd reports the signal ("exit-signal"), not a status."""
        if self._chan is not None and not self._chan.is_closing():
            self._chan.exit_with_signal(name)

    async def _next_input(self) -> Any:
        if self._held:
            return self._held.popleft()
        return await self._take_input()

    async def _take_input(self) -> Any:
        """The next item from the channel (flow control: resume reading when drained)."""
        item = await self._inbox.get()
        if self._paused and self._inbox.qsize() <= _QUEUE_RESUME and self._chan is not None:
            self._chan.resume_reading()
            self._paused = False
        return item

    async def _emit_raw(self, stats: ChunkStats, received: float) -> None:
        delta = None if self._last_input is None else round((received - self._last_input) * 1000)
        self._last_input = received
        await self._server.emit(
            EventId.INPUT_RAW,
            channel_id=self._channel_id,
            len=stats.chars,
            backspaces=stats.backspaces,
            tabs=stats.tabs,
            arrows=stats.arrows,
            controls=stats.controls,
            paste=stats.paste,
            ts_delta_ms=delta,
        )

    # --- main loop ----------------------------------------------------------------

    async def _run(self) -> None:
        try:
            await self._log_channel_open()
            if self._kind == "exec":
                await self._run_exec(self._command or "")
            elif self._pty:
                await self._run_interactive()
            else:
                await self._run_noninteractive()
        except asyncio.CancelledError:
            raise
        except Exception:
            self._server.logger.exception("session failed")
            self._exit(1)

    async def _log_channel_open(self) -> None:
        assert self._chan is not None  # noqa: S101
        env = self._chan.get_environment()
        for name, value in list(env.items())[:MAX_ENV_LOGGED]:
            await self._server.emit(
                EventId.CLIENT_VAR, channel_id=self._channel_id, name=name, value=value
            )
        await self._server.emit(
            EventId.CHANNEL_OPEN,
            channel_id=self._channel_id,
            channel_type=self._kind,
            pty_requested=self._pty,
            term_type=self._term_type,
            term_size=list(self._term_size) if self._term_size else None,
            command=self._command,
        )

    async def _execute(self, line: str, *, pasted: bool = False) -> bool:
        """Run one input line and write its output. Returns True if the shell ended."""
        start = time.monotonic()
        self._line_now, self._input_logged = (line, pasted), False
        try:
            result = await self.shell.run(  # output streams via _sink
                line, sink=self._sink, reader=self._read_line if self._pty else None
            )
        except asyncio.CancelledError:
            # The client left during a pause: still log the line and what it did
            # (a bot's last payload, its download URLs).
            partial = self.shell.cancelled()
            if partial is not None:
                latency_ms = round((time.monotonic() - start) * 1000)
                await self._log(line, partial, latency_ms=latency_ms, pasted=pasted)
            raise
        latency_ms = round((time.monotonic() - start) * 1000)  # pauses (sleep) included
        self._continuation = result.continuation
        return await self._show(line, result, latency_ms=latency_ms, pasted=pasted, sent=True)

    async def _sink(self, fd: int, text: str) -> None:
        """The engine's output, command by command, in order (Interrupted = Ctrl+C)."""
        if fd == DELAY:  # sleep: the next command starts after the pause
            if not await self._pause(float(text)):
                raise Interrupted
        elif fd == WATCH:  # a slow command (the LLM): wait for Ctrl+C until it is cancelled
            if not await self._pause(math.inf):
                raise Interrupted
        elif fd == RAW:
            self._write_raw(text)
        elif fd == STDERR and not self._pty:  # without a PTY the streams stay apart
            self._write_stderr(text)
        else:
            self._write(text)

    async def _show(
        self,
        line: str,
        result: CommandResult,
        *,
        latency_ms: int = 0,
        pasted: bool = False,
        sent: bool = False,
    ) -> bool:
        """Log (and write, unless ``sent``) a command's result. True if the shell ended."""
        self._last_status = result.exit_status
        if not sent:
            for fd, text in result.chunks:
                await self._sink(fd, text)
        if result.interrupted and result.interrupt_echo:
            # Ctrl+C killed the running command and the rest of the line (a program
            # reading a password with echo off printed its own new line instead)
            self._write_raw("^C\r\n")
        await self._log(line, result, latency_ms=latency_ms, pasted=pasted)
        if result.end_session and not result.interrupted:
            if result.exit_signal is not None:
                self._exit_signal(result.exit_signal)
                return True
            if self._pty:
                self._write_raw("logout\r\n")
            self._exit(result.exit_status)
            return True
        return False

    async def _log(
        self, line: str, result: CommandResult, *, latency_ms: int, pasted: bool
    ) -> None:
        """The events of one input line: the input, what it did, its output summary."""
        logged, self._input_logged, self._line_now = self._input_logged, False, None
        if line.strip() and not logged:
            await self._server.emit(
                EventId.COMMAND_INPUT,
                channel_id=self._channel_id,
                input=line,
                route=str(result.route),
                pasted=pasted,
            )
        for eventid, fields in result.events:
            await self._server.emit(EventId(eventid), channel_id=self._channel_id, **fields)
        if line.strip():
            await self._server.emit(
                EventId.COMMAND_OUTPUT,
                channel_id=self._channel_id,
                input=line,
                output_len=len(result.text),
                latency_ms=latency_ms,
                route=str(result.route),
                exit_status=result.exit_status,
            )

    async def _pause(self, seconds: float) -> bool:
        """Wait like a running command; False if Ctrl+C (PTY) interrupted it.

        The wait ends at the session timeout at the latest and does not count as idle.
        With a PTY, keys typed meanwhile are echoed by the "tty" and kept for the
        next prompt (ref: type-ahead shows twice); Ctrl+C discards them (ISIG flush).
        """
        loop = asyncio.get_running_loop()
        end = loop.time() + min(seconds, self._server.remaining())
        held = len(self._rest) + sum(len(i[0]) for i in self._held if i is not _EOF)
        with self._server.busy():
            while (left := end - loop.time()) > 0:
                if not self._pty:
                    await asyncio.sleep(left)
                    break
                try:  # from the channel only: what is held stays held (no busy loop)
                    item = await asyncio.wait_for(self._take_input(), left)
                except TimeoutError:
                    break
                if item is _EOF:
                    self._held.append(item)
                    await asyncio.sleep(max(end - loop.time(), 0))
                    break
                data, received = item
                if b"\x03" in data:
                    self._held.clear()
                    self._rest = ""
                    rest = data.rsplit(b"\x03", 1)[1]
                    if rest:
                        self._held.append((rest, received))
                    return False
                if held + len(data) > MAX_TYPEAHEAD:
                    continue  # the tty's input buffer is full: the keys are lost
                held += len(data)
                self._write_raw(_tty_echo(data.decode("utf-8", "replace")))
                self._held.append(item)
        return True

    # --- a program reads the terminal (sudo, su, mysql) ------------------------------

    async def _read_line(self, request: ReadRequest) -> LineInput:
        """Read one line for a running program (mirage.engine.tty), like the tty does
        with the program's settings: echo off (``hidden``), a ``*`` per key (sudo-rs
        pwfeedback) or a plain echoed line (``mysql>``). A hidden line is not logged as
        ``mirage.input.raw``: the program logs what it read in its own event.

        Ctrl+C ends the read (``interrupt``) unless the program ignores SIGINT
        (``mysql -p``); Ctrl+D on an empty line is ``eof``; a program timeout
        (sudo-rs: 300 s) keeps the session's idle timer off until it expires.
        """
        await self._log_early(request.events)
        state = _Reading(request, last_cr=self._ld.last_cr)
        try:
            return await self._read_keys(state)
        finally:
            self._ld.last_cr = state.last_cr  # CR LF: the LF is not the next line

    async def _read_keys(self, state: _Reading) -> LineInput:
        request = state.request
        loop = asyncio.get_running_loop()
        end = None if request.timeout is None else loop.time() + request.timeout
        end = (
            loop.time() + self._server.remaining()
            if end is None
            else min(end, loop.time() + self._server.remaining())
        )
        with self._server.busy() if request.timeout is not None else _nothing():
            while True:
                fresh: float | None = None  # keys from the channel, not counted yet
                if self._rest:
                    text, self._rest = self._rest, ""
                else:
                    left = end - loop.time()
                    if left <= 0:
                        return state.finish(self, "timeout")
                    try:
                        item = await asyncio.wait_for(self._next_input(), left)
                    except TimeoutError:
                        return state.finish(self, "timeout")
                    if item is _EOF:
                        self._held.appendleft(item)  # the session ends after the program
                        return state.finish(self, "eof")
                    data, fresh = item
                    text = self._decoder.decode(data)
                used, done = state.feed(text, self)
                rest = text[used:] if done is not None else ""
                # a typed line (mysql>) counts as typing; a password's keys never do
                counted = text if request.echo == "line" else rest
                if fresh is not None and counted:
                    await self._emit_raw(state.stats_of(counted), fresh)
                if done is not None:
                    self._rest = rest
                    return state.finish(self, done)

    async def _log_early(self, events: tuple[tuple[str, dict[str, object]], ...]) -> None:
        """A program reads the terminal: the line that started it and what it did so
        far are logged now, not when it ends (a mysql> session may last; its lines
        and a sudo password typed get their real time)."""
        if self._line_now is not None and not self._input_logged:
            line, pasted = self._line_now
            self._input_logged = True
            if line.strip():
                await self._server.emit(
                    EventId.COMMAND_INPUT,
                    channel_id=self._channel_id,
                    input=line,
                    route=str(Route.HANDLER),  # a program that reads the tty
                    pasted=pasted,
                )
        for eventid, fields in events:
            await self._server.emit(EventId(eventid), channel_id=self._channel_id, **fields)

    async def _log_opened(self) -> None:
        for eventid, fields in self.shell.opened():
            await self._server.emit(EventId(eventid), channel_id=self._channel_id, **fields)

    async def _run_exec(self, command: str) -> None:
        if await self._reject_scp(command):
            return
        if not await self._execute(command):
            self._exit(self._last_status)

    async def _reject_scp(self, command: str) -> bool:
        try:
            argv = shlex.split(command)
        except ValueError:
            return False
        if not argv or argv[0].rsplit("/", 1)[-1] != "scp":
            return False
        if not {"-t", "-f"} & set(argv[1:]):
            return False
        await self._server.emit(
            EventId.TRANSFER_REJECTED, channel_id=self._channel_id, kind="scp", detail=command
        )
        target = argv[-1] if len(argv) > 1 else "."
        # scp protocol error message: 0x01 + text + LF
        if self._chan is not None:
            self._chan.write(
                b"\x01scp: " + target.encode("utf-8", "replace") + b": Permission denied\n"
            )
        self._exit(1)
        return True

    async def _run_interactive(self) -> None:
        banner = self.shell.motd()
        if banner:
            self._write(banner)
        await self._log_opened()
        self._prompt()
        while True:
            fresh: float | None = None  # keys from the channel: counted once, now
            if self._rest:  # typed after the line just run (counted already)
                text, self._rest = self._rest, ""
            else:
                item = await self._next_input()
                if item is _EOF:
                    self._exit(0)
                    return
                data, fresh = item
                text = self._decoder.decode(data)
            # up to the first Enter: the keys after it stay in the "tty buffer" for
            # the program that line runs (sudo's password) or for the next line
            actions, stats, self._rest = self._ld.feed_line(text)
            if fresh is not None:  # one event per chunk received, whole (R2)
                LineDiscipline.count_keys(self._rest, stats)
                await self._emit_raw(stats, fresh)
            for action in actions:
                if isinstance(action, Echo):
                    self._write_raw(action.text)
                elif isinstance(action, Bell):
                    self._write_raw("\x07")
                elif isinstance(action, ClearScreen):
                    self._write_raw(CLEAR_SCREEN)
                    self._prompt(precmd=False)
                    self._write_raw(self._ld.buffer)
                elif isinstance(action, Redraw):
                    self._redraw(action)
                elif isinstance(action, Interrupt):
                    # bash 5.3 on ref-ubuntu: ^C, paste mode off/on/off, new line; $? = 130
                    self._write_raw(INTERRUPT_ECHO)
                    self.shell.interrupted()
                    self._prompt()
                elif isinstance(action, EndOfFile):
                    self._write_raw(BRACKETED_PASTE_OFF + "\r\n")
                    left = self.shell.leave()
                    if left is not None:  # a nested shell (sudo -i, su) ends
                        self._write_raw(left + "\r\n")
                        self._prompt()
                        continue
                    final = self.shell.finish()
                    if final is not None:
                        await self._show("", final)
                    self._write_raw("logout\r\n")
                    self._exit(0)
                    return
                elif isinstance(action, Line):
                    # PS0 (if any) comes with the result: bash prints it only once the
                    # command is complete, never after a continuation line.
                    self._write_raw(BRACKETED_PASTE_OFF)
                    if await self._execute(action.text, pasted=action.pasted):
                        return
                    if self._continuation:
                        self._write_raw(BRACKETED_PASTE_ON + PS2)
                    else:
                        self._prompt()

    async def _run_noninteractive(self) -> None:
        """Shell without PTY: no prompt, no echo; LF-separated lines (e.g. piped scripts)."""
        banner = self.shell.motd()
        if banner:
            self._write(banner)  # ref-ubuntu prints the MOTD without a PTY too
        await self._log_opened()
        pending = ""
        while True:
            item = await self._next_input()
            if item is _EOF:
                pending += self._decoder.decode(b"", final=True)
                if pending and await self._execute(pending.rstrip("\r")):
                    return
                final = self.shell.finish()  # e.g. an unclosed quote at end of input
                if final is not None and await self._show("", final):
                    return
                self._exit(self._last_status)
                return
            data, received = item
            text = self._decoder.decode(data)
            await self._emit_raw(ChunkStats(chars=len(text)), received)
            pending += text
            if len(pending) > MAX_PENDING:
                pending = pending[-MAX_PENDING:]
            *lines, pending = pending.split("\n")
            for line in lines:
                if await self._execute(line.rstrip("\r")):
                    return


@contextmanager
def _nothing() -> Iterator[None]:
    yield


class _Reading:
    """The keys of one line a program reads (echo, editing, the end of the line)."""

    def __init__(self, request: ReadRequest, *, last_cr: bool = False) -> None:
        self.request = request
        self.chars: list[str] = []
        self.esc = ""
        self.last_cr = last_cr

    def _echo(self, session: MirageSession, text: str) -> None:
        if text:
            session._write_raw(text)

    def _add(self, ch: str, session: MirageSession) -> None:
        if len(self.chars) >= MAX_READ_LINE:
            return
        self.chars.append(ch)
        mode = self.request.echo
        self._echo(session, "*" if mode == "stars" else ch if mode == "line" else "")

    def _erase(self, count: int, session: MirageSession) -> None:
        mode = self.request.echo
        if count and mode == "stars":
            self._echo(session, "\b \b" * count)
        elif count and mode == "line":
            self._echo(session, "\b" * count + ERASE_EOL)

    def feed(self, text: str, session: MirageSession) -> tuple[int, str | None]:
        """Take keys until the line ends: (keys used, how it ended or None)."""
        for i, ch in enumerate(text):
            if self.esc:  # an escape sequence (arrows...): not part of the line
                self.esc += ch
                size = len(self.esc)
                csi_done = size > 2 and "\x40" <= ch <= "\x7e"
                if csi_done or size > 16 or (size == 2 and ch not in "[O"):
                    self.esc = ""
                continue
            if ch == "\n" and self.last_cr:
                self.last_cr = False
                continue
            self.last_cr = ch == "\r"
            if ch in "\r\n":
                return i + 1, "line"
            if ch == "\x03":
                if self.request.interrupt == "end":
                    return i + 1, "interrupt"
            elif ch == "\x04":
                if not self.chars:
                    if self.request.echo == "line":  # mysql> Ctrl+D: "^DBye" (measured)
                        self._echo(session, "^D")
                    return i + 1, "eof"
                if self.request.echo == "line":  # mysql (libedit) rings twice, keeps the line
                    self._echo(session, "\a\a")
            elif ch in "\x7f\x08":
                if self.chars:
                    self.chars.pop()
                    self._erase(1, session)
            elif ch == "\x15":  # Ctrl+U
                self._erase(len(self.chars), session)
                self.chars.clear()
            elif ch == "\x1b":
                self.esc = ch
            elif ch >= " " or ch == "\t":
                self._add(ch, session)
        return len(text), None

    def finish(self, session: MirageSession, end: str) -> LineInput:
        text = "".join(self.chars)
        if end == "line":
            if self.request.echo == "stars":  # sudo-rs erases the stars
                self._erase(len(self.chars), session)
            elif self.request.echo == "line":
                self._echo(session, "\r\n")
        elif end == "interrupt" and self.request.echo == "line":
            self._echo(session, "^C")
        return LineInput(end, text)  # type: ignore[arg-type]

    @staticmethod
    def stats_of(text: str) -> ChunkStats:
        stats = ChunkStats(chars=len(text))
        stats.backspaces = sum(text.count(c) for c in "\x7f\x08")
        stats.tabs = text.count("\t")
        stats.arrows = sum(text.count(s) for s in ("\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D"))
        stats.controls = sum(1 for c in text if c < " " and c not in "\x7f\x08\t\r\n\x1b")
        return stats
