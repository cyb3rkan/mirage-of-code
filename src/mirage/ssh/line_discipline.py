"""Minimal interactive line editing for PTY sessions (docs/SPEC.md §5.1).

AsyncSSH's own line editor is disabled so that raw keystroke chunks stay
visible for the classifier. This class is pure (no I/O): feed it decoded text,
get back actions for the session and statistics for ``mirage.input.raw``.

Behaviour modelled on bash + readline:
- printable characters are echoed and appended to the line,
- Backspace (DEL or BS) erases the last character,
- Enter (CR or LF) completes the line; CR LF counts as one Enter,
- Ctrl+C cancels the line, Ctrl+D on an empty line ends the session,
- Ctrl+U / Ctrl+W erase the line / the previous word, Ctrl+L clears the screen,
- Tab rings the bell (no completion yet),
- arrow keys and other escape sequences are swallowed (and counted),
- bracketed paste (ESC[200~ ... ESC[201~) inserts text literally, including
  newlines, and marks the line as pasted.
"""

from __future__ import annotations

from dataclasses import dataclass, field

MAX_LINE = 8192
_MAX_ESCAPE = 32
PASTE_START = "\x1b[200~"
PASTE_END = "\x1b[201~"


@dataclass(frozen=True, slots=True)
class Echo:
    text: str


@dataclass(frozen=True, slots=True)
class Line:
    text: str
    pasted: bool = False


@dataclass(frozen=True, slots=True)
class Interrupt:
    pass


@dataclass(frozen=True, slots=True)
class EndOfFile:
    pass


@dataclass(frozen=True, slots=True)
class Bell:
    pass


@dataclass(frozen=True, slots=True)
class ClearScreen:
    pass


Action = Echo | Line | Interrupt | EndOfFile | Bell | ClearScreen


@dataclass(slots=True)
class ChunkStats:
    chars: int = 0
    backspaces: int = 0
    tabs: int = 0
    arrows: int = 0
    controls: int = 0
    paste: bool = False


@dataclass(slots=True)
class _Output:
    actions: list[Action] = field(default_factory=list)
    echo: list[str] = field(default_factory=list)

    def write(self, text: str) -> None:
        self.echo.append(text)

    def add(self, action: Action) -> None:
        self.flush()
        self.actions.append(action)

    def flush(self) -> None:
        if self.echo:
            self.actions.append(Echo("".join(self.echo)))
            self.echo.clear()


class LineDiscipline:
    def __init__(self, max_line: int = MAX_LINE) -> None:
        self._max_line = max_line
        self._buf: list[str] = []
        self._esc = ""
        self._in_paste = False
        self._pasted = False
        self._last_cr = False

    @property
    def buffer(self) -> str:
        return "".join(self._buf)

    def reset(self) -> None:
        self._buf.clear()
        self._pasted = False

    def feed(self, text: str) -> tuple[list[Action], ChunkStats]:
        out = _Output()
        stats = ChunkStats(chars=len(text))
        for ch in text:
            if self._esc:
                self._escape(ch, out, stats)
            elif ch == "\x1b":
                self._esc = ch
            elif self._in_paste:
                self._paste_char(ch, out, stats)
            else:
                self._key(ch, out, stats)
            if ch != "\r":
                self._last_cr = False
        out.flush()
        return out.actions, stats

    # --- escape sequences ---------------------------------------------------------

    def _escape(self, ch: str, out: _Output, stats: ChunkStats) -> None:
        self._esc += ch
        seq = self._esc
        if len(seq) == 2:
            if ch in "[O":
                return  # CSI or SS3: need more
            self._esc = ""  # Alt+key: ignore
            return
        if seq.startswith("\x1bO"):
            self._esc = ""
            if ch in "ABCD":
                stats.arrows += 1
            return
        if "\x40" <= ch <= "\x7e":  # CSI final byte
            self._esc = ""
            self._csi(seq, out, stats)
        elif len(seq) > _MAX_ESCAPE:
            self._esc = ""

    def _csi(self, seq: str, out: _Output, stats: ChunkStats) -> None:
        if seq == PASTE_START:
            self._in_paste = True
            stats.paste = True
        elif seq == PASTE_END:
            self._in_paste = False
            stats.paste = True
        elif seq[-1] in "ABCD":
            stats.arrows += 1

    # --- pasted text --------------------------------------------------------------

    def _paste_char(self, ch: str, out: _Output, stats: ChunkStats) -> None:
        stats.paste = True
        self._pasted = True
        if ch in "\r\n":
            if ch == "\n" and self._last_cr:
                return
            self._last_cr = ch == "\r"
            self._insert("\n", "\r\n", out)
        elif ch == "\t" or ch >= " ":
            self._insert(ch, ch, out)

    # --- typed keys ---------------------------------------------------------------

    def _key(self, ch: str, out: _Output, stats: ChunkStats) -> None:
        if ch in "\r\n":
            if ch == "\n" and self._last_cr:
                return  # second half of CR LF
            self._last_cr = ch == "\r"
            out.write("\r\n")
            out.add(Line(self.buffer, self._pasted))
            self.reset()
        elif ch in "\x7f\x08":
            stats.backspaces += 1
            if self._buf:
                self._buf.pop()
                out.write("\b \b")
        elif ch == "\x03":
            stats.controls += 1
            out.add(Interrupt())
            self.reset()
        elif ch == "\x04":
            stats.controls += 1
            if not self._buf:
                out.add(EndOfFile())
        elif ch == "\t":
            stats.tabs += 1
            out.add(Bell())
        elif ch == "\x15":  # Ctrl+U
            stats.controls += 1
            out.write("\b \b" * len(self._buf))
            self.reset()
        elif ch == "\x17":  # Ctrl+W
            stats.controls += 1
            self._erase_word(out)
        elif ch == "\x0c":  # Ctrl+L
            stats.controls += 1
            out.add(ClearScreen())
        elif ch < " ":
            stats.controls += 1
        else:
            self._insert(ch, ch, out)

    def _insert(self, ch: str, shown: str, out: _Output) -> None:
        if len(self._buf) >= self._max_line:
            out.add(Bell())
            return
        self._buf.append(ch)
        out.write(shown)

    def _erase_word(self, out: _Output) -> None:
        n = 0
        while self._buf and self._buf[-1] == " ":
            self._buf.pop()
            n += 1
        while self._buf and self._buf[-1] != " ":
            self._buf.pop()
            n += 1
        out.write("\b \b" * n)
