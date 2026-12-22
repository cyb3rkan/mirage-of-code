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

Echoed bytes follow readline 8.3 / bash 5.3 as recorded on ref-ubuntu
(docs/fingerprint.md): erase is ``BS ESC[K``, pasted text is shown in reverse
video and redrawn plainly (``Redraw``) when the next key arrives.
"""

from __future__ import annotations

from dataclasses import dataclass, field

MAX_LINE = 8192
_MAX_ESCAPE = 32
PASTE_START = "\x1b[200~"
PASTE_END = "\x1b[201~"
ERASE_EOL = "\x1b[K"
REVERSE_ON = "\x1b[7m"
REVERSE_OFF = "\x1b[27m"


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


@dataclass(frozen=True, slots=True)
class Redraw:
    """Redisplay prompt + ``text`` after a highlighted paste (cursor is ``lines_up`` below)."""

    text: str
    lines_up: int


Action = Echo | Line | Interrupt | EndOfFile | Bell | ClearScreen | Redraw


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
        self._region = False  # a highlighted paste waits to be redrawn

    @property
    def buffer(self) -> str:
        return "".join(self._buf)

    @property
    def last_cr(self) -> bool:
        """The last key was a CR: an LF right after it is the same Enter (CR LF).
        Shared with a program that read the line in between (sudo's password)."""
        return self._last_cr

    @last_cr.setter
    def last_cr(self, value: bool) -> None:
        self._last_cr = value

    def reset(self) -> None:
        self._buf.clear()
        self._pasted = False
        self._region = False

    def feed(self, text: str) -> tuple[list[Action], ChunkStats]:
        actions, stats, _ = self._feed(text, stop=False)
        return actions, stats

    def feed_line(self, text: str) -> tuple[list[Action], ChunkStats, str]:
        """Like ``feed``, but stop after the first complete line: the keys after it
        come back unread, for what that line runs (sudo reads its password from the
        same tty buffer) or for the next prompt. ``stats`` counts the consumed keys
        only (``chars`` is the whole text)."""
        return self._feed(text, stop=True)

    def _feed(self, text: str, *, stop: bool) -> tuple[list[Action], ChunkStats, str]:
        out = _Output()
        stats = ChunkStats(chars=len(text))
        cut = text.rfind("\x03")
        if cut > 0:
            # The tty driver flushes unread input when ^C arrives (ISIG): keystrokes
            # that came in the same chunk before ^C never reach readline (seen on
            # ref-ubuntu: "sleep 5^C" shows only ^C). Count them, don't echo them.
            self.count_keys(text[:cut], stats)
            self._esc = ""
            self._in_paste = False
            text = text[cut:]
        for i, ch in enumerate(text):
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
            if stop and out.actions and isinstance(out.actions[-1], Line):
                return out.actions, stats, text[i + 1 :]
        out.flush()
        return out.actions, stats, ""

    @staticmethod
    def count_keys(text: str, stats: ChunkStats) -> None:
        """Count keys that are not edited (flushed by ^C, or left for a program)."""
        stats.backspaces += sum(text.count(c) for c in "\x7f\x08")
        stats.tabs += text.count("\t")
        stats.arrows += sum(text.count(s) for s in ("\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D"))
        stats.paste = stats.paste or PASTE_START in text
        stats.controls += sum(1 for c in text if c < " " and c not in "\x7f\x08\t\r\n\x1b")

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
            out.write(REVERSE_ON)
        elif seq == PASTE_END:
            self._in_paste = False
            self._region = True
            stats.paste = True
            out.write(REVERSE_OFF)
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
            # readline highlights each pasted line separately
            self._insert("\n", REVERSE_OFF + "\r\n\r" + REVERSE_ON, out)
        elif ch == "\t" or ch >= " ":
            self._insert(ch, ch, out)

    # --- typed keys ---------------------------------------------------------------

    def _key(self, ch: str, out: _Output, stats: ChunkStats) -> None:
        if self._region and not (ch == "\n" and self._last_cr):
            self._region = False
            out.add(Redraw(self.buffer, lines_up=self._buf.count("\n")))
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
                out.write("\b" + ERASE_EOL)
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
            if self._buf:
                out.write("\b" * len(self._buf) + ERASE_EOL)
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
        if n:
            out.write("\b" * n + ERASE_EOL)
