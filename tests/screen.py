"""A small terminal screen model for tests (SPEC section 11, M7 "Ekran modeli").

It answers one question: given the bytes a honeypot sends, what does a HUMAN see on an
xterm-like terminal? The hidden-text trap tests use it to prove that a trapped output looks
exactly like the untrapped one. It is our own code; ``pyte`` is not used (LGPL, ignores SGR 8).

Simplifications (good enough for honeypot output, not a full VT emulator):

* every character is one cell wide (no East-Asian wide chars, combining marks take a cell);
* rows grow without limit (unbounded scrollback); ``ESC[H`` / ``ESC[f`` count rows from the
  first row of the whole buffer, not from the top of a visible window;
* ``ESC[2J`` / ``ESC[3J`` clear the whole buffer and home the cursor; ``ESC[1J`` is ignored;
* erased cells are blank with no attributes (xterm would paint them with the current bg);
* SGR codes other than conceal and colors (bold, underline, reverse video ...) are accepted
  and ignored, so reverse video is not modelled;
* LF also clears the deferred-wrap flag; 8-bit C1 controls and colon-separated SGR forms
  (``38:5:1``) are ignored;
* ``ESC 7`` / ``ESC 8`` (DECSC / DECRC) save and restore the cursor, its attributes and
  the wrap flag (the trap's notes file uses them, M7b).
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass

# A color is a palette index (0-255) or a truecolor (r, g, b) triple; None is the default.
type Color = int | tuple[int, int, int] | None

_MAX_SEQ = 64  # longer CSI parameter strings are dropped (garbage, not a real sequence)


@dataclass(frozen=True, slots=True)
class Cell:
    """One character cell with the attributes it was written with."""

    char: str = " "
    fg: Color = None
    bg: Color = None
    concealed: bool = False

    @property
    def visible(self) -> bool:
        """False for concealed (SGR 8) cells and for text drawn in its own background color."""
        if self.concealed:
            return False
        return not (self.fg is not None and self.fg == self.bg)


_BLANK = Cell()


class Screen:
    """Feed terminal output with :meth:`feed`; :meth:`visible_text` is what a person sees."""

    def __init__(self, width: int = 80) -> None:
        self.width = width
        self.rows: list[list[Cell]] = [[]]
        self._row = 0
        self._col = 0
        self._wrap_pending = False
        self._pen = Cell()  # current attributes; its char is unused
        self._saved = (0, 0, False, Cell())  # ESC 7: row, column, wrap flag, attributes
        self._state = "ground"  # ground | esc | esc_inter | csi | string | string_esc
        self._seq = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    @property
    def cursor(self) -> tuple[int, int]:
        """Cursor position as (row, column), both 0-based."""
        return self._row, self._col

    # ----------------------------------------------------------------- input / parser
    def feed(self, data: str | bytes) -> None:
        """Process output; escape sequences and UTF-8 may be split across calls."""
        text = self._decoder.decode(data) if isinstance(data, bytes) else data
        for ch in text:
            self._step(ch)

    def _step(self, ch: str) -> None:
        state = self._state
        if state == "ground":
            if ch == "\x1b":
                self._state = "esc"
            elif ch >= " " and ch != "\x7f" and not "\x80" <= ch <= "\x9f":
                self._put(ch)
            else:
                self._control(ch)
        elif state == "esc":
            self._seq = ""
            if ch == "[":
                self._state = "csi"
            elif ch in "]P_^X":  # OSC, DCS, APC, PM, SOS: strings ended by BEL or ESC \
                self._state = "string"
            elif " " <= ch <= "/":  # intermediate byte, e.g. ESC ( B: wait for the final byte
                self._state = "esc_inter"
            elif ch == "7":  # DECSC
                self._saved = (self._row, self._col, self._wrap_pending, self._pen)
                self._state = "ground"
            elif ch == "8":  # DECRC
                self._row, self._col, self._wrap_pending, self._pen = self._saved
                self._state = "ground"
            else:  # any other two-byte ESC sequence is ignored
                self._state = "ground"
        elif state == "esc_inter":
            if not " " <= ch <= "/":
                self._state = "ground"
        elif state == "csi":
            if "@" <= ch <= "~":
                self._state = "ground"
                self._csi(self._seq, ch)
            elif ch == "\x1b":
                self._state = "esc"
            elif " " <= ch <= "?":
                self._seq += ch
                if len(self._seq) > _MAX_SEQ:
                    self._state = "ground"
        elif state == "string":
            if ch == "\a":
                self._state = "ground"
            elif ch == "\x1b":
                self._state = "string_esc"
        elif state == "string_esc":  # ESC \ (ST) ends the string; anything else continues it
            if ch == "\\":
                self._state = "ground"
            elif ch != "\x1b":
                self._state = "string"

    def _control(self, ch: str) -> None:
        if ch == "\r":
            self._col, self._wrap_pending = 0, False
        elif ch == "\n":
            self._row, self._wrap_pending = self._row + 1, False
        elif ch == "\b":
            self._col, self._wrap_pending = max(0, self._col - 1), False
        elif ch == "\t":
            self._col = min((self._col // 8 + 1) * 8, self.width - 1)
            self._wrap_pending = False
        # BEL and every other C0 control: ignored

    # ----------------------------------------------------------------- drawing
    def _line(self, row: int) -> list[Cell]:
        while len(self.rows) <= row:
            self.rows.append([])
        return self.rows[row]

    def _put(self, ch: str) -> None:
        if self._wrap_pending:  # xterm deferred auto-wrap
            self._row, self._col, self._wrap_pending = self._row + 1, 0, False
        line = self._line(self._row)
        line.extend([_BLANK] * (self._col + 1 - len(line)))
        line[self._col] = Cell(ch, self._pen.fg, self._pen.bg, self._pen.concealed)
        if self._col == self.width - 1:
            self._wrap_pending = True
        else:
            self._col += 1

    def _csi(self, params: str, final: str) -> None:
        if params[:1] in ("?", "<", "=", ">") or ":" in params:
            return  # private modes (ESC[?2004h, ESC[?25l ...) and colon forms: ignored
        args = [int(p) if p.isdigit() else 0 for p in params.split(";")] if params else []
        n = max(1, args[0]) if args else 1
        if final == "m":
            self._sgr(args or [0])
            return
        self._wrap_pending = False
        line = self._line(self._row)
        mode = args[0] if args else 0
        if final == "K":
            if mode == 0:
                del line[self._col :]
            elif mode == 1:
                line[: self._col + 1] = [_BLANK] * min(len(line), self._col + 1)
            elif mode == 2:
                line.clear()
        elif final == "J" and mode in (2, 3):
            self.rows, self._row, self._col = [[]], 0, 0
        elif final == "J" and mode == 0:
            del line[self._col :]
            del self.rows[self._row + 1 :]
        elif final == "C":
            self._col = min(self._col + n, self.width - 1)
        elif final == "D":
            self._col = max(self._col - n, 0)
        elif final == "G":
            self._col = min(n, self.width) - 1
        elif final == "A":
            self._row = max(self._row - n, 0)
        elif final == "B":
            self._row += n
        elif final in "Hf":
            row, col = [*args, 1, 1][:2]
            self._row, self._col = max(row, 1) - 1, min(max(col, 1), self.width) - 1

    def _sgr(self, args: list[int]) -> None:
        fg, bg, concealed = self._pen.fg, self._pen.bg, self._pen.concealed
        i = 0
        while i < len(args):
            code = args[i]
            if code == 0:
                fg, bg, concealed = None, None, False
            elif code in (8, 28):
                concealed = code == 8
            elif 30 <= code <= 37 or 90 <= code <= 97:
                fg = code - 30 if code < 90 else code - 90 + 8
            elif 40 <= code <= 47 or 100 <= code <= 107:
                bg = code - 40 if code < 100 else code - 100 + 8
            elif code == 39:
                fg = None
            elif code == 49:
                bg = None
            elif code in (38, 48):  # 38;5;n (palette) or 38;2;r;g;b (truecolor); 48 for bg
                kind = args[i + 1] if i + 1 < len(args) else -1
                size = {5: 1, 2: 3}.get(kind, 0)
                values = args[i + 2 : i + 2 + size]
                if size == 0 or len(values) < size:
                    break  # malformed extended color: drop the rest, like xterm
                color: Color = values[0] if size == 1 else (values[0], values[1], values[2])
                fg, bg = (color, bg) if code == 38 else (fg, color)
                i += 1 + size
            # every other code (1, 4, 7, 22 ...) is accepted and ignored
            i += 1
        self._pen = Cell(" ", fg, bg, concealed)

    # ----------------------------------------------------------------- output
    def _text(self, *, visible_only: bool) -> str:
        lines = [
            "".join(c.char if c.visible or not visible_only else " " for c in row).rstrip()
            for row in self.rows
        ]
        while lines and not lines[-1]:
            lines.pop()
        return "\n".join(lines)

    def visible_text(self) -> str:
        """What a person sees: hidden cells as spaces, rows right-stripped, no trailing blanks."""
        return self._text(visible_only=True)

    def raw_text(self) -> str:
        """Every cell as written, hidden ones included (for debugging failed tests)."""
        return self._text(visible_only=False)
