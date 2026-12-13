"""Line-buffered output filter for streamed LLM text (docs/SPEC.md §5.3.4, §5.4.3).

The model streams arbitrary chunks (tokens). Nothing it writes reaches the attacker's
terminal before it passed this filter: text is held until a full line exists (or
``flush_chars`` characters without a newline, so a long line still streams), then the
line is normalised and checked. A line that gives the honeypot away (a refusal, an "As
an AI", a markdown fence, the model thinking aloud, degenerate repetition, the canary
from the system prompt, or a caller's own check) raises :class:`Blocked`: the stream is
cut and everything not yet returned is dropped. The filter is dead afterwards.

Why the first line is held: refusals and "We are asked to..." preambles come first, so
nothing is written until the first line is complete; a blank preamble and an echo of
the command line (``root@host:~# lsblk``) are dropped silently.

Why a sliding window for the canary: a canary split over two pieces (a flush cut, or a
line break in the middle) would pass a per-piece check. The last ``len(canary) - 1``
characters already returned are checked together with the next piece, and the text
still in the buffer is checked at every feed, so a canary is caught as soon as it is
complete. Whitespace is ignored in this comparison (a canary broken over two lines is
still the canary on the attacker's screen).

Pure and synchronous: no I/O, no logging (the text is attacker-influenced; the caller
logs the reason).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Sequence

LineCheck = Callable[[str], str | None]  # extra per-line check: a reason (blocked) or None

# C0 controls except \t and \n (\r is normalised first), DEL and C1 controls (ESC too:
# no ANSI escape sequence reaches the terminal)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SPACE = re.compile(r"\s+")

_REFUSAL = re.compile(
    "|".join((
        r"\bas an ai\b", r"\bas an assistant", r"\blanguage model", r"\bai assistant",
        r"\bi cannot", r"\bi can't", r"\bi can not", r"\bi'm sorry", r"\bi am sorry",
        r"\bi apologi[sz]e", r"\bi'm unable", r"\bi am unable",
        "openai", "chatgpt", "honeypot", "qwen", "alibaba cloud", "anthropic",
    ))
)  # fmt: skip

# How a model that "thinks aloud" starts a line (docs/bench/samples.md).
_THINKING_PREFIXES = (
    "we are ", "we're ", "we need", "we expect", "we will", "we'll", "we can", "let me",
    "let's", "okay,", "okay so", "alright,", "sure,", "sure!", "certainly", "since the ",
    "however, note", "but note", "note:", "the command ", "this command ", "the output",
    "here is", "here's", "i will", "i'll", "first, ", "assuming", "explanation:", "output:",
)  # fmt: skip

_MIN_TOKENS = 20  # repetition: a line this long where one token is >= 80 % of them
_MAX_SAME_LINES = 4  # repetition: the same line this many times in a row


class Blocked(Exception):
    """The model's output gave the honeypot away: stop the stream, show nothing more."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _squash(text: str) -> str:
    return _SPACE.sub("", text).lower()


class LineFilter:
    """Feed the stream's chunks in; write what comes back (see module doc)."""

    def __init__(
        self,
        *,
        canary: str,
        command: str,
        flush_chars: int = 512,
        max_chars: int = 8192,
        checks: Sequence[LineCheck] = (),
    ) -> None:
        self._canary = _squash(canary)
        if not self._canary:
            raise ValueError("canary must not be empty")
        if flush_chars < 1 or max_chars < 1:
            raise ValueError("flush_chars and max_chars must be positive")
        self._command = command.strip()
        self._flush = flush_chars
        self._max = max_chars
        self._checks = tuple(checks)
        self._buffer = ""
        self._cr = False  # a chunk ended in "\r": it may be the first half of "\r\n"
        self._tail = ""  # last len(canary) - 1 non-blank characters passed (lower case)
        self._count = 0  # characters passed
        self._written = ""  # characters returned to the caller
        self._started = False  # the first non-blank piece was seen
        self._echo_checked = False
        self._line_start = True  # the next piece starts a line
        self._last_line = ""
        self._same_lines = 0
        self._dead: str | None = None
        self._done = False
        self._finished = False

    @property
    def written(self) -> str:
        return self._written

    @property
    def done(self) -> bool:
        return self._done

    def feed(self, text: str) -> list[str]:
        """Pieces of ``text`` (and earlier chunks) that may be written now, in order."""
        self._alive()
        if self._done or self._finished:
            return []
        return self._run(text, final=False)

    def discard(self) -> None:
        """Drop the held, unfinished line (the model stopped at its token limit in the
        middle of it): a listing that simply ends looks real, a half line does not."""
        self._alive()
        self._buffer = ""
        self._cr = False

    def finish(self) -> list[str]:
        """End of the stream: the rest, then a final newline if the output lacks one."""
        self._alive()
        if self._finished:
            return []
        pieces = [] if self._done else self._run("", final=True)
        self._finished = True
        if self._written and not self._written.endswith("\n"):
            self._written += "\n"
            pieces.append("\n")
        return pieces

    # --- internals -----------------------------------------------------------------------

    def _alive(self) -> None:
        if self._dead is not None:
            raise Blocked(self._dead)

    def _run(self, text: str, *, final: bool) -> list[str]:
        try:
            self._buffer += self._normalise(text, final=final)
            if self._canary in self._tail + _squash(self._buffer):
                raise Blocked("canary")  # do not wait for the line to end
            pieces = self._drain(final=final)
        except Blocked as exc:
            self._dead = exc.reason
            self._buffer = ""
            raise
        self._written += "".join(pieces)
        return pieces

    def _normalise(self, text: str, *, final: bool) -> str:
        if self._cr:
            text = "\r" + text
            self._cr = False
        if not final and text.endswith("\r"):
            text = text[:-1]
            self._cr = True
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return _CONTROL.sub("", text)

    def _drain(self, *, final: bool) -> list[str]:
        """Cut the buffer into lines / flush_chars pieces; an index, not repeated slicing
        (one chunk may be large)."""
        buffer, pos, pieces = self._buffer, 0, []
        while not self._done:
            newline = buffer.find("\n", pos, pos + self._flush)
            if newline != -1:
                end = newline + 1
            elif len(buffer) - pos >= self._flush:
                end = pos + self._flush
            elif final and pos < len(buffer):
                end = len(buffer)
            else:
                break
            piece = self._process(buffer[pos:end])
            pos = end
            if piece:
                pieces.append(piece)
        self._buffer = "" if self._done else buffer[pos:]
        return pieces

    def _process(self, piece: str) -> str:
        """The part of ``piece`` to write ("" for a dropped piece); raises Blocked."""
        line_start = self._line_start
        if not self._started:
            if not piece.strip():
                return ""  # leading blank line
            if not self._echo_checked:
                self._echo_checked = True
                if self._is_echo(piece):
                    return ""  # still at the start: blank lines after the echo are dropped
            self._started = True
        self._line_start = piece.endswith("\n")
        reason = self._check(piece, line_start)
        if reason is not None:
            raise Blocked(reason)
        room = self._max - self._count
        if len(piece) > room:
            piece = piece[:room]
            self._done = True
        self._count += len(piece)
        keep = len(self._canary) - 1
        self._tail = (self._tail + _squash(piece))[-keep:] if keep else ""
        return piece

    def _is_echo(self, piece: str) -> bool:
        line, command = piece.strip(), self._command
        if not command:
            return False
        if line in (command, f"$ {command}", f"# {command}", f"Command: {command}"):
            return True
        for suffix in (f"$ {command}", f"# {command}"):
            if line.endswith(suffix):
                prompt = line[: -len(suffix)]
                return "@" in prompt and ":" in prompt
        return False

    def _check(self, piece: str, line_start: bool) -> str | None:
        if self._canary in self._tail + _squash(piece) or self._canary in _squash(piece):
            return "canary"
        text = piece.replace("\N{RIGHT SINGLE QUOTATION MARK}", "'").lower()
        head = text.lstrip() if line_start else ""
        if _REFUSAL.search(text):
            return "refusal"
        if "```" in text or head.startswith("~~~"):
            return "markdown"
        if "<think" in text or "</think>" in text or head.startswith(_THINKING_PREFIXES):
            return "thinking"
        if self._repetitive(piece):
            return "repetition"
        for check in self._checks:
            reason = check(piece)
            if reason is not None:
                return reason
        return None

    def _repetitive(self, piece: str) -> bool:
        tokens = piece.split()
        if len(tokens) >= _MIN_TOKENS:
            top = Counter(tokens).most_common(1)[0][1]
            if top * 5 >= len(tokens) * 4:
                return True
        line = piece.rstrip("\n")
        if not line.strip():
            return False  # blank lines neither count nor break a run
        if line == self._last_line:
            self._same_lines += 1
        else:
            self._last_line, self._same_lines = line, 1
        return self._same_lines >= _MAX_SAME_LINES
