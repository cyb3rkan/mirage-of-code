"""Shell tokenizer for bot payloads (docs/SPEC.md §5.3.2, T3). Hand-written, no GPL code.

Turns a command line into words and operators. Words keep their quoting and
expansion parts; expansion happens later, at execution time, so ``$?`` and
``$(...)`` see the effects of earlier commands. Nothing here executes anything.

- :class:`Incomplete`: bash would print PS2 (``> ``) and read another line
  (unclosed quote, ``$(``, backtick, trailing backslash).
- :class:`ShellSyntaxError`: bash would print a syntax error and set $? to 2.
- :class:`UnsupportedSyntax`: valid bash that mirage does not model; reported
  like a syntax error and logged, so missing constructs show up in real data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

GLOB_CHARS = "*?["
# Longest first. Operators mirage does not model are still recognised, so the
# parser can reject them precisely.
OPERATORS = (
    "&>>", "<<<", "<<-", ";;&",
    "&&", "||", ";;", ";&", "|&", ">>", "<<", "<&", ">&", "<>", ">|", "&>", "<(", ">(",
    ";", "&", "|", "<", ">", "(", ")", "\n",
)  # fmt: skip
OPERATOR_START = frozenset(op[0] for op in OPERATORS)
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TILDE_USER_RE = re.compile(r"[a-z_][a-z0-9_-]*")
# ${name} ${#name} ${name:-word} ${name-word} ${name:+word} ${name+word} ${name:=word} ${name=word}
_PARAM_RE = re.compile(r"^(#)?([A-Za-z_][A-Za-z0-9_]*|[0-9]|[?$#!@*-])(?:(:?[-+=])(.*))?$", re.S)


class Incomplete(Exception):
    """More input is needed (bash shows PS2). ``quote`` is set for an open quote."""

    def __init__(self, quote: str | None = None) -> None:
        super().__init__(quote or "more input")
        self.quote = quote


class ShellSyntaxError(Exception):
    def __init__(self, message: str, *, line: int = 1) -> None:
        super().__init__(message)
        self.message = message
        self.line = line


class UnsupportedSyntax(ShellSyntaxError):
    """Valid bash that mirage does not model (logged as mirage.syntax.unsupported)."""

    def __init__(self, construct: str, message: str, *, line: int = 1) -> None:
        super().__init__(message, line=line)
        self.construct = construct


def near(token: str) -> str:
    return f"syntax error near unexpected token `{token}'"


# --- word parts ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Lit:
    text: str
    quoted: bool


@dataclass(frozen=True, slots=True)
class Param:
    """``$name``; ``op`` is "" or one of "#" (length), ":-", "-", ":+", "+", ":=", "="."""

    name: str
    quoted: bool
    op: str = ""
    arg: str = ""


@dataclass(frozen=True, slots=True)
class CmdSub:
    source: str
    quoted: bool


@dataclass(frozen=True, slots=True)
class Tilde:
    user: str


Part = Lit | Param | CmdSub | Tilde


@dataclass(frozen=True, slots=True)
class Word:
    parts: tuple[Part, ...]
    start: int
    end: int

    @property
    def plain(self) -> str | None:
        """The text if the word is unquoted literal text only (aliases, keywords)."""
        texts = [p.text for p in self.parts if isinstance(p, Lit) and not p.quoted]
        return "".join(texts) if len(texts) == len(self.parts) else None

    @property
    def literal(self) -> str | None:
        """The text if the word has no expansions (quotes allowed)."""
        texts = [p.text for p in self.parts if isinstance(p, Lit)]
        return "".join(texts) if len(texts) == len(self.parts) else None


@dataclass(frozen=True, slots=True)
class Op:
    text: str  # e.g. ";", "&&", ">", "2>", "2>&", "&>"
    start: int
    end: int


Token = Word | Op


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _matching_paren(line: str, i: int) -> int:
    """Index of the ``)`` closing ``line[i] == "("`` (quotes respected), or -1."""
    depth = 0
    j = i
    while j < len(line):
        c = line[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = line.find("'", j + 1)
            if k == -1:
                return -1
            j = k + 1
            continue
        if c == '"':
            k = j + 1
            while k < len(line) and line[k] != '"':
                k += 2 if line[k] == "\\" else 1
            if k >= len(line):
                return -1
            j = k + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


class _Lexer:
    def __init__(self, line: str) -> None:
        self.line = line
        self.tokens: list[Token] = []
        self.parts: list[Part] = []
        self.buf: list[str] = []
        self.buf_quoted = False
        self.in_word = False
        self.start = 0

    # --- word building --------------------------------------------------------------

    def begin(self, i: int) -> None:
        if not self.in_word:
            self.in_word = True
            self.start = i

    def flush_text(self) -> None:
        if self.buf:
            self.parts.append(Lit("".join(self.buf), self.buf_quoted))
            self.buf.clear()

    def add(self, text: str, *, quoted: bool) -> None:
        if self.buf and self.buf_quoted != quoted:
            self.flush_text()
        self.buf_quoted = quoted
        self.buf.append(text)

    def add_part(self, part: Part) -> None:
        self.flush_text()
        self.parts.append(part)

    def finish(self, i: int) -> None:
        self.flush_text()
        if self.in_word:
            self.tokens.append(Word(tuple(self.parts), self.start, i))
        self.parts = []
        self.in_word = False

    def io_number(self) -> str | None:
        """The current word if it is an unquoted 1-2 digit number (the 2 in ``2>``)."""
        if not self.in_word or self.parts or self.buf_quoted:
            return None
        text = "".join(self.buf)
        return text if (text.isascii() and text.isdigit()) and len(text) <= 2 else None

    # --- expansions -------------------------------------------------------------------

    def dollar(self, i: int, *, quoted: bool) -> int:
        line = self.line
        nxt = line[i + 1] if i + 1 < len(line) else ""
        if nxt == "(":
            if line.startswith("((", i + 1):
                raise UnsupportedSyntax("arithmetic expansion", near("("), line=line_of(line, i))
            close = _matching_paren(line, i + 1)
            if close == -1:
                raise Incomplete("$(")
            self.add_part(CmdSub(line[i + 2 : close], quoted))
            return close + 1
        if nxt == "{":
            close = line.find("}", i + 2)
            if close == -1:
                raise Incomplete("${")
            body = line[i + 2 : close]
            m = _PARAM_RE.match(body)
            if not m or (m.group(1) and m.group(3)):
                raise UnsupportedSyntax(
                    "parameter expansion", f"${{{body}}}: bad substitution", line=line_of(line, i)
                )
            length, name, op, arg = m.group(1), m.group(2), m.group(3) or "", m.group(4) or ""
            self.add_part(Param(name, quoted, "#" if length else op, arg))
            return close + 1
        if nxt and (nxt in "?$#!@*-" or (nxt.isascii() and nxt.isdigit())):
            self.add_part(Param(nxt, quoted))
            return i + 2
        m = _NAME_RE.match(line, i + 1)
        if m:
            self.add_part(Param(m.group(), quoted))
            return m.end()
        self.add("$", quoted=quoted)  # a lone "$" is literal
        return i + 1

    def backtick(self, i: int, *, quoted: bool) -> int:
        line = self.line
        j = i + 1
        source: list[str] = []
        while j < len(line):
            c = line[j]
            if c == "\\" and j + 1 < len(line) and line[j + 1] in "`\\$":
                source.append(line[j + 1])
                j += 2
                continue
            if c == "`":
                self.add_part(CmdSub("".join(source), quoted))
                return j + 1
            source.append(c)
            j += 1
        raise Incomplete("`")

    def double_quoted(self, i: int) -> int:
        line = self.line
        n = len(line)
        empty = True
        while True:
            if i >= n:
                raise Incomplete('"')
            d = line[i]
            if d == '"':
                if empty:
                    self.add_part(Lit("", True))
                return i + 1
            empty = False
            if d == "\\" and i + 1 < n and line[i + 1] in '$`"\\\n':
                if line[i + 1] != "\n":
                    self.add(line[i + 1], quoted=True)
                i += 2
            elif d == "`":
                i = self.backtick(i, quoted=True)
            elif d == "$":
                i = self.dollar(i, quoted=True)
            else:
                self.add(d, quoted=True)
                i += 1

    # --- main loop --------------------------------------------------------------------

    def run(self) -> list[Token]:
        line = self.line
        n = len(line)
        i = 0
        while i < n:
            c = line[i]
            if c in " \t":
                self.finish(i)
                i += 1
            elif c == "#" and not self.in_word:
                end = line.find("\n", i)
                i = n if end == -1 else end
            elif c in OPERATOR_START:
                op = next(o for o in OPERATORS if line.startswith(o, i))
                fd = self.io_number() if op[0] in "<>" else None
                if fd is not None:
                    start = self.start
                    self.buf.clear()
                    self.in_word = False
                else:
                    self.finish(i)
                    start = i
                self.tokens.append(Op((fd or "") + op, start, i + len(op)))
                i += len(op)
            elif c == "'":
                self.begin(i)
                close = line.find("'", i + 1)
                if close == -1:
                    raise Incomplete("'")
                if close == i + 1:
                    self.add_part(Lit("", True))
                else:
                    self.add(line[i + 1 : close], quoted=True)
                i = close + 1
            elif c == '"':
                self.begin(i)
                i = self.double_quoted(i + 1)
            elif c == "\\":
                if i + 1 >= n:
                    raise Incomplete("\\")
                if line[i + 1] == "\n":  # line continuation
                    i += 2
                    continue
                self.begin(i)
                self.add(line[i + 1], quoted=True)
                i += 2
            elif c == "`":
                self.begin(i)
                i = self.backtick(i, quoted=False)
            elif c == "$":
                self.begin(i)
                i = self.dollar(i, quoted=False)
            elif c == "~" and not self.in_word:
                m = _TILDE_USER_RE.match(line, i + 1)
                user = m.group() if m else ""
                j = i + 1 + len(user)
                self.begin(i)
                if j >= n or line[j] in "/ \t\n;&|<>()":
                    self.add_part(Tilde(user))
                else:
                    self.add("~" + user, quoted=False)
                i = j
            else:
                self.begin(i)
                self.add(c, quoted=False)
                i += 1
        self.finish(n)
        return self.tokens


def tokenize(line: str) -> list[Token]:
    """Split ``line`` into words and operators (no expansion)."""
    return _Lexer(line).run()
