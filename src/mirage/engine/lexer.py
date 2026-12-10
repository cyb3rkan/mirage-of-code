"""A small shell word splitter (M2a skeleton; the full parser is an M2b decision).

Supported: quoting ('...', "...", backslash), comments, lists joined by ``;``,
``&&`` and ``||``, parameter expansion ($NAME, ${NAME}, $?, $$, $#, $0-$9),
tilde expansion and glob patterns (expanded by the router against the VFS).

Everything else (pipes, redirections, subshells, command substitution,
arithmetic, background jobs, here-documents) raises :class:`Unsupported`; the
router then answers with ``Route.PENDING``. Nothing here executes anything.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

GLOB_CHARS = "*?["
OPERATOR_CHARS = ";&|<>()"
SUPPORTED_OPERATORS = (";", "&&", "||")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TILDE_USER_RE = re.compile(r"[a-z_][a-z0-9_-]*")


class ShellSyntaxError(Exception):
    """bash would print ``message`` (after its error prefix) and set $? to 2."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class Unsupported(Exception):
    """A construct the M2a skeleton does not model."""


@dataclass(frozen=True, slots=True)
class Word:
    text: str
    pattern: str | None  # glob pattern if the word had unquoted glob characters
    plain: bool  # no quoting and no expansion (candidate for alias / assignment)
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Op:
    text: str
    start: int
    end: int


def glob_escape(text: str) -> str:
    return "".join(f"[{c}]" if c in GLOB_CHARS else c for c in text)


Lookup = Callable[[str], str | None]


def tokenize(line: str, lookup: Lookup, tilde: Callable[[str], str | None]) -> list[Word | Op]:
    """Split ``line`` into words and operators, expanding parameters and ``~``.

    ``lookup(name)`` returns a parameter's value (None if unset); ``tilde(user)``
    returns a home directory ("" means the current user).
    """
    tokens: list[Word | Op] = []
    buf: list[str] = []
    pat: list[str] = []
    state = {"in_word": False, "glob": False, "plain": True, "start": 0}

    def begin(i: int) -> None:
        if not state["in_word"]:
            state.update(in_word=True, glob=False, plain=True, start=i)

    def add(text: str, *, quoted: bool) -> None:
        buf.append(text)
        pat.append(glob_escape(text) if quoted else text)
        if not quoted and any(c in GLOB_CHARS for c in text):
            state["glob"] = True

    def finish(i: int) -> None:
        if state["in_word"]:
            text = "".join(buf)
            tokens.append(
                Word(
                    text, "".join(pat) if state["glob"] else None, state["plain"], state["start"], i
                )
            )
        buf.clear()
        pat.clear()
        state["in_word"] = False

    def expand(i: int, *, quoted: bool) -> tuple[str | None, int]:
        """Parameter expansion at ``line[i] == '$'``. Returns (value, next index)."""
        nxt = line[i + 1] if i + 1 < len(line) else ""
        if nxt == "(":
            raise Unsupported("command substitution")
        if nxt == "{":
            close = line.find("}", i + 2)
            name = line[i + 2 : close] if close != -1 else ""
            if close == -1 or not _NAME_RE.fullmatch(name):
                raise Unsupported("parameter expansion operator")
            return lookup(name) or "", close + 1
        if nxt and (nxt in "?$#!-@*" or nxt.isdigit()):
            if nxt in "!-@*":
                raise Unsupported(f"special parameter ${nxt}")
            return lookup(nxt) or "", i + 2
        match = _NAME_RE.match(line, i + 1)
        if match:
            return lookup(match.group()) or "", match.end()
        return None, i + 1  # a lone "$" is literal

    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c in " \t\n":
            finish(i)
            i += 1
        elif c == "#" and not state["in_word"]:
            break
        elif c in OPERATOR_CHARS:
            finish(i)
            two = line[i : i + 2]
            text = two if two in ("&&", "||", ">>", ";;", "<<", "&>", ">&", "|&") else c
            tokens.append(Op(text, i, i + len(text)))
            i += len(text)
        elif c == "'":
            begin(i)
            close = line.find("'", i + 1)
            if close == -1:
                raise ShellSyntaxError("unexpected EOF while looking for matching `''")
            add(line[i + 1 : close], quoted=True)
            state["plain"] = False
            i = close + 1
        elif c == '"':
            begin(i)
            state["plain"] = False
            i += 1
            while True:
                if i >= n:
                    raise ShellSyntaxError("unexpected EOF while looking for matching `\"'")
                d = line[i]
                if d == '"':
                    i += 1
                    break
                if d == "\\" and i + 1 < n and line[i + 1] in '$`"\\\n':
                    add(line[i + 1], quoted=True)
                    i += 2
                elif d == "`":
                    raise Unsupported("command substitution")
                elif d == "$":
                    value, i = expand(i, quoted=True)
                    add("$" if value is None else value, quoted=True)
                else:
                    add(d, quoted=True)
                    i += 1
        elif c == "\\":
            begin(i)
            state["plain"] = False
            if i + 1 < n:
                add(line[i + 1], quoted=True)
            i += 2
        elif c == "`":
            raise Unsupported("command substitution")
        elif c == "$":
            value, j = expand(i, quoted=False)
            if value is None:
                begin(i)
                add("$", quoted=False)
            elif value:
                # unquoted expansion: split on whitespace into separate words
                parts = value.split()
                if value[0].isspace():
                    finish(i)
                for k, part in enumerate(parts):
                    if k > 0:
                        finish(i)
                    begin(i)
                    state["plain"] = False
                    add(part, quoted=False)
                if value[-1].isspace():
                    finish(i)
            i = j
        elif c == "~" and not state["in_word"]:
            match = _TILDE_USER_RE.match(line, i + 1)
            user = match.group() if match else ""
            j = i + 1 + len(user)
            home = tilde(user) if j >= n or line[j] in "/ \t;&|<>()" else None
            begin(i)
            if home is None:
                add("~" + user, quoted=False)
            else:
                add(home, quoted=True)
                state["plain"] = False
            i = j
        else:
            begin(i)
            add(c, quoted=False)
            i += 1
    finish(n)
    return tokens


def split_commands(line: str) -> list[tuple[str, str]]:
    """Split a line into ``(connector, command text)`` pairs; connector is "" first.

    Raises :class:`ShellSyntaxError` or :class:`Unsupported`.
    """
    # Placeholder values: only the positions of the operators matter here.
    tokens = tokenize(line, lambda _name: "x", lambda _user: "x")
    commands: list[tuple[str, str]] = []
    connector, start, has_word = "", 0, False
    for token in tokens:
        if isinstance(token, Word):
            has_word = True
            continue
        if token.text not in SUPPORTED_OPERATORS:
            if token.text in (";;", ")"):
                raise ShellSyntaxError(f"syntax error near unexpected token `{token.text}'")
            raise Unsupported(f"operator {token.text}")
        if not has_word:
            raise ShellSyntaxError(f"syntax error near unexpected token `{token.text}'")
        commands.append((connector, line[start : token.start]))
        connector, start, has_word = token.text, token.end, False
    if has_word:
        commands.append((connector, line[start:]))
    elif connector in ("&&", "||"):
        raise ShellSyntaxError("syntax error: unexpected end of file")
    return commands
