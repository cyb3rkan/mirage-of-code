"""Word expansion at execution time: parameters, ``$(...)``, ``~``, field splitting, globbing.

Order as in bash: tilde → parameter / command substitution → field splitting
(unquoted results only, default IFS) → pathname expansion (VFS, no match keeps
the pattern). Quoted empty strings stay as empty fields.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from mirage.engine.lexer import GLOB_CHARS, CmdSub, Lit, Param, Tilde, Word
from mirage.engine.state import ShellState
from mirage.engine.vfs import FSError, SessionFS, join

_IFS_RE = re.compile(r"[ \t\n]+")

Capture = Callable[[str], Awaitable[str]]  # runs a command substitution, returns its stdout


@dataclass(frozen=True, slots=True)
class _Seg:
    text: str
    split: bool  # unquoted expansion result: subject to field splitting
    glob: bool  # unquoted: glob characters are active


def glob_escape(text: str) -> str:
    return "".join(f"[{c}]" if c in GLOB_CHARS else c for c in text)


def special(state: ShellState, name: str, pid: int) -> str | None:
    if name == "?":
        return str(state.last_status)
    if name == "$":
        return str(pid)
    if name == "#":
        return "0"
    if name == "0":
        return state.shell_name if state.dialect == "bash" else "sh"
    if name == "-":
        return "himBHs" if state.interactive else "hB"
    if name in ("!", "@", "*") or (name.isascii() and name.isdigit()):
        return ""
    return None


class Expander:
    def __init__(self, state: ShellState, capture: Capture, pid: int) -> None:
        self.state = state
        self.capture = capture
        self.pid = pid

    def param(self, part: Param) -> str:
        value = special(self.state, part.name, self.pid)
        if value is None:
            value = self.state.get_var(part.name)
        if part.op == "#":
            return str(len(value or ""))
        unset_or_empty = value is None or (value == "" and part.op.startswith(":"))
        if part.op in (":-", "-"):
            return part.arg if unset_or_empty else value or ""
        if part.op in (":=", "="):
            if unset_or_empty:
                self.state.set_var(part.name, part.arg)
                return part.arg
            return value or ""
        if part.op in (":+", "+"):
            return "" if unset_or_empty else part.arg
        return value or ""

    def tilde(self, part: Tilde) -> str:
        if not part.user:
            return self.state.home
        user = self.state.persona.user(part.user)
        return user.home if user else "~" + part.user

    async def segments(self, word: Word) -> list[_Seg]:
        segs: list[_Seg] = []
        for part in word.parts:
            if isinstance(part, Lit):
                segs.append(_Seg(part.text, False, not part.quoted))
            elif isinstance(part, Tilde):
                segs.append(_Seg(self.tilde(part), False, False))
            elif isinstance(part, Param):
                segs.append(_Seg(self.param(part), not part.quoted, not part.quoted))
            elif isinstance(part, CmdSub):
                text = (await self.capture(part.source)).rstrip("\n")
                segs.append(_Seg(text, not part.quoted, not part.quoted))
        return segs

    async def string(self, word: Word) -> str:
        """Expand without splitting or globbing (assignments, redirect targets)."""
        return "".join(seg.text for seg in await self.segments(word))

    async def fields(self, word: Word) -> list[str]:
        fields: list[list[_Seg]] = []
        current: list[_Seg] = []
        exists = False
        for seg in await self.segments(word):
            if not seg.split:
                current.append(seg)
                exists = exists or seg.text != "" or not seg.glob
                continue
            pieces = _IFS_RE.split(seg.text)
            for index, piece in enumerate(pieces):
                if index > 0 and exists:
                    fields.append(current)
                    current, exists = [], False
                if piece:
                    current.append(_Seg(piece, True, seg.glob))
                    exists = True
        if exists:
            fields.append(current)
        result: list[str] = []
        for segs in fields:
            text = "".join(s.text for s in segs)
            if any(s.glob and any(c in GLOB_CHARS for c in s.text) for s in segs):
                pattern = "".join(s.text if s.glob else glob_escape(s.text) for s in segs)
                result.extend(expand_glob(self.state, pattern) or [text])
            else:
                result.append(text)
        return result

    async def words(self, words: list[Word]) -> list[str]:
        argv: list[str] = []
        for word in words:
            argv.extend(await self.fields(word))
        return argv


# --- pathname expansion ---------------------------------------------------------------


def _has_glob(part: str) -> bool:
    stripped = part.replace("[*]", "").replace("[?]", "").replace("[[]", "")
    return any(c in GLOB_CHARS for c in stripped)


def _unescape(part: str) -> str:
    return part.replace("[*]", "*").replace("[?]", "?").replace("[[]", "[")


def _lexists(fs: SessionFS, path: str) -> bool:
    try:
        fs.lookup(path, follow=False)
    except FSError:
        return False
    return True


def _is_dir(fs: SessionFS, path: str) -> bool:
    try:
        return fs.lookup(path)[1].is_dir
    except FSError:
        return False


def expand_glob(state: ShellState, pattern: str) -> list[str]:
    """Matches of ``pattern`` in the session's file system, sorted (no match: [])."""
    fs = state.fs
    absolute = pattern.startswith("/")
    parts = [p for p in pattern.split("/") if p]
    found: list[tuple[str, str]] = [("/" if absolute else "", "/" if absolute else state.cwd)]
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        matches: list[tuple[str, str]] = []
        for shown, directory in found:
            if not _has_glob(part):
                literal = _unescape(part)
                matches.append((shown + literal, join(directory, literal)))
                continue
            try:
                real_dir, node = fs.lookup(directory)
            except FSError:
                continue
            if not node.is_dir or not SessionFS.allowed(node, state.uid, state.gids, 4):
                continue
            for child in fs.list_names(real_dir):
                if child.startswith(".") and not part.startswith("."):
                    continue
                if fnmatch.fnmatchcase(child, part):
                    matches.append((shown + child, join(directory, child)))
        if not last:
            matches = [(s + "/", p) for s, p in matches if _is_dir(fs, p)]
        found = matches
        if len(found) > 10_000:  # bounded, like ARG_MAX would
            break
    trailing = pattern.endswith("/")
    results = [s if trailing else s.rstrip("/") or "/" for s, p in found if _lexists(fs, p)]
    results.sort(key=lambda s: (s.lower(), s))  # en_US.UTF-8 collation, approximately
    return results
