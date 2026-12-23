"""GNU find (findutils 4.10.0, /usr/bin/find on Ubuntu 26.04) over the virtual file system.

Nothing is executed: actions that would run or change something (-exec, -execdir, -ok,
-delete, -fprint...) raise :class:`Unhandled` while the expression is parsed, before any
output. Messages were measured on ref-ubuntu (LC_ALL=en_US.UTF-8); file names are quoted
with typographic quotes in a UTF-8 locale and with ASCII quotes otherwise (like wget).

Traversal order is the VFS directory order (sorted names; ext4 hash order on a real
host is not reproducible). The walk is iterative. Its cost is bounded per input line:
visited nodes times the size of the expression may not exceed ``MAX_LINE_WORK`` (an
attacker can repeat start points and tests, and chain finds with ``;``); past it the
walk stops as if the output were cut. Expressions longer than ``MAX_EXPRESSION``
arguments are not modelled.
"""

from __future__ import annotations

import math
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field

from mirage.engine.fsutils import ModeError, apply_mode, ls_time, mode_string
from mirage.engine.handlers import Unhandled
from mirage.engine.state import Out, ShellState
from mirage.engine.vfs import FSError, Node, SessionFS, join, name_of, normalize
from mirage.persona import facts

MAX_LINE_WORK = 25_000  # the persona's tree is ~2,200 nodes: ~10 plain walks per line
MAX_EXPRESSION = 128
LQ, RQ = "\u2018", "\u2019"  # gnulib quote() in a UTF-8 locale (ref)

VERSION = (
    "find (GNU findutils) 4.10.0\n"
    "Copyright (C) 2024 Free Software Foundation, Inc.\n"
    "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
    "This is free software: you are free to change and redistribute it.\n"
    "There is NO WARRANTY, to the extent permitted by law.\n"
    "\n"
    "Written by Eric B. Decker, James Youngman, and Kevin Dalley.\n"
    "Features enabled: D_TYPE O_NOFOLLOW(enabled) LEAF_OPTIMISATION FTS(FTS_CWDFD) "
    "CBO(level=1) \n"
)  # ref

# Predicates that run programs, write files or are not modelled: the LLM/pending route.
_UNMODELLED = frozenset(
    {
        "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf",
        "-fls", "-printf", "-regex", "-iregex", "-regextype", "-lname", "-ilname", "-xtype",
        "-links", "-inum", "-samefile", "-anewer", "-cnewer", "-atime", "-amin", "-ctime",
        "-cmin", "-used", "-daystart", "-follow", "-context", "-fstype", "-files0-from",
        "-help", "--help", ",",
    }
)  # fmt: skip
# Global options: always true; GNU warns when they follow a test or action.
_GLOBAL = {"-maxdepth": 1, "-mindepth": 1, "-depth": 0, "-d": 0, "-xdev": 0, "-mount": 0,
           "-noleaf": 0, "-ignore_readdir_race": 0, "-noignore_readdir_race": 0}  # fmt: skip
_POSITIONAL = {"-warn": 0, "-nowarn": 0}
_TESTS = {"-name": 1, "-iname": 1, "-path": 1, "-wholename": 1, "-ipath": 1,
          "-iwholename": 1, "-type": 1, "-perm": 1,
          "-user": 1, "-group": 1, "-uid": 1, "-gid": 1, "-nouser": 0, "-nogroup": 0,
          "-size": 1, "-empty": 0, "-mtime": 1, "-mmin": 1, "-newer": 1, "-readable": 0,
          "-writable": 0, "-executable": 0, "-true": 0, "-false": 0}  # fmt: skip
_ACTIONS = {"-print": 0, "-print0": 0, "-ls": 0, "-quit": 0, "-prune": 0}
# Actions that switch off the implicit -print (GNU: -prune and -quit do not).
_PRINTING = frozenset({"-print", "-print0", "-ls"})
_BINARY = frozenset({"-o", "-or", "-a", "-and"})
_TYPES = {"f": "file", "d": "dir", "l": "link", "c": "char", "s": "sock", "b": "", "p": "",
          "D": ""}  # fmt: skip
# Pseudo file systems df does not list, for -xdev.
_PSEUDO_MOUNTS = ("/proc", "/sys", "/dev", "/dev/pts", "/sys/fs/cgroup")


def _localized(state: ShellState, text: str) -> str:
    """ASCII quotes outside a UTF-8 locale (``LC_ALL=C find ...``)."""
    lang = state.get_var("LC_ALL") or state.get_var("LANG") or ""
    if "UTF-8" in lang.upper():
        return text
    return text.replace(LQ, "'").replace(RQ, "'")


class _FindError(Exception):
    """A fatal parse error: ``find: <message>``, exit status 1, nothing traversed."""


class _Quit(Exception):
    pass


class _Version(Exception):
    pass


@dataclass
class _Entry:
    display: str  # as find prints it
    physical: str
    node: Node
    depth: int
    prune: bool = False

    @property
    def name(self) -> str:
        if self.depth:
            return name_of(self.physical)
        stripped = self.display.rstrip("/")
        return stripped.rsplit("/", 1)[-1] if stripped else "/"


Test = Callable[[_Entry], bool]


@dataclass
class _Options:
    maxdepth: int | None = None
    mindepth: int = 0
    depth_first: bool = False
    xdev: bool = False
    follow_starts: bool = False  # -H
    has_print_action: bool = False
    messages: list[str] = field(default_factory=list)  # warnings, printed before the walk
    failed: bool = False  # a test reported an error (exit status 1)


# --- glob ----------------------------------------------------------------------------

_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z",
            "lower": "a-z", "space": r" \t\n\r\f\v", "punct": r"!-/:-@\[-`{-~",
            "xdigit": "0-9A-Fa-f", "blank": r" \t"}  # fmt: skip


def _bracket(pattern: str, start: int) -> tuple[str, int] | None:
    """A ``[...]`` expression starting after ``[`` at ``start``: (regex class, next index)."""
    n = len(pattern)
    j = start
    if j < n and pattern[j] in "!^":
        j += 1
    if j < n and pattern[j] == "]":
        j += 1
    while j < n and pattern[j] != "]":
        if pattern.startswith("[:", j):
            end = pattern.find(":]", j + 2)
            if end != -1:
                j = end + 2
                continue
        j += 1
    if j >= n:
        return None
    body = pattern[start:j]
    negate = body[:1] in ("!", "^")
    if negate:
        body = body[1:]
    parts: list[str] = []
    k = 0
    while k < len(body):
        m = re.match(r"\[:(\w+):\]", body[k:])
        if m and m.group(1) in _CLASSES:
            parts.append(_CLASSES[m.group(1)])
            k += m.end()
            continue
        ch = body[k]
        is_range = ch == "-" and parts and k + 1 < len(body)
        parts.append("-" if is_range else re.escape(ch))
        k += 1
    return "[" + ("^" if negate else "") + "".join(parts) + "]", j + 1


_STAR, _ANY = object(), object()  # glob tokens (a literal '*' or '?' is a str)


class Glob:
    """fnmatch(3) without FNM_PATHNAME/FNM_PERIOD: ``*`` matches ``/`` and dot files.

    Matched with the two-pointer wildcard algorithm (back to the last ``*`` only):
    O(pattern x text) for any pattern. A regex with one ``.*`` per ``*`` backtracks
    exponentially on attacker patterns like ``*a*a*a*a*b``.
    """

    def __init__(self, pattern: str, *, icase: bool = False) -> None:
        flags = re.DOTALL | (re.IGNORECASE if icase else 0)
        # tokens: _STAR, _ANY, a compiled one-character class, or a literal character
        self.tokens: list[object] = []
        self.icase = icase
        i, n = 0, len(pattern)
        while i < n:
            c = pattern[i]
            i += 1
            if c == "*":
                if not self.tokens or self.tokens[-1] is not _STAR:  # "**" is "*"
                    self.tokens.append(_STAR)
            elif c == "?":
                self.tokens.append(_ANY)
            elif c == "\\" and i < n:
                self.tokens.append(self._literal(pattern[i]))
                i += 1
            elif c == "[":
                bracket = _bracket(pattern, i)
                compiled = None
                if bracket is not None:
                    try:
                        compiled = re.compile(bracket[0], flags)
                    except re.error:
                        compiled = None
                if bracket is None or compiled is None:
                    self.tokens.append(self._literal(c))  # a lone "[" is literal
                    continue
                self.tokens.append(compiled)
                i = bracket[1]
            else:
                self.tokens.append(self._literal(c))

    def _literal(self, c: str) -> str:
        return c.casefold() if self.icase else c

    def _one(self, token: object, c: str) -> bool:
        if token is _ANY:
            return True
        if isinstance(token, re.Pattern):
            return token.fullmatch(c) is not None
        return token == (c.casefold() if self.icase else c)

    def match(self, text: str) -> bool:
        tokens = self.tokens
        t = k = 0
        star_k, star_t = -1, 0
        while t < len(text):
            if k < len(tokens) and tokens[k] is not _STAR and self._one(tokens[k], text[t]):
                t += 1
                k += 1
            elif k < len(tokens) and tokens[k] is _STAR:
                star_k, star_t = k, t
                k += 1
            elif star_k != -1:
                star_t += 1
                t = star_t
                k = star_k + 1
            else:
                return False
        while k < len(tokens) and tokens[k] is _STAR:
            k += 1
        return k == len(tokens)


def glob_regex(pattern: str, *, icase: bool = False) -> Glob:
    """The matcher of a find -name/-path pattern (``.match(text)``)."""
    return Glob(pattern, icase=icase)


# --- argument parsers -------------------------------------------------------------------


def _numeric_test(arg: str) -> tuple[str, int] | None:
    m = re.fullmatch(r"([+-]?)(\d+)", arg)
    return (m.group(1), int(m.group(2))) if m else None


def _compare(sign: str, value: int, wanted: int) -> bool:
    if sign == "+":
        return value > wanted
    if sign == "-":
        return value < wanted
    return value == wanted


_SIZE_UNITS = {"b": 512, "c": 1, "w": 2, "k": 1024, "M": 1 << 20, "G": 1 << 30}


def _parse_size(arg: str) -> tuple[str, int, int]:
    number, unit = arg, "b"
    if arg and not arg[-1].isdigit():
        if arg[-1] not in _SIZE_UNITS:
            raise _FindError(f"invalid -size type `{arg[-1]}'")
        number, unit = arg[:-1], arg[-1]
    parsed = _numeric_test(number)
    if parsed is None:
        raise _FindError(f"Invalid argument `{arg}' to -size")
    return parsed[0], parsed[1], _SIZE_UNITS[unit]


def _parse_perm(arg: str) -> tuple[str, int]:
    kind, spec = "exact", arg
    if arg[:1] == "-":
        kind, spec = "all", arg[1:]
    elif arg[:1] == "/":
        kind, spec = "any", arg[1:]
    invalid = _FindError(f"invalid mode {LQ}{arg}{RQ}")
    if not spec or arg[:1] == "+":
        raise invalid
    if all(c in "01234567" for c in spec):
        mode = int(spec, 8)
        if mode > 0o7777:
            raise invalid
        return kind, mode
    if any(c.isdigit() for c in spec):
        raise invalid
    try:
        return kind, apply_mode(spec, 0, False, 0) & 0o7777
    except ModeError:
        raise invalid from None


def _blocks(node: Node) -> int:
    """1K blocks as -ls prints them (4 KiB ext4 blocks)."""
    if node.kind in ("link", "char", "sock"):
        return 0
    if node.is_dir:
        return 4 if node.display_size >= 4096 else 0
    return math.ceil(node.display_size / 4096) * 4


def fake_inode(physical: str) -> int:
    """A stable fake inode number (the VFS has none)."""
    if physical == "/":
        return 2
    return 1_000_000 + zlib.crc32(physical.encode("utf-8", "surrogateescape")) % 5_000_000


# --- expression parser ----------------------------------------------------------------


class _Parser:
    def __init__(
        self, state: ShellState, out: Out, tokens: list[str], opts: _Options, warnings: bool
    ) -> None:
        self.state = state
        self.out = out
        self.tokens = tokens
        self.i = 0
        self.opts = opts
        self.warnings = warnings
        self.first_nonoption: str | None = None
        self.last_kind = ""  # "test" / "action" / "option" of the last primary
        self.last_took_arg: str | None = None
        self.now = state.fs.now()

    def peek(self) -> str | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self) -> str:
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def parse(self) -> Test:
        if not self.tokens:
            return lambda e: True
        expr = self.parse_or()
        if self.peek() is not None:  # only ")" stops the descent early
            raise _FindError("you have too many ')'")
        return expr

    def _after_binary(self, op: str) -> None:
        if self.peek() is None:
            if self.last_kind == "action":
                raise _FindError("invalid expression")
            raise _FindError(f"expected an expression after '{op}'")

    def parse_or(self) -> Test:
        left = self.parse_and()
        while self.peek() in ("-o", "-or"):
            op = self.take()
            self._after_binary(op)
            right = self.parse_and()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, right)
        return left

    def parse_and(self) -> Test:
        left = self.parse_unary()
        while self.peek() is not None and self.peek() not in ("-o", "-or", ")"):
            if self.peek() in ("-a", "-and"):
                op = self.take()
                self._after_binary(op)
            right = self.parse_unary()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, right)
        return left

    def _note_nonoption(self, tok: str) -> None:
        if self.first_nonoption is None:
            self.first_nonoption = tok

    def parse_unary(self) -> Test:
        tok = self.peek()
        if tok in ("!", "-not"):
            self._note_nonoption(self.take())
            if self.peek() is None:
                raise _FindError(f"expected an expression after '{tok}'")
            inner = self.parse_unary()
            return lambda e: not inner(e)
        if tok == "(":
            self._note_nonoption(self.take())
            if self.peek() == ")":
                raise _FindError("invalid expression; empty parentheses are not allowed.")
            inner = self.parse_or()
            if self.peek() != ")":
                raise _FindError(
                    "invalid expression; I was expecting to find a ')' somewhere but did not "
                    "see one."
                )
            self.take()
            return inner
        if tok in _BINARY:
            raise _FindError(
                f"invalid expression; you have used a binary operator '{tok}' with nothing "
                "before it."
            )
        if tok == ")":
            raise _FindError("you have too many ')'")
        return self.parse_primary()

    def _argument(self, tok: str) -> str:
        if self.peek() is None:
            raise _FindError(f"missing argument to `{tok}'")
        return self.take()

    def parse_primary(self) -> Test:
        tok = self.take()
        if tok in ("-version", "--version"):
            raise _Version
        if tok in _UNMODELLED:
            raise Unhandled
        if not tok.startswith("-") or tok == "-":
            hint = ""
            if self.last_took_arg is not None:
                hint = f"\nfind: possible unquoted pattern after predicate `{self.last_took_arg}'?"
            raise _FindError(f"paths must precede expression: `{tok}'{hint}")
        if tok in _GLOBAL or tok in _POSITIONAL:
            arg = self._argument(tok) if (_GLOBAL.get(tok) or _POSITIONAL.get(tok)) else None
            self._global(tok, arg)
            self.last_kind = "option"
            self.last_took_arg = tok if arg is not None else None
            return lambda e: True
        if tok in _TESTS or tok in _ACTIONS:
            self._note_nonoption(tok)
            arg = self._argument(tok) if (_TESTS.get(tok) or _ACTIONS.get(tok)) else None
            test = self._test(tok, arg or "") if tok in _TESTS else self._action(tok)
            self.last_kind = "test" if tok in _TESTS else "action"
            self.last_took_arg = tok if arg is not None else None
            return test
        if tok.startswith("-newer"):
            raise Unhandled  # -newerXY, --version handled earlier
        raise _FindError(f"unknown predicate `{tok}'")

    def _global(self, tok: str, value: str | None) -> None:
        arg = value or ""
        if tok in _GLOBAL and self.first_nonoption is not None and self.warnings:
            self.opts.messages.append(
                f"find: warning: you have specified the global option {tok} after the argument "
                f"{self.first_nonoption}, but global options are not positional, i.e., {tok} "
                "affects tests specified before it as well as those specified after it.  "
                "Please specify global options before other arguments.\n"
            )
        if tok in ("-maxdepth", "-mindepth"):
            if not (arg.isascii() and arg.isdigit()):
                raise _FindError(
                    f"Expected a positive decimal integer argument to {tok}, but got {LQ}{arg}{RQ}"
                )
            if tok == "-maxdepth":
                self.opts.maxdepth = int(arg)
            else:
                self.opts.mindepth = int(arg)
        elif tok in ("-depth", "-d"):
            self.opts.depth_first = True
        elif tok in ("-xdev", "-mount"):
            self.opts.xdev = True

    def _action(self, tok: str) -> Test:
        state = self.state
        if tok in _PRINTING:
            self.opts.has_print_action = True
        out_ref = self.out
        if tok == "-print":
            return lambda e: out_ref.out(e.display + "\n") or True
        if tok == "-print0":
            return lambda e: out_ref.out(e.display + "\0") or True
        if tok == "-ls":
            return lambda e: out_ref.out(_ls_line(state, e)) or True
        if tok == "-prune":

            def prune(e: _Entry) -> bool:
                e.prune = True
                return True

            return prune

        def quit_(e: _Entry) -> bool:
            raise _Quit

        return quit_

    def _test(self, tok: str, arg: str) -> Test:
        state = self.state
        if tok in ("-name", "-iname"):
            if "/" in arg and arg != "/" and self.warnings:
                better = "-iwholename" if tok == "-iname" else "-wholename"
                self.opts.messages.append(
                    f"find: warning: {LQ}{tok}{RQ} matches against basenames only, but the given "
                    f"pattern contains a directory separator ({LQ}/{RQ}), thus the expression will "
                    f"evaluate to false all the time.  Did you mean {LQ}{better}{RQ}?\n"
                )
            regex = glob_regex(arg, icase=tok == "-iname")
            return lambda e: bool(regex.match(e.name))
        if tok in ("-path", "-wholename", "-ipath", "-iwholename"):
            if arg.endswith("/") and arg != "/" and self.warnings:
                self.opts.messages.append(
                    f"find: warning: {tok} {arg} will not match anything because it ends with /.\n"
                )
            regex = glob_regex(arg, icase=tok.startswith("-i"))
            return lambda e: bool(regex.match(e.display))
        if tok == "-type":
            letters = arg.split(",")
            if any(len(x) > 1 for x in letters):
                raise _FindError("Must separate multiple arguments to -type using: ','")
            for x in letters:
                if x not in _TYPES:
                    raise _FindError(f"Unknown argument to -type: {x}")
            kinds = {_TYPES[x] for x in letters} - {""}
            return lambda e: e.node.kind in kinds
        if tok == "-perm":
            kind, mode = _parse_perm(arg)
            if kind == "any" and mode == 0:
                self.opts.messages.append(
                    f"find: warning: you have specified a mode pattern {arg} (which is "
                    "equivalent to /000). The meaning of -perm /000 has now been changed to be "
                    "consistent with -perm -000; that is, while it used to match no files, it "
                    "now matches all files.\n"
                )
            if kind == "all":
                return lambda e: (e.node.mode & mode) == mode
            if kind == "any":
                return lambda e: mode == 0 or bool(e.node.mode & mode)
            return lambda e: (e.node.mode & 0o7777) == mode
        if tok in ("-user", "-group"):
            names = (
                {u.name: u.uid for u in state.persona.users}
                if tok == "-user"
                else {g.name: g.gid for g in state.persona.groups}
            )
            if arg in names:
                wanted = names[arg]
            elif arg.isascii() and arg.isdigit():
                wanted = int(arg)
            else:
                what = "user" if tok == "-user" else "group"
                raise _FindError(
                    f"invalid {what} name or {what[0].upper()}ID argument to {tok}: {LQ}{arg}{RQ}"
                )
            if tok == "-user":
                return lambda e: e.node.uid == wanted
            return lambda e: e.node.gid == wanted
        if tok in ("-uid", "-gid"):
            parsed = _numeric_test(arg)
            if parsed is None:
                raise _FindError(f"non-numeric argument to {tok}: {LQ}{arg}{RQ}")
            sign, number = parsed
            if tok == "-uid":
                return lambda e: _compare(sign, e.node.uid, number)
            return lambda e: _compare(sign, e.node.gid, number)
        if tok == "-nouser":
            uids = {u.uid for u in state.persona.users}
            return lambda e: e.node.uid not in uids
        if tok == "-nogroup":
            gids = {g.gid for g in state.persona.groups}
            return lambda e: e.node.gid not in gids
        if tok == "-size":
            sign, number, unit = _parse_size(arg)
            return lambda e: _compare(sign, math.ceil(e.node.display_size / unit), number)
        if tok == "-empty":

            def empty(e: _Entry) -> bool:
                if e.node.is_dir:
                    # GNU opens the directory: an unreadable one is an error, not "empty"
                    if not SessionFS.allowed(e.node, state.uid, state.gids, 4):
                        message = f"find: {LQ}{e.display}{RQ}: Permission denied\n"
                        self.out.err(_localized(state, message))
                        self.opts.failed = True
                        return False
                    return not state.fs.list_names(e.physical)
                return e.node.kind == "file" and e.node.display_size == 0

            return empty
        if tok in ("-mtime", "-mmin"):
            parsed = _numeric_test(arg)
            if parsed is None:
                if re.fullmatch(r"[+-]?\d*\.\d*", arg) and arg.strip("+-."):
                    raise Unhandled  # fractional days: not modelled
                raise _FindError(f"invalid argument `{arg}' to `{tok}'")
            sign, number = parsed
            unit = 86400 if tok == "-mtime" else 60
            now = self.now
            return lambda e: _compare(sign, math.floor((now - e.node.mtime) / unit), number)
        if tok == "-newer":
            try:
                _, ref = state.fs.lookup(normalize(arg, state.cwd))
            except FSError as exc:
                raise _FindError(f"{LQ}{arg}{RQ}: {exc.message}") from None
            reference = ref.mtime
            return lambda e: e.node.mtime > reference
        if tok in ("-readable", "-writable", "-executable"):
            want = {"-readable": 4, "-writable": 2, "-executable": 1}[tok]

            def access(e: _Entry) -> bool:
                node = e.node
                if node.is_link:
                    try:
                        _, node = state.fs.lookup(e.physical)
                    except FSError:
                        return False
                return SessionFS.allowed(node, state.uid, state.gids, want)

            return access
        if tok == "-true":
            return lambda e: True
        return lambda e: False  # -false


def _ls_line(state: ShellState, e: _Entry) -> str:
    node = e.node
    users, groups = state.persona.uid_names, state.persona.gid_names
    size = node.rdev or str(node.display_size)
    line = (
        f"{fake_inode(e.physical):>9} {_blocks(node):>6} {mode_string(node)} "
        f"{state.fs.nlink(e.physical, node):>3} {users.get(node.uid, str(node.uid)):<8} "
        f"{groups.get(node.gid, str(node.gid)):<8} {size:>8} "
        f"{ls_time(node.mtime, state.fs.now())} {e.display}"
    )
    if node.is_link:
        line += f" -> {node.target}"
    return line + "\n"


# --- traversal --------------------------------------------------------------------------


def _mount_points(state: ShellState) -> list[str]:
    targets = {m.target for m in facts.mounts(state.persona, state.uid)}
    return sorted(targets | set(_PSEUDO_MOUNTS), key=len, reverse=True)


def _device(mounts: list[str], path: str) -> str:
    for target in mounts:
        if path == target or path.startswith(target.rstrip("/") + "/"):
            return target
    return "/"


def device_of(state: ShellState, path: str) -> str:
    """The mount point ``path`` is on ("/": the persona's disk)."""
    return _device(_mount_points(state), path)


def _child_display(parent: str, name: str) -> str:
    return parent + name if parent.endswith("/") else f"{parent}/{name}"


def find(state: ShellState, args: list[str], out: Out) -> int:
    """GNU find over the VFS: start points, then an expression (see module doc)."""
    argv = list(args)
    opts = _Options()
    i = 0
    while i < len(argv) and (argv[i] in ("-H", "-L", "-P", "-D") or argv[i].startswith("-O")):
        if argv[i] in ("-L", "-D") or argv[i].startswith("-O"):
            raise Unhandled  # -L (every symlink, loop detection), debug/optimiser options
        opts.follow_starts = argv[i] == "-H"
        i += 1
    if i < len(argv) and argv[i] == "--":
        i += 1
    rest = argv[i:]
    paths: list[str] = []
    while rest and not (rest[0].startswith("-") and rest[0] != "-"):
        if rest[0] in ("!", "(", ")", ","):
            break
        paths.append(rest.pop(0))
    if len(rest) > MAX_EXPRESSION:
        raise Unhandled
    # GNU warns about misplaced options etc. only when stdin is a terminal.
    warnings = out.stdin is None and state.tty_name is not None
    parser = _Parser(state, out, rest, opts, warnings)
    try:
        expr = parser.parse()
    except _Version:
        out.out(VERSION)
        return 0
    except _FindError as exc:
        for message in opts.messages:
            out.err(_localized(state, message))
        out.err(_localized(state, f"find: {exc}\n"))
        return 1
    for message in opts.messages:
        out.err(_localized(state, message))
    if not opts.has_print_action:
        inner = expr
        expr = lambda e: inner(e) and (out.out(e.display + "\n") or True)  # noqa: E731

    walker = _Walker(state, out, opts, expr)
    walker.weight = 1 + len(rest)  # rest: the expression (start points popped)
    try:
        for start in paths or ["."]:
            walker.walk(start)
    except _Quit:
        pass
    return 1 if opts.failed else walker.status


class _Walker:
    def __init__(self, state: ShellState, out: Out, opts: _Options, expr: Test) -> None:
        self.state = state
        self.out = out
        self.opts = opts
        self.expr = expr
        self.status = 0
        self.weight = 1
        self.mounts = _mount_points(state) if opts.xdev else []

    def error(self, display: str, message: str) -> None:
        self.out.err(_localized(self.state, f"find: {LQ}{display}{RQ}: {message}\n"))
        self.status = 1

    def walk(self, start: str) -> None:
        state = self.state
        if not start:
            self.error(start, "No such file or directory")
            return
        follow = self.opts.follow_starts or start.endswith("/")
        try:
            physical, node = state.fs.lookup(normalize(start, state.cwd), follow=follow)
        except FSError as exc:
            self.error(start, exc.message)
            return
        if start.endswith("/") and start.strip("/") and not node.is_dir:
            self.error(start, "Not a directory")
            return
        device = _device(self.mounts, physical) if self.opts.xdev else ""
        # stack items: (entry, expanded); post-order (-depth) evaluates on the way back
        stack: list[tuple[_Entry, bool]] = [(_Entry(start, physical, node, 0), False)]
        opts = self.opts
        while stack:
            entry, expanded = stack.pop()
            if expanded:
                self.evaluate(entry)
                continue
            state.work += self.weight
            if state.work > MAX_LINE_WORK:
                raise _Quit
            if not opts.depth_first:
                self.evaluate(entry)
            children = self.children(entry, device)
            if opts.depth_first:
                stack.append((entry, True))
            stack.extend((child, False) for child in reversed(children))

    def evaluate(self, entry: _Entry) -> None:
        if entry.depth >= self.opts.mindepth:
            self.expr(entry)

    def children(self, entry: _Entry, device: str) -> list[_Entry]:
        node = entry.node
        opts = self.opts
        if not node.is_dir or (entry.prune and not opts.depth_first):
            return []
        if opts.maxdepth is not None and entry.depth >= opts.maxdepth:
            return []
        if opts.xdev and entry.depth and _device(self.mounts, entry.physical) != device:
            return []
        state = self.state
        if not (
            SessionFS.allowed(node, state.uid, state.gids, 4)
            and SessionFS.allowed(node, state.uid, state.gids, 1)
        ):
            self.error(entry.display, "Permission denied")
            return []
        return [
            _Entry(_child_display(entry.display, name), join(entry.physical, name), child,
                   entry.depth + 1)
            for name, child in state.fs.iter_dir(entry.physical)
        ]  # fmt: skip
