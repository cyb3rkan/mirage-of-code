"""bash's ``test`` and ``[`` builtins over the in-memory VFS (bash 5.3, ref-ubuntu).

The parser follows bash's test.c: the POSIX rules by argument count (0-4
arguments) first, then a full expression parser (``!``, ``-a`` binding tighter
than ``-o``, ``(`` ``)``). Error texts are bash's; the shell adds its
"bash: line N: " / "-bash: " prefix through :meth:`ShellState.bash_error`.

Bounded work: bash's expression parser is recursive (``or`` -> ``and`` ->
``term``, and ``(`` recurses into ``expr``). Here it is iterative: ``-a``/``-o``
chains are folded into accumulators and every open ``(`` pushes one small
tuple onto an explicit stack. Each argument is looked at a constant number of
times, so any argument count (the shell already bounds the input line) costs
linear time and no Python recursion, however deeply ``(`` or ``!`` are nested.
No argument or depth limit is needed, and none changes bash's results.

File tests never touch the real file system: paths are normalized as
``PurePosixPath`` strings (vfs.normalize) and looked up in the session's VFS.
Any VFS error (missing file, unsearchable directory, loop) makes the test false.
"""

from __future__ import annotations

from mirage.engine.handlers import Unhandled
from mirage.engine.state import Out, ShellState
from mirage.engine.vfs import FSError, Node, normalize

# test.c test_unop(): every "-X" accepted as a unary operator.
_UNARY = frozenset("abcdefghknoprstuvwxzGLOSNR")
# test.c test_binop(): the "-XY" binary operators (PATTERN_MATCHING, i.e. =~, is off).
_DASH_BINARY = frozenset({"-nt", "-ot", "-ef", "-eq", "-ne", "-lt", "-le", "-gt", "-ge"})
_STRING_BINARY = frozenset({"=", "==", "!=", "<", ">"})
# "set -o" options that are on in every bash (bash -c shows them; $- is "hB") and
# those an interactive shell adds ($- "himBHs").
_OPTIONS_ALWAYS = frozenset({"braceexpand", "hashall", "interactive-comments"})
_OPTIONS_INTERACTIVE = frozenset({"emacs", "histexpand", "monitor"})
_C_SPACE = " \t\n\v\f\r"  # isspace() in the C locale: strtoimax skips it before the number
_INTMAX = 2**63


class _SyntaxError(Exception):
    """A test syntax error: bash prints it and the status is 2."""


def legal_number(text: str) -> int | None:
    """bash's legal_number(): a signed 64-bit decimal integer, or None.

    strtoimax() rules: optional leading C whitespace, one optional sign, ASCII
    digits (no "0x", no Unicode digits that Python's int() would accept), then
    only blanks (space/tab). Out of range is not a number.
    """
    n = len(text)
    i = 0
    while i < n and text[i] in _C_SPACE:
        i += 1
    start = i
    if i < n and text[i] in "+-":
        i += 1
    digits_start = i
    while i < n and "0" <= text[i] <= "9":
        i += 1
    if i == digits_start:
        return None
    if any(c not in " \t" for c in text[i:]):
        return None
    digits = text[digits_start:i].lstrip("0") or "0"
    if len(digits) > 19:  # also keeps int() far from Python's digit limit
        return None
    value = int(digits)
    if text[start] == "-":
        value = -value
    if not -_INTMAX <= value < _INTMAX:
        return None
    return value


def _is_unary(op: str) -> bool:
    return len(op) == 2 and op[0] == "-" and op[1] in _UNARY


def _is_binary(op: str) -> bool:
    return op in _STRING_BINARY or op in _DASH_BINARY


class _Test:
    def __init__(
        self, state: ShellState, out: Out, argv: list[str], *, bracket: bool = False
    ) -> None:
        self.state = state
        self.out = out
        self.bracket = bracket
        self.argv = argv
        self.argc = len(argv)
        self.pos = 0

    # --- driver (test.c test_command / posixtest) -----------------------------------

    def run(self) -> bool:
        argv, argc = self.argv, self.argc
        if argc == 0:
            return False
        if argc == 1:
            value = argv[0] != ""
            self.pos = argc
        elif argc == 2:
            value = self._two_arguments()
            self.pos = argc
        elif argc == 3:
            value = self._three_arguments()
        elif argc == 4 and argv[0] == "!":
            self.pos = 1
            value = not self._three_arguments()
        elif argc == 4 and argv[0] == "(" and argv[3] == ")":
            self.pos = 1
            value = self._two_arguments()
            self.pos = argc
        else:
            value = self._expr()
        if self.pos != argc:
            if self.pos < argc and argv[self.pos].startswith("-"):
                raise _SyntaxError(f"syntax error: `{argv[self.pos]}' unexpected")
            raise _SyntaxError("too many arguments")
        return value

    def _beyond(self) -> None:
        raise _SyntaxError("argument expected")

    def _advance(self, check: bool) -> None:
        self.pos += 1
        if check and self.pos >= self.argc:
            self._beyond()

    # --- POSIX rules by argument count -----------------------------------------------

    def _two_arguments(self) -> bool:
        first, second = self.argv[self.pos], self.argv[self.pos + 1]
        if first == "!":
            return second == ""
        if len(first) == 2 and first[0] == "-" and _is_unary(first):
            return self._unary_operator()
        raise _SyntaxError(f"{first}: unary operator expected")

    def _three_arguments(self) -> bool:
        first, middle, last = self.argv[self.pos : self.pos + 3]
        if _is_binary(middle):
            value = self._binary_operator()
        elif middle == "-a":
            value = first != "" and last != ""
        elif middle == "-o":
            value = first != "" or last != ""
        elif first == "!":
            self._advance(True)
            value = not self._two_arguments()
        elif first == "(" and last == ")":
            value = middle != ""
        else:
            raise _SyntaxError(f"{middle}: binary operator expected")
        self.pos = self.argc
        return value

    # --- full expression grammar (iterative; see the module docstring) -----------------

    def _expr(self) -> bool:
        argv, argc = self.argv, self.argc
        if self.pos >= argc:
            self._beyond()
        # Enclosing "(" levels: (or-accumulator, and-accumulator, negate the group).
        stack: list[tuple[bool, bool, bool]] = []
        any_or, all_and = False, True
        while True:
            # term: leading "!"s, then "( expr )" or a primary
            if self.pos >= argc:
                self._beyond()
            negate = False
            while self.pos < argc and argv[self.pos] == "!":
                self._advance(True)
                negate = not negate
            if argv[self.pos] == "(":
                self._advance(True)
                # bash 5.2+ (from coreutils): "( X )" and "( X Y )" use the POSIX
                # one- and two-argument rules. bash scans forward for the first ")";
                # only a distance of 1 or 2 matters, so look just there (a full
                # scan from every "(" would be quadratic).
                pos = self.pos
                if pos + 1 < argc and argv[pos + 1] == ")":
                    nargs = 1
                elif pos + 2 < argc and argv[pos + 2] == ")":
                    nargs = 2
                else:
                    nargs = 0
                if nargs:
                    value = argv[self.pos] != "" if nargs == 1 else self._two_arguments()
                    self.pos += nargs
                    self._close_paren()
                else:
                    stack.append((any_or, all_and, negate))
                    any_or, all_and = False, True
                    continue
            else:
                value = self._primary()
            value = value != negate
            # after a term: "-a", "-o", or the end of the current level
            while True:
                all_and = all_and and value
                if self.pos < argc and argv[self.pos] == "-a":
                    self._advance(False)
                    break
                if self.pos < argc and argv[self.pos] == "-o":
                    any_or = any_or or all_and
                    all_and = True
                    self._advance(False)
                    break
                level = any_or or all_and
                if not stack:
                    return level
                self._close_paren()
                any_or, all_and, group_negate = stack.pop()
                value = level != group_negate

    def _close_paren(self) -> None:
        if self.pos >= self.argc:
            # test.c reads argv[argc]: the "]" that "[" dropped, NULL for test (ref)
            raise _SyntaxError("`)' expected, found ]" if self.bracket else "`)' expected")
        if self.argv[self.pos] != ")":
            raise _SyntaxError(f"`)' expected, found {self.argv[self.pos]}")
        self._advance(False)

    def _primary(self) -> bool:
        argv, pos = self.argv, self.pos
        if pos + 3 <= self.argc and _is_binary(argv[pos + 1]):
            return self._binary_operator()
        word = argv[pos]
        if len(word) == 2 and word[0] == "-":
            if _is_unary(word):
                return self._unary_operator()
            raise _SyntaxError(f"{word}: unary operator expected")
        self._advance(False)
        return word != ""

    # --- operators ---------------------------------------------------------------------

    def _unary_operator(self) -> bool:
        op = self.argv[self.pos]
        if op == "-t":
            # -t takes an optional fd; one that is not a number is an error
            # (ref: "test -t abc" -> "abc: integer expected", status 2).
            self._advance(False)
            if self.pos < self.argc:
                fd = legal_number(self.argv[self.pos])
                if fd is None:
                    raise _SyntaxError(f"{self.argv[self.pos]}: integer expected")
                self._advance(False)
                return self._isatty(fd)
            return self._isatty(1)
        self._advance(True)
        self._advance(False)
        return self._unary_test(op, self.argv[self.pos - 1])

    def _binary_operator(self) -> bool:
        left, op, right = self.argv[self.pos : self.pos + 3]
        if not _is_binary(op):
            raise _SyntaxError(f"{op}: binary operator expected")
        self.pos += 3
        if op in ("=", "=="):
            return left == right
        if op == "!=":
            return left != right
        if op == "<":  # strcmp(): UTF-8 byte order is code point order
            return left < right
        if op == ">":
            return left > right
        if op in ("-nt", "-ot", "-ef"):
            return self._filecomp(left, op, right)
        a = legal_number(left)
        if a is None:
            raise _SyntaxError(f"{left}: integer expected")
        b = legal_number(right)
        if b is None:
            raise _SyntaxError(f"{right}: integer expected")
        return {
            "-eq": a == b,
            "-ne": a != b,
            "-lt": a < b,
            "-le": a <= b,
            "-gt": a > b,
            "-ge": a >= b,
        }[op]

    # --- file and string tests ---------------------------------------------------------

    def _stat(self, path: str, *, follow: bool = True) -> tuple[str, Node] | None:
        """stat()/lstat() in the VFS: (physical path, node), or None on any error."""
        if path == "":
            return None
        trailing_slash = path.endswith("/")
        try:
            physical, node = self.state.fs.lookup(
                normalize(path, self.state.cwd), follow=follow or trailing_slash
            )
        except FSError:
            return None
        if trailing_slash and not node.is_dir:
            return None  # "/etc/passwd/": ENOTDIR
        return physical, node

    def _access(self, path: str, want: int) -> bool:
        found = self._stat(path)
        if found is None:
            return False
        # root: read/write always; execute needs an x bit unless it is a directory
        return self.state.fs.allowed(found[1], self.state.uid, self.state.gids, want)

    def _isatty(self, fd: int) -> bool:
        if fd == 1:
            return self.state.stdout_tty
        if fd == 0:
            return self.state.tty_name is not None and self.out.stdin is None
        if fd == 2:
            return self.state.tty_name is not None
        return False

    def _option(self, name: str) -> bool:
        if name in _OPTIONS_ALWAYS:
            return True
        return name in _OPTIONS_INTERACTIVE and self.state.interactive

    def _unary_test(self, op: str, arg: str) -> bool:
        kind = op[1]
        if kind == "n":
            return arg != ""
        if kind == "z":
            return arg == ""
        if kind == "v":
            return self.state.get_var(arg) is not None
        if kind == "o":
            return self._option(arg)
        if kind == "t":
            fd = legal_number(arg)
            if fd is None:
                raise _SyntaxError(f"{arg}: integer expected")
            return self._isatty(fd)
        if kind in "rwx":
            return self._access(arg, {"r": 4, "w": 2, "x": 1}[kind])
        if kind in "Lh":
            found = self._stat(arg, follow=False)
            return found is not None and found[1].is_link
        if kind in "bpSNR":
            # no block devices, FIFOs or sockets in the VFS; -N (modified since
            # read) and -R (nameref) are false here
            return False
        found = self._stat(arg)
        if found is None:
            return False
        node = found[1]
        if kind in "ae":
            return True
        if kind == "f":
            return node.kind == "file"
        if kind == "d":
            return node.is_dir
        if kind == "c":
            return node.kind == "char"
        if kind == "s":
            return node.display_size > 0
        if kind == "u":
            return bool(node.mode & 0o4000)
        if kind == "g":
            return bool(node.mode & 0o2000)
        if kind == "k":
            return bool(node.mode & 0o1000)
        if kind == "O":
            return node.uid == self.state.uid
        if kind == "G":
            return node.gid == self.state.user.gid
        return False

    def _filecomp(self, left: str, op: str, right: str) -> bool:
        a = self._stat(left)
        b = self._stat(right)
        if op == "-ef":
            return a is not None and b is not None and a[0] == b[0]
        # a missing file is older than an existing one (test.c filecomp)
        if op == "-nt":
            if a is None:
                return False
            return b is None or a[1].mtime > b[1].mtime
        if b is None:
            return False
        return a is None or a[1].mtime < b[1].mtime


def _evaluate(state: ShellState, name: str, args: list[str], out: Out) -> int:
    try:
        return 0 if _Test(state, out, args, bracket=name == "[").run() else 1
    except _SyntaxError as exc:
        state.bash_error(out, f"{name}: {exc}")
        return 2


def test(state: ShellState, args: list[str], out: Out) -> int:
    """``test EXPR``: 0 true, 1 false, 2 on a syntax error. A final "]" is an operand."""
    return _evaluate(state, "test", args, out)


def _uutils(state: ShellState, name: str, args: list[str], out: Out) -> int:
    """/usr/bin/test and /usr/bin/[ (uutils): bash's results; of uutils' own error texts
    only the measured ones (ref), anything else goes to the fallback."""
    if name == "[" and (not args or args[-1] != "]"):
        out.err("[: missing ']'\n")
        return 2
    scratch = Out()
    status = _evaluate(state, name, args[:-1] if name == "[" else args, scratch)
    if status != 2:
        return status
    stderr = "".join(text for fd, text in scratch.chunks if fd == 2)
    error = stderr.rstrip("\n").rsplit(f"{name}: ", 1)[-1]
    if name == "test" and error.endswith(": integer expected"):
        out.err(f"test: invalid integer '{error.removesuffix(': integer expected')}'\n")
        return 2
    raise Unhandled


def uutils_test(state: ShellState, args: list[str], out: Out) -> int:
    return _uutils(state, "test", args, out)


def uutils_bracket(state: ShellState, args: list[str], out: Out) -> int:
    return _uutils(state, "[", args, out)


def bracket(state: ShellState, args: list[str], out: Out) -> int:
    """``[ EXPR ]``: ``args`` excludes "[" and includes the closing "]"."""
    if not args or args[-1] != "]":
        state.bash_error(out, "[: missing `]'")
        return 2
    return _evaluate(state, "[", args[:-1], out)
