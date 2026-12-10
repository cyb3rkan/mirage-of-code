"""bash builtins (docs/SPEC.md §5.3.2). Texts and exit codes as on ref-ubuntu (bash 5.3)."""

from __future__ import annotations

import errno
import re
from collections.abc import Callable

from mirage.engine.state import Out, ShellState
from mirage.engine.vfs import FSError, SessionFS, join, normalize

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# bash legal_alias_name(): no shell metacharacters, quotes, expansions or slash
_ALIAS_FORBIDDEN = frozenset("|&;()<> \t\n'\"\\`$/=")
KEYWORDS = frozenset(
    [
        "if",
        "then",
        "else",
        "elif",
        "fi",
        "case",
        "esac",
        "for",
        "select",
        "while",
        "until",
        "do",
        "done",
        "in",
        "function",
        "time",
        "{",
        "}",
        "!",
        "[[",
        "]]",
        "coproc",
    ]
)


class ExitShell(Exception):
    """Raised by exit/logout: the shell ends with ``status``."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


Builtin = Callable[[ShellState, list[str], Out], int]


# --- cd / pwd --------------------------------------------------------------------


def cd(state: ShellState, args: list[str], out: Out) -> int:
    if len(args) > 1:
        state.bash_error(out, "cd: too many arguments")
        return 1
    if not args:
        target = state.env.get("HOME")
        if not target:
            state.bash_error(out, "cd: HOME not set")
            return 1
    else:
        target = args[0]
    show = False
    if target == "-":
        oldpwd = state.env.get("OLDPWD")
        if not oldpwd:
            state.bash_error(out, "cd: OLDPWD not set")
            return 1
        target, show = oldpwd, True
    if target == "":
        return 0
    new = normalize(target, state.cwd)  # bash cd is logical: ".." is lexical
    try:
        _, node = state.fs.lookup(new)
    except FSError as exc:
        state.bash_error(out, f"cd: {target}: {exc.message}")
        return 1
    if not node.is_dir:
        state.bash_error(out, f"cd: {target}: Not a directory")
        return 1
    if not SessionFS.allowed(node, state.uid, state.gids, 1):
        state.bash_error(out, f"cd: {target}: Permission denied")
        return 1
    state.env["OLDPWD"] = state.cwd
    state.cwd = new
    state.env["PWD"] = new
    if show:
        out.out(new + "\n")
    return 0


def pwd(state: ShellState, args: list[str], out: Out) -> int:
    if "-P" in args:
        try:
            out.out(state.fs.resolve(state.cwd) + "\n")
        except FSError:
            out.out(state.cwd + "\n")
    else:
        out.out(state.cwd + "\n")
    return 0


# --- echo ------------------------------------------------------------------------

_ECHO_ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
                 "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}  # fmt: skip


def _echo_escape(text: str) -> tuple[str, bool]:
    """Interpret echo -e escapes. Returns (text, stop) where stop means \\c was seen."""
    result: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch != "\\" or i + 1 == len(text):
            result.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt == "c":
            return "".join(result), True
        if nxt in _ECHO_ESCAPES:
            result.append(_ECHO_ESCAPES[nxt])
            i += 2
        elif nxt == "0":
            digits = re.match(r"[0-7]{0,3}", text[i + 2 :]).group()  # type: ignore[union-attr]
            result.append(chr(int(digits or "0", 8) & 0xFF))
            i += 2 + len(digits)
        elif nxt == "x":
            digits = re.match(r"[0-9A-Fa-f]{0,2}", text[i + 2 :]).group()  # type: ignore[union-attr]
            if digits:
                result.append(chr(int(digits, 16)))
                i += 2 + len(digits)
            else:
                result.append("\\x")
                i += 2
        else:
            result.append("\\" + nxt)
            i += 2
    return "".join(result), False


def echo(state: ShellState, args: list[str], out: Out) -> int:
    newline, escapes = True, False
    while args and re.fullmatch(r"-[neE]+", args[0]):
        for flag in args[0][1:]:
            if flag == "n":
                newline = False
            else:
                escapes = flag == "e"
        args = args[1:]
    text = " ".join(args)
    if escapes:
        text, stop = _echo_escape(text)
        if stop:
            newline = False
    out.out(text + ("\n" if newline else ""))
    return 0


# --- variables -------------------------------------------------------------------


def _declare_value(value: str) -> str:
    return re.sub(r'(["\\$`])', r"\\\1", value)


def export(state: ShellState, args: list[str], out: Out) -> int:
    names = [a for a in args if a != "-p"]
    if not names:
        for name in sorted(state.env):
            value = state.env[name]
            if value is None:
                out.out(f"declare -x {name}\n")
            else:
                out.out(f'declare -x {name}="{_declare_value(value)}"\n')
        return 0
    status = 0
    for arg in names:
        name, sep, value = arg.partition("=")
        if not _IDENT_RE.fullmatch(name):
            state.bash_error(out, f"export: `{arg}': not a valid identifier")
            status = 1
            continue
        if sep:
            state.set_var(name, value, export=True)
        elif name in state.variables:
            state.set_var(name, state.variables[name], export=True)
        else:
            state.declare_exported(name)
    return status


def unset(state: ShellState, args: list[str], out: Out) -> int:
    status = 0
    for name in args:
        if name in ("-v", "-f"):
            continue
        if not _IDENT_RE.fullmatch(name):
            state.bash_error(out, f"unset: `{name}': not a valid identifier")
            status = 1
            continue
        state.env.pop(name, None)
        state.variables.pop(name, None)
    return status


# --- session ---------------------------------------------------------------------


def exit_(state: ShellState, args: list[str], out: Out) -> int:
    status = state.last_status
    if args:
        try:
            status = int(args[0]) & 0xFF
        except ValueError:
            state.bash_error(out, f"exit: {args[0]}: numeric argument required")
            status = 2
    raise ExitShell(status)


def logout(state: ShellState, args: list[str], out: Out) -> int:
    if state.mode == "exec":  # bash -c is not a login shell
        state.bash_error(out, "logout: not login shell: use `exit'")
        return 1
    return exit_(state, args, out)


def history(state: ShellState, args: list[str], out: Out) -> int:
    if args and args[0] == "-c":
        state.history.clear()
        return 0
    entries = list(enumerate(state.history, start=1))
    if args:
        try:
            entries = entries[-int(args[0]) :] if int(args[0]) > 0 else []
        except ValueError:
            state.bash_error(out, f"history: {args[0]}: numeric argument required")
            return 1
    for number, line in entries:
        out.out(f"{number:>5}  {line}\n")
    return 0


# --- aliases / type --------------------------------------------------------------


def _quote_alias(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def alias(state: ShellState, args: list[str], out: Out) -> int:
    if not args or args == ["-p"]:
        for name in sorted(state.aliases):
            out.out(f"alias {name}={_quote_alias(state.aliases[name])}\n")
        return 0
    status = 0
    for arg in args:
        name, sep, value = arg.partition("=")
        if sep:
            if not name or any(c in _ALIAS_FORBIDDEN for c in name):
                state.bash_error(out, f"alias: `{name}': invalid alias name")
                status = 1
                continue
            state.set_alias(name, value)
        elif name in state.aliases:
            out.out(f"alias {name}={_quote_alias(state.aliases[name])}\n")
        else:
            state.bash_error(out, f"alias: {name}: not found")
            status = 1
    return status


def unalias(state: ShellState, args: list[str], out: Out) -> int:
    if args and args[0] == "-a":
        state.aliases.clear()
        return 0
    status = 0
    for name in args:
        if state.aliases.pop(name, None) is None:
            state.bash_error(out, f"unalias: {name}: not found")
            status = 1
    return status


def find_in_path(state: ShellState, name: str) -> str | None:
    """First executable ``name`` in $PATH, like bash's command lookup."""
    for directory in (state.env.get("PATH") or "").split(":"):
        if not directory:
            continue
        candidate = join(normalize(directory, state.cwd), name)
        try:
            _, node = state.fs.lookup(candidate)
        except FSError as exc:
            if exc.code in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                continue
            raise
        if not node.is_dir and SessionFS.allowed(node, state.uid, state.gids, 1):
            return candidate
    return None


def type_(state: ShellState, args: list[str], out: Out) -> int:
    status = 0
    for name in args:
        if name in state.aliases:
            out.out(f"{name} is aliased to `{state.aliases[name]}'\n")
        elif name in KEYWORDS:
            out.out(f"{name} is a shell keyword\n")
        elif name in BUILTINS:
            out.out(f"{name} is a shell builtin\n")
        elif (path := find_in_path(state, name)) is not None:
            out.out(f"{name} is {path}\n")
        else:
            state.bash_error(out, f"type: {name}: not found")
            status = 1
    return status


def true(state: ShellState, args: list[str], out: Out) -> int:
    return 0


def false(state: ShellState, args: list[str], out: Out) -> int:
    return 1


BUILTINS: dict[str, Builtin] = {
    ":": true,
    "alias": alias,
    "cd": cd,
    "echo": echo,
    "exit": exit_,
    "export": export,
    "false": false,
    "history": history,
    "logout": logout,
    "pwd": pwd,
    "true": true,
    "type": type_,
    "unalias": unalias,
    "unset": unset,
}
