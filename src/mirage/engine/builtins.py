"""bash builtins (docs/SPEC.md §5.3.2). Texts and exit codes as on ref-ubuntu (bash 5.3)."""

from __future__ import annotations

import errno
import re
from collections.abc import Callable

from mirage.engine import textutils
from mirage.engine.handlers import procs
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
        if not node.is_dir:
            raise FSError(errno.ENOTDIR, target)
        if not SessionFS.allowed(node, state.uid, state.gids, 1):
            raise FSError(errno.EACCES, target)
    except FSError as exc:
        if state.dialect == "dash":  # ref: "sh: 1: cd: can't cd to /nope", status 2
            state.bash_error(out, f"cd: can't cd to {target}")
            return 2
        state.bash_error(out, f"cd: {target}: {exc.message}")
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


_KILL_USAGE = (
    "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]"
)


def kill(state: ShellState, args: list[str], out: Out) -> int:
    """bash's kill builtin over the persona's process table (texts: ref)."""
    rest = list(args)
    signal = procs.SIGTERM
    if rest and rest[0] in ("-l", "-L"):
        return _kill_list(state, rest[1:], out)
    if rest and rest[0] in ("-s", "-n"):
        if len(rest) < 2:
            state.bash_error(out, f"kill: {rest[0]}: option requires an argument")
            return 2
        spec = rest[1]
        rest = rest[2:]
        number = procs.signal_number(spec)
        if number is None:
            state.bash_error(out, f"kill: {spec}: invalid signal specification")
            return 1
        signal = number
    elif rest and rest[0] == "--":
        rest = rest[1:]
    elif rest and rest[0].startswith("-") and len(rest[0]) > 1:  # -9, -KILL, -SIGTERM
        spec = rest.pop(0)[1:]
        number = procs.signal_number(spec)
        if number is None:
            state.bash_error(out, f"kill: {spec}: invalid signal specification")
            return 1
        signal = number
    if rest and rest[0] == "--":
        rest = rest[1:]
    if not rest:
        out.err(_KILL_USAGE + "\n")  # bash prints usage without "bash: line N:" (ref)
        return 2
    status = 0
    for target in rest:
        number = target[1:] if target.startswith("-") else target
        if target.startswith("%"):
            state.bash_error(out, f"kill: {target}: no such job")
        elif not (number.isascii() and number.isdigit()) or len(number) > 9:
            state.bash_error(out, f"kill: `{target}': not a pid or valid job spec")
        elif target in ("-1", "0"):  # every process the user may signal / own group
            if procs.kills_shell(state, signal):
                raise procs.ShellKilled(signal)
            continue
        else:
            # other process groups: none exist (assumption, docs/fingerprint.md)
            code = errno.ESRCH if target.startswith("-") else None
            if code is None:
                code = procs.send_signal(state, int(number), signal)
            if code is None:
                continue
            reason = "Operation not permitted" if code == errno.EPERM else "No such process"
            state.bash_error(out, f"kill: ({target}) - {reason}")
        status = 1
    return status


def _kill_list(state: ShellState, specs: list[str], out: Out) -> int:
    """kill -l: the table; kill -l 9 -> KILL, kill -l KILL -> 9 (ref)."""
    if not specs:
        out.out(procs.signal_table())
        return 0
    status = 0
    for spec in specs:
        number = procs.signal_number(spec)
        if number is None or number == 0:
            state.bash_error(out, f"kill: {spec}: invalid signal specification")
            status = 1
        elif spec.isascii() and spec.isdigit():
            out.out(f"{procs.signal_name(number)}\n")
        else:
            out.out(f"{number}\n")
    return status


_ULIMITS = {
    "n": ("open files", "1024"),
    "u": ("max user processes", "7591"),
    "s": ("stack size", "8192"),
    "c": ("core file size", "0"),
    "f": ("file size", "unlimited"),
    "v": ("virtual memory", "unlimited"),
}


def ulimit(state: ShellState, args: list[str], out: Out) -> int:
    flag, value = "f", None
    for arg in args:
        if arg.startswith("-") and len(arg) > 1:
            flag = arg[-1] if arg[-1] in _ULIMITS else flag
        else:
            value = arg
    name, current = _ULIMITS[flag]
    if value is None:
        out.out(current + "\n")
        return 0
    raising = (
        value == "unlimited"
        or not (value.isascii() and value.isdigit())
        or (current != "unlimited" and int(value) > int(current))
    )
    if state.uid != 0 and raising:
        state.bash_error(out, f"ulimit: {name}: cannot modify limit: Operation not permitted")
        return 1
    return 0


def set_(state: ShellState, args: list[str], out: Out) -> int:
    """``set +o history``, ``set -e`` ... are accepted; without arguments: list variables."""
    if not args:
        merged = {**{k: v for k, v in state.env.items() if v is not None}, **state.variables}
        for name in sorted(merged):
            value = merged[name]
            shown = _quote_alias(value) if re.search(r"[^\w/.:,=@%+-]", value) else value
            out.out(f"{name}={shown}\n")
    return 0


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
    "kill": kill,
    "logout": logout,
    "printf": textutils.printf,
    "pwd": pwd,
    "set": set_,
    "true": true,
    "ulimit": ulimit,
    "type": type_,
    "unalias": unalias,
    "unset": unset,
}
