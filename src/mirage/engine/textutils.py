"""Text programs bots pipe through: base64, grep, head, tail, wc, awk (print only), printf.

Inputs come from the VFS or the pipe (``out.stdin``). Regular expressions from
the attacker are guarded against catastrophic backtracking (nested quantifiers
fall back to a fixed-string search). Texts marked "GNU" are not verified on ref yet.
"""

from __future__ import annotations

import base64 as b64
import binascii
import hashlib
import re

from mirage.engine import clap
from mirage.engine.handlers import Unhandled
from mirage.engine.state import Out, ShellState
from mirage.engine.vfs import FSError, SessionFS, normalize
from mirage.models import EventId

MAX_PATTERN = 256
_NESTED_QUANTIFIER = re.compile(r"\)[*+?{]|\\\)[*+?{]")
DECODED_LOG_CHARS = 1024


# uutils head/tail word open errors differently from cat/wc/base64 (ref).
_OPEN_FOR_READING = frozenset({"head", "tail"})


def _open_error(prog: str, operand: str, reason: str) -> str:
    if prog in _OPEN_FOR_READING:
        return f"{prog}: cannot open '{operand}' for reading: {reason}\n"
    return f"{prog}: {operand}: {reason}\n"


def read_input(state: ShellState, prog: str, operand: str, out: Out) -> str | None:
    """Contents of ``operand`` ("-" = stdin); prints ``prog: x: error`` and returns None."""
    if operand == "-":
        return out.stdin or ""
    try:
        _, node = state.fs.lookup(normalize(operand, state.cwd))
        if node.is_dir:
            out.err(f"{prog}: {operand}: Is a directory\n")
            return None
        if not SessionFS.allowed(node, state.uid, state.gids, 4):
            out.err(_open_error(prog, operand, "Permission denied"))
            return None
        if node.kind == "sock":  # open(2) on a unix socket (ref: cat)
            out.err(_open_error(prog, operand, "No such device or address"))
            return None
    except FSError as exc:
        out.err(_open_error(prog, operand, exc.message))
        return None
    return state.fs.text(node)


def inputs(state: ShellState, prog: str, operands: list[str], out: Out) -> list[tuple[str, str]]:
    """(name, text) for each operand, or stdin when there are none."""
    result = []
    for operand in operands or ["-"]:
        text = read_input(state, prog, operand, out)
        if text is not None:
            result.append((operand, text))
    return result


# --- base64 ---------------------------------------------------------------------------

_B64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def base64(state: ShellState, argv: list[str], out: Out) -> int:
    """uutils base64 (ref texts, scripts/collect_ref.sh)."""
    decode = ignore = False
    wrap = 76
    operands: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg in ("-d", "--decode", "-D"):
            decode = True
        elif arg in ("-i", "--ignore-garbage"):
            ignore = True
        elif arg.startswith("-w") or arg.startswith("--wrap"):
            value = arg.split("=", 1)[1] if "=" in arg else (arg[2:] or next(it, None))
            if value is None:
                raise Unhandled  # clap's "a value is required": not measured
            if value.startswith("-"):
                out.err(clap.unexpected_argument("base64", value))
                return 1
            if not (value.isascii() and value.isdigit()):
                out.err(f"base64: invalid wrap size: '{value}'\n")
                return 1
            wrap = int(value)
        elif arg.startswith("-") and arg != "-":
            if not arg.startswith("--") and set(arg[1:]) <= {"d", "i"}:
                decode = True
                ignore = ignore or "i" in arg
                continue
            if arg in ("--help", "--version"):
                raise Unhandled
            out.err(clap.unexpected_argument("base64", arg))
            return 1
        else:
            operands.append(arg)
    if len(operands) > 1:
        out.err(
            f"base64: extra operand '{operands[1]}'\nTry 'base64 --help' for more information.\n"
        )
        return 1
    found = inputs(state, "base64", operands, out)
    if not found:
        return 1
    data = found[0][1]
    if not decode:
        encoded = b64.b64encode(data.encode("utf-8", "surrogateescape")).decode()
        if wrap:
            encoded = "\n".join(encoded[i : i + wrap] for i in range(0, len(encoded), wrap))
        out.out(encoded + "\n" if encoded and wrap else encoded)  # -w 0: no newline (ref)
        return 0
    compact = "".join(data.split())
    if ignore:
        compact = "".join(c for c in compact if c in _B64_ALPHABET)
    try:
        raw = b64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (binascii.Error, ValueError):
        out.err("base64: error: invalid input\n")  # uutils (Ubuntu 26.04)
        return 1
    text = raw.decode("utf-8", errors="replace")
    state.emit(
        EventId.IOC_DECODED,
        encoding="base64",
        decoded=text[:DECODED_LOG_CHARS],
        sha256=hashlib.sha256(raw).hexdigest(),
        **({"source": "llm"} if state.model_input else {}),
    )
    out.out(text)
    return 0


# --- grep -----------------------------------------------------------------------------


def _bre_to_python(pattern: str) -> str:
    """Basic regular expression -> Python: \\( \\) \\{ \\} \\| \\+ \\? are the operators."""
    result = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            result.append(nxt if nxt in "(){}|+?" else "\\" + nxt)
            i += 2
            continue
        result.append("\\" + c if c in "(){}|+?" else c)
        i += 1
    return "".join(result)


def compile_pattern(
    pattern: str, *, extended: bool, fixed: bool, icase: bool, word: bool
) -> re.Pattern[str]:
    flags = re.IGNORECASE if icase else 0
    unsafe = len(pattern) > MAX_PATTERN or bool(_NESTED_QUANTIFIER.search(pattern))
    if fixed or unsafe:
        body = re.escape(pattern)
    else:
        body = pattern if extended else _bre_to_python(pattern)
    if word:
        body = rf"(?<!\w)(?:{body})(?!\w)"
    try:
        return re.compile(body, flags)
    except re.error:
        return re.compile(re.escape(pattern), flags)


GREP_MATCH = "\x1b[01;31m\x1b[K{}\x1b[m\x1b[K"  # GNU grep --color, GREP_COLORS default


def lines_of(text: str, *, keepends: bool = False) -> list[str]:
    """Lines as grep, head, tail, awk and cat -n see them: split at LF only.
    str.splitlines() also splits at CR, VT, FF, 0x1c-0x1e, NEL and U+2028; a file with
    a carriage return (the trap's notes file, M7b; a CRLF file) has fewer lines."""
    parts = text.split("\n")
    last = parts.pop()
    lines = [part + "\n" for part in parts] if keepends else parts
    if last:
        lines.append(last)
    return lines


def grep(state: ShellState, argv: list[str], out: Out) -> int:
    opts: set[str] = set()
    pattern: str | None = None
    operands: list[str] = []
    color = False
    args = iter(argv)
    for arg in args:
        if arg.startswith("--color") or arg.startswith("--colour"):
            when = arg.partition("=")[2] or "auto"
            color = when == "always" or (when == "auto" and state.tty)
        elif arg == "-e":
            pattern = next(args, "")
        elif arg.startswith("-") and len(arg) > 1 and arg != "--":
            for ch in arg[1:]:
                if ch not in "ivcqEFonwlrHhs":
                    out.err(
                        f"grep: invalid option -- '{ch}'\n"
                        "Usage: grep [OPTION]... PATTERNS [FILE]...\n"
                        "Try 'grep --help' for more information.\n"
                    )
                    return 2
                opts.add(ch)
        elif pattern is None:
            pattern = arg
        else:
            operands.append(arg)
    if pattern is None:
        out.err(
            "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n"
        )
        return 2
    regex = compile_pattern(
        pattern, extended="E" in opts, fixed="F" in opts, icase="i" in opts, word="w" in opts
    )
    found_any = False
    show_name = (len(operands) > 1 and "h" not in opts) or "H" in opts
    found = inputs(
        state, "grep", operands, Out(out.stdin) if "s" in opts else out
    )  # -s: no messages
    error = len(found) < len(operands or ["-"])
    for name, text in found:
        count = 0
        for number, line in enumerate(lines_of(text), start=1):
            match = regex.search(line)
            if bool(match) == ("v" in opts):
                continue
            count += 1
            found_any = True
            if "q" in opts:
                return 0
            if "c" in opts or "l" in opts:
                continue
            prefix = (f"{name}:" if show_name else "") + (f"{number}:" if "n" in opts else "")
            if "o" in opts and "v" not in opts:
                for m in regex.finditer(line):
                    if m.group():
                        out.out(
                            prefix + (GREP_MATCH.format(m.group()) if color else m.group()) + "\n"
                        )
                continue
            shown = (
                regex.sub(lambda m: GREP_MATCH.format(m.group()), line)
                if color and "v" not in opts
                else line
            )
            out.out(prefix + shown + "\n")
        if "c" in opts:
            out.out((f"{name}:" if show_name else "") + f"{count}\n")
        if "l" in opts and count:
            out.out(f"{name if operands else '(standard input)'}\n")
    return 2 if error else (0 if found_any else 1)


# --- head / tail / wc -------------------------------------------------------------------


def _count_arg(argv: list[str], prog: str, out: Out) -> tuple[int, bool, list[str]] | None:
    """-n N / -N / -c N parsing for head/tail. Returns (count, bytes, operands)."""
    count, by_bytes, operands = 10, False, []
    it = iter(argv)
    for arg in it:
        if arg in ("-n", "-c", "--lines", "--bytes"):
            value = next(it, "")
            by_bytes = arg in ("-c", "--bytes")
        elif arg.startswith(("-n", "-c")) and len(arg) > 2:
            value, by_bytes = arg[2:], arg.startswith("-c")
        elif re.fullmatch(r"-\d+", arg):
            value = arg[1:]
        elif arg.startswith("--lines=") or arg.startswith("--bytes="):
            value, by_bytes = arg.split("=", 1)[1], arg.startswith("--bytes")
        else:
            operands.append(arg)
            continue
        if not (value.lstrip("+-").isascii() and value.lstrip("+-").isdigit()):
            kind = "bytes" if by_bytes else "lines"
            out.err(f"{prog}: invalid number of {kind}: '{value}'\n")
            return None
        count = int(value.lstrip("+-"))
    return count, by_bytes, operands


def _head_tail(state: ShellState, argv: list[str], out: Out, prog: str) -> int:
    parsed = _count_arg(argv, prog, out)
    if parsed is None:
        return 1
    count, by_bytes, operands = parsed
    status = 0
    found = inputs(state, prog, operands, out)
    if len(found) < len(operands or ["-"]):
        status = 1
    for index, (name, text) in enumerate(found):
        if len(operands) > 1:
            out.out(("\n" if index else "") + f"==> {name} <==\n")
        if by_bytes:
            out.out(text[:count] if prog == "head" else (text[-count:] if count else ""))
            continue
        lines = lines_of(text, keepends=True)
        chosen = lines[:count] if prog == "head" else (lines[-count:] if count else [])
        out.out("".join(chosen))
    return status


def head(state: ShellState, argv: list[str], out: Out) -> int:
    return _head_tail(state, argv, out, "head")


def tail(state: ShellState, argv: list[str], out: Out) -> int:
    argv = [a for a in argv if a not in ("-f", "-F", "--follow")]  # no follow mode
    return _head_tail(state, argv, out, "tail")


def wc(state: ShellState, argv: list[str], out: Out) -> int:
    flags = {c for a in argv if a.startswith("-") and a != "-" for c in a[1:]}
    operands = [a for a in argv if not a.startswith("-") or a == "-"]
    chosen = [f for f in "lwmc" if f in flags] or ["l", "w", "c"]
    found = inputs(state, "wc", operands, out)
    rows = []
    for name, text in found:
        counts = {
            "l": text.count("\n"),
            "w": len(text.split()),
            "m": len(text),
            "c": len(text.encode("utf-8", "surrogateescape")),
        }
        rows.append(([counts[f] for f in chosen], name if operands else ""))
    if len(operands) > 1:  # ref: the total line comes even if some files failed
        rows.append(([sum(r[0][i] for r in rows) for i in range(len(chosen))], "total"))
    single = len(chosen) == 1 and len(rows) == 1
    numbers = [len(str(n)) for r in rows for n in r[0]]
    width = 1 if single else max([7 if not operands else 1, *numbers])
    for numbers, name in rows:
        line = " ".join(f"{n:>{width}}" for n in numbers)
        out.out(line + (f" {name}" if name else "") + "\n")
    return 0 if len(found) == len(operands or ["-"]) else 1


# --- awk (field printing only) --------------------------------------------------------

_AWK_PRINT = re.compile(r"^\s*(?:/(?P<re>[^/]*)/\s*)?\{\s*print\s*(?P<args>[^}]*)\}\s*$")


def awk(state: ShellState, argv: list[str], out: Out) -> int:
    """``awk [-F sep] '[/re/] {print $1, $NF, "x"}' [file]``; other programs print nothing.

    awk is an interpreter (security rule 8): it never reaches the LLM.
    """
    sep: str | None = None
    rest: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg == "-F":
            sep = next(it, " ")
        elif arg.startswith("-F"):
            sep = arg[2:]
        else:
            rest.append(arg)
    if not rest:
        out.err("usage: gawk [POSIX or GNU style options] -f progfile [--] file ...\n")
        return 2
    program, operands = rest[0], rest[1:]
    m = _AWK_PRINT.match(program)
    if not m:
        return 0
    regex = (
        compile_pattern(m.group("re"), extended=True, fixed=False, icase=False, word=False)
        if m.group("re") is not None
        else None
    )
    args = (
        [a.strip() for a in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", m.group("args"))]
        if m.group("args").strip()
        else ["$0"]
    )
    for _, text in inputs(state, "awk", operands, out):
        for line in lines_of(text):
            if regex is not None and not regex.search(line):
                continue
            fields = line.split() if sep in (None, " ") else line.split(sep.replace("\\t", "\t"))
            values = []
            for a in args:
                if a.startswith('"') and a.endswith('"') and len(a) >= 2:
                    values.append(a[1:-1])
                elif a == "$NF":
                    values.append(fields[-1] if fields else "")
                elif re.fullmatch(r"\$\d+", a):
                    n = int(a[1:])
                    values.append(line if n == 0 else (fields[n - 1] if n <= len(fields) else ""))
                elif a == "NF":
                    values.append(str(len(fields)))
                else:
                    values.append("")
            out.out(" ".join(values) + "\n")
    return 0


# --- printf (bash builtin) ------------------------------------------------------------

_ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
            "v": "\v", "\\": "\\", '"': '"', "'": "'"}  # fmt: skip
_FORMAT_RE = re.compile(r"%([-+ #0]*)(\d+|\*)?(?:\.(\d+))?([sdiuxXoceEfgGb%])")


def unescape(text: str, *, octal_zero: bool = False) -> str:
    def repl(m: re.Match[str]) -> str:
        body = m.group(1)
        if body[0] in _ESCAPES:
            return _ESCAPES[body[0]] + body[1:]
        if body[0] == "x":
            return chr(int(body[1:], 16)) if len(body) > 1 else "\\x"
        if body[0] in "01234567":
            digits = body[1:] if octal_zero and body[0] == "0" else body
            return chr(int(digits or "0", 8) & 0xFF)
        return "\\" + body

    return re.sub(r"\\(x[0-9A-Fa-f]{1,2}|0?[0-7]{1,3}|.)", repl, text)


def printf(state: ShellState, argv: list[str], out: Out) -> int:
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        state.bash_error(out, "printf: usage: printf [-v var] format [arguments]")
        return 2
    fmt, args = unescape(argv[0]), argv[1:]
    bad: list[str] = []
    result: list[str] = []
    while True:  # the format is reused until all arguments are consumed (like bash)
        text, consumed = _printf_once(fmt, args, bad)
        result.append(text)
        if not args or consumed == 0 or consumed >= len(args):
            break
        args = args[consumed:]
    for arg in bad:
        state.bash_error(out, f"printf: {arg}: invalid number")
    out.out("".join(result))
    return 1 if bad else 0


def _printf_once(fmt: str, args: list[str], bad: list[str]) -> tuple[str, int]:
    """One pass of the format over ``args``: (text, number of arguments used)."""
    position = 0

    def take(default: str) -> str:
        nonlocal position
        value = args[position] if position < len(args) else default
        position += 1
        return value

    def convert(m: re.Match[str]) -> str:
        flags, width, precision, conv = m.groups()
        if conv == "%":
            return "%"
        if width == "*":
            width = take("0")
        arg = take("")
        spec = f"%{flags}{width or ''}" + (f".{precision}" if precision is not None else "")
        if conv == "b":
            return (spec + "s") % unescape(arg, octal_zero=True)
        if conv == "s":
            return (spec + "s") % arg
        if conv == "c":
            return (spec + "s") % arg[:1]
        try:
            number = int(arg, 0) if arg else 0
        except ValueError:
            bad.append(arg)
            number = 0
        if conv in "eEfgG":
            return (spec + conv) % float(number)
        return (spec + ("d" if conv in "iu" else conv)) % number

    return _FORMAT_RE.sub(convert, fmt), position
