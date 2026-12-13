"""uutils coreutils 0.10.0 sort, uniq, cut and tr (Ubuntu 26.04) over the VFS and pipes.

Error texts were measured on ref-ubuntu (LC_ALL=en_US.UTF-8); uutils words many of them
differently from GNU coreutils. Options that are not modelled raise :class:`Unhandled`
before any output. Inputs are bounded by the engine (VFS file sizes, 1 MB per command).

sort's default order approximates en_US.UTF-8 collation (glibc/ICU "shifted"): letters
and digits compare case-insensitively first (digits before letters), punctuation and
blanks are ignored at that level, then lower case sorts before upper case, then the
punctuation decides, and finally byte order (the "last resort" comparison).
"""

from __future__ import annotations

import functools
import heapq
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

from mirage.engine import clap
from mirage.engine.handlers import Unhandled
from mirage.engine.state import Out, ShellState
from mirage.engine.vfs import FSError, SessionFS, normalize

# tr: a [c*n] count is clamped to this (see _parse_set); a set may not be longer
MAX_REPEAT = 1 << 17
MAX_SET_VALUES = 1 << 17
_FOOTER = "For more information, try '--help'.\n"


# --- clap-like argument parsing ----------------------------------------------------------


class _ClapError(Exception):
    def __init__(self, text: str, status: int) -> None:
        super().__init__(text)
        self.text = text
        self.status = status


class _VersionRequest(Exception):
    pass


@dataclass
class _Spec:
    prog: str
    usage: str
    flags: str  # short options without a value
    valued: str  # short options with a value
    longs: dict[str, tuple[str, bool]]  # long name -> (key, takes a value)
    value_names: dict[str, str]  # key -> "--key <key>" (missing-value error)
    unexpected_status: int = 1
    missing_status: int = 1
    unhandled: frozenset[str] = field(default_factory=frozenset)  # keys not modelled
    literal_equals: str = ""  # short options where "-d=" means the value "=" (ref: cut)


def _unexpected(spec: _Spec, arg: str) -> _ClapError:
    tip = f"  tip: to pass '{arg}' as a value, use '-- {arg}'"
    if arg.startswith("--"):
        name = arg[2:].split("=", 1)[0]
        scored = [(clap.jaro(name, option), option) for option in spec.longs]
        score, best = max(scored, default=(0.0, ""))
        if score > 0.7:
            tip = f"tip: a similar argument exists: '--{best}'"
    text = f"error: unexpected argument '{arg}' found\n\n{tip}\n\n{spec.usage}\n\n{_FOOTER}"
    return _ClapError(text, spec.unexpected_status)


def _missing_value(spec: _Spec, key: str) -> _ClapError:
    name = spec.value_names.get(key)
    if name is None:
        raise Unhandled  # clap's text for this option was not measured
    text = f"error: a value is required for '{name}' but none was supplied\n\n{_FOOTER}"
    return _ClapError(text, spec.missing_status)


def _parse_args(spec: _Spec, argv: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """(options in order as (key, value), operands). Raises _ClapError / Unhandled."""
    opts: list[tuple[str, str]] = []
    operands: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        i += 1
        if arg == "--":
            operands.extend(argv[i:])
            break
        if arg.startswith("--"):
            name, eq, value = arg[2:].partition("=")
            matches = [n for n in spec.longs if n == name] or [
                n for n in spec.longs if name and n.startswith(name)
            ]
            if len(matches) != 1:
                raise _unexpected(spec, arg)
            key, takes = spec.longs[matches[0]]
            if key == "help" or key in spec.unhandled:
                raise Unhandled
            if key == "version":
                raise _VersionRequest
            if takes:
                if not eq:
                    if i >= len(argv):
                        raise _missing_value(spec, key)
                    value = argv[i]
                    i += 1
                opts.append((key, value))
            elif eq:
                raise Unhandled  # clap: "unexpected value": not measured
            else:
                opts.append((key, ""))
        elif arg.startswith("-") and len(arg) > 1:
            j = 1
            while j < len(arg):
                ch = arg[j]
                j += 1
                if ch in spec.unhandled:
                    raise Unhandled
                if ch in spec.flags:
                    opts.append((ch, ""))
                elif ch in spec.valued:
                    value = arg[j:]
                    attached = bool(value)
                    if value.startswith("=") and ch not in spec.literal_equals:
                        value = value[1:]  # clap: "-t=" is an empty value (ref)
                    if not attached:
                        if i >= len(argv):
                            raise _missing_value(spec, ch)
                        value = argv[i]
                        i += 1
                    opts.append((ch, value))
                    break
                else:
                    raise _unexpected(spec, f"-{ch}")
        else:
            operands.append(arg)
    return opts, operands


def _run(
    state: ShellState,
    spec: _Spec,
    argv: list[str],
    out: Out,
    body: Callable[[list[tuple[str, str]], list[str]], int],
) -> int:
    try:
        opts, operands = _parse_args(spec, argv)
    except _ClapError as exc:
        out.err(exc.text)
        return exc.status
    except _VersionRequest:
        package, _, version = state.persona.coreutils.version.rpartition(" ")
        out.out(f"{spec.prog} ({package}) {version}\n")
        return 0
    return body(opts, operands)


# --- input ---------------------------------------------------------------------------


@dataclass
class _Input:
    name: str
    text: str | None = None
    reason: str = ""  # strerror text when text is None
    is_dir: bool = False


def _read(state: ShellState, operand: str, out: Out) -> _Input:
    if operand == "-":
        return _Input(operand, out.stdin or "")
    try:
        _, node = state.fs.lookup(normalize(operand, state.cwd))
    except FSError as exc:
        return _Input(operand, reason=exc.message)
    if node.is_dir:
        return _Input(operand, reason="Is a directory", is_dir=True)
    if not SessionFS.allowed(node, state.uid, state.gids, 4):
        return _Input(operand, reason="Permission denied")
    if node.kind == "sock":
        return _Input(operand, reason="No such device or address")
    return _Input(operand, state.fs.text(node))


def lines_of(text: str) -> list[str]:
    """Lines split on "\\n" only; a missing final newline still ends a line."""
    if not text:
        return []
    parts = text.split("\n")
    if parts[-1] == "":
        parts.pop()
    return parts


def _emit_lines(out: Out, lines: list[str]) -> None:
    if lines:
        out.out("\n".join(lines) + "\n")


# --- sort ------------------------------------------------------------------------------

_SORT_SPEC = _Spec(
    prog="sort",
    usage="Usage: sort [OPTION]... [FILE]...",
    flags="bdfghiMnRrVcCmsuz",
    valued="ktoST",
    longs={
        "batch-size": ("batch-size", True),
        "buffer-size": ("S", True),
        "check": ("c", False),
        "check-silent": ("C", False),
        "compress-program": ("compress-program", True),
        "debug": ("debug", False),
        "dictionary-order": ("d", False),
        "field-separator": ("t", True),
        "files0-from": ("files0-from", True),
        "general-numeric-sort": ("g", False),
        "help": ("help", False),
        "human-numeric-sort": ("h", False),
        "ignore-case": ("f", False),
        "ignore-leading-blanks": ("b", False),
        "ignore-nonprinting": ("i", False),
        "key": ("k", True),
        "merge": ("m", False),
        "month-sort": ("M", False),
        "numeric-sort": ("n", False),
        "output": ("o", True),
        "parallel": ("parallel", True),
        "random-sort": ("R", False),
        "random-source": ("random-source", True),
        "reverse": ("r", False),
        "sort": ("sort", True),
        "stable": ("s", False),
        "temporary-directory": ("T", True),
        "unique": ("u", False),
        "version": ("version", False),
        "version-sort": ("V", False),
        "zero-terminated": ("z", False),
    },
    value_names={
        "k": "--key <key>",  # ref
        "t": "--field-separator <field-separator>",  # ref
        "o": "--output <FILENAME>",  # ref
    },
    unexpected_status=2,  # ref
    missing_status=1,  # ref
    unhandled=frozenset("dgiMRz")
    | {"debug", "files0-from", "compress-program"}
    | {"random-source", "sort"},
)

_ORDERINGS = frozenset("nhV")
_KEY_OPTIONS = "bdfgiMhnRrV"


class _SortError(Exception):
    """sort: <message>, exit status 2."""


@dataclass
class _Key:
    field1: int
    char1: int
    field2: int | None  # None: end of line
    char2: int  # 0: end of field2
    opts: set[str]
    blank_end: bool = False


def _key_number(text: str, after: str) -> tuple[int, str]:
    m = re.match(r"\d+", text)
    if not m:
        where = "at field start" if after == "" else f"after '{after}'"
        raise _SortError(f"invalid number {where}: invalid count at start of '{text}'")
    return int(m.group()), text[m.end() :]


def _parse_key(spec: str) -> _Key:
    def position(text: str, first: bool) -> tuple[int, int, str]:
        number, rest = _key_number(text, "" if first else ",")
        char = 0 if not first else 1
        if rest.startswith("."):
            char, rest = _key_number(rest[1:], ".")
            if first and char == 0:
                raise _SortError(f"character offset is zero: invalid field specification '{spec}'")
        if number == 0:
            raise _SortError(f"field number is zero: invalid field specification '{spec}'")
        if any(c not in _KEY_OPTIONS for c in rest):
            raise _SortError(f"stray character in field spec: invalid field specification '{spec}'")
        return number, char, rest

    first, _, second = spec.partition(",")
    f1, c1, o1 = position(first, True)
    key = _Key(f1, c1, None, 0, set(o1))
    if second:
        f2, c2, o2 = position(second, False)
        key.field2, key.char2 = f2, c2
        key.opts |= set(o2)
        key.blank_end = "b" in o2
    if key.opts & set("dgiMR"):
        raise Unhandled
    return key


def _field_starts(line: str, sep: str | None) -> list[tuple[int, int]]:
    """(start, end) of every field; without -t a field includes its leading blanks."""
    if sep is not None:
        bounds, start = [], 0
        while True:
            index = line.find(sep, start)
            if index == -1:
                bounds.append((start, len(line)))
                return bounds
            bounds.append((start, index))
            start = index + len(sep)
    return [(m.start(), m.end()) for m in re.finditer(r"[ \t]*[^ \t]+", line)] or [(0, len(line))]


def _skip_blanks(line: str, index: int, end: int) -> int:
    while index < end and line[index] in " \t":
        index += 1
    return index


def _extract(line: str, key: _Key, sep: str | None, blanks: bool) -> str:
    fields = _field_starts(line, sep)
    if key.field1 > len(fields):
        return ""
    fstart, fend = fields[key.field1 - 1]
    start = _skip_blanks(line, fstart, fend) if blanks else fstart
    start = min(start + key.char1 - 1, fend)
    if key.field2 is None or key.field2 > len(fields):
        end = len(line)
    else:
        gstart, gend = fields[key.field2 - 1]
        if key.char2 == 0:
            end = gend
        else:
            base = _skip_blanks(line, gstart, gend) if key.blank_end or blanks else gstart
            end = min(base + key.char2, gend)
    return line[start:end] if end > start else ""


def collate_key(text: str, *, fold: bool = False) -> tuple[str, str, str]:
    """Approximate en_US.UTF-8 collation (see module doc)."""
    alnum = [c for c in text if c.isalnum()]
    primary = "".join(c.lower() for c in alnum)
    tertiary = "" if fold else "".join("1" if c.isupper() else "0" for c in alnum)
    quaternary = "".join(c for c in text if not c.isalnum())
    return primary, tertiary, quaternary


_NUMBER = re.compile(r"[ \t]*(-?)(\d*)(?:\.(\d*))?")


def _number_match(text: str) -> re.Match[str]:
    m = _NUMBER.match(text)
    if m is None:  # cannot happen: every part of the pattern is optional
        raise Unhandled
    return m


def _numeric(text: str) -> Decimal:
    m = _number_match(text)
    sign, whole, frac = m.group(1), m.group(2), m.group(3) or ""
    if not whole and not frac:
        return Decimal(0)
    try:
        return Decimal(f"{sign}{whole or '0'}.{frac or '0'}")
    except InvalidOperation:
        return Decimal(0)


_SUFFIXES = "KMGTPEZYRQ"


def _human(text: str) -> tuple[int, int, Decimal]:
    value = _numeric(text)
    m = _number_match(text)
    suffix = text[m.end() : m.end() + 1].upper()
    rank = _SUFFIXES.index(suffix) + 1 if suffix and suffix in _SUFFIXES else 0
    if value == 0:
        return 0, 0, value
    sign = 1 if value > 0 else -1
    return sign, rank * sign, value


def _version(text: str) -> tuple[tuple[int, ...], ...]:
    """GNU filevercmp-like: digit runs numerically, other runs char by char."""
    parts: list[tuple[int, ...]] = []
    for m in re.finditer(r"(\d+)|(\D+)", text):
        if m.group(1) is not None:
            parts.append((0, int(m.group(1))))
        else:
            weights = []
            for c in m.group(2):
                if c == "~":
                    weights.append(-1)
                elif c.isalpha():
                    weights.append(ord(c))
                else:
                    weights.append(ord(c) + 0x110000)
            parts.append((1, *weights, 0))
    return tuple(parts)


def _key_function(opts: set[str]) -> Callable[[str], object]:
    if "n" in opts:
        return _numeric
    if "h" in opts:
        return _human
    if "V" in opts:
        return _version
    fold = "f" in opts
    return lambda text: collate_key(text, fold=fold)


def sort(state: ShellState, args: list[str], out: Out) -> int:
    return _run(state, _SORT_SPEC, args, out, lambda o, a: _sort(state, o, a, out))


def _sort(state: ShellState, opts: list[tuple[str, str]], operands: list[str], out: Out) -> int:
    flags = {k for k, _ in opts if len(k) == 1 and k in _SORT_SPEC.flags}
    keys_text = [v for k, v in opts if k == "k"]
    separators = [v for k, v in opts if k == "t"]
    outputs = [v for k, v in opts if k == "o"]
    try:
        if separators:
            sep = separators[-1]
            if sep == "\\0":
                raise Unhandled
            if len(sep) != 1:
                out.err(
                    f"sort: separator must be exactly one character long: '{sep}'\n"
                    "Try 'sort --help' for more information.\n"
                )
                return 2
        keys = [_parse_key(text) for text in keys_text]
    except _SortError as exc:
        out.err(f"sort: {exc}\n")
        return 2
    if len(flags & _ORDERINGS) > 1:
        letters = "".join(c for c in "hnV" if c in flags)
        out.err(f"sort: options '-{letters}' are incompatible\n")  # ref
        return 2
    if any(len(k.opts & _ORDERINGS) > 1 for k in keys):
        raise Unhandled  # per-key text not measured
    check = "c" if "c" in flags else ("C" if "C" in flags else "")
    if check and (len(operands) > 1 or outputs):
        raise Unhandled
    sep = separators[-1] if separators else None
    global_opts = flags & set("bfhnrV")
    reverse = "r" in flags
    unique = "u" in flags
    stable = "s" in flags or unique

    inputs = [_read(state, operand, out) for operand in operands or ["-"]]
    for item in inputs:
        if item.text is None:
            if item.is_dir:
                out.err("sort: Is a directory (os error 21)\n")  # ref
            else:
                out.err(f"sort: cannot read: {item.name}: {item.reason}\n")  # ref
            return 2

    if not keys:
        keys = [_Key(1, 1, None, 0, set())]
        whole_line = True
    else:
        whole_line = False
    plans = []
    for key in keys:
        own = key.opts or global_opts  # a key with options of its own ignores the global ones
        blanks = "b" in own
        plans.append((key, _key_function(own), "r" in own, blanks))

    def key_values(line: str) -> list[object]:
        values = []
        for key, function, _, blanks in plans:
            text = line if whole_line and not blanks else _extract(line, key, sep, blanks)
            values.append(function(text))
        return values

    def compare(a: tuple[list[object], str], b: tuple[list[object], str]) -> int:
        for (_, _, key_reverse, _), x, y in zip(plans, a[0], b[0], strict=True):
            result = (x > y) - (x < y)  # type: ignore[operator]
            if result:
                return -result if key_reverse else result
        if stable:
            return 0
        x_bytes = a[1].encode("utf-8", "surrogateescape")
        y_bytes = b[1].encode("utf-8", "surrogateescape")
        result = (x_bytes > y_bytes) - (x_bytes < y_bytes)
        return -result if reverse else result

    if check:
        for item in inputs:
            lines = lines_of(item.text or "")
            decorated = [(key_values(line), line) for line in lines]
            for index in range(1, len(decorated)):
                result = compare(decorated[index - 1], decorated[index])
                if result > 0 or (unique and result == 0):
                    if check == "c":
                        out.err(f"sort: {item.name}:{index + 1}: disorder: {lines[index]}\n")
                    return 1
        return 0

    sort_key = functools.cmp_to_key(compare)
    if "m" in flags:  # merge: inputs are taken as already sorted (ref: no re-sorting)
        runs = [[(key_values(line), line) for line in lines_of(i.text or "")] for i in inputs]
        decorated = list(heapq.merge(*runs, key=sort_key))
    else:
        lines = [line for item in inputs for line in lines_of(item.text or "")]
        decorated = [(key_values(line), line) for line in lines]
        decorated.sort(key=sort_key)
    if unique:
        kept: list[tuple[list[object], str]] = []
        for entry in decorated:
            if not kept or compare(kept[-1], entry) != 0:
                kept.append(entry)
        decorated = kept
    result_lines = [line for _, line in decorated]
    if outputs:
        target = outputs[-1]
        data = ("\n".join(result_lines) + "\n" if result_lines else "").encode(
            "utf-8", "surrogateescape"
        )
        try:
            state.fs.write_file(
                normalize(target, state.cwd), data, uid=state.uid, gids=state.gids, append=False
            )
        except FSError:
            raise Unhandled from None  # uutils' open error text: not measured
        return 0
    _emit_lines(out, result_lines)
    return 0


# --- uniq ------------------------------------------------------------------------------

_UNIQ_SPEC = _Spec(
    prog="uniq",
    usage="Usage: uniq [OPTION]... [INPUT [OUTPUT]]",
    flags="cdDiuz",
    valued="fsw",
    longs={
        "all-repeated": ("all-repeated", False),
        "check-chars": ("w", True),
        "count": ("c", False),
        "group": ("group", False),
        "help": ("help", False),
        "ignore-case": ("i", False),
        "repeated": ("d", False),
        "skip-chars": ("s", True),
        "skip-fields": ("f", True),
        "unique": ("u", False),
        "version": ("version", False),
        "zero-terminated": ("z", False),
    },
    value_names={"f": "--skip-fields <N>"},  # ref
    unhandled=frozenset({"z", "group"}),
)


def uniq(state: ShellState, args: list[str], out: Out) -> int:
    return _run(state, _UNIQ_SPEC, args, out, lambda o, a: _uniq(state, o, a, out))


def _uniq(state: ShellState, opts: list[tuple[str, str]], operands: list[str], out: Out) -> int:
    if len(operands) > 2:
        out.err(
            f"error: unexpected value '{operands[2]}' for '[files]...' found; no more were "
            f"expected\n\n{_UNIQ_SPEC.usage}\n\n{_FOOTER}"
        )  # ref
        return 1
    if len(operands) == 2:
        raise Unhandled  # writing OUTPUT: not modelled
    flags = {k for k, _ in opts}
    if "all-repeated" in flags:
        flags.add("D")
    if "c" in flags and "D" in flags:
        raise Unhandled
    numbers: dict[str, int] = {}
    names = {"f": "skip-fields", "s": "skip-chars", "w": "check-chars"}
    for key, value in opts:
        if key in names:
            if not (value.isascii() and value.isdigit()):
                # ref for check-chars; the other two follow the same pattern
                out.err(f"uniq: Invalid argument for {names[key]}: {value}\n")
                return 1
            numbers[key] = int(value)
    item = _read(state, operands[0] if operands else "-", out)
    if item.text is None:
        if item.is_dir:
            out.err("uniq: read error: Is a directory\n")  # ref
        else:
            out.err(f"uniq: Could not open {item.name}: {item.reason}\n")  # ref
        return 1
    skip_fields, skip_chars = numbers.get("f", 0), numbers.get("s", 0)
    width = numbers.get("w")
    fold = "i" in flags

    def compared(line: str) -> str:
        text = line
        if skip_fields:
            text = text[_skip_fields(text, skip_fields) :]
        text = text[skip_chars:]
        if width is not None:
            text = text[:width]
        return text.lower() if fold else text

    groups: list[list[str]] = []
    last: str | None = None
    for line in lines_of(item.text):
        key = compared(line)
        if groups and key == last:
            groups[-1].append(line)
        else:
            groups.append([line])
            last = key
    result: list[str] = []
    for group in groups:
        count = len(group)
        if ("d" in flags or "D" in flags) and count < 2:
            continue
        if "u" in flags and count > 1:
            continue
        if "D" in flags:
            result.extend(group)
            continue
        result.append(f"{count:>7} {group[0]}" if "c" in flags else group[0])  # ref width
    _emit_lines(out, result)
    return 0


# --- cut -------------------------------------------------------------------------------

_CUT_SPEC = _Spec(
    prog="cut",
    usage="Usage: cut OPTION... [FILE]...",
    flags="nszw",
    valued="bcdf",
    longs={
        "bytes": ("b", True),
        "characters": ("c", True),
        "complement": ("complement", False),
        "delimiter": ("d", True),
        "fields": ("f", True),
        "help": ("help", False),
        "no-partial": ("no-partial", False),
        "only-delimited": ("s", False),
        "output-delimiter": ("output-delimiter", True),
        "version": ("version", False),
        "zero-terminated": ("z", False),
    },
    value_names={
        "f": "--fields <LIST>",  # ref
        "c": "--characters <LIST>",  # ref
        "b": "--bytes <LIST>",  # ref
        "d": "--delimiter <DELIM>",  # ref
        "output-delimiter": "--output-delimiter <NEW_DELIM>",  # ref
    },
    unhandled=frozenset({"z", "w", "no-partial"}),
    literal_equals="d",
)


class _CutError(Exception):
    pass


def _parse_list(text: str) -> list[tuple[int, int | None]]:
    ranges: list[tuple[int, int | None]] = []
    for piece in text.split(","):
        m = re.fullmatch(r"(\d*)(-?)(\d*)", piece)
        if m is None or piece == "":
            raise _CutError(f"range '{piece}' was invalid: failed to parse range")
        low_text, dash, high_text = m.groups()
        if dash and not low_text and not high_text:
            raise _CutError(f"range '{piece}' was invalid: invalid range with no endpoint")
        low = int(low_text) if low_text else 1
        high = int(high_text) if high_text else (None if dash else low)
        if (low_text and low == 0) or (high is not None and high == 0):
            raise _CutError(
                f"range '{piece}' was invalid: fields and positions are numbered from 1"
            )
        if high is not None and high < low:
            raise _CutError(f"range '{piece}' was invalid: high end of range less than low end")
        ranges.append((low, high))
    return ranges


def _skip_fields(text: str, fields: int) -> int:
    """Where ``fields`` blank-separated fields end (blanks, then non-blanks, each)."""
    i, n = 0, len(text)
    for _ in range(min(fields, n)):
        j = i
        while j < n and text[j] in " \t":
            j += 1
        if j == n:
            break  # only blanks left: they are not a field
        while j < n and text[j] not in " \t":
            j += 1
        i = j
    return i


def _selected(ranges: list[tuple[int, int | None]], count: int, complement: bool) -> list[int]:
    """The 1-based positions LIST selects in a line of ``count`` fields/characters.

    Ranges are clipped and merged first, so the cost is the line's length, not
    ranges x length (an attacker can repeat a range thousands of times).
    """
    merged: list[list[int]] = []
    for low, high in sorted((lo, min(hi if hi is not None else count, count)) for lo, hi in ranges):
        if low > high:
            continue
        if merged and low <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], high)
        else:
            merged.append([low, high])
    if complement:
        chosen, start = [], 1
        for low, high in merged:
            chosen.extend(range(start, low))
            start = high + 1
        chosen.extend(range(start, count + 1))
        return chosen
    return [i for low, high in merged for i in range(low, high + 1)]


def _runs(indexes: list[int]) -> list[list[int]]:
    runs: list[list[int]] = []
    for index in indexes:
        if runs and runs[-1][-1] == index - 1:
            runs[-1].append(index)
        else:
            runs.append([index])
    return runs


def cut(state: ShellState, args: list[str], out: Out) -> int:
    return _run(state, _CUT_SPEC, args, out, lambda o, a: _cut(state, o, a, out))


def _cut(state: ShellState, opts: list[tuple[str, str]], operands: list[str], out: Out) -> int:
    values: dict[str, str] = {}
    for key, value in opts:
        values[key] = value
    modes = [m for m in "bcf" if m in values]
    if not modes:
        out.err("cut: invalid usage: expects one of --fields (-f), --chars (-c) or --bytes (-b)\n")
        return 1
    if len(modes) > 1:
        out.err(
            "cut: invalid usage: expects no more than one of --fields (-f), --chars (-c) "
            "or --bytes (-b)\n"
        )  # ref
        return 1
    mode = modes[0]
    try:
        ranges = _parse_list(values[mode])
    except _CutError as exc:
        out.err(f"cut: {exc}\n")  # ref
        return 1
    if mode != "f":
        for key, long in (("d", "delimiter"), ("s", "only-delimited")):
            if key in values:
                out.err(
                    f"cut: invalid input: The '--{long}' ('-{key}') option can only be used "
                    "when printing a sequence of fields\n"
                )  # ref
                return 1
    delimiter = values.get("d", "\t")
    if delimiter == "":
        delimiter = "\0"  # ref: -d '' delimits on NUL
    if len(delimiter) != 1:
        out.err("cut: the delimiter must be a single character\n")  # ref
        return 1
    complement = "complement" in values
    out_delim = values.get("output-delimiter")
    only_delimited = "s" in values

    status = 0
    for operand in operands or ["-"]:
        item = _read(state, operand, out)
        if item.text is None:
            out.err(f"cut: {item.name}: {item.reason}\n")  # ref
            status = 1
            continue
        result: list[str] = []
        for line in lines_of(item.text):
            if mode == "f":
                if delimiter not in line:
                    if not only_delimited:
                        result.append(line)
                    continue
                fields = line.split(delimiter)
                chosen = _selected(ranges, len(fields), complement)
                joiner = delimiter if out_delim is None else out_delim
                result.append(joiner.join(fields[i - 1] for i in chosen))
                continue
            if mode == "b":
                data = line.encode("utf-8", "surrogateescape")
                chosen = _selected(ranges, len(data), complement)
                pieces = [
                    bytes(data[i - 1] for i in run).decode("utf-8", "replace")
                    for run in _runs(chosen)
                ]
            else:
                chosen = _selected(ranges, len(line), complement)
                pieces = ["".join(line[i - 1] for i in run) for run in _runs(chosen)]
            result.append((out_delim or "").join(pieces))
        _emit_lines(out, result)
    return status


# --- tr --------------------------------------------------------------------------------

_TR_SPEC = _Spec(
    prog="tr",
    usage="Usage: tr [OPTION]... SET1 [SET2]",
    flags="cCdst",
    valued="",
    longs={
        "complement": ("c", False),
        "delete": ("d", False),
        "help": ("help", False),
        "squeeze-repeats": ("s", False),
        "truncate-set": ("t", False),
        "version": ("version", False),
    },
    value_names={},
)
_TRY_TR = "Try 'tr --help' for more information.\n"

_TR_CLASSES: dict[str, list[int]] = {
    "alnum": [*range(48, 58), *range(65, 91), *range(97, 123)],
    "alpha": [*range(65, 91), *range(97, 123)],
    "blank": [9, 32],
    "cntrl": [*range(0, 32), 127],
    "digit": list(range(48, 58)),
    "graph": list(range(33, 127)),
    "lower": list(range(97, 123)),
    "print": list(range(32, 127)),
    "punct": [c for c in range(33, 127) if not chr(c).isalnum()],
    "space": [9, 10, 11, 12, 13, 32],
    "upper": list(range(65, 91)),
    "xdigit": [*range(48, 58), *range(65, 71), *range(97, 103)],
}
_TR_ESCAPES = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92}


class _TrError(Exception):
    pass


@dataclass
class _Element:
    kind: str  # "char", "class", "repeat"
    values: list[int]
    name: str = ""  # class name
    count: int | None = None  # repeat: None = fill ([c*])


def _tr_unescape(data: bytes, warnings: list[str]) -> list[tuple[int, bool]]:
    """Bytes of a set with escapes resolved: (byte, was escaped)."""
    result: list[tuple[int, bool]] = []
    i = 0
    while i < len(data):
        b = data[i]
        if b != 92:  # backslash
            result.append((b, False))
            i += 1
            continue
        if i + 1 >= len(data):
            warnings.append(
                "tr: warning: an unescaped backslash at end of string is not portable\n"
            )
            result.append((92, False))
            i += 1
            continue
        nxt = chr(data[i + 1])
        m = re.match(rb"[0-7]{1,3}", data[i + 1 : i + 4])
        if m:
            digits = m.group()
            if int(digits, 8) > 0o377:
                digits = digits[:2]
            result.append((int(digits, 8), True))
            i += 1 + len(digits)
            continue
        result.append((_TR_ESCAPES.get(nxt, data[i + 1]), True))
        i += 2
    return result


def _tr_parse(text: str, first: bool, warnings: list[str]) -> list[_Element]:
    raw = text.encode("utf-8", "surrogateescape")
    chars = _tr_unescape(raw, warnings)
    elements: list[_Element] = []
    i = 0

    def literal(at: int) -> bool:
        return at < len(chars) and not chars[at][1]

    while i < len(chars):
        b, escaped = chars[i]
        if b == 91 and not escaped:  # "["
            rest = bytes(c for c, _ in chars[i:])
            m = re.match(rb"\[:([a-z]*):\]", rest)
            if m:
                name = m.group(1).decode()
                if name not in _TR_CLASSES:
                    raise _TrError(f"invalid character class '{name}'")
                elements.append(_Element("class", list(_TR_CLASSES[name]), name=name))
                i += m.end()
                continue
            m = re.match(rb"\[=(.)=\]", rest, re.DOTALL)
            if m:
                elements.append(_Element("char", [m.group(1)[0]]))
                i += m.end()
                continue
            if i + 2 < len(chars) and chars[i + 2][0] == 42 and literal(i + 2):  # "[c*n]"
                m = re.match(rb"\[.\*(\d*)\]", rest, re.DOTALL)
                if m:
                    if first:
                        raise _TrError("the [c*] repeat construct may not appear in string1")
                    digits = m.group(1).decode()
                    try:
                        count = int(digits, 8 if digits.startswith("0") else 10) if digits else None
                    except ValueError:  # "08", thousands of digits: error text not measured
                        raise Unhandled from None
                    if count is not None:
                        # only the first len(set1) values of set2 matter; set1 is shorter
                        # than this (an argument is at most a few KB, a range 256 values)
                        count = min(count, MAX_REPEAT)
                    if count == 0:
                        count = None
                    elements.append(_Element("repeat", [chars[i + 1][0]], count=count))
                    i += m.end()
                    continue
        if i + 2 < len(chars) and chars[i + 1][0] == 45 and literal(i + 1):  # "a-z"
            low, high = b, chars[i + 2][0]
            if high < low:
                shown = bytes([low, 45, high]).decode("utf-8", "replace")
                raise _TrError(
                    f"range-endpoints of '{shown}' are in reverse collating sequence order"
                )
            elements.append(_Element("char", list(range(low, high + 1))))
            i += 3
            continue
        elements.append(_Element("char", [b]))
        i += 1
    return elements


def _flatten(elements: list[_Element]) -> list[int]:
    """The values of a set in order (set1, or set2 as a delete/squeeze set)."""
    values: list[int] = []
    for e in elements:
        values.extend(e.values * (e.count or 1))
        if len(values) > MAX_SET_VALUES:
            raise Unhandled  # a set this long is not a command anyone types
    return values


def _distinct(elements: list[_Element]) -> set[int]:
    """The byte values of a set (repeat counts do not matter): at most 256."""
    return {v for e in elements for v in e.values}


def tr(state: ShellState, args: list[str], out: Out) -> int:
    return _run(state, _TR_SPEC, args, out, lambda o, a: _tr(o, a, out))


def _tr(opts: list[tuple[str, str]], sets: list[str], out: Out) -> int:
    flags = {k for k, _ in opts}
    complement = bool(flags & {"c", "C"})
    delete, squeeze, truncate = "d" in flags, "s" in flags, "t" in flags
    if not sets:
        out.err(f"tr: missing operand\n{_TRY_TR}")  # ref
        return 1
    translating = not delete and not (squeeze and len(sets) == 1)
    if delete and squeeze and len(sets) == 1:
        out.err(
            f"tr: missing operand after '{sets[0]}'\n"
            f"Two strings must be given when deleting and squeezing.\n{_TRY_TR}"
        )  # ref
        return 1
    if translating and len(sets) == 1:
        out.err(
            f"tr: missing operand after '{sets[0]}'\n"
            f"Two strings must be given when translating.\n{_TRY_TR}"
        )  # ref
        return 1
    if delete and not squeeze and len(sets) > 1:
        out.err(
            f"tr: extra operand '{sets[1]}'\n"
            f"Only one string may be given when deleting without squeezing repeats.\n{_TRY_TR}"
        )  # ref
        return 1
    if len(sets) > 2:
        out.err(f"tr: extra operand '{sets[2]}'\n{_TRY_TR}")  # ref
        return 1
    warnings: list[str] = []
    try:
        set1 = _tr_parse(sets[0], True, warnings)
        set2 = _tr_parse(sets[1], False, warnings) if len(sets) > 1 else None
        table, deleted, squeezed = _tr_tables(set1, set2, complement, delete, squeeze, truncate)
    except _TrError as exc:
        for warning in warnings:
            out.err(warning)
        out.err(f"tr: {exc}\n")  # ref
        return 1
    for warning in warnings:
        out.err(warning)
    data = (out.stdin or "").encode("utf-8", "surrogateescape")
    data = data.translate(table, bytes(deleted))
    if squeezed:
        result = bytearray()
        last = -1
        for b in data:
            if b == last and b in squeezed:
                continue
            result.append(b)
            last = b
        data = bytes(result)
    out.out(data.decode("utf-8", "surrogateescape"))
    return 0


def _tr_tables(
    set1: list[_Element],
    set2: list[_Element] | None,
    complement: bool,
    delete: bool,
    squeeze: bool,
    truncate: bool,
) -> tuple[bytes, set[int], set[int]]:
    """(translation table, bytes to delete, bytes to squeeze)."""
    identity = bytes(range(256))
    values1 = _flatten(set1)
    if complement:
        present = set(values1)
        values1 = [b for b in range(256) if b not in present]
    if delete:
        squeezed = _distinct(set2) if (squeeze and set2 is not None) else set()
        return identity, set(values1), squeezed
    if set2 is None:  # -s SET1
        return identity, set(), set(values1)
    _check_classes(set1, set2)
    fixed = sum(
        len(e.values) * (e.count or 1) for e in set2 if not (e.kind == "repeat" and e.count is None)
    )
    values2: list[int] = []
    needed = len(values1)  # values of set2 past set1's length are never used
    for element in set2:
        if len(values2) >= needed:
            break
        if element.kind == "repeat" and element.count is None:
            values2.extend(element.values * max(0, len(values1) - fixed))
        elif element.kind == "repeat":
            values2.extend(element.values * min(element.count or 1, needed - len(values2)))
        else:
            values2.extend(element.values)
    if truncate:
        values1 = values1[: len(values2)]
    elif not values2:
        if values1:
            raise _TrError("when not truncating set1, string2 must be non-empty")
    elif len(values2) < len(values1):
        values2 += [values2[-1]] * (len(values1) - len(values2))
    mapping = list(range(256))
    for source, target in zip(values1, values2, strict=False):
        mapping[source] = target
    table = bytes(mapping) if mapping != list(identity) else identity
    return table, set(), _distinct(set2) if squeeze else set()


def _check_classes(set1: list[_Element], set2: list[_Element]) -> None:
    offsets1: dict[int, str] = {}
    offset = 0
    for element in set1:
        if element.kind == "class":
            offsets1[offset] = element.name
        offset += len(element.values)
    offset = 0
    for element in set2:
        if element.kind == "class":
            if element.name not in ("upper", "lower"):
                raise _TrError(
                    "when translating, the only character classes that may appear in set2 are "
                    "'upper' and 'lower'"
                )  # ref
            if offsets1.get(offset) not in ("upper", "lower"):
                raise _TrError(
                    "when translating, every 'upper'/'lower' in set2 must be matched by a "
                    "'upper'/'lower' in the same position in set1"
                )  # ref
        offset += len(element.values) * (element.count or 1)
