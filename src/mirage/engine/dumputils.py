"""od, xxd and strings on the virtual file system (docs/SPEC.md §11 M7b addition): an
empty answer from them gives the honeypot away.

Output measured on ref-ubuntu (uutils od 0.10.0, xxd 2025-11-26, GNU strings 2.46;
2026-12-23): tests/data/dump_ref.json holds the measured cases, compared byte for byte.
What was not measured raises ``Unhandled`` before anything is written, and so does a
binary whose contents the persona does not have (``strings /bin/ls``).
"""

from __future__ import annotations

import errno
import hashlib
import re
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from mirage.engine import clap
from mirage.engine.handlers import Unhandled
from mirage.engine.state import MAX_OUTPUT_CHARS, Out, ShellState, spend
from mirage.engine.vfs import FSError, SessionFS, lookup_operand, normalize
from mirage.models import EventId

MAX_DEVICE_BYTES = 1 << 16  # read from /dev/zero or /dev/urandom with a count
ROW_COST = 128  # of MAX_LINE_BYTES per row, also one collapsed into ``*``
MAX_ROW = 4096  # bytes per output row (od -w)
DECODED_LOG_CHARS = 1024
_NUMBER = re.compile(r"(0[xX][0-9a-fA-F]{1,15}|[0-9]{1,18})([bKkM]?)")
_SUFFIXES = {"": 1, "b": 512, "k": 1024, "K": 1024, "M": 1 << 20}


def read_bytes(state: ShellState, operand: str, limit: int | None = None) -> bytes:
    """A file's bytes (``limit``: no more are needed), or FSError as open/read give it."""
    path, node = lookup_operand(state.fs, operand, state.cwd)
    if node.is_dir:
        raise FSError(errno.EISDIR, operand)
    if not SessionFS.allowed(node, state.uid, state.gids, 4):
        raise FSError(errno.EACCES, operand)
    if node.kind == "char":
        if path == "/dev/null":
            return b""
        if limit is None or limit > MAX_DEVICE_BYTES:
            raise Unhandled  # never ends
        spend(state, limit)
        if path == "/dev/zero":
            return bytes(limit)
        if path in ("/dev/urandom", "/dev/random"):
            return secrets.token_bytes(limit)
        raise Unhandled
    if node.kind == "sock":
        raise FSError(errno.ENXIO, operand)
    if (node.size or 0) > len(node.data):
        raise Unhandled  # a binary the persona gives only a size: its bytes are unknown
    data = state.fs.text(node).encode("utf-8", "surrogateescape") if node.dynamic else node.data
    data = data if limit is None else data[:limit]
    spend(state, len(data))
    return data


def _stdin(state: ShellState, out: Out) -> bytes:
    data = (out.stdin or "").encode("utf-8", "surrogateescape")
    spend(state, len(data))
    return data


def _capped(rows: Iterator[str]) -> str:
    """The rows joined, up to what Out keeps."""
    parts: list[str] = []
    size = 0
    for row in rows:
        parts.append(row)
        size += len(row)
        if size >= MAX_OUTPUT_CHARS:
            break
    return "".join(parts)


# --- od (uutils) ------------------------------------------------------------------------

_C_ESCAPES = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}
_A_NAMES = [
    *("nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl", "vt", "ff"),
    *("cr", "so", "si", "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", "em"),
    *("sub", "esc", "fs", "gs", "rs", "us", "sp"),
]
# characters of one item with its leading space, by type and bytes
_WIDTHS = {
    "x1": 3, "x2": 5, "x4": 9, "x8": 17, "o1": 4, "o2": 7, "o4": 12, "o8": 23,
    "u1": 4, "u2": 6, "u4": 11, "u8": 21, "d1": 5, "d2": 7, "d4": 12, "d8": 21, "a": 4, "c": 4,
}  # fmt: skip
_OD_FLAGS = {"a": "a", "b": "o1", "c": "c", "d": "u2", "D": "u4", "h": "x2", "x": "x2",
             "H": "x4", "X": "x4", "o": "o2", "O": "o4", "s": "d2", "i": "d4",
             "l": "d8", "L": "d8"}  # fmt: skip
_OD_LONG = {"address-radix": "A", "read-bytes": "N", "skip-bytes": "j", "format": "t",
            "width": "w", "output-duplicates": "v"}  # fmt: skip
_OD_VALUE_NAMES = {"A": "--address-radix <RADIX>", "t": "--format <TYPE>"}
_TYPE = re.compile(r"([a-z])([0-9]{1,9}|[CSIL])?(z?)")
_SIZES = {"C": "1", "S": "2", "I": "4", "L": "8", "": "4", None: "4"}
_RADIX = {"o": (7, "o"), "d": (7, "d"), "x": (6, "x"), "n": (0, "")}


class _Failed(Exception):
    """An error text to print (status 1)."""


@dataclass
class _Od:
    formats: list[tuple[str, bool]] = field(default_factory=list)  # (type, z)
    radix: str = "o"
    limit: int | None = None
    skip: int = 0
    width: int = 16
    duplicates: bool = False
    operands: list[str] = field(default_factory=list)


def _od_number(name: str, value: str) -> int:
    match = _NUMBER.fullmatch(value)
    if match is None:
        if re.fullmatch(r"[a-z]+", value):
            raise _Failed(f"od: invalid -{name} argument '{value}'\n")
        raise Unhandled
    digits = match[1]
    base = 16 if digits[:2] in ("0x", "0X") else 8 if len(digits) > 1 and digits[0] == "0" else 10
    try:
        return int(digits, base) * _SUFFIXES[match[2]]
    except ValueError:
        raise Unhandled from None


def _od_types(value: str) -> list[tuple[str, bool]]:
    types = []
    end = 0
    while end < len(value):
        letter = value[end]
        if letter == "f":
            raise Unhandled  # floating point
        if letter not in "acxoud":
            raise _Failed(f"od: unexpected char '{letter}' in format specification '{value}'\n")
        match = _TYPE.match(value, end)
        size = match[2] if match is not None else ""
        end = match.end() if match is not None else end + 1
        if letter in "ac":
            if size:
                raise Unhandled
            types.append((letter, bool(match and match[3])))
            continue
        size = _SIZES.get(size, size)
        if size not in ("1", "2", "4", "8"):
            raise _Failed(f"od: invalid size '{size}' in format specification '{value}'\n")
        types.append((letter + size, bool(match and match[3])))
    if not types:
        raise Unhandled
    return types


def _od_set(opts: _Od, letter: str, value: str) -> None:
    if letter == "A":
        if value not in _RADIX:
            raise _Failed(f"od: Radix must be one of [o, d, x, n], got: {value}\n")
        opts.radix = value
    elif letter == "N":
        opts.limit = _od_number("N", value)
    elif letter == "j":
        opts.skip = _od_number("j", value)
    elif letter == "t":
        opts.formats += _od_types(value)
    else:
        opts.width = _od_number("w", value)
        if opts.width == 0:
            raise _Failed(f"od: invalid -w argument '{value}'\n")


def _od_parse(argv: list[str]) -> _Od:
    opts = _Od()
    args = iter(argv)
    for arg in args:
        if arg == "--":
            opts.operands.extend(args)
        elif arg.startswith("--"):
            name, sep, value = arg[2:].partition("=")
            letter = _OD_LONG.get(name)
            if name in ("help", "version", "strings", "endian", "traditional") or (
                letter == "w" and not sep
            ):
                raise Unhandled
            if letter is None:
                raise _Failed(clap.unexpected_argument("od", arg))
            if letter == "v":
                opts.duplicates = True
                continue
            _od_set(opts, letter, value if sep else _od_value(letter, args))
        elif arg.startswith("-") and len(arg) > 1:
            for index, letter in enumerate(arg[1:], start=2):
                if letter == "v":
                    opts.duplicates = True
                elif letter in _OD_FLAGS:
                    opts.formats.append((_OD_FLAGS[letter], False))
                elif letter in "ANjtw":
                    _od_set(opts, letter, arg[index:] or _od_value(letter, args))
                    break
                elif letter in "SefFI":
                    raise Unhandled  # strings, floating point
                else:
                    raise _Failed(clap.unexpected_argument("od", f"-{letter}"))
        elif arg.startswith("+"):
            raise Unhandled  # the traditional offset
        else:
            opts.operands.append(arg)
    opts.formats = opts.formats or [("o2", False)]
    sizes = [_item_size(name) for name, _ in opts.formats]
    if opts.width > MAX_ROW or any(opts.width % size for size in sizes):
        raise Unhandled
    if len(opts.formats) > 1 and any(z for _, z in opts.formats):
        raise Unhandled
    return opts


def _od_value(letter: str, args: Iterator[str]) -> str:
    value = next(args, None)
    if value is None:
        if letter not in _OD_VALUE_NAMES:
            raise Unhandled
        raise _Failed(
            f"error: a value is required for '{_OD_VALUE_NAMES[letter]}' but none was "
            "supplied\n\nFor more information, try '--help'.\n"
        )
    return value


def _item_size(name: str) -> int:
    return int(name[1:] or 1)


def _od_char(byte: int) -> str:
    """-c: C escapes, ASCII characters, else octal (UTF-8 too, in every locale)."""
    return _C_ESCAPES.get(byte) or (chr(byte) if 32 <= byte < 127 else f"{byte:03o}")


def _od_items(name: str, row: bytes) -> list[str]:
    if name == "c":
        return [_od_char(b) for b in row]
    if name == "a":
        return [
            _A_NAMES[b & 127] if b & 127 <= 32 else "del" if b & 127 == 127 else chr(b & 127)
            for b in row
        ]
    size = _item_size(name)
    items = []
    for at in range(0, len(row), size):  # the last item is filled with zero bytes
        value = int.from_bytes(
            row[at : at + size].ljust(size, b"\0"), "little", signed=name[0] == "d"
        )
        if name[0] == "x":
            items.append(f"{value:0{size * 2}x}")
        elif name[0] == "o":
            items.append(f"{value:0{_WIDTHS[name] - 1}o}")
        else:
            items.append(str(value))
    return items


def _od_widths(formats: list[tuple[str, bool]]) -> dict[str, list[int]]:
    """Characters of each item in a block (the bytes of the largest type), so that the
    lines of several types stay aligned; the first item of a block gets an odd space."""
    block = max(_item_size(name) for name, _ in formats)
    wide = max(_WIDTHS[name] * (block // _item_size(name)) for name, _ in formats)
    result = {}
    for name, _ in formats:
        count = block // _item_size(name)
        extra = wide - _WIDTHS[name] * count
        share, rest = divmod(extra, count)
        if rest and count != 2:
            raise Unhandled  # how it is spread was not measured
        result[name] = [_WIDTHS[name] + share + (rest if i == 0 else 0) for i in range(count)]
    return result


def _od_rows(state: ShellState, opts: _Od, data: bytes, base: int, finished: bool) -> Iterator[str]:
    digits, kind = _RADIX[opts.radix]
    widths = _od_widths(opts.formats)

    def address(offset: int) -> str:
        return f"{offset:0{digits}{kind}}" if kind else ""

    previous: bytes | None = None
    starred = False
    for start in range(0, len(data), opts.width):
        spend(state, ROW_COST)
        end = min(start + opts.width, len(data))
        row = data[start:end]
        if row == previous and not opts.duplicates and end - start == opts.width:
            if not starred:
                yield "*\n"
            starred = True
            continue
        previous, starred = row, False
        for index, (name, printable) in enumerate(opts.formats):
            columns = widths[name]
            items = _od_items(name, row)
            text = "".join(f"{x:>{columns[i % len(columns)]}}" for i, x in enumerate(items))
            if printable:
                full = opts.width // _item_size(name) * _WIDTHS[name]
                shown = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
                text = f"{text:<{full}}  >{shown}<"
            yield (address(base + start) if index == 0 else " " * digits) + text + "\n"
    if finished and kind:
        yield address(base + len(data)) + "\n"


def od(state: ShellState, argv: list[str], out: Out) -> int:
    try:
        opts = _od_parse(argv)
        _od_widths(opts.formats)
    except _Failed as exc:
        out.err(str(exc))
        return 1
    wanted = None if opts.limit is None else opts.skip + opts.limit
    data = b""
    errors: list[str] = []
    for operand in opts.operands or ["-"]:
        if wanted is not None and len(data) >= wanted > 0:
            break
        try:
            left = None if wanted is None else wanted - len(data)
            data += (
                _stdin(state, out)[:left] if operand == "-" else read_bytes(state, operand, left)
            )
        except FSError as exc:
            errors.append(f"od: {operand}: {exc.message}\n")
    if opts.skip > len(data):
        out.err("".join(errors) or "od: tried to skip past end of input\n")
        return 1
    text = _capped(_od_rows(state, opts, data[opts.skip :], opts.skip, not errors))
    out.err("".join(errors))
    out.out(text)
    return 1 if errors else 0


# --- xxd ----------------------------------------------------------------------------------

_XXD_VALUES = {"-c": "c", "-cols": "c", "-g": "g", "-groupsize": "g", "-l": "l", "-len": "l",
               "-s": "s", "-seek": "s", "-o": "o", "-R": "R"}  # fmt: skip
_XXD_FLAGS = {"-p": "p", "-ps": "p", "-plain": "p", "-postscript": "p", "-u": "u", "-b": "b",
              "-bits": "b", "-i": "i", "-include": "i", "-a": "a", "-autoskip": "a", "-d": "d",
              "-r": "r", "-revert": "r", "-C": "C", "-capitalize": "C"}  # fmt: skip
_C_NUMBER = re.compile(r"[+-]?(?:0[xX][0-9a-fA-F]{1,15}|[0-9]{1,18})")
_DUMP_ROW = re.compile(r"\s*([0-9a-fA-F]+):\s?((?:[0-9a-fA-F]{2,}\s?)+)")


def _strtol(text: str) -> int:
    match = _C_NUMBER.match(text)
    if match is None:
        return 0  # strtol: no digits
    if match.end() != len(text):
        raise Unhandled
    digits = match[0].lstrip("+-")
    if len(digits) > 1 and digits[0] == "0" and digits[1] not in "xX":
        raise Unhandled  # octal
    return int(match[0], 16 if digits[:2] in ("0x", "0X") else 10)


def _xxd_parse(argv: list[str]) -> tuple[set[str], dict[str, str], list[str]]:
    flags: set[str] = set()
    values: dict[str, str] = {}
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--":
            index += 1
            break
        if not arg.startswith("-") or arg == "-":
            break
        index += 1
        if arg in _XXD_FLAGS:
            flags.add(_XXD_FLAGS[arg])
        elif arg in _XXD_VALUES:
            if index == len(argv):
                raise Unhandled
            values[_XXD_VALUES[arg]] = argv[index]
            index += 1
        elif arg[:2] in ("-c", "-g", "-l", "-s", "-o") and arg[2:3].isdigit():
            values[arg[1]] = arg[2:]
        else:
            raise Unhandled  # the usage text, -e, -E, -n, -v
    operands = argv[index:]
    if len(operands) > 2 or any(o.startswith("-") and o != "-" for o in operands):
        raise Unhandled
    if values.get("R", "auto") not in ("always", "auto", "never"):
        raise Unhandled
    if len(flags & {"p", "b", "i"}) > 1 or ("i" in flags and flags & {"u", "C"}):
        raise Unhandled
    if "r" in flags and (flags - {"r", "p"} or values):
        raise Unhandled
    return flags, values, operands


def _color(byte: int) -> str:
    if byte == 0:
        return "37"
    if byte == 0xFF:
        return "34"
    if byte in (9, 10, 13):
        return "33"
    return "32" if 32 <= byte < 127 else "31"


def _painted(row: bytes, text: Callable[[int], str]) -> str:
    """Runs of one colour, each byte shown by ``text``."""
    parts: list[str] = []
    current = ""
    for byte in row:
        color = _color(byte)
        if color != current:
            parts.append(("\x1b[0m" if current else "") + f"\x1b[1;{color}m")
            current = color
        parts.append(text(byte))
    return "".join(parts) + ("\x1b[0m" if current else "")


def _xxd_rows(
    state: ShellState,
    data: bytes,
    base: int,
    flags: set[str],
    cols: int,
    group: int,
    color: bool,
) -> Iterator[tuple[bool, str]]:
    """(all zero, text) of each row."""
    digits = 8 if "b" in flags else 2
    case = "X" if "u" in flags else "x"

    def cell(byte: int) -> str:
        return f"{byte:08b}" if digits == 8 else f"{byte:02{case}}"

    def shown(byte: int) -> str:
        return chr(byte) if 32 <= byte < 127 else "."

    full = cols * digits + (cols - 1) // group
    for start in range(0, len(data), cols):
        spend(state, ROW_COST)
        row = data[start : start + cols]
        groups = [row[i : i + group] for i in range(0, len(row), group)]
        pad = full - len(row) * digits - (len(groups) - 1)
        if color:
            cells = " ".join(_painted(g, cell) for g in groups)
            missing = cols - len(row)
            text = _painted(row, shown)
            if missing:
                # measured: after a complete group one space moves before the colour
                moved = int(len(groups[-1]) == group)
                cells += " " * (pad - missing + moved)
                cells += f"\x1b[1;31m{' ' * missing}\x1b[0m"
                line = f"{cells}{' ' * (2 - moved)}{text}\n"
            else:
                line = f"{cells}  {text}\n"
        else:
            cells = " ".join("".join(map(cell, g)) for g in groups) + " " * pad
            line = f"{cells}  {''.join(map(shown, row))}\n"
        offset = base + start
        address = f"{offset:08d}" if "d" in flags else f"{offset:08x}"
        yield not any(row), f"{address}: {line}"


def _autoskip(rows: Iterator[tuple[bool, str]]) -> Iterator[str]:
    """xxd -a: in a run of zero rows the first is shown, then ``*`` (a single further row
    is shown instead); the file's last row always is."""
    run: list[str] = []  # rows after the first of the run: the first two and the last

    def rest(count: int) -> Iterator[str]:
        if count == 1:
            yield run[0]
        elif count > 1:
            yield "*\n"

    count = 0
    first = True
    for zero, text in rows:
        if not zero:
            yield from rest(count)
            yield text
            run, count, first = [], 0, True
        elif first:
            yield text
            first = False
        else:
            run = [run[0] if run else text, text]
            count += 1
    if count:
        yield from rest(count - 1)
        yield run[-1]


def _include(data: bytes, name: str | None, cols: int) -> Iterator[str]:
    if name is not None:
        variable = re.sub(r"[^A-Za-z0-9]", "_", name)
        variable = f"__{variable}" if variable[:1].isdigit() else variable
        yield f"unsigned char {variable}[] = {{\n"
    for start in range(0, len(data), cols):
        row = data[start : start + cols]
        last = start + cols >= len(data)
        yield "  " + ", ".join(f"0x{b:02x}" for b in row) + ("\n" if last else ",\n")
    if name is not None:
        yield f"}};\nunsigned int {variable}_len = {len(data)};\n"


def _reverted(text: str, plain: bool) -> bytes:
    """xxd -r: the bytes of a dump."""
    result = bytearray()
    if plain:
        for line in text.split("\n"):
            digits = re.match(r"[0-9a-fA-F\s]*", line)
            compact = "".join(digits[0].split()) if digits else ""
            result += bytes.fromhex(compact[: len(compact) // 2 * 2])
        return bytes(result)
    for line in text.split("\n"):
        # the two spaces before the characters end the bytes
        match = _DUMP_ROW.match(line.split("  ", 1)[0])
        if match is None:
            continue
        if int(match[1][-16:], 16) != len(result):
            raise Unhandled  # a patch at an offset
        compact = "".join(match[2].split())
        result += bytes.fromhex(compact[: len(compact) // 2 * 2])
    return bytes(result)


def xxd(state: ShellState, argv: list[str], out: Out) -> int:
    flags, values, operands = _xxd_parse(argv)
    default = 30 if "p" in flags else 12 if "i" in flags else 6 if "b" in flags else 16
    cols = _strtol(values["c"]) if "c" in values else default
    if cols < 0 or (cols == 0 and "i" in flags):
        raise Unhandled
    if cols > 256 and "p" not in flags:
        out.err("xxd: invalid number of columns (max. 256).\n")
        return 1
    group = _strtol(values["g"]) if "g" in values else (1 if "b" in flags else 2)
    length = _strtol(values["l"]) if "l" in values else -1
    skip = _strtol(values["s"]) if "s" in values else 0
    source = operands[0] if operands else "-"
    limit = skip + length if skip >= 0 and length >= 0 else None
    try:
        data = _stdin(state, out) if source == "-" else read_bytes(state, source, limit)
    except FSError as exc:
        name = "" if exc.code == errno.EISDIR else f"{source}: "
        out.err(f"xxd: {name}{exc.message}\n")
        return 2
    if "r" in flags:
        raw = _reverted(data.decode("utf-8", "replace"), "p" in flags)
        text = raw.decode("utf-8", "replace")
        if raw:
            digest = hashlib.sha256(raw).hexdigest()
            shown = text[:DECODED_LOG_CHARS]
            source = {"source": "llm"} if state.model_input else {}
            state.emit(EventId.IOC_DECODED, encoding="hex", decoded=shown, sha256=digest, **source)
    else:
        if skip < 0:
            if source == "-":
                raise Unhandled
            skip += len(data)
            if skip < 0:
                out.err("xxd: Sorry, cannot seek.\n")
                return 4
        data = data[skip:] if length < 0 else data[skip : skip + length]
        text = _xxd_text(state, out, data, skip, flags, values, cols or default, group, source)
        if "p" in flags and cols == 0:
            text = text.replace("\n", "") + ("\n" if text else "")
    if len(operands) < 2:
        out.out(text)
        return 0
    try:
        target = normalize(operands[1], state.cwd)
        written = raw if "r" in flags else text.encode("utf-8")
        state.fs.write_file(target, written, uid=state.uid, gids=state.gids, append=False)
    except FSError as exc:
        out.err(f"xxd: {operands[1]}: {exc.message}\n")
        return 3
    return 0


def _xxd_text(
    state: ShellState,
    out: Out,
    data: bytes,
    offset: int,
    flags: set[str],
    values: dict[str, str],
    cols: int,
    group: int,
    source: str,
) -> str:
    if "p" in flags:
        digits = data[:MAX_OUTPUT_CHARS].hex()
        digits = digits.upper() if "u" in flags else digits
        starts = range(0, len(digits), cols * 2)
        return _capped(digits[i : i + cols * 2] + "\n" for i in starts)
    if "i" in flags:
        if not data:
            raise Unhandled
        return _capped(_include(data, None if source == "-" else source, cols))
    when = values.get("R", "auto")
    to_terminal = out.tty and not state.env.get("NO_COLOR")
    color = "b" not in flags and (when == "always" or (when == "auto" and to_terminal))
    base = offset + (_strtol(values["o"]) if "o" in values else 0)
    if base < 0:
        raise Unhandled
    group = group if 0 < group < cols else cols
    rows = _xxd_rows(state, data, base, flags, cols, group, color)
    return _capped(_autoskip(rows) if "a" in flags else (text for _, text in rows))


# --- strings (GNU binutils) ---------------------------------------------------------------

_STRINGS_LONG = {"all": "a", "print-file-name": "f", "bytes": "n", "radix": "t",
                 "output-separator": "s", "encoding": "e"}  # fmt: skip


def _strings_parse(argv: list[str]) -> tuple[dict[str, str], list[str]]:
    opts: dict[str, str] = {}
    operands: list[str] = []
    args = iter(argv)
    for arg in args:
        if arg == "--":
            operands.extend(args)
        elif arg.startswith("--"):
            name, sep, value = arg[2:].partition("=")
            letter = _STRINGS_LONG.get(name)
            if letter is None or bool(sep) != (letter not in "af"):
                raise Unhandled  # the usage text
            opts[letter] = value
        elif re.fullmatch(r"-[0-9]{1,18}", arg):
            opts["n"] = arg[1:]
        elif arg.startswith("-"):
            if arg == "-":
                raise Unhandled
            for index, letter in enumerate(arg[1:], start=2):
                if letter in "afw":
                    opts[letter] = ""
                elif letter == "o":
                    opts["t"] = "o"
                elif letter in "ntse":
                    value = arg[index:] or next(args, None)
                    if value is None:
                        raise Unhandled
                    opts[letter] = value
                    break
                else:
                    raise Unhandled  # -d, -T, -v, the usage text
        else:
            operands.append(arg)
    if opts.get("t", "x") not in ("o", "d", "x") or opts.get("e", "s") not in ("s", "S"):
        raise Unhandled
    return opts, operands


def _strings_of(data: bytes, least: int, opts: dict[str, str], name: str) -> Iterator[str]:
    prefix = f"{name}: " if "f" in opts else ""
    end = opts.get("s", "\n")
    allowed = rb"\x20-\x7e\t"
    allowed += rb"\n\v\f\r" if "w" in opts else b""
    allowed += rb"\x80-\xff" if opts.get("e") == "S" else b""
    for match in re.finditer(b"[" + allowed + b"]+", data):
        if match.end() - match.start() < least:
            continue
        where = f"{match.start():>7{opts['t']}} " if "t" in opts else ""
        yield prefix + where + match[0].decode("utf-8", "replace") + end


def strings(state: ShellState, argv: list[str], out: Out) -> int:
    opts, operands = _strings_parse(argv)
    number = opts.get("n", "4")
    if not re.fullmatch(r"[0-9]{1,18}", number):
        if not re.fullmatch(r"[A-Za-z]+", number):
            raise Unhandled
        out.err(f"strings: invalid integer argument {number}\n")
        return 1
    if int(number) == 0:
        out.err(f"strings: minimum string length is too small: {number}\n")
        return 1
    results: list[tuple[bool, str]] = []
    size = 0
    for operand in operands or [None]:
        try:
            data = _stdin(state, out) if operand is None else read_bytes(state, operand)
        except FSError as exc:
            if exc.code == errno.ENOENT:
                text = f"'{operand}': No such file"
            elif exc.code == errno.EISDIR:
                text = f"Warning: '{operand}' is a directory"
            elif exc.code == errno.EACCES:
                text = f"{operand}: {exc.message}"
            else:
                text = f"Warning: could not locate '{operand}'.  reason: {exc.message}"
            results.append((False, f"strings: {text}\n"))
            continue
        name = "{standard input}" if operand is None else operand
        results.append((True, _capped(_strings_of(data, int(number), opts, name))))
        size += len(results[-1][1])
        if size >= MAX_OUTPUT_CHARS:
            break
    for good, text in results:
        (out.out if good else out.err)(text)
    return 0 if all(good for good, _ in results) else 1
