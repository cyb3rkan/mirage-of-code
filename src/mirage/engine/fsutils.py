"""File commands on the virtual file system: ls, cat, mkdir, touch, rm, chmod.

Ubuntu 26.04 ships uutils coreutils; messages below are the ones recorded on
ref-ubuntu where available (docs/fingerprint.md). Messages marked "GNU" were
not observed yet and follow GNU coreutils; M2b replaces them with ref texts.
"""

from __future__ import annotations

import errno
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from mirage.engine import clap
from mirage.engine.handlers import Unhandled
from mirage.engine.state import MAX_OUTPUT_CHARS, Out, ShellState, spend
from mirage.engine.textutils import lines_of
from mirage.engine.vfs import FSError, Node, SessionFS, join, normalize

SIX_MONTHS = 31556952 // 2  # GNU ls: half a Gregorian year
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")  # fmt: skip

Program = Callable[[ShellState, list[str], Out], int]


class UsageError(Exception):
    pass


def parse_options(
    argv: list[str], short: str, long: dict[str, str] | None = None
) -> tuple[set[str], dict[str, str], list[str]]:
    """Split ``argv`` (without the program name) into flags, long options and operands."""
    long = long or {}
    flags: set[str] = set()
    values: dict[str, str] = {}
    operands: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg == "--":
            operands.extend(it)
            break
        if arg.startswith("--") and len(arg) > 2:
            name, sep, value = arg[2:].partition("=")
            if name not in long:
                raise UsageError(f"unrecognized option '{arg}'")
            if long[name]:
                flags.add(long[name])
            if sep:
                values[name] = value
            else:
                values.setdefault(name, "")
        elif arg.startswith("-") and len(arg) > 1:
            for ch in arg[1:]:
                if ch not in short:
                    raise UsageError(f"invalid option -- '{ch}'")
                flags.add(ch)
        else:
            operands.append(arg)
    return flags, values, operands


def _usage_error(out: Out, prog: str, exc: UsageError, status: int = 1) -> int:
    out.err(f"{prog}: {exc}\nTry '{prog} --help' for more information.\n")  # GNU
    return status


def _version(state: ShellState, prog: str, out: Out) -> int:
    package, _, version = state.persona.coreutils.version.rpartition(" ")
    out.out(f"{prog} ({package}) {version}\n")
    return 0


def _wants_version(argv: list[str]) -> bool:
    return "--version" in argv[: argv.index("--")] if "--" in argv else "--version" in argv


# --- ls --------------------------------------------------------------------------


@dataclass
class Entry:
    name: str  # as displayed
    path: str  # physical path
    node: Node
    target: Node | None = None  # for symlinks: what they point to (None = dangling)


def mode_string(node: Node) -> str:
    kind = {"dir": "d", "link": "l", "file": "-", "char": "c", "sock": "s"}[node.kind]
    m = node.mode
    chars = []
    for shift, special, special_char in ((6, 0o4000, "s"), (3, 0o2000, "s"), (0, 0o1000, "t")):
        r = "r" if m & (4 << shift) else "-"
        w = "w" if m & (2 << shift) else "-"
        x_set = bool(m & (1 << shift))
        if m & special:
            x = special_char if x_set else special_char.upper()
        else:
            x = "x" if x_set else "-"
        chars.append(r + w + x)
    return kind + "".join(chars)


def ls_time(mtime: float, now: float) -> str:
    t = datetime.fromtimestamp(mtime, UTC)
    month = _MONTHS[t.month - 1]
    if now - SIX_MONTHS < mtime <= now:
        return f"{month} {t.day:>2} {t:%H:%M}"
    return f"{month} {t.day:>2}  {t.year}"


_ARCHIVES = (".tar", ".tgz", ".gz", ".zip", ".bz2", ".xz", ".zst", ".7z", ".rar", ".deb",
             ".rpm", ".jar", ".lz", ".lzma", ".z", ".Z", ".tbz2", ".txz")  # fmt: skip
_IMAGES = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".webp", ".tif", ".tiff")
_AUDIO = (".mp3", ".wav", ".ogg", ".flac", ".m4a", ".aac")


def color_of(node: Node | None, name: str, *, dangling: bool = False) -> str | None:
    """dircolors defaults (Ubuntu), as used by `ls --color=auto`."""
    if node is None:
        return None
    if node.is_link:
        return "40;31;01" if dangling else "01;36"
    if node.kind == "char":
        return "40;33;01"
    if node.kind == "sock":
        return "01;35"
    if node.is_dir:
        sticky, other_w = node.mode & 0o1000, node.mode & 0o002
        if sticky and other_w:
            return "30;42"
        if other_w:
            return "34;42"
        if sticky:
            return "37;44"
        return "01;34"
    if node.mode & 0o4000:
        return "37;41"
    if node.mode & 0o2000:
        return "30;43"
    if node.mode & 0o111:
        return "01;32"
    lower = name.lower()
    if lower.endswith(_ARCHIVES):
        return "01;31"
    if lower.endswith(_IMAGES):
        return "01;35"
    if lower.endswith(_AUDIO):
        return "00;36"
    return None


class _Painter:
    """Colours names; like GNU/uutils, emits one reset before the first coloured name."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self.started = False

    def paint(self, text: str, code: str | None) -> str:
        if not self.enabled or code is None:
            return text
        prefix = "" if self.started else "\x1b[0m"
        self.started = True
        return f"{prefix}\x1b[{code}m{text}\x1b[0m"


def _indicator(node: Node | None) -> str:
    if node is None:
        return ""
    if node.is_dir:
        return "/"
    if node.is_link:
        return "@"
    if node.kind == "sock":
        return "="
    if node.mode & 0o111:
        return "*"
    return ""


def _human(size: int) -> str:
    if size < 1024:
        return str(size)
    value = float(size)
    for unit in "KMGTPE":
        value /= 1024
        if value < 10:
            return f"{math.ceil(value * 10) / 10:.1f}{unit}"
        if value < 1024:
            return f"{math.ceil(value)}{unit}"
    return f"{math.ceil(value)}E"


def disk_blocks(node: Node) -> int:
    """Disk usage in KiB, as `ls -s`/"total" counts it (4 KiB blocks)."""
    if node.is_link:
        return 0
    if node.is_dir:
        return 4 if node.display_size >= 4096 else 0
    return math.ceil(node.display_size / 4096) * 4


MIN_COLUMN_WIDTH = 3  # GNU ls: 1 character + 2 spaces


def grid(names: list[str], rendered: list[str], width: int) -> str:
    """GNU ls column layout (``init_column_info``/``calculate_columns``, vertical order).

    ``names`` are the plain texts (for widths), ``rendered`` what is printed.
    """
    n = len(names)
    if n == 0:
        return ""
    width = width or 80
    max_cols = max(1, min(n, width // MIN_COLUMN_WIDTH))
    # candidate k has k+1 columns
    col_arr = [[MIN_COLUMN_WIDTH] * (k + 1) for k in range(max_cols)]
    line_len = [(k + 1) * MIN_COLUMN_WIDTH for k in range(max_cols)]
    valid = [True] * max_cols
    for index, name in enumerate(names):
        for k in range(max_cols):
            if not valid[k]:
                continue
            column = index // ((n + k) // (k + 1))
            real = len(name) + (0 if column == k else 2)
            if col_arr[k][column] < real:
                line_len[k] += real - col_arr[k][column]
                col_arr[k][column] = real
                valid[k] = line_len[k] < width
    k = next((k for k in range(max_cols - 1, -1, -1) if valid[k]), 0)
    cols = k + 1
    widths = col_arr[k]
    rows = n // cols + (1 if n % cols else 0)
    lines = []
    for r in range(rows):
        parts = []
        index, column = r, 0
        while True:
            text = rendered[index]
            name_len = len(names[index])
            max_len = widths[column]
            column += 1
            index += rows
            if index >= n:
                parts.append(text)
                break
            parts.append(text + " " * (max_len - name_len))
        lines.append("".join(parts))
    return "\n".join(lines) + "\n"


def _entry(state: ShellState, name: str, path: str, node: Node) -> Entry:
    target = None
    if node.is_link:
        try:
            _, target = state.fs.lookup(path)
        except FSError:
            target = None
    return Entry(name, path, node, target)


def _long_lines(state: ShellState, entries: list[Entry], opts: set[str], paint: _Painter) -> str:
    persona = state.persona
    users, groups = persona.uid_names, persona.gid_names
    now = state.fs.now()
    rows = []
    for e in entries:
        size = e.node.display_size
        rows.append(
            (
                mode_string(e.node),
                str(state.fs.nlink(e.path, e.node)),
                users.get(e.node.uid, str(e.node.uid)),
                groups.get(e.node.gid, str(e.node.gid)),
                e.node.rdev or (_human(size) if "h" in opts else str(size)),
                ls_time(e.node.mtime, now),
                e,
            )
        )
    w_link = max(len(r[1]) for r in rows)
    w_user = max(len(r[2]) for r in rows)
    w_group = max(len(r[3]) for r in rows)
    w_size = max(len(r[4]) for r in rows)
    lines = []
    for mode, nlink, user, group, size, when, e in rows:
        name = paint.paint(e.name, color_of(e.node, e.name, dangling=e.target is None))
        if e.node.is_link:
            name += " -> " + paint.paint(
                e.node.target, color_of(e.target, e.node.target) if e.target else "40;31;01"
            )
            if "F" in opts:
                name += _indicator(e.target)
        elif "F" in opts:
            name += _indicator(e.node)
        lines.append(
            f"{mode} {nlink:>{w_link}} {user:<{w_user}} {group:<{w_group}} "
            f"{size:>{w_size}} {when} {name}"
        )
    return "".join(line + "\n" for line in lines)


def _render_entries(
    state: ShellState, entries: list[Entry], opts: set[str], paint: _Painter
) -> str:
    if not entries:
        return ""
    if "l" in opts:
        return _long_lines(state, entries, opts, paint)
    names, rendered = [], []
    for e in entries:
        suffix = (
            _indicator(e.target if e.node.is_link and "l" in opts else e.node)
            if "F" in opts
            else ""
        )
        names.append(e.name + suffix)
        code = color_of(e.node, e.name, dangling=e.node.is_link and e.target is None)
        rendered.append(paint.paint(e.name, code) + suffix)
    if "1" in opts or not state.tty:
        return "".join(r + "\n" for r in rendered)
    return grid(names, rendered, state.width)


def _sort(entries: list[Entry], opts: set[str]) -> list[Entry]:
    if "t" in opts:
        entries = sorted(entries, key=lambda e: (-e.node.mtime, e.name))
    else:
        entries = sorted(entries, key=lambda e: e.name.encode())
    if "r" in opts:
        entries.reverse()
    return entries


def ls(state: ShellState, argv: list[str], out: Out) -> int:
    try:
        opts, values, operands = parse_options(
            argv,
            "aAldh1Frt",
            {
                "all": "a",
                "almost-all": "A",
                "color": "",
                "human-readable": "h",
                "directory": "d",
                "classify": "F",
                "reverse": "r",
            },
        )
    except UsageError as exc:
        return _usage_error(out, "ls", exc, status=2)
    when = values.get("color")
    colour = when in ("always", "yes", "force") or (
        when in ("", "auto", "tty", "if-tty") and state.tty
    )
    if "color" in values and when == "":
        colour = True  # --color without a value means always
    paint = _Painter(colour)
    if "A" in opts and "a" in opts:
        opts.discard("A")

    status = 0
    files: list[Entry] = []
    dirs: list[Entry] = []
    for operand in operands or ["."]:
        path = normalize(operand, state.cwd)
        no_follow = ("l" in opts or "d" in opts) and not operand.endswith("/")
        try:
            physical, node = state.fs.lookup(path, follow=not no_follow)
        except FSError as exc:
            if exc.code == errno.EACCES:  # ref: a directory on the way is not searchable
                out.err(f"ls: cannot open file '{operand}': {exc.message}\n")
            else:
                out.err(f"ls: cannot access '{operand}': {exc.message}\n")
            status = 2
            continue
        entry = _entry(state, operand, physical, node)
        if node.is_dir and "d" not in opts:
            dirs.append(entry)
        else:
            files.append(entry)

    chunks: list[str] = []
    if files:
        chunks.append(_render_entries(state, _sort(files, opts), opts, paint))
    show_headers = len(operands) > 1 or bool(files) or status != 0
    for d in _sort(dirs, opts):
        if not SessionFS.allowed(d.node, state.uid, state.gids, 4):
            out.err(f"ls: cannot open directory '{d.name}': Permission denied\n")
            status = 2
            continue
        entries = []
        if "a" in opts:
            parent = normalize("..", d.path)
            entries.append(Entry(".", d.path, d.node))
            entries.append(Entry("..", parent, state.fs.lookup(parent)[1]))
        for name, node in state.fs.iter_dir(d.path):
            if name.startswith(".") and not ({"a", "A"} & opts):
                continue
            entries.append(_entry(state, name, join(d.path, name), node))
        entries = _sort(entries, opts)  # "." and ".." sort first bytewise
        body = ""
        if "l" in opts:
            total = sum(disk_blocks(e.node) for e in entries)
            body += f"total {_human(total * 1024) if 'h' in opts else total}\n"
        body += _render_entries(state, entries, opts, paint)
        chunks.append((f"{d.name}:\n" if show_headers else "") + body)
    out.out("\n".join(chunks))
    return status


# --- cat -------------------------------------------------------------------------


def cat(state: ShellState, argv: list[str], out: Out) -> int:
    try:
        opts, _, operands = parse_options(argv, "nAEbsTuvet")
    except UsageError as exc:
        return _usage_error(out, "cat", exc)
    status = 0
    line_no = size = 0
    text = ""
    for operand in operands or ["-"]:
        size += len(text)
        if size >= MAX_OUTPUT_CHARS:  # Out keeps no more: do not build what it would drop
            break
        text = ""
        if operand == "-":
            text = out.stdin or ""
            if _SHOW & opts:
                spend(state, len(text))
                text = _shown(text, None, opts)
            if "n" in opts:
                text, line_no = _number(text, line_no)
            out.out(text)
            continue
        try:
            _, node = state.fs.lookup(normalize(operand, state.cwd))
            if node.is_dir:
                raise FSError(errno.EISDIR, operand)
            if not SessionFS.allowed(node, state.uid, state.gids, 4):
                raise FSError(errno.EACCES, operand)
            if node.kind == "sock":
                raise FSError(errno.ENXIO, operand)  # open(2) on a unix socket (ref)
        except FSError as exc:
            out.err(f"cat: {operand}: {exc.message}\n")
            status = 1
            continue
        text = state.fs.text(node)
        if _SHOW & opts:
            spend(state, len(text))
            # the bytes (a dynamic file: its text), as GNU cat shows them
            text = _shown(text, None if node.dynamic else node.data, opts)
        if "n" in opts:  # the number's tab is not shown as ^I (GNU)
            text, line_no = _number(text, line_no)
        out.out(text)
    return status


_SHOW = {"A", "E", "T", "v", "e", "t"}


def _visible(byte: int) -> str:
    """cat -v: control bytes as ^X, DEL as ^?, bytes above 127 as M-..."""
    prefix = "M-" if byte >= 128 else ""
    low = byte & 127
    if low < 32:
        return f"{prefix}^{chr(low + 64)}"
    return f"{prefix}^?" if low == 127 else prefix + chr(low)


_VISIBLE = {b: _visible(b) for b in range(256) if b not in (9, 10)}


def _shown(text: str, data: bytes | None, opts: set[str]) -> str:
    """GNU cat -v / -E / -T (-A = -vET, -e = -vE, -t = -vT): with -v the bytes made
    visible, tabs as ^I, a $ at each line end (M7b: an escape sequence in a file shows
    as ^[[...). No more input than the output can hold."""
    if {"v", "A", "e", "t"} & opts:
        if data is None:
            data = text[:MAX_OUTPUT_CHARS].encode("utf-8", "surrogateescape")
        text = data[:MAX_OUTPUT_CHARS].decode("latin-1").translate(_VISIBLE)
    if {"T", "A", "t"} & opts:
        text = text.replace("\t", "^I")
    if {"E", "A", "e"} & opts:
        text = text.replace("\n", "$\n")
    return text


def _number(text: str, line_no: int) -> tuple[str, int]:
    numbered = []
    for line in lines_of(text, keepends=True):
        line_no += 1
        numbered.append(f"{line_no:>6}\t{line}")
    return "".join(numbered), line_no


# --- mkdir / touch / rm ------------------------------------------------------------


def mkdir(state: ShellState, argv: list[str], out: Out) -> int:
    try:
        opts, _, operands = parse_options(argv, "pv", {"parents": "p", "verbose": "v"})
    except UsageError as exc:
        return _usage_error(out, "mkdir", exc)
    if not operands:
        out.err("mkdir: missing operand\nTry 'mkdir --help' for more information.\n")  # GNU
        return 1
    status = 0
    for operand in operands:
        path = normalize(operand, state.cwd)
        targets = [path]
        if "p" in opts:
            targets = []
            current = path
            while current != "/":
                targets.append(current)
                current = normalize("..", current)
            targets.reverse()
        for target in targets:
            try:
                state.fs.mkdir(target, uid=state.uid, gids=state.gids)
            except FSError as exc:
                if exc.code == errno.EEXIST:
                    if "p" in opts and state.fs.lookup(target)[1].is_dir:
                        continue
                    out.err(f"mkdir: {operand}: File exists\n")  # ref (uutils)
                elif exc.code == errno.ENOENT:
                    out.err(f"mkdir: {exc.message}\n")  # ref (uutils prints no name)
                else:
                    out.err(f"mkdir: cannot create directory '{operand}': {exc.message}\n")  # GNU
                status = 1
                break
            if "v" in opts:
                out.out(f"mkdir: created directory '{target}'\n")
    return status


def touch(state: ShellState, argv: list[str], out: Out) -> int:
    try:
        opts, _, operands = parse_options(argv, "acm", {"no-create": "c"})
    except UsageError as exc:
        return _usage_error(out, "touch", exc)
    if not operands:
        out.err("touch: missing file operand\nTry 'touch --help' for more information.\n")  # GNU
        return 1
    status = 0
    for operand in operands:
        path = normalize(operand, state.cwd)
        if "c" in opts and not state.fs.exists(path):
            continue
        try:
            state.fs.touch(path, uid=state.uid, gids=state.gids)
        except FSError as exc:
            out.err(f"touch: cannot touch '{operand}': {exc.message}\n")  # ref
            status = 1
    return status


def rm(state: ShellState, argv: list[str], out: Out) -> int:
    try:
        opts, values, operands = parse_options(
            argv,
            "rRfivd",
            {
                "recursive": "r",
                "force": "f",
                "verbose": "v",
                "no-preserve-root": "",
                "dir": "d",
            },
        )
    except UsageError as exc:
        return _usage_error(out, "rm", exc)
    recursive = bool({"r", "R"} & opts)
    force = "f" in opts
    if not operands:
        if force:
            return 0
        out.err("rm: missing operand\nTry 'rm --help' for more information.\n")  # GNU
        return 1
    status = 0
    for operand in operands:
        path = normalize(operand, state.cwd)
        if recursive and path == "/" and "no-preserve-root" not in values:
            out.err(
                "rm: it is dangerous to operate recursively on '/'\n"
                "rm: use --no-preserve-root to override this failsafe\n"
            )  # GNU
            status = 1
            continue
        if operand.rstrip("/").rsplit("/", 1)[-1] in (".", ".."):
            out.err(f"rm: refusing to remove '.' or '..' directory: skipping '{operand}'\n")  # GNU
            status = 1
            continue
        try:
            _, node = state.fs.lookup(path, follow=False)
            if node.is_dir and not recursive:
                if "d" in opts and not state.fs.list_names(state.fs.resolve(path)):
                    pass
                else:
                    raise FSError(errno.EISDIR, operand)
            state.fs.remove(path, uid=state.uid, gids=state.gids, directory_ok=True)
        except FSError as exc:
            if force and exc.code == errno.ENOENT:
                continue
            out.err(f"rm: cannot remove '{operand}': {exc.message}\n")  # ref
            status = 1
            continue
        if "v" in opts:
            out.out(f"removed '{operand}'\n")
    return status


_LEVELS = {"u": 0o4700, "g": 0o2070, "o": 0o1007, "a": 0o7777}
_SETID = 0o4000 | 0o2000


class ModeError(Exception):
    """An invalid chmod mode; the message is uutils' text."""


def _parse_op(text: str) -> str:
    if not text:
        raise ModeError("unexpected end of mode")
    if text[0] not in "+-=":
        raise ModeError(f"invalid operator (expected +, -, or =, but found {text[0]})")
    return text[0]


def _parse_numeric(mode: int, text: str, is_dir: bool) -> int:
    op = text[0] if text[:1] in ("+", "-", "=") else None
    digits = text[1:] if op else text
    digits = digits.strip()
    if digits and not all(c in "01234567" for c in digits.lstrip("+")):
        raise ModeError("invalid digit found in string")
    change = int(digits, 8) if digits.lstrip("+") else 0
    if change > 0o7777:
        raise ModeError(f"mode is too large ({change:o} > 7777)")
    if op == "+":
        return mode | change
    if op == "-":
        return mode & ~change
    if op is None and is_dir and len(digits) < 5:
        return change | (mode & _SETID)  # directories keep set-id bits
    return change


def _parse_change(text: str, mode: int, is_dir: bool) -> tuple[int, int]:
    """The permission letters after an operator: (bits, characters used)."""
    bits = pos = 0
    for ch in text:
        if ch in "ugo":
            if pos:
                break
            if ch == "u":
                bits = (mode & 0o700) | ((mode >> 3) & 0o070) | ((mode >> 6) & 0o007)
            elif ch == "g":
                bits = ((mode << 3) & 0o700) | (mode & 0o070) | ((mode >> 3) & 0o007)
            else:
                bits = ((mode << 6) & 0o700) | ((mode << 3) & 0o070) | (mode & 0o007)
            return bits, 1
        if ch == "r":
            bits |= 0o444
        elif ch == "w":
            bits |= 0o222
        elif ch == "x":
            bits |= 0o111
        elif ch == "X":
            if is_dir or mode & 0o111:
                bits |= 0o111
        elif ch == "s":
            bits |= _SETID
        elif ch == "t":
            bits |= 0o1000
        else:
            break
        pos += 1
    return bits, pos


def _parse_symbolic(mode: int, text: str, is_dir: bool, umask: int) -> int:
    pos = 0
    mask = 0
    while pos < len(text) and text[pos] in _LEVELS:
        mask |= _LEVELS[text[pos]]
        pos += 1
    if pos == len(text):
        raise ModeError(f"invalid mode ({text})")
    respect_umask = pos == 0  # "chmod +w f" honours the umask, "chmod a+w f" does not
    mask = mask or 0o7777
    rest = text[pos:]
    while rest:
        op = _parse_op(rest)
        bits, used = _parse_change(rest[1:], mode, is_dir)
        rest = rest[1 + used :]
        if respect_umask:
            bits &= ~umask
        if op == "+":
            mode |= bits & mask
        elif op == "-":
            mode &= ~(bits & mask)
        else:
            if is_dir:
                bits |= mode & _SETID
            mode = (mode & ~mask) | (bits & mask)
    return mode


def apply_mode(spec: str, mode: int, is_dir: bool, umask: int = 0o022) -> int:
    """uutils chmod (uucore::mode): each comma-separated part, numeric if it has a digit.

    A symbolic part without u/g/o/a leaves out what the shell's umask masks."""
    for part in spec.split(","):
        if any(c.isascii() and c.isdigit() for c in part):
            mode = _parse_numeric(mode, part, is_dir)
        else:
            mode = _parse_symbolic(mode, part, is_dir, umask)
    return mode


def chmod(state: ShellState, argv: list[str], out: Out) -> int:
    """uutils chmod MODE FILE... ("-x" is a mode here, not an option). Texts: ref."""
    opts: set[str] = set()
    words: list[str] = []
    rest = iter(argv)
    for arg in rest:
        if arg in ("-v", "--verbose", "-c", "--changes", "-f", "--silent", "--quiet"):
            opts.add(arg.lstrip("-")[0])
        elif arg.startswith("-R") or arg.startswith("--re") or arg in ("--help", "--version"):
            raise Unhandled  # recursion / --reference: not modelled (M3)
        elif arg == "--":
            words.extend(rest)
        elif arg.startswith("--"):
            out.err(clap.unexpected_argument("chmod", arg))
            return 1
        else:
            words.append(arg)
    if not words:
        out.err(clap.missing_arguments("chmod", ["<MODE>", "<FILE>..."]))
        return 1
    spec, operands = words[0], words[1:]
    if not operands:
        out.err("chmod: missing operand\nTry 'chmod --help' for more information.\n")
        return 1
    status = 0
    for operand in operands:
        path = normalize(operand, state.cwd)
        try:
            _, node = state.fs.lookup(path)
        except FSError as exc:
            if exc.code == errno.ENOTDIR:  # ref: uutils words ENOTDIR differently
                out.err(f"chmod: cannot stat attributes of '{operand}'\n")
            else:  # ENOENT, EACCES (ref)
                out.err(f"chmod: cannot access '{operand}': {exc.message}\n")
            status = 1
            continue
        try:
            new = apply_mode(spec, node.mode, node.is_dir, state.umask)
        except ModeError as exc:
            out.err(f"chmod: {exc}\n")  # uutils stops at an invalid mode
            return 1
        try:
            state.fs.chmod(path, new, uid=state.uid)
        except FSError as exc:
            if "f" not in opts:
                out.err(f"chmod: changing permissions of '{operand}': {exc.message}\n")
            status = 1
            continue
        if "v" in opts or ("c" in opts and new != node.mode):
            if new != node.mode:
                text = f"mode of '{operand}' changed from {node.mode:04o} "
                text += f"({_mode_text(node.mode)}) to {new:04o} ({_mode_text(new)})"
            else:
                text = f"mode of '{operand}' retained as {new:04o} ({_mode_text(new)})"
            out.out(text + "\n")
    return status


def _mode_text(mode: int) -> str:
    return mode_string(Node("file", mode))[1:]


def _uutils_false(state: ShellState, argv: list[str], out: Out) -> int:
    if argv[:1] == ["--help"]:
        raise Unhandled
    return 1


PROGRAMS: dict[str, Program] = {
    "cat": cat,
    "false": _uutils_false,
    "chmod": chmod,
    "ls": ls,
    "mkdir": mkdir,
    "rm": rm,
    "touch": touch,
}


def run_program(state: ShellState, name: str, argv: list[str], out: Out) -> int:
    """Run an implemented coreutils program (``argv`` without the program name)."""
    if name == "false":  # ref: --version prints but the status stays 1
        if argv[:1] == ["--version"]:
            _version(state, name, out)
            return 1
        return _uutils_false(state, argv, out)
    if _wants_version(argv):
        return _version(state, name, out)
    return PROGRAMS[name](state, argv, out)


# GNU coreutils installed next to uutils as /usr/bin/gnu<name> (ref; /usr/bin/rm and
# /usr/bin/true point to them). The error texts of PROGRAMS are GNU's already.
_GNU_AUTHORS = {
    "cat": "Torbjörn Granlund and Richard M. Stallman.",
    "chmod": "David MacKenzie and Jim Meyering.",
    "false": "Jim Meyering.",
    "ls": "Richard M. Stallman and David MacKenzie.",
    "mkdir": "David MacKenzie.",
    "rm": "Paul Rubin, David MacKenzie, Richard M. Stallman,\nand Jim Meyering.",
    "touch": "Paul Rubin, Arnold Robbins, Jim Kingdon,\nDavid MacKenzie, and Randy Smith.",
    "true": "Jim Meyering.",
}
GNU_TWINS = frozenset(_GNU_AUTHORS)


def run_gnu(state: ShellState, name: str, argv: list[str], out: Out) -> int:
    """/usr/bin/gnu<name>: GNU's --version text, otherwise the program itself."""
    if name in ("true", "false"):
        if argv[:1] == ["--version"]:  # GNU false fails even for --version
            return _gnu_version(state, name, out) + (name == "false")
        if argv[:1] == ["--help"]:
            raise Unhandled
        return 0 if name == "true" else 1
    if _wants_version(argv):
        return _gnu_version(state, name, out)
    return PROGRAMS[name](state, argv, out)


def _gnu_version(state: ShellState, name: str, out: Out) -> int:
    package = state.persona.versions.get("gnu-coreutils")
    if package is None:
        raise Unhandled
    upstream = package.split("-")[0]
    out.out(
        f"{name} (GNU coreutils) {upstream}\n"
        f"Packaged by Ubuntu ({package})\n"
        "Copyright (C) 2025 Free Software Foundation, Inc.\n"
        "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
        "This is free software: you are free to change and redistribute it.\n"
        "There is NO WARRANTY, to the extent permitted by law.\n\n"
        f"Written by {_GNU_AUTHORS[name]}\n"
    )
    return 0
