"""stat and md5sum on the virtual file system (docs/SPEC.md §11 M7b: ``stat`` gives the
notes file the same size and mtime in every session, ``md5sum`` reads the same bytes).

Output measured on ref-ubuntu (uutils coreutils 0.10.0, 2026-12-23). The VFS keeps one
timestamp per file: access and change show the modification time. Options, directives
and files that were not measured raise ``Unhandled``.
"""

from __future__ import annotations

import errno
import hashlib
import re
import zlib
from datetime import UTC, datetime

from mirage.engine import textutils
from mirage.engine.findutils import device_of, fake_inode
from mirage.engine.fsutils import disk_blocks, mode_string
from mirage.engine.handlers import Unhandled
from mirage.engine.state import MAX_OUTPUT_CHARS, Out, ShellState, spend
from mirage.engine.vfs import PATH_MAX, FSError, Node, SessionFS, as_utc, normalize

MAX_TEMPLATE = 4096  # characters of a format
_KINDS = {"dir": "directory", "link": "symbolic link", "file": "regular file"}
_TYPE_BITS = {"dir": 0o040000, "link": 0o120000, "file": 0o100000}
_DIRECTIVE = re.compile(r"%(.?)", re.DOTALL)
_PACKAGED = ("/usr/", "/boot/", "/etc/")  # files unpacked by dpkg: whole seconds
_DEFAULT = (
    "  File: {name}\n"
    "  Size: {s:<10}\tBlocks: {b:<10} IO Block: {o:<6} {F}\n"
    "Device: {dev}\tInode: {i:<11} Links: {h}\n"
    "Access: ({a:0>4}/{A})  Uid: ({u:>5}/{U:>8})   Gid: ({g:>5}/{G:>8})\n"
    "Access: {y}\nModify: {y}\nChange: {y}\n Birth: {w}\n"
)


def _timestamp(path: str, mtime: float) -> str:
    """``2026-12-02 16:41:12.123456789 +0000``. The persona's times are whole seconds; a
    file written on the machine has a fraction, stable per path (as its inode is)."""
    seconds = int(mtime // 1)
    nanos = round((mtime - seconds) * 1e9)
    if nanos == 0 and not path.startswith(_PACKAGED):
        nanos = zlib.crc32(f"{path}\0{seconds}".encode("utf-8", "surrogateescape")) % 10**9
    return f"{datetime.fromtimestamp(seconds, UTC):%Y-%m-%d %H:%M:%S}.{nanos:09d} +0000"


def _values(state: ShellState, operand: str, path: str, node: Node) -> dict[str, str]:
    """The format directives (``%s`` -> ``s``) of one file."""
    persona = state.persona
    kind = _KINDS[node.kind]
    if node.kind == "file" and node.display_size == 0:
        kind = "regular empty file"
    name = f"'{operand}'" + (f" -> '{node.target}'" if node.is_link else "")
    installed = as_utc(persona.filesystem.mtime).timestamp()
    return {
        "n": operand,
        **({} if "'" in operand + node.target else {"N": name}),  # quoting not measured
        "s": str(node.display_size),
        "b": str(disk_blocks(node) * 2),
        "B": "512",
        "o": "4096",
        "F": kind,
        "f": f"{_TYPE_BITS[node.kind] | node.mode:x}",
        "a": f"{node.mode:o}",
        "A": mode_string(node),
        "u": str(node.uid),
        "U": persona.uid_names.get(node.uid, "UNKNOWN"),
        "g": str(node.gid),
        "G": persona.gid_names.get(node.gid, "UNKNOWN"),
        "h": str(state.fs.nlink(path, node)),
        "i": str(fake_inode(path)),
        "w": _timestamp(path, max(installed, node.mtime)),
        **dict.fromkeys("xyz", _timestamp(path, node.mtime)),
        **dict.fromkeys("XYZ", str(int(node.mtime // 1))),
        "%": "%",
    }


def _format(template: str, values: dict[str, str]) -> str:
    """At most about MAX_OUTPUT_CHARS: the expansion stops there, while it is built."""
    parts: list[str] = []
    size = end = 0
    for match in _DIRECTIVE.finditer(template):
        if match[1] not in values:
            raise Unhandled  # a width, a flag, a device or mount directive
        parts += [template[end : match.start()], values[match[1]]]
        size += len(parts[-2]) + len(parts[-1])
        end = match.end()
        if size >= MAX_OUTPUT_CHARS:
            return "".join(parts)
    return "".join(parts) + template[end:]


def _lookup(state: ShellState, operand: str, *, follow: bool = True) -> tuple[str, Node]:
    if not operand:
        raise FSError(errno.ENOENT, operand)
    if len(operand.encode("utf-8", "surrogateescape")) >= PATH_MAX:
        raise FSError(errno.ENAMETOOLONG, operand)
    return state.fs.lookup(normalize(operand, state.cwd), follow=follow)


def stat(state: ShellState, argv: list[str], out: Out) -> int:
    template: str | None = None
    escapes = follow = False
    operands: list[str] = []
    args = iter(argv)
    for arg in args:
        if arg == "--":
            operands.extend(args)
        elif arg in ("-L", "--dereference"):
            follow = True
        elif arg.startswith("--printf="):
            template, escapes = arg.partition("=")[2], True
        elif arg.startswith("--format="):
            template, escapes = arg.partition("=")[2], False
        elif arg in ("-c", "--format"):
            template, escapes = next(args, None), False
            if template is None:
                out.err(
                    "error: a value is required for '--format <FORMAT>' but none was "
                    "supplied\n\nFor more information, try '--help'.\n"
                )
                return 1
        elif arg.startswith("-c") and not arg.startswith("--"):
            template, escapes = arg[2:], False
        elif arg.startswith("-"):
            raise Unhandled  # -f, -t, stdin
        else:
            operands.append(arg)
    if not operands:
        out.err("stat: missing operand\nTry 'stat --help' for more information.\n")
        return 1
    if template is not None and escapes:
        template = textutils.unescape(template)
    if template is not None and len(template) > MAX_TEMPLATE:
        raise Unhandled
    results: list[tuple[bool, str]] = []
    size = 0
    for operand in operands:
        # Out keeps no more than this: do not build what it would drop
        size += len(results[-1][1]) if results else 0
        if size >= MAX_OUTPUT_CHARS:
            break
        try:
            path, node = _lookup(state, operand, follow=follow)
        except FSError as exc:
            results.append((False, f"stat: cannot statx '{operand}': {exc.message}\n"))
            continue
        if node.kind not in _KINDS:
            raise Unhandled  # devices and sockets
        values = _values(state, operand, path, node)
        if template is not None:
            results.append((True, _format(template, values) + ("" if escapes else "\n")))
            continue
        device = state.persona.hardware.disk_number
        if device is None or device_of(state, path) != "/":
            raise Unhandled  # another file system's device number
        shown = _format("%N", values) if node.is_link else operand
        results.append((True, _DEFAULT.format(name=shown, dev=device, **values)))
    for good, text in results:
        (out.out if good else out.err)(text)
    return 0 if all(good for good, _ in results) else 1


def md5sum(state: ShellState, argv: list[str], out: Out) -> int:
    marker = " "
    operands: list[str] = []
    args = iter(argv)
    for arg in args:
        if arg == "--":
            operands.extend(args)
        elif arg in ("-b", "--binary", "-t", "--text"):
            marker = "*" if "b" in arg[:3] else " "
        elif arg.startswith("-") and arg != "-":
            raise Unhandled  # -c, --tag, -z
        else:
            operands.append(arg)
    if any("\\" in operand or "\n" in operand for operand in operands):
        raise Unhandled  # escaped names: not measured
    results: list[tuple[bool, str]] = []
    size = 0
    for operand in operands or ["-"]:
        size += len(results[-1][1]) if results else 0
        if size >= MAX_OUTPUT_CHARS:
            break
        if operand == "-":
            data = (out.stdin or "").encode("utf-8", "surrogateescape")
        else:
            error, data = _read(state, operand)
            if error:
                results.append((False, f"md5sum: {operand}: {error}\n"))
                continue
        spend(state, len(data))
        digest = hashlib.md5(data, usedforsecurity=False).hexdigest()
        results.append((True, f"{digest} {marker}{operand}\n"))
    for good, text in results:
        (out.out if good else out.err)(text)
    return 0 if all(good for good, _ in results) else 1


def _read(state: ShellState, operand: str) -> tuple[str, bytes]:
    """(error text, contents) of a file."""
    try:
        path, node = _lookup(state, operand)
    except FSError as exc:
        return exc.message, b""
    if node.is_dir:
        return "Is a directory", b""
    if not SessionFS.allowed(node, state.uid, state.gids, 4):
        return "Permission denied", b""
    if node.kind == "char" and path != "/dev/null":
        raise Unhandled  # /dev/zero, /dev/urandom: never end
    if node.kind == "sock" or (node.size or 0) > len(node.data):
        raise Unhandled  # a binary the persona gives only a size: its bytes are unknown
    if node.dynamic:
        return "", state.fs.text(node).encode("utf-8", "surrogateescape")
    return "", node.data
