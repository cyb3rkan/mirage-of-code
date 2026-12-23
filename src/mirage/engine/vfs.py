"""In-memory virtual file system (docs/SPEC.md §5.3.1, architecture rule 7).

- :class:`BaseFS` is built once from the persona and never changes.
- :class:`SessionFS` is one attacker session's view: a copy-on-write overlay on
  top of the base, with size and file-count limits. ``rm`` leaves a whiteout.

Paths are strings of normalized absolute :class:`PurePosixPath` objects. They
are never turned into real paths: no ``open``, ``os`` or ``pathlib.Path`` here.
``..`` at the root stays at the root, so nothing can "escape".
"""

from __future__ import annotations

import errno
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Literal

from mirage.persona import facts
from mirage.persona.loader import Persona, as_utc

Kind = Literal["file", "dir", "link", "char", "sock"]
ROOT = "/"
PROC_DYNAMIC = ("uptime", "loadavg")
PATH_MAX = 4096  # Linux, with the final NUL
MAX_SYMLINKS = 40  # Linux MAXSYMLINKS
_DEFAULT_MODES = {"dir": 0o755, "file": 0o644, "link": 0o777, "char": 0o666, "sock": 0o777}
DIR_SIZE = 4096

# strerror() texts as printed by coreutils and bash on Linux.
_MESSAGES = {
    errno.ENOENT: "No such file or directory",
    errno.ENOTDIR: "Not a directory",
    errno.EISDIR: "Is a directory",
    errno.EEXIST: "File exists",
    errno.ENOTEMPTY: "Directory not empty",
    errno.EACCES: "Permission denied",
    errno.ENOSPC: "No space left on device",
    errno.ELOOP: "Too many levels of symbolic links",
    errno.EINVAL: "Invalid argument",
    errno.EPERM: "Operation not permitted",
    errno.ENXIO: "No such device or address",
    errno.ENAMETOOLONG: "File name too long",
}


class FSError(Exception):
    def __init__(self, code: int, path: str) -> None:
        super().__init__(f"{path}: {_MESSAGES[code]}")
        self.code = code
        self.path = path

    @property
    def message(self) -> str:
        return _MESSAGES[self.code]


@dataclass(frozen=True, slots=True)
class Node:
    kind: Kind
    mode: int  # permission bits incl. setuid/setgid/sticky, without the type
    uid: int = 0
    gid: int = 0
    mtime: float = 0.0
    data: bytes = b""
    target: str = ""  # symlink target
    size: int | None = None  # shown size when it differs from len(data)
    nlink: int | None = None  # shown link count (else computed)
    rdev: str = ""  # character device "major, minor" (reads are empty, writes discarded)
    dynamic: str = ""  # contents computed when read (/proc/uptime): key for SessionFS.dynamic

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

    @property
    def is_link(self) -> bool:
        return self.kind == "link"

    @property
    def display_size(self) -> int:
        if self.size is not None:
            return self.size
        if self.kind == "dir":
            return DIR_SIZE
        if self.kind == "link":
            return len(self.target.encode())
        return len(self.data)


def normalize(path: str, cwd: str = ROOT) -> str:
    """Lexically normalize ``path`` against ``cwd``: ``.``, ``..``, ``//``; never above /."""
    base = PurePosixPath(ROOT) if path.startswith("/") else PurePosixPath(cwd)
    parts: list[str] = list(base.parts[1:])
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)
    return str(PurePosixPath(ROOT, *parts))


def parent_of(path: str) -> str:
    return str(PurePosixPath(path).parent)


def name_of(path: str) -> str:
    return PurePosixPath(path).name


def join(directory: str, name: str) -> str:
    return str(PurePosixPath(directory, name))


class BaseFS:
    """The persona's file system, read-only, built at startup."""

    def __init__(self, nodes: dict[str, Node], primary_gids: dict[int, int] | None = None) -> None:
        self.nodes = nodes
        # uid -> primary gid: a new file belongs to its creator's primary group
        self.primary_gids = primary_gids or {}
        self.children: dict[str, set[str]] = {path: set() for path, n in nodes.items() if n.is_dir}
        for path in nodes:
            if path != ROOT:
                self.children.setdefault(parent_of(path), set()).add(name_of(path))

    @classmethod
    def from_persona(cls, persona: Persona) -> BaseFS:
        default_mtime = as_utc(persona.filesystem.mtime).timestamp()
        uids = {u.name: u.uid for u in persona.users}
        gids = {g.name: g.gid for g in persona.groups}
        nodes: dict[str, Node] = {ROOT: Node("dir", 0o755, mtime=default_mtime)}

        def ensure_dirs(path: str) -> None:
            for parent in reversed(PurePosixPath(path).parents):
                nodes.setdefault(str(parent), Node("dir", 0o755, mtime=default_mtime))

        boot = facts.boot_timestamp(persona)
        generated = {p: t.encode() for p, t in facts.generated_files(persona).items()}
        rendered = {p: t.encode() for p, t in facts.rendered_files(persona).items()}
        for path, data in {**generated, **persona.files, **rendered}.items():
            ensure_dirs(path)
            if path.startswith("/proc/"):
                # procfs: size 0, read-only, timestamps of the boot
                nodes[path] = Node("file", 0o444, mtime=boot, data=data, size=0)
            else:
                nodes[path] = Node("file", 0o644, mtime=default_mtime, data=data)
        for name in PROC_DYNAMIC:
            nodes[f"/proc/{name}"] = Node("file", 0o444, mtime=boot, size=0, dynamic=name)

        cu = persona.coreutils
        for command in cu.commands:
            binary = join(cu.directory, command)
            ensure_dirs(binary)
            nodes[binary] = Node(
                "file",
                0o755,
                mtime=as_utc(cu.mtime).timestamp(),
                size=cu.binary_size,
                nlink=cu.nlink,
            )
            if command in cu.unlinked:
                continue
            link = join("/usr/bin", command)
            ensure_dirs(link)
            nodes[link] = Node(
                "link",
                0o777,
                mtime=as_utc(cu.link_mtime).timestamp(),
                target=f"../lib/cargo/bin/coreutils/{command}",
            )

        for entry in persona.filesystem.entries:
            ensure_dirs(entry.path)
            existing = nodes.get(entry.path)
            default_mode = _DEFAULT_MODES[entry.type]
            nodes[entry.path] = Node(
                kind=entry.type,
                mode=int(entry.mode, 8) if entry.mode else default_mode,
                uid=uids[entry.owner],
                gid=gids[entry.group],
                mtime=as_utc(entry.mtime).timestamp() if entry.mtime else default_mtime,
                data=existing.data if existing else b"",
                target=entry.target or "",
                size=entry.size,
                nlink=entry.nlink,
                rdev=entry.rdev or "",
            )
        return cls(nodes, {u.uid: u.gid for u in persona.users})


class SessionFS:
    """One session's view: the base plus a copy-on-write overlay with limits."""

    def __init__(
        self,
        base: BaseFS,
        *,
        max_bytes: int,
        max_files: int,
        clock: Callable[[], float],
    ) -> None:
        self.base = base
        self._over: dict[str, Node | None] = {}  # changed nodes; None = whiteout (deleted)
        self._over_children: dict[str, set[str]] = {}
        # Paths whose base subtree is hidden: removed paths (and anything later
        # recreated there). A merely modified directory (touch) is not opaque.
        self._opaque: set[str] = set()
        self._max_bytes = max_bytes
        self._max_files = max_files
        self._clock = clock
        # Computes dynamic files (set by the shell, which knows the session's processes).
        self.dynamic: Callable[[str], str] | None = None
        # (uid, gids) whose search (x) permission path walks need, like the kernel;
        # set by the shell. None: no check (root, engine-internal setup).
        self.search_as: tuple[int, set[int]] | None = None
        self.umask = 0o022  # of the shell creating files (ShellState.umask)
        # Nodes this session sees instead of the base ones, not as changes: the
        # trap's notes file (M7b). Writes still go to the overlay.
        self.session_nodes: dict[str, Node] = {}

    def now(self) -> float:
        return self._clock()

    def text(self, node: Node) -> str:
        """A file's contents as text (computed for dynamic /proc files)."""
        if node.dynamic and self.dynamic is not None:
            return self.dynamic(node.dynamic)
        return node.data.decode("utf-8", errors="replace")

    # --- lookup -------------------------------------------------------------------

    def _shadowed(self, path: str) -> bool:
        """True if an ancestor was removed (and maybe recreated): its base subtree is hidden."""
        if not self._opaque:
            return False
        return any(str(p) in self._opaque for p in PurePosixPath(path).parents)

    def changed(self, path: str) -> bool:
        """The session created, wrote, moved or deleted the node at ``path``."""
        return path in self._over or self._shadowed(path)

    def changes(self) -> list[tuple[str, bool]]:
        """Paths the session changed, oldest first: (path, deleted)."""
        return [(path, node is None) for path, node in self._over.items()]

    def get(self, path: str) -> Node | None:
        """The node stored at the exact (physical) path, without following links."""
        if path in self._over:
            return self._over[path]
        if self._shadowed(path):
            return None
        if path in self.session_nodes:
            return self.session_nodes[path]
        return self.base.nodes.get(path)

    def resolve(self, path: str, *, follow: bool = True) -> str:
        """Follow symlinks in ``path`` (an absolute normalized path).

        Every directory component must exist; the last one may be missing
        (callers decide). Raises ENOENT/ENOTDIR/ELOOP like the kernel.
        """
        hops = 0
        while True:
            parts = PurePosixPath(path).parts[1:]
            current = ROOT
            restart = None
            for i, part in enumerate(parts):
                candidate = join(current, part)
                node = self.get(candidate)
                last = i == len(parts) - 1
                if node is None:
                    if last:
                        return candidate
                    raise FSError(errno.ENOENT, path)
                if node.is_link and (follow or not last):
                    hops += 1
                    if hops > MAX_SYMLINKS:
                        raise FSError(errno.ELOOP, path)
                    rest = "/".join(parts[i + 1 :])
                    target = normalize(node.target, current)
                    restart = normalize(rest, target) if rest else target
                    break
                if not last and not node.is_dir:
                    raise FSError(errno.ENOTDIR, path)
                if not last and self.search_as and not self.allowed(node, *self.search_as, 1):
                    raise FSError(errno.EACCES, path)  # e.g. /root/x as a normal user
                current = candidate
            if restart is None:
                return current
            path = restart

    def lookup(self, path: str, *, follow: bool = True) -> tuple[str, Node]:
        """Resolve and return (physical path, node); ENOENT if missing."""
        physical = self.resolve(path, follow=follow)
        node = self.get(physical)
        if node is None:
            raise FSError(errno.ENOENT, path)
        return physical, node

    def exists(self, path: str) -> bool:
        try:
            self.lookup(path)
        except FSError:
            return False
        return True

    def list_names(self, directory: str) -> list[str]:
        """Names in a physical directory path (not including . and ..)."""
        names: set[str] = set(self._over_children.get(directory, ()))
        if directory not in self._opaque and not self._shadowed(directory):
            names |= self.base.children.get(directory, set())
        return sorted(n for n in names if self.get(join(directory, n)) is not None)

    def iter_dir(self, directory: str) -> Iterator[tuple[str, Node]]:
        for name in self.list_names(directory):
            node = self.get(join(directory, name))
            if node is not None:
                yield name, node

    def nlink(self, path: str, node: Node) -> int:
        if node.nlink is not None:
            return node.nlink
        if not node.is_dir:
            return 1
        return 2 + sum(1 for _, child in self.iter_dir(path) if child.is_dir)

    # --- permissions --------------------------------------------------------------

    @staticmethod
    def allowed(node: Node, uid: int, gids: set[int], want: int) -> bool:
        """``want`` is 4 (read), 2 (write) or 1 (execute/search)."""
        if uid == 0:
            # root bypasses rw checks; x on files needs at least one x bit
            return want != 1 or node.is_dir or bool(node.mode & 0o111)
        if node.uid == uid:
            return bool(node.mode & (want << 6))
        if node.gid in gids:
            return bool(node.mode & (want << 3))
        return bool(node.mode & want)

    # --- changes ------------------------------------------------------------------

    def _overlay_usage(self) -> tuple[int, int]:
        files = sum(1 for n in self._over.values() if n is not None)
        size = sum(len(n.data) for n in self._over.values() if n is not None)
        return files, size

    def _put(self, path: str, node: Node) -> None:
        old = self._over.get(path)
        files, size = self._overlay_usage()
        if old is None:
            files += 1
        else:
            size -= len(old.data)
        if files > self._max_files or size + len(node.data) > self._max_bytes:
            raise FSError(errno.ENOSPC, path)
        self._over[path] = node
        if path != ROOT:
            self._over_children.setdefault(parent_of(path), set()).add(name_of(path))

    def _writable_parent(self, path: str, uid: int, gids: set[int]) -> str:
        parent = parent_of(path)
        _, node = self.lookup(parent)
        if not node.is_dir:
            raise FSError(errno.ENOTDIR, path)
        if not self.allowed(node, uid, gids, 2) or not self.allowed(node, uid, gids, 1):
            raise FSError(errno.EACCES, path)
        return parent

    def _primary_gid(self, uid: int, gids: set[int]) -> int:
        gid = self.base.primary_gids.get(uid)
        return gid if gid is not None else (min(gids) if gids else 0)

    def write_file(self, path: str, data: bytes, *, uid: int, gids: set[int], append: bool) -> None:
        physical = self.resolve(path)
        node = self.get(physical)
        if node is None:
            self._writable_parent(physical, uid, gids)
            gid = self._primary_gid(uid, gids)
            mode = 0o666 & ~self.umask
            self._put(physical, Node("file", mode, uid, gid, self._clock(), data))
            return
        if node.is_dir:
            raise FSError(errno.EISDIR, path)
        if not self.allowed(node, uid, gids, 2):
            raise FSError(errno.EACCES, path)
        if node.kind == "char":
            return  # /dev/null and friends swallow writes
        if node.kind == "sock":
            raise FSError(errno.ENXIO, path)  # a socket cannot be opened
        new = node.data + data if append else data
        self._put(physical, replace(node, data=new, size=None, mtime=self._clock()))

    def touch(self, path: str, *, uid: int, gids: set[int]) -> None:
        physical = self.resolve(path)
        node = self.get(physical)
        if node is None:
            self.write_file(physical, b"", uid=uid, gids=gids, append=False)
            return
        if not self.allowed(node, uid, gids, 2):
            raise FSError(errno.EACCES, path)
        self._put(physical, replace(node, mtime=self._clock()))

    def mkdir(self, path: str, *, uid: int, gids: set[int]) -> None:
        physical = self.resolve(path, follow=False)
        if self.get(physical) is not None:
            raise FSError(errno.EEXIST, path)
        self._writable_parent(physical, uid, gids)
        gid = self._primary_gid(uid, gids)
        self._put(physical, Node("dir", 0o777 & ~self.umask, uid, gid, self._clock()))

    def chmod(self, path: str, mode: int, *, uid: int) -> None:
        """Set the permission bits; only the owner (or root) may (links are followed)."""
        physical, node = self.lookup(path)
        if uid != 0 and node.uid != uid:
            raise FSError(errno.EPERM, path)
        self._put(physical, replace(node, mode=mode & 0o7777))

    def chown(self, path: str, uid: int, gid: int) -> None:
        """Change the owner (engine-internal; there is no chown command in M2a)."""
        physical, node = self.lookup(path)
        self._put(physical, replace(node, uid=uid, gid=gid))

    def remove(self, path: str, *, uid: int, gids: set[int], directory_ok: bool) -> None:
        """Unlink a file/link, or a whole directory tree when ``directory_ok``."""
        physical = self.resolve(path, follow=False)
        node = self.get(physical)
        if node is None:
            raise FSError(errno.ENOENT, path)
        if physical == ROOT:
            raise FSError(errno.EINVAL, path)
        if node.is_dir and not directory_ok:
            raise FSError(errno.EISDIR, path)
        self._writable_parent(physical, uid, gids)
        # A whiteout hides the whole subtree; overlay entries below it are dropped.
        prefix = physical.rstrip("/") + "/"
        for key in [k for k in self._over if k.startswith(prefix)]:
            del self._over[key]
        self._opaque = {p for p in self._opaque if not p.startswith(prefix)}
        for key in [k for k in self._over_children if k.startswith(prefix)]:
            del self._over_children[key]
        self._over_children.pop(physical, None)
        if physical in self.base.nodes and not self._shadowed(physical):
            # Hides a persona path. Bounded: at most one whiteout per base path.
            self._over[physical] = None
            self._opaque.add(physical)
        else:
            # Only ever existed in the overlay: forget it completely, so that a
            # create/remove loop cannot grow the overlay past its limits.
            self._over.pop(physical, None)
            self._opaque.discard(physical)
            siblings = self._over_children.get(parent_of(physical))
            if siblings is not None:
                siblings.discard(name_of(physical))


def lookup_operand(
    fs: SessionFS, operand: str, cwd: str, *, follow: bool = True
) -> tuple[str, Node]:
    """A program's file operand as open(2) takes it: an empty name and one over PATH_MAX
    are errors."""
    if not operand:
        raise FSError(errno.ENOENT, operand)
    if len(operand.encode("utf-8", "surrogateescape")) >= PATH_MAX:
        raise FSError(errno.ENAMETOOLONG, operand)
    return fs.lookup(normalize(operand, cwd), follow=follow)
