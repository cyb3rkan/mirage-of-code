"""Command routing (docs/SPEC.md §5.3): builtin → path → $PATH → program or pending.

:class:`Engine` is created once per process; :meth:`Engine.open_shell` gives each
SSH channel its own :class:`EngineShell` (state + copy-on-write file system).
"""

from __future__ import annotations

import errno
import fnmatch
import itertools
import secrets
import time
import uuid
from collections.abc import Callable

from mirage.config import LimitsConfig
from mirage.engine import builtins, fsutils, prompt
from mirage.engine.lexer import (
    GLOB_CHARS,
    ShellSyntaxError,
    Unsupported,
    Word,
    split_commands,
    tokenize,
)
from mirage.engine.state import (
    HISTSIZE,
    ROOT_ALIASES,
    SKEL_ALIASES,
    Out,
    ShellState,
    initial_env,
)
from mirage.engine.vfs import BaseFS, FSError, SessionFS, join, name_of, normalize
from mirage.models import CommandResult, Route, ShellContext
from mirage.persona.loader import Persona, User

_ASSIGNMENT_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
_ROUTE_PRIORITY = (Route.PENDING, Route.NOT_FOUND)
FIRST_DYNAMIC_UID = 1001


class Engine:
    def __init__(
        self,
        persona: Persona,
        *,
        max_input_length: int = 1024,
        overlay_max_bytes: int = 1_000_000,
        overlay_max_files: int = 200,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.persona = persona
        self.base = BaseFS.from_persona(persona)
        self.max_input_length = max_input_length
        self.overlay_max_bytes = overlay_max_bytes
        self.overlay_max_files = overlay_max_files
        self.clock = clock
        self.boot_id = str(uuid.uuid4())  # one "boot" per honeypot process
        self._session_ids = itertools.count(1 + secrets.randbelow(40))

    @classmethod
    def from_config(cls, persona: Persona, limits: LimitsConfig) -> Engine:
        return cls(
            persona,
            max_input_length=limits.max_input_length,
            overlay_max_bytes=limits.overlay_max_bytes,
            overlay_max_files=limits.overlay_max_files,
        )

    def open_shell(self, ctx: ShellContext) -> EngineShell:
        return EngineShell(self, ctx, next(self._session_ids))


class EngineShell:
    def __init__(self, engine: Engine, ctx: ShellContext, session_id: int) -> None:
        self.engine = engine
        persona = engine.persona
        fs = SessionFS(
            engine.base,
            max_bytes=engine.overlay_max_bytes,
            max_files=engine.overlay_max_files,
            clock=engine.clock,
        )
        user = persona.user(ctx.username)
        if user is None:
            # Accepted by the auth policy but not in the persona: give them a home.
            user = User(
                name=ctx.username if _safe_name(ctx.username) else "user",
                uid=FIRST_DYNAMIC_UID,
                gid=FIRST_DYNAMIC_UID,
                home=f"/home/{ctx.username}" if _safe_name(ctx.username) else "/home/user",
            )
            try:
                fs.mkdir(user.home, uid=0, gids={0})
                fs.chown(user.home, user.uid, user.gid)
            except FSError:
                pass
        env = initial_env(
            persona,
            user,
            mode=ctx.mode,
            src_ip=ctx.src_ip,
            src_port=ctx.src_port,
            dst_ip=ctx.dst_ip,
            term=ctx.term,
            session_id=session_id,
        )
        cwd = user.home if fs.exists(user.home) else "/"
        env["PWD"] = cwd
        self.state = ShellState(
            persona=persona,
            user=user,
            gids={user.gid},
            mode=ctx.mode,
            fs=fs,
            cwd=cwd,
            env=env,
            term=ctx.term,
            width=ctx.width,
            height=ctx.height,
        )
        if ctx.mode == "interactive":
            self.state.aliases = dict(ROOT_ALIASES if user.uid == 0 else SKEL_ALIASES)
            self.state.history = _load_history(fs, user.home)
        self.osc = prompt.OscContext(
            machine_id=persona.system.machine_id,
            boot_id=engine.boot_id,
            pid=1000 + secrets.randbelow(60000),
        )

    # --- Shell protocol (mirage.ssh.commands) ----------------------------------------

    def precmd(self) -> str:
        return self.osc.precmd(self.state)

    def prompt(self) -> str:
        return prompt.ps1(self.state)

    def ps0(self) -> str:
        return self.osc.ps0(self.state)

    def interrupted(self) -> None:
        self.state.last_status = 130

    def resize(self, width: int, height: int) -> None:
        self.state.width, self.state.height = width, height

    async def run(self, line: str) -> CommandResult:
        """Run one input line (several if it contains newlines, e.g. a paste or exec)."""
        state = self.state
        out = Out()
        routes: list[Route] = []
        end_status: int | None = None
        for raw in line[: self.engine.max_input_length].split("\n"):
            text = raw.rstrip("\r")
            if state.interactive:
                self._remember(text)
            else:
                state.line_no += 1
            try:
                self._run_line(text, out, routes)
            except builtins.ExitShell as exc:
                end_status = exc.status
                routes.append(Route.BUILTIN)
                break
        route = next((r for r in _ROUTE_PRIORITY if r in routes), routes[-1] if routes else None)
        status = state.last_status if end_status is None else end_status
        return CommandResult(
            tuple(out.chunks),
            status,
            route or Route.BUILTIN,
            end_session=end_status is not None,
        )

    # --- internals ----------------------------------------------------------------------

    def _remember(self, text: str) -> None:
        """Interactive history with Ubuntu's HISTCONTROL=ignoreboth."""
        history = self.state.history
        if not text.strip() or text.startswith((" ", "\t")):
            return
        if history and history[-1] == text:
            return
        history.append(text)
        del history[:-HISTSIZE]

    def _run_line(self, line: str, out: Out, routes: list[Route]) -> None:
        state = self.state
        try:
            commands = split_commands(line)
        except ShellSyntaxError as exc:
            state.bash_error(out, exc.message)
            state.last_status = 2
            routes.append(Route.BUILTIN)
            return
        except Unsupported:
            state.last_status = 0
            routes.append(Route.PENDING)
            return
        for connector, text in commands:
            if (connector == "&&" and state.last_status != 0) or (
                connector == "||" and state.last_status == 0
            ):
                continue
            try:
                status, route = self._run_simple(text, out)
            except ShellSyntaxError as exc:
                state.bash_error(out, exc.message)
                status, route = 2, Route.BUILTIN
            except Unsupported:
                status, route = 0, Route.PENDING
            state.last_status = status
            routes.append(route)

    def _lookup(self, name: str) -> str | None:
        state = self.state
        if name == "?":
            return str(state.last_status)
        if name == "$":
            return str(self.osc.pid)
        if name == "#":
            return "0"
        if name == "0":
            return "bash" if state.mode == "exec" else "-bash"
        if name.isdigit():
            return ""
        return state.get_var(name)

    def _tilde(self, user: str) -> str | None:
        if not user:
            return self.state.home
        known = self.state.persona.user(user)
        return known.home if known else None

    def _words(self, text: str) -> list[Word]:
        tokens = tokenize(text, self._lookup, self._tilde)
        if any(not isinstance(t, Word) for t in tokens):
            raise Unsupported("operator inside a command")
        words: list[Word] = [t for t in tokens if isinstance(t, Word)]
        # alias expansion of the first word (interactive shells only)
        if words and words[0].plain and words[0].text in self.state.aliases:
            value = self.state.aliases[words[0].text]
            expanded = tokenize(value + text[words[0].end :], self._lookup, self._tilde)
            if any(not isinstance(t, Word) for t in expanded):
                raise Unsupported("operator inside an alias")
            words = [t for t in expanded if isinstance(t, Word)]
        return words

    def _run_simple(self, text: str, out: Out) -> tuple[int, Route]:
        state = self.state
        words = self._words(text)
        assignments: list[tuple[str, str]] = []
        while words and _is_assignment(words[0].text):
            name, _, value = words[0].text.partition("=")
            assignments.append((name, value))
            words = words[1:]
        if not words:
            for name, value in assignments:
                state.set_var(name, value)
            return 0, Route.BUILTIN
        argv: list[str] = []
        for word in words:
            argv.extend(self._glob(word))
        name, args = argv[0], argv[1:]
        if name in builtins.BUILTINS:
            return builtins.BUILTINS[name](state, args, out), Route.BUILTIN
        if "/" in name:
            return self._exec_path(name, args, out)
        path = builtins.find_in_path(state, name)
        if path is None:
            if state.interactive:
                out.err(f"{name}: command not found\n")  # Ubuntu's command-not-found
            else:
                state.bash_error(out, f"{name}: command not found")
            return 127, Route.NOT_FOUND
        return self._run_binary(state.fs.resolve(path), name, args, out)

    def _exec_path(self, name: str, args: list[str], out: Out) -> tuple[int, Route]:
        state = self.state
        try:
            physical, node = state.fs.lookup(normalize(name, state.cwd))
        except FSError as exc:
            state.bash_error(out, f"{name}: {exc.message}")
            return (127 if exc.code in (errno.ENOENT, errno.ENOTDIR) else 126), Route.NOT_FOUND
        if node.is_dir:
            state.bash_error(out, f"{name}: Is a directory")
            return 126, Route.BUILTIN
        if not SessionFS.allowed(node, state.uid, state.gids, 1):
            state.bash_error(out, f"{name}: Permission denied")
            return 126, Route.BUILTIN
        return self._run_binary(physical, name, args, out)

    def _run_binary(self, physical: str, name: str, args: list[str], out: Out) -> tuple[int, Route]:
        program = name_of(physical)
        coreutils = self.state.persona.coreutils.directory
        if physical == join(coreutils, program) and program in fsutils.PROGRAMS:
            return fsutils.run_program(self.state, program, args, out), Route.VFS
        # In the persona but not modelled yet: persona handlers (M2b) / LLM (M3).
        return 0, Route.PENDING

    def _glob(self, word: Word) -> list[str]:
        """Pathname expansion against the session's file system (no match: literal)."""
        if word.pattern is None:
            return [word.text]
        state = self.state
        absolute = word.pattern.startswith("/")
        parts = [p for p in word.pattern.split("/") if p]
        found: list[tuple[str, str]] = [
            ("/" if absolute else "", state.cwd if not absolute else "/")
        ]
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            matches: list[tuple[str, str]] = []
            literal = _unescape(part)
            for shown, physical_dir in found:
                if not _has_glob(part):
                    matches.append((shown + literal, join(physical_dir, literal)))
                    continue
                try:
                    real_dir, node = state.fs.lookup(physical_dir)
                except FSError:
                    continue
                if not node.is_dir or not SessionFS.allowed(node, state.uid, state.gids, 4):
                    continue
                for child in state.fs.list_names(real_dir):
                    if child.startswith(".") and not part.startswith("."):
                        continue
                    if fnmatch.fnmatchcase(child, part):
                        matches.append((shown + child, join(physical_dir, child)))
            if not last:
                matches = [(s + "/", p) for s, p in matches if _is_dir(state.fs, p)]
            found = matches
        trailing = word.pattern.endswith("/")
        results = [
            shown if trailing else shown.rstrip("/") or "/"
            for shown, path in found
            if _lexists(state.fs, path)
        ]
        # en_US.UTF-8 collation, approximately: case-insensitive first
        results.sort(key=lambda s: (s.lower(), s))
        return results or [word.text]


def _lexists(fs: SessionFS, path: str) -> bool:
    try:
        fs.lookup(path, follow=False)
    except FSError:
        return False
    return True


def _is_dir(fs: SessionFS, path: str) -> bool:
    try:
        return fs.lookup(path)[1].is_dir
    except FSError:
        return False


def _has_glob(part: str) -> bool:
    return any(
        c in GLOB_CHARS for c in part.replace("[*]", "").replace("[?]", "").replace("[[]", "")
    )


def _unescape(part: str) -> str:
    return part.replace("[*]", "*").replace("[?]", "?").replace("[[]", "[")


def _is_assignment(text: str) -> bool:
    name, sep, _ = text.partition("=")
    return (
        bool(sep)
        and bool(name)
        and name[0] in _ASSIGNMENT_CHARS
        and (name.replace("_", "a").isalnum() and name.isascii())
    )


def _safe_name(name: str) -> bool:
    return (
        bool(name)
        and len(name) <= 32
        and name.isascii()
        and name.replace("-", "").replace("_", "").isalnum()
    )


def _load_history(fs: SessionFS, home: str) -> list[str]:
    try:
        _, node = fs.lookup(join(home, ".bash_history"))
    except FSError:
        return []
    lines = node.data.decode("utf-8", errors="replace").splitlines()
    return [line for line in lines if line][-HISTSIZE:]
