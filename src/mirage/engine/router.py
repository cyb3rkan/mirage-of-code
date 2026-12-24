"""Command execution (docs/SPEC.md §5.3): parse → expand → redirect → builtin / program.

:class:`Engine` is created once per process; :meth:`Engine.open_shell` gives each
SSH channel its own :class:`EngineShell` (state + copy-on-write file system).

Nothing is ever executed for real: "running" a command means calling a Python
function that reads and writes the in-memory state. Pipes pass strings, files
are VFS nodes, nested shells (``bash -c``, ``| sh``) are a recursive call with a
depth limit, and every command line has a command budget.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import dataclasses
import errno
import inspect
import itertools
import logging
import math
import re
import secrets
import shlex
import time
import uuid
import weakref
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass

from mirage import honeytokens
from mirage.config import LimitsConfig, TrapConfig
from mirage.engine import (
    builtins,
    clap,
    dumputils,
    findutils,
    fsutils,
    identity,
    injection,
    llmstate,
    privilege,
    programs,
    prompt,
    prompts,
    sortutils,
    statutils,
    testcmd,
    textutils,
    tokenwatch,
    trap,
)
from mirage.engine.expand import Expander
from mirage.engine.handlers import (
    Unhandled,
    motd,
    mysql,
    net,
    procs,
    services,
    sockets,
    system,
)
from mirage.engine.lexer import Incomplete, ShellSyntaxError, UnsupportedSyntax
from mirage.engine.llm import LLMService, LLMSession, Request
from mirage.engine.llmpolicy import LLMUse, llm_use
from mirage.engine.parser import AndOr, Group, Pipeline, Redirect, Simple, parse
from mirage.engine.state import (
    HISTSIZE,
    LOGIN_PROFILE_ENV,
    ROOT_ALIASES,
    SKEL_ALIASES,
    Out,
    ShellState,
    TrapSeen,
    initial_env,
)
from mirage.engine.vfs import BaseFS, FSError, SessionFS, join, name_of, normalize
from mirage.models import (
    DELAY,
    RAW,
    STDERR,
    STDOUT,
    CommandResult,
    EventId,
    Interrupted,
    Reader,
    Route,
    ShellContext,
    Sink,
)
from mirage.persona import facts
from mirage.persona.loader import Persona, TrapFacts, User

FIRST_DYNAMIC_UID = 1001
MAX_MODEL_ARGS = 256  # arguments compared with the files that hold LLM text
MAX_MODEL_FILES = 256  # paths remembered as holding LLM text, per session
_DECLARERS = frozenset({"export", "declare", "typeset", "local", "readonly"})
MAX_TRAP_CONNECTIONS = 4096  # trap states kept (one per SSH connection, M7)
MAX_DEPTH = 8  # nested $(...), bash -c, | sh
MAX_COMMANDS = 1000  # simple commands per input line
MAX_LOGGED_INPUT = 1024
# The route a line is logged with: the most telling one of its commands (an LLM answer
# inside $(...) or a pipeline still makes the line "llm").
_ROUTE_PRIORITY = (Route.LLM, Route.PENDING, Route.BLOCKED, Route.UNMODELLED, Route.NOT_FOUND)
_CLOSERS = {'"': '"', "'": "'", "`": "`", "$(": ")", "${": "}"}

# A program writes to Out and returns its status; an async one may stream (M3: LLM).
Program = Callable[[ShellState, list[str], Out], int | Awaitable[int]]

# coreutils programs (resolved file in persona.coreutils.directory, by name)
COREUTILS: dict[str, Program] = {
    **fsutils.PROGRAMS,
    "base64": textutils.base64,
    "cut": sortutils.cut,
    "echo": builtins.echo,
    "head": textutils.head,
    "od": dumputils.od,
    "pwd": builtins.pwd,
    "md5sum": statutils.md5sum,
    "sort": sortutils.sort,
    "stat": statutils.stat,
    "tail": textutils.tail,
    "test": testcmd.uutils_test,
    "[": testcmd.uutils_bracket,
    "tr": sortutils.tr,
    "uniq": sortutils.uniq,
    "wc": textutils.wc,
}
# coreutils commands answered by persona handlers (docs/SPEC.md §5.2)
COREUTILS_HANDLERS: dict[str, Program] = {
    "date": system.date,
    "groups": system.groups,
    "id": system.id_,
    "nproc": system.nproc,
    "uname": system.uname,
    "who": procs.who,
    "whoami": system.whoami,
}
# other programs, by the name of the resolved file (links followed)
PROGRAMS: dict[str, tuple[Program, Route]] = {
    "chattr": (programs.chattr, Route.HANDLER),
    "chpasswd": (programs.chpasswd, Route.HANDLER),
    "crontab": (programs.crontab, Route.HANDLER),
    "curl": (programs.curl, Route.HANDLER),
    "file": (programs.file_type, Route.HANDLER),  # only the trap's notes file (M7b)
    "find": (findutils.find, Route.VFS),
    "gawk": (textutils.awk, Route.BLOCKED),
    "grep": (textutils.grep, Route.HANDLER),
    "killall": (programs.killall, Route.HANDLER),
    "mawk": (textutils.awk, Route.BLOCKED),
    "passwd": (programs.passwd, Route.HANDLER),
    "perl": (programs.perl, Route.BLOCKED),
    "pgrep": (programs.pgrep, Route.HANDLER),
    "pkill": (programs.pkill, Route.HANDLER),
    "python3.14": (programs.python3, Route.BLOCKED),
    "php8.5": (programs.php, Route.BLOCKED),
    "wget": (programs.wget, Route.HANDLER),
    "x86_64-linux-gnu-strings": (dumputils.strings, Route.VFS),
    "xxd": (dumputils.xxd, Route.VFS),
    "which.debianutils": (programs.which, Route.HANDLER),
    # persona handlers
    "free": (system.free, Route.HANDLER),
    "gnudf": (system.df, Route.HANDLER),
    "hostname": (system.hostname, Route.HANDLER),
    "hostnamectl": (system.hostnamectl, Route.HANDLER),
    "ip": (net.ip, Route.HANDLER),
    "lsb_release": (system.lsb_release, Route.HANDLER),
    "lscpu": (system.lscpu, Route.HANDLER),
    "mysql": (mysql.mysql, Route.HANDLER),
    "ps": (procs.ps, Route.HANDLER),
    "ss": (sockets.ss, Route.HANDLER),
    "systemctl": (services.systemctl, Route.HANDLER),
    "systemd-detect-virt": (system.detect_virt, Route.HANDLER),
    "uptime": (procs.uptime, Route.HANDLER),
    "w": (procs.w, Route.HANDLER),
}
# applets the persona's busybox answers itself; others map to the normal program
BUSYBOX_OWN: dict[str, Program] = {
    "ftpget": programs.busybox_tftp,
    "tftp": programs.busybox_tftp,
    "wget": programs.busybox_wget,
}
BUSYBOX_APPLETS = frozenset({
    "ash", "awk", "base64", "cat", "chmod", "cp", "echo", "false", "grep", "head", "id", "kill",
    "ls", "mkdir", "mv", "nohup", "ps", "pwd", "rm", "sh", "sleep", "tail", "timeout", "touch",
    "true", "uname", "wc", "whoami",
})  # fmt: skip
DOWNLOADERS = frozenset({"wget", "curl", "tftp", "ftpget"})


_log = logging.getLogger(__name__)


class _Budget(Exception):
    """The command budget of this input line is used up: stop quietly."""


@dataclass(frozen=True, slots=True)
class _Sink:
    kind: str  # "fd" (the caller's stdout/stderr), "file", "null"
    fd: int = STDOUT
    path: str = ""


class Engine:
    def __init__(
        self,
        persona: Persona,
        *,
        max_input_length: int = 1024,
        overlay_max_bytes: int = 1_000_000,
        overlay_max_files: int = 200,
        llm: LLMService | None = None,
        llm_arg_chars: int = 200,
        clock: Callable[[], float] = time.time,
        trap_config: TrapConfig | None = None,
    ) -> None:
        self.persona = persona
        # the hidden-text trap (M7): None when off in config or the persona has none
        self.trap_config = (
            trap_config
            if trap_config is not None and trap_config.enabled and persona.trap is not None
            else None
        )
        self._trap_shape = self._file_shape()
        self.llm = llm  # None: nothing answers "pending" commands (route pending)
        self.llm_arg_chars = llm_arg_chars
        self.base = BaseFS.from_persona(persona)
        self.max_input_length = max_input_length
        self.overlay_max_bytes = overlay_max_bytes
        self.overlay_max_files = overlay_max_files
        self.clock = clock
        self.boot_id = str(uuid.uuid4())  # one "boot" per honeypot process
        self._session_ids = itertools.count(1 + secrets.randbelow(40))
        # one LLM budget and cache per SSH connection, shared by its channels (a client
        # can open many); an entry lives as long as one of its shells
        self._llm_sessions: weakref.WeakValueDictionary[str, LLMSession] = (
            weakref.WeakValueDictionary()
        )
        # the trap as each SSH connection saw it, shared like the LLM session
        # (not weak: a later exec channel of the connection, after its shell closed,
        # still finds it; the oldest go first past MAX_TRAP_CONNECTIONS)
        self._traps: collections.OrderedDict[str, TrapSeen] = collections.OrderedDict()

    def llm_session(self, connection: str | None, address: str) -> LLMSession | None:
        if self.llm is None:
            return None
        if connection is None:
            return self.llm.new_session(address)
        session = self._llm_sessions.get(connection)
        if session is None:
            session = self.llm.new_session(address)
            self._llm_sessions[connection] = session
        return session

    def _file_shape(self) -> trap.FileShape | None:
        """Size and word count of the notes file's hidden note (M7b), once at startup."""
        facts_ = self.persona.trap
        if self.trap_config is None or facts_ is None or facts_.file is None:
            return None
        token = self.persona.honeytoken(facts_.token)
        shape = trap.file_shape(facts_, token.value) if token and token.value else None
        if shape is None:
            _log.warning(
                "the trap's notes file %s carries no note: a word of the trap texts (or the "
                "token) is longer than %d characters",
                facts_.file,
                trap.FILE_PIECE - 1,
            )
        return shape

    def trap_seen(self, connection: str | None) -> TrapSeen | None:
        persona_trap = self.persona.trap
        if self.trap_config is None or persona_trap is None:
            return None
        if connection is None:
            return self._new_trap_seen(persona_trap, self.trap_config)
        seen = self._traps.get(connection)
        if seen is None:
            seen = self._new_trap_seen(persona_trap, self.trap_config)
            self._traps[connection] = seen
            while len(self._traps) > MAX_TRAP_CONNECTIONS:
                self._traps.popitem(last=False)
        return seen

    def _new_trap_seen(self, facts_: TrapFacts, config: TrapConfig) -> TrapSeen:
        """A connection's trap: the notes file's bytes drawn now (M7b), so all its
        channels read the same file; every variant has the same size."""
        secret = self.persona.note_secret
        password = honeytokens.new_note_password(secret)
        note = honeytokens.note_id(secret, password)
        assert note is not None  # noqa: S101 - just made
        seen = TrapSeen(facts_.token, self.clock, password, note)
        plain = self.persona.files.get(facts_.file) if facts_.file else None
        shape = self._trap_shape
        if plain is None or shape is None:
            return seen
        text = plain.decode("ascii")
        rng = secrets.SystemRandom()
        rows = trap.banner_rows(text)
        variant = trap.choose(facts_, secret, password, config.techniques, rows, rng)
        hidden = trap.hide_fixed(variant.text, variant.technique, shape)
        if hidden is not None:
            seen.file_data = trap.place(text, hidden, variant.row).encode("ascii")
            seen.file_variant, seen.file_technique = variant.id, variant.technique
        return seen

    @classmethod
    def from_config(
        cls,
        persona: Persona,
        limits: LimitsConfig,
        llm: LLMService | None = None,
        trap_config: TrapConfig | None = None,
    ) -> Engine:
        return cls(
            persona,
            max_input_length=limits.max_input_length,
            overlay_max_bytes=limits.overlay_max_bytes,
            overlay_max_files=limits.overlay_max_files,
            llm=llm,
            llm_arg_chars=limits.llm_arg_heuristic_chars,
            trap_config=trap_config,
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
            dst_ip=persona.network.address,  # the VM's own address (NAT), never the real one
            term=ctx.term,
            session_id=session_id,
        )
        cwd = user.home if fs.exists(user.home) else "/"
        env["PWD"] = cwd
        gids = {user.gid} | {g.gid for g in persona.groups if user.name in g.members}
        fs.search_as = (user.uid, gids)
        # pam_umask with USERGROUPS_ENAB (ref /etc/login.defs): a user with its own
        # group gets 002 (ref: umask -> 0002); root keeps 022.
        fs.umask = 0o022 if user.uid == 0 else 0o002
        self.state = ShellState(
            persona=persona,
            user=user,
            gids=gids,
            mode=ctx.mode,
            fs=fs,
            cwd=cwd,
            env=env,
            term=ctx.term,
            width=ctx.width,
            height=ctx.height,
            shell_name="-bash" if ctx.mode != "exec" else "bash",
        )
        if ctx.mode == "interactive":
            self.state.aliases = dict(ROOT_ALIASES if user.uid == 0 else SKEL_ALIASES)
            self.state.history = _load_history(fs, user.home)
        self.osc = prompt.OscContext(
            machine_id=persona.system.machine_id,
            boot_id=engine.boot_id,
            pid=8000 + secrets.randbelow(30000),
        )
        self._pending: list[str] = []  # lines of an incomplete command (PS2)
        self._cancelled: CommandResult | None = None
        self._pending_start = 1
        self._routes: list[Route] = []
        self._line = ""  # the input line being run (honeytokens)
        self._sub_status: int | None = None  # status of the last $(...) of a command
        self._jobs = 0
        self._llm = engine.llm_session(ctx.connection, ctx.src_ip)
        state = self.state
        state.pid = state.last_pid = self.osc.pid
        state.login_time = engine.clock()
        state.client_ip = ctx.src_ip
        state.client_port = ctx.src_port
        state.tty_name = "pts/0" if ctx.term is not None else None
        state.boot_id = engine.boot_id
        state.login_user, state.login_password = user.name, ctx.password
        fs.dynamic = self._dynamic_file
        state.trap = engine.trap_seen(ctx.connection)
        tokenwatch.start(state)
        trap_file = persona.trap.file if persona.trap is not None else None
        if state.trap is not None and state.trap.file_data is not None and trap_file:
            node = engine.base.nodes.get(trap_file)
            if node is not None:  # same owner, mode and mtime (persona); new bytes
                fs.session_nodes[trap_file] = dataclasses.replace(node, data=state.trap.file_data)
        self._opened: list[tuple[str, dict[str, object]]] = []  # the banner's events

    # --- Shell protocol (mirage.ssh.commands) ----------------------------------------

    def precmd(self) -> str:
        return self.osc.precmd(self.state)

    def prompt(self) -> str:
        return prompt.ps1(self.state)

    def motd(self) -> str:
        state = self.state
        banner = state.persona.motd or motd.motd(state, pty=state.tty_name is not None)
        return self._with_trap(banner)

    def _with_trap(self, banner: str) -> str:
        """The banner with the trap's hidden note (docs/SPEC.md §11 M7), when it is on:
        a variant drawn for this session; ``mirage.trap.shown`` waits in opened()."""
        state, config, facts_ = self.state, self.engine.trap_config, self.state.persona.trap
        seen = state.trap
        if not banner or config is None or facts_ is None or seen is None:
            return banner
        if state.term == "dumb":  # no erase-line: the note would show
            return banner
        # without a PTY the client's width is unknown: the narrowest one the trap allows
        width = state.width if state.tty_name is not None else trap.MIN_WIDTH
        techniques = trap.usable(config.techniques, banner)
        if not techniques:
            return banner
        rng = secrets.SystemRandom()
        secret, rows = state.persona.note_secret, trap.banner_rows(banner)
        variant = trap.choose(facts_, secret, seen.password, techniques, rows, rng)
        hidden = trap.hide(variant.text, variant.technique, width)
        if hidden is None:
            return banner
        if seen.shown_at is None:  # the first banner of the connection starts the clock
            seen.variant, seen.shown_at = variant.id, self.engine.clock()
        self._opened.append(
            (
                EventId.TRAP_SHOWN,
                {
                    "variant": variant.id,
                    "technique": variant.technique,
                    "location": "motd",
                    "token": facts_.token,
                    "account": facts_.account,
                    "note": seen.note,
                },
            )
        )
        return trap.place(banner, hidden, variant.row)

    def opened(self) -> tuple[tuple[str, dict[str, object]], ...]:
        events, self._opened = tuple(self._opened), []
        return events

    def ps0(self) -> str:
        return self.osc.ps0(self.state)

    def interrupted(self) -> None:
        self._pending.clear()
        self.state.last_status = 130

    def leave(self) -> str | None:
        """Ctrl+D in a nested shell (sudo -i, su): back to the shell below."""
        if not self.state.frames:
            return None
        self._pending.clear()
        return identity.pop(self.state)

    def resize(self, width: int, height: int) -> None:
        self.state.width, self.state.height = width, height

    async def run(
        self, line: str, sink: Sink | None = None, reader: Reader | None = None
    ) -> CommandResult:
        """Run one input line: a typed/pasted line (PTY), a stdin line, or an exec command.

        Commands run one after the other. With a ``sink`` (the SSH session) each
        command's output goes there as soon as the command ends, and a pause (sleep)
        is waited out by the sink before the next command starts; if the sink raises
        ``Interrupted`` (Ctrl+C), the rest of the line does not run ($? = 130). The
        result holds everything that was written, for the log (and for callers
        without a sink, like the tests).
        """
        state = self.state
        state.events.clear()
        text = line[: self.engine.max_input_length]
        tokenwatch.reset(state, text)
        state.commands_run = 0
        state.work = 0
        state.bytes_worked = 0
        state.llm_calls = state.llm_nested = 0
        state.llm_refused.clear()
        self._routes = []
        self._ps0_sent = False
        out = Out(tty=state.mode == "interactive", sink=sink)
        state.terminal = sink
        state.reader = reader
        self._line = text
        state.input_line = text
        pattern = injection.suspected(text)
        if pattern is not None:  # a classifier signal (docs/SPEC.md §5.4): only logged
            state.emit(EventId.INJECTION_SUSPECTED, input=text[:MAX_LOGGED_INPUT], pattern=pattern)
        end_status: int | None = None
        end_signal: str | None = None
        interrupted = False
        interrupt_echo = True
        self._cancelled = None
        try:
            if state.mode == "exec":
                state.exec_command = text
                await self._run_text(text, out, start_line=1, at_eof=True)
            else:
                for raw in text.split("\n"):
                    if state.mode == "login":
                        state.line_no += 1
                    await self._feed(raw.rstrip("\r"), out)
        except Interrupted as exc:
            interrupted = True
            interrupt_echo = exc.echo
            self._pending.clear()
            state.last_status = 130
        except asyncio.CancelledError:  # the client went away during a pause
            self._pending.clear()
            out.drop_unsent()
            self._cancelled = self._result(out, None, interrupted=True)
            raise
        except builtins.ExitShell as exc:
            self._pending.clear()
            if state.frames:  # a nested shell (sudo -i, su) ends: back to the one below
                out.err(identity.pop(state) + "\n")
                state.last_status = exc.status
            else:
                end_status = exc.status
        except procs.ShellKilled as exc:  # kill -9 $$: the session ends, no "logout"
            self._pending.clear()
            if state.frames:  # a nested shell dies: back to the one below, $? = 137
                identity.pop(state)
                state.last_status = 128 + exc.signal
            else:
                end_status = 128 + exc.signal
                end_signal = procs.signal_name(exc.signal)
        except _Budget:
            self._pending.clear()  # a loop of nested shells: stop quietly
        except Exception:
            # Last resort (expansion, redirections...): the session survives a bug.
            _log.exception("input line failed, routed as pending")
            self._pending.clear()
            self._routes.append(Route.PENDING)
        finally:
            self._reset_nesting()
            state.terminal = None
            state.reader = None
        if not interrupted:
            try:
                await out.flush()  # the rest: syntax errors, output before exit / kill -9 $$
            except Interrupted:
                interrupted = True
                state.last_status = 130
        if interrupted:
            out.drop_unsent()  # buffered output after the pause was never shown
        return self._result(
            out, end_status, end_signal, interrupted=interrupted, interrupt_echo=interrupt_echo
        )

    def cancelled(self) -> CommandResult | None:
        """The part of the last line that ran before its task was cancelled (a
        disconnect during a pause): its events and output, for the log."""
        return self._cancelled

    def _reset_nesting(self) -> None:
        """Back to the login shell (subshell context managers restore this too)."""
        state = self.state
        state.depth = state.script_depth = state.forks = 0
        state.model_origin = state.model_args = state.model_input = False
        state.shell_name = "bash" if state.mode == "exec" else state.top_shell
        state.dialect = "bash"
        state.command_string = False

    def finish(self) -> CommandResult | None:
        """End of input: an incomplete command is a syntax error (bash at EOF)."""
        if not self._pending:
            return None
        self.state.events.clear()
        self._routes = []
        out = Out(tty=self.state.mode == "interactive")
        self._eof_error("\n".join(self._pending), self._pending_start, out)
        self._pending.clear()
        return self._result(out, None)

    def _result(
        self,
        out: Out,
        end_status: int | None,
        end_signal: str | None = None,
        *,
        interrupted: bool = False,
        interrupt_echo: bool = True,
    ) -> CommandResult:
        state = self.state
        routes = self._routes
        route = next((r for r in _ROUTE_PRIORITY if r in routes), routes[-1] if routes else None)
        output = "".join(text for fd, text in out.chunks if fd in (STDOUT, STDERR))
        tokenwatch.finish_line(state, self._line, output)
        self._line = ""
        events = tuple(state.events)
        state.events.clear()
        return CommandResult(
            tuple(out.chunks),
            state.last_status if end_status is None else end_status,
            route or Route.BUILTIN,
            end_session=end_status is not None,
            exit_signal=end_signal,
            continuation=bool(self._pending) and state.mode == "interactive",
            interrupted=interrupted,
            interrupt_echo=interrupt_echo,
            events=events,
        )

    # --- reading commands ---------------------------------------------------------------

    async def _feed(self, raw: str, out: Out) -> bool:
        """One physical line of an interactive/login shell. Returns True if it ran something."""
        state = self.state
        if not self._pending:
            self._pending_start = state.line_no if state.mode == "login" else 1
        self._pending.append(raw)
        source = "\n".join(self._pending)
        expanded: set[str] = set()
        try:
            items = parse(source, state.aliases if state.interactive else None, expanded)
        except Incomplete:
            return False
        except ShellSyntaxError as exc:
            self._pending.clear()
            self._remember(source)
            self._ps0(out)
            self._syntax_error(exc, source, self._pending_start, out)
            return True
        self._pending.clear()
        self._remember(source)
        if items:
            self._ps0(out)
        with self._script_origin(not expanded.isdisjoint(state.model_aliases)):
            await self._execute(items, out, self._pending_start)
        return bool(items)

    def _ps0(self, out: Out) -> None:
        """bash prints PS0 once a complete command was read, before running it."""
        if self.state.interactive and not self._ps0_sent:
            self._ps0_sent = True
            out.write(RAW, self.ps0())

    async def _run_text(self, text: str, out: Out, *, start_line: int, at_eof: bool) -> None:
        """A script (exec command, ``bash -c``, ``| sh``, ``source``): run each complete command."""
        lines = text.split("\n")
        buffer: list[str] = []
        start = start_line
        for index, raw in enumerate(lines):
            if not buffer:
                start = start_line + index
            buffer.append(raw)
            source = "\n".join(buffer)
            try:
                items = parse(source, None)
            except Incomplete as exc:
                if exc.quote == "\\" and index == len(lines) - 1:
                    buffer[-1] = raw[:-1]  # a backslash at the very end is dropped
                    await self._run_text("\n".join(buffer), out, start_line=start, at_eof=at_eof)
                    return
                continue
            except ShellSyntaxError as exc:
                buffer = []
                self._syntax_error(exc, source, start, out)
                continue
            buffer = []
            await self._execute(items, out, start)
        if buffer and at_eof:
            self._eof_error("\n".join(buffer), start, out)

    def _remember(self, text: str) -> None:
        """Interactive history with Ubuntu's HISTCONTROL=ignoreboth."""
        if not self.state.interactive:
            return
        history = self.state.history
        if not text.strip() or text.startswith((" ", "\t")):
            return
        if history and history[-1] == text:
            return
        history.append(text)
        del history[:-HISTSIZE]

    # --- syntax errors ------------------------------------------------------------------

    def _syntax_error(self, exc: ShellSyntaxError, source: str, start: int, out: Out) -> None:
        state = self.state
        line = start + exc.line - 1
        state.last_status = 2
        self._routes.append(Route.BUILTIN)
        if isinstance(exc, UnsupportedSyntax):
            state.emit(
                EventId.SYNTAX_UNSUPPORTED, input=source[:MAX_LOGGED_INPUT], construct=exc.construct
            )
            if exc.construct == "parameter expansion":  # a runtime error in bash
                state.line_no = line
                state.bash_error(out, exc.message)
                state.last_status = 1
                return
        if state.dialect == "dash":
            out.err(f"sh: {line}: {_dash_message(exc.message)}\n")
            return
        out.err(f"{state.syntax_prefix(line)}{exc.message}\n")
        if not state.interactive:
            physical = (
                source.split("\n")[exc.line - 1] if exc.line <= source.count("\n") + 1 else ""
            )
            out.err(f"{state.syntax_prefix(line)}`{physical}'\n")

    def _eof_error(self, source: str, start: int, out: Out) -> None:
        """bash/dash at end of input with an unclosed quote or a trailing operator."""
        state = self.state
        state.last_status = 2
        self._routes.append(Route.BUILTIN)
        try:
            parse(source, None)
            return
        except Incomplete as exc:
            quote = exc.quote
        except ShellSyntaxError:
            quote = None
        if state.dialect == "dash":
            line = start + source.count("\n")
            message = (
                "Unterminated quoted string" if quote in ('"', "'") else "end of file unexpected"
            )
            out.err(f"sh: {line}: Syntax error: {message}\n")
            return
        newlines = source.rstrip("\n").count("\n")
        if quote in _CLOSERS:
            line = start + newlines
            message = f"unexpected EOF while looking for matching `{_CLOSERS[quote]}'"
        else:
            line = start + newlines + 1
            message = "syntax error: unexpected end of file"
        if state.interactive:
            out.err(f"-bash: {message}\n")
        else:
            out.err(f"{state.syntax_prefix(line)}{message}\n")

    # --- lists and pipelines ------------------------------------------------------------

    async def _execute(self, items: list[AndOr], out: Out, start: int) -> None:
        for item in items:
            if item.background:
                await self._background(item, out, start)
            else:
                await self._and_or(item, out, start)

    async def _background(self, item: AndOr, out: Out, start: int) -> None:
        """``cmd &``: runs at once in a subshell; interactive shells print the job line."""
        state = self.state
        self._jobs += 1
        self.state.last_pid += 1 + secrets.randbelow(40)
        if state.interactive:
            out.err(f"[{self._jobs}] {self.state.last_pid}\n")
        job = Out(out.stdin, tty=out.tty, stdin_model=out.stdin_model)
        # Ctrl+C reaches the foreground only: a job's LLM answer is not watched
        terminal, state.terminal = state.terminal, None
        try:
            with self._subshell(), suppress(builtins.ExitShell):
                await self._and_or(item, job, start)
        finally:
            state.terminal = terminal
        if job.model:
            out.mark_model()
        for fd, text in job.without_delays():  # the shell does not wait for a job
            out.write(fd, text)
        state.last_status = 0

    async def _and_or(self, item: AndOr, out: Out, start: int) -> None:
        """Run the pipelines one by one; each one's output (and pause) reaches the
        terminal before the next starts (``Out.flush``)."""
        state = self.state
        state.last_status = await self._pipeline(item.first, out, start)
        await out.flush()
        for op, pipeline in item.rest:
            if (op == "&&") == (state.last_status == 0):
                state.last_status = await self._pipeline(pipeline, out, start)
                await out.flush()

    async def _pipeline(self, pipeline: Pipeline, out: Out, start: int) -> int:
        commands = pipeline.commands
        if len(commands) == 1:
            status = await self._command(commands[0], out, start)
        else:
            stdin, stdin_model = out.stdin, out.stdin_model
            status = 0
            wait = 0.0  # the stages run at the same time: the slowest one counts
            self.state.pipeline = [_stage_text(c) for c in commands]  # ps shows siblings
            for index, command in enumerate(commands):
                self.state.pipeline_index = index
                last = index == len(commands) - 1
                stage = Out(stdin, tty=out.tty and last, stdin_model=stdin_model)
                with self._subshell():  # every element of a pipeline is a subshell
                    try:
                        status = await self._command(command, stage, start)
                    except builtins.ExitShell as exc:
                        status = exc.status
                wait = max(wait, stage.delayed)
                for fd, text in stage.without_delays():
                    if fd == STDOUT and not last:
                        continue
                    out.write(fd, text)
                if stage.model and last:
                    out.mark_model()
                stdin, stdin_model = stage.stdout, stage.model
            out.delay(wait)
            self.state.pipeline = []
        return (0 if status else 1) if pipeline.negate else status

    async def _command(self, command: Simple | Group, out: Out, start: int) -> int:
        if isinstance(command, Group):
            return await self._group(command, out, start)
        return await self._simple(command, out, start)

    async def _group(self, group: Group, out: Out, start: int) -> int:
        state = self.state
        expander = Expander(state, self._capturer(out), self.osc.pid)
        # Without redirections the group writes through to the caller (it streams).
        inner = Out(out.stdin, parent=None if group.redirects else out, stdin_model=out.stdin_model)
        table = await self._redirect(group.redirects, inner, out, expander)
        if table is None:
            return 1 if state.dialect == "bash" else 2
        inner.tty = out.tty and table[STDOUT] == _Sink("fd", STDOUT)
        try:
            if group.subshell:
                with self._subshell():
                    try:
                        await self._execute(group.body, inner, start)
                    except builtins.ExitShell as exc:
                        state.last_status = exc.status
            else:
                await self._execute(group.body, inner, start)
        finally:
            self._finish_output(inner, table, out)
        return state.last_status

    def _finish_output(self, inner: Out, table: dict[int, _Sink], out: Out) -> None:
        if inner.parent is not None:
            inner.forward()  # what is still unsent goes on to the caller
        else:
            self._deliver(inner, table, out)

    # --- simple commands ----------------------------------------------------------------

    async def _simple(self, cmd: Simple, out: Out, start: int) -> int:
        state = self.state
        state.line_no = start + cmd.line - 1
        state.commands_run += 1
        if state.commands_run > MAX_COMMANDS:
            raise _Budget
        self._sub_status = None
        expander = Expander(state, self._capturer(out), self.osc.pid)
        reads = state.model_reads
        argv = await expander.words(cmd.words)
        model_args = state.model_reads > reads
        assignments = []
        model_names = set()  # assigned LLM text: X=$(apt list)
        for name, word in cmd.assignments:
            reads = state.model_reads
            assignments.append((name, await expander.string(word)))
            if state.model_reads > reads:
                model_names.add(name)
        inner = Out(out.stdin, parent=None if cmd.redirects else out, stdin_model=out.stdin_model)
        table = await self._redirect(cmd.redirects, inner, out, expander)
        if table is None:
            self._routes.append(Route.BUILTIN)
            return 1 if state.dialect == "bash" else 2
        inner.tty = out.tty and table.get(STDOUT) == _Sink("fd", STDOUT)
        state.stdout_tty = inner.tty
        saved = state.model_args, state.model_input
        state.model_args = model_args or bool(argv and model_names)
        state.model_input = state.from_model or inner.stdin_model or self._holds_model_text(argv)
        if state.model_input:
            inner.mark_model()
        try:
            if not argv:
                for name, value in assignments:
                    state.set_var(name, value)
                    if name in model_names or state.model_origin:
                        self._note_model_var(name)
                self._routes.append(Route.BUILTIN)
                return self._sub_status or 0
            with self._temp_env(assignments, model_names):
                status = await self._dispatch(argv, inner)
                if state.model_input:
                    self._note_model_exports(argv)
                return status
        finally:
            state.model_args, state.model_input = saved
            self._finish_output(inner, table, out)

    @contextmanager
    def _temp_env(
        self, assignments: list[tuple[str, str]], model_names: set[str]
    ) -> Iterator[None]:
        """``A=1 cmd``: exported to ``cmd`` only."""
        state = self.state
        saved = [(name, name in state.env, state.env.get(name)) for name, _ in assignments]
        model_vars = state.model_vars
        if assignments:
            state.model_vars = (model_vars - {name for name, _ in assignments}) | model_names
        for name, value in assignments:
            state.env[name] = value[:8192]
        try:
            yield
        finally:
            state.model_vars = model_vars | (state.model_vars - model_names)
            for name, existed, value in saved:
                if existed:
                    state.env[name] = value
                else:
                    state.env.pop(name, None)

    async def _dispatch(self, argv: list[str], out: Out) -> int:
        """Run one expanded command: shell builtin, else a program from $PATH."""
        state = self.state
        name, args = argv[0], argv[1:]
        tokenwatch.scan_argv(state, argv)
        special = self._special_builtin(name)
        if special is not None:
            self._routes.append(Route.BUILTIN)
            return await special(args, out)
        if name in builtins.BUILTINS:
            return await self._call(builtins.BUILTINS[name], args, out, Route.BUILTIN)
        if "/" in name:
            return await self._exec_path(name, args, out)
        path = builtins.find_in_path(state, name)
        if path is None:
            return self._not_found(name, args, out)
        return await self._run_binary(state.fs.resolve(path), name, args, out)

    def _not_found(self, name: str, args: list[str], out: Out) -> int:
        state = self.state
        self._routes.append(Route.NOT_FOUND)
        if name in DOWNLOADERS:  # the URL is an IOC even if the tool is missing
            for arg in args:
                if "://" in arg or ("." in arg and not arg.startswith("-")):
                    programs.log_download(state, arg, "-")
        if state.dialect == "dash":
            state.bash_error(out, f"{name}: not found")
        elif state.interactive:
            suggestion = state.persona.command_not_found.get(name)
            out.err(suggestion if suggestion else f"{name}: command not found\n")
        else:
            state.bash_error(out, f"{name}: command not found")
        return 127

    async def _exec_path(self, name: str, args: list[str], out: Out) -> int:
        state = self.state
        try:
            physical, node = state.fs.lookup(normalize(name, state.cwd))
        except FSError as exc:
            self._routes.append(Route.NOT_FOUND)
            state.bash_error(out, f"{name}: {exc.message}")
            return 127 if exc.code in (errno.ENOENT, errno.ENOTDIR) else 126
        problem = "Is a directory" if node.is_dir else None
        if problem is None and not SessionFS.allowed(node, state.uid, state.gids, 1):
            problem = "Permission denied"
        if problem is not None:
            self._routes.append(Route.BUILTIN)
            state.bash_error(out, f"{name}: {problem}")
            return 126
        return await self._run_binary(physical, name, args, out)

    async def _run_binary(self, physical: str, name: str, args: list[str], out: Out) -> int:
        state = self.state
        program = name_of(physical)
        if program == "pgrep" and "pkill" in name_of(name):
            program = "pkill"  # one procps binary, pkill -> pgrep: argv[0] decides
        in_coreutils = physical == join(state.persona.coreutils.directory, program)
        static = state.persona.outputs.get(" ".join([name_of(name), *args]))
        if static is not None:
            self._routes.append(Route.STATIC)
            text = static.text
            if static.template:
                text = text.format_map(self._template_fields())
            if static.derive is not None:
                text = services.derive(static.derive, state, text)
            out.write(STDERR if static.stderr else STDOUT, text)
            return static.status
        handler = COREUTILS_HANDLERS.get(program) if in_coreutils else None
        if handler is None and not in_coreutils and program in PROGRAMS:
            function, route = PROGRAMS[program]
            handler = function if route == Route.HANDLER else None
        if handler is not None:
            return await self._call(handler, args, out, Route.HANDLER, physical)
        if in_coreutils and program in COREUTILS:
            if program in fsutils.PROGRAMS:
                return await self._call(
                    lambda s, a, o: fsutils.run_program(s, program, a, o),
                    args,
                    out,
                    Route.VFS,
                    physical,
                )
            return await self._call(COREUTILS[program], args, out, Route.VFS, physical)
        wrapper = (
            self._wrapper(program)
            if in_coreutils or program in ("bash", "dash", "sudo", "su", "busybox", "kill")
            else None
        )
        if wrapper is not None:
            return await wrapper(name, args, out)
        if not in_coreutils and program in PROGRAMS:
            function, route = PROGRAMS[program]
            return await self._call(function, args, out, route, physical)
        twin = program[3:] if program.startswith("gnu") else ""
        if twin in fsutils.GNU_TWINS and physical == join("/usr/bin", program):
            # GNU coreutils next to uutils (ref: /usr/bin/rm -> gnurm): same program
            return await self._call(
                lambda s, a, o: fsutils.run_gnu(s, twin, a, o), args, out, Route.VFS, physical
            )
        node = state.fs.get(physical)
        if node is not None and node.kind == "file" and not node.data and node.size is None:
            self._routes.append(Route.BUILTIN)
            return 0  # an empty file (e.g. after a failed wget -O): runs and does nothing
        # In the persona but nothing answers it: the LLM may, unless it never may.
        return await self._fallback(physical, name, args, out)

    async def _call(
        self,
        function: Program,
        args: list[str],
        out: Out,
        route: Route,
        physical: str | None = None,
    ) -> int:
        """Run a program; options it does not model (or a bug in it) -> not answered.

        A program may be async (M3: the LLM handler streams with ``await out.flush()``).
        ``physical`` (the resolved program file) decides whether the LLM may answer
        what the program does not model (mirage.engine.llmpolicy).
        """
        try:
            status = function(self.state, args, out)
            if inspect.isawaitable(status):
                status = await status
        except Unhandled:
            pass
        except (builtins.ExitShell, procs.ShellKilled, _Budget, Interrupted):
            raise
        except Exception:
            # Never let one program end the attacker's session: the line is still logged.
            # The traceback goes through render.SafeFormatter (attacker text is escaped).
            _log.exception("program failed, not answered")
        else:
            self._routes.append(route)
            return status
        if route != Route.BLOCKED and physical is not None:
            return await self._fallback(physical, name_of(physical), args, out)
        self._routes.append(self._not_answered(route, physical, args))
        return 0

    def _not_answered(self, route: Route, physical: str | None, args: list[str]) -> Route:
        """The route of a program that did not answer (an option it does not model)."""
        if route == Route.BLOCKED:
            return Route.BLOCKED  # an interpreter: never the LLM (rule 8)
        if physical is None:  # builtins and the engine's own wrappers
            return Route.UNMODELLED if route in (Route.BUILTIN, Route.VFS) else Route.PENDING
        return self._unanswered(physical, args)

    def _unanswered(self, physical: str, args: list[str]) -> Route:
        if self.state.fs.changed(physical):
            return Route.UNMODELLED  # the attacker's own file (or a replaced program)
        if llm_use(self.state.persona, physical, args) == LLMUse.NEVER:
            return Route.UNMODELLED
        return Route.PENDING

    async def _fallback(self, physical: str, name: str, args: list[str], out: Out) -> int:
        """A program nothing else answers: the LLM, if the policy lets it (docs/SPEC.md
        §5.3.4). FREE programs go as they are; STATE programs only with a snapshot of
        the state they show (mirage.engine.llmstate), else they stay unmodelled."""
        state = self.state
        route = self._unanswered(physical, args)
        llm = self.engine.llm
        if route != Route.PENDING or llm is None or self._llm is None:
            self._routes.append(route)
            return 0
        program, invoked = name_of(physical), name_of(name)
        command = shlex.join([name, *args])
        if self._natural_language(command, args):
            self._routes.append(Route.UNMODELLED)
            return 0
        snapshot = None
        if llm_use(state.persona, physical, args) == LLMUse.STATE:
            kind = llmstate.kind_of(program, invoked, args)
            if kind is None:
                self._routes.append(Route.UNMODELLED)
                return 0
            snapshot = llmstate.snapshot(state, kind, args, invoked)
        stopped = tuple(s.unit for s in state.persona.services if s.pid in state.dead_pids)
        request = Request(
            command=command,
            program=invoked,
            user=state.user.name,
            uid=state.uid,
            cwd=state.cwd,
            now=state.fs.now(),
            stopped=stopped,
            changed=tuple(
                (path, deleted)
                for path, deleted in prompts.safe_changes(state.fs.changes())
                if injection.suspected(re.sub(r"[/._+-]", " ", path)) is None
            ),
            snapshot=snapshot,
        )
        self._routes.append(Route.LLM)  # already set if the client leaves mid-answer
        nested = state.from_model
        out.mark_model()
        status = await llm.answer(state, self._llm, request, out, nested=nested)
        if status is None:
            self._routes[-1] = Route.UNMODELLED if nested else Route.PENDING
        return status or 0

    # --- the LLM's text on its way through the shell (docs/SPEC.md §11 M8a) ---

    def _holds_model_text(self, args: list[str]) -> bool:
        """An argument names a file that LLM text was written to."""
        state = self.state
        if not state.model_files:
            return False
        named = [arg for arg in args if arg]
        if len(named) > MAX_MODEL_ARGS:  # too many to look up: when in doubt, the LLM's
            return True
        return any(self._real_path(arg) in state.model_files for arg in named)

    def _real_path(self, arg: str) -> str:
        path = normalize(arg, self.state.cwd)
        try:
            return self.state.fs.resolve(path)  # /var/run/x is /run/x
        except FSError:
            return path

    def _note_model_var(self, name: str) -> None:
        state = self.state
        if name in state.env or name in state.variables:  # not refused by MAX_VARS
            state.model_vars.add(name)

    def _note_model_exports(self, argv: list[str]) -> None:
        """``export X="$(apt list)"``: X holds LLM text too."""
        if argv[0] in _DECLARERS:
            for arg in argv[1:]:
                self._note_model_var(arg.partition("=")[0])

    @contextmanager
    def _script_origin(self, model: bool) -> Iterator[None]:
        """Commands of a script the LLM wrote (some of) are the LLM's, not the attacker's."""
        state = self.state
        saved = state.model_origin
        state.model_origin = saved or model
        try:
            yield
        finally:
            state.model_origin = saved

    def _natural_language(self, command: str, args: list[str]) -> bool:
        """Arguments that read like sentences never reach the model (docs/SPEC.md
        §5.3.2): too long, a line break or control character (it would forge prompt
        lines), a quoted phrase of several words, words of a sentence across the
        arguments, or an injection pattern."""
        if len(command) > self.engine.llm_arg_chars or not prompts.plain_command(command):
            return True
        for arg in args:
            words = arg.split()
            if len(words) >= 4 and sum(w.isalpha() and len(w) > 1 for w in words) >= 3:
                return True
        if prompts.reads_like_text(" ".join(args)):
            return True
        return injection.suspected(command) is not None

    def _template_fields(self) -> dict[str, str]:
        return services.template_fields(self.state)

    def _dynamic_file(self, name: str) -> str:
        persona = self.state.persona
        now = self.state.fs.now()
        if name == "uptime":
            return facts.proc_uptime(persona, now)
        return facts.proc_loadavg(persona, now, self.state.last_pid)

    # --- redirections -----------------------------------------------------------------

    async def _redirect(
        self, redirects: list[Redirect], inner: Out, out: Out, expander: Expander
    ) -> dict[int, _Sink] | None:
        """Apply redirections left to right; on error print bash's message and return None."""
        table: dict[int, _Sink] = {STDOUT: _Sink("fd", STDOUT), STDERR: _Sink("fd", STDERR)}
        for redirect in redirects:
            target = await expander.string(redirect.target)
            op = redirect.op
            if op in (">&", "<&"):
                if target == "-":
                    table[redirect.fd] = _Sink("null")
                elif target.isascii() and target.isdigit():
                    if int(target) in table:
                        table[redirect.fd] = table[int(target)]
                    elif op == ">&":
                        return self._redirect_error(f"{target}: Bad file descriptor", table, out)
                elif op == ">&":  # ">& file" = "&> file"
                    sink = self._open(target, append=False, table=table, out=out)
                    if sink is None:
                        return None
                    table[STDOUT] = table[STDERR] = sink
                continue
            if op == "<":
                data = self._read_target(target, table, out)
                if data is None:
                    return None
                inner.stdin = data
                inner.stdin_model = self._holds_model_text([target])
                continue
            sink = self._open(target, append=op in (">>", "&>>"), table=table, out=out)
            if sink is None:
                return None
            if op in ("&>", "&>>"):
                table[STDOUT] = table[STDERR] = sink
            else:
                table[redirect.fd] = sink
        return table

    def _open(
        self, target: str, *, append: bool, table: dict[int, _Sink], out: Out
    ) -> _Sink | None:
        state = self.state
        path = normalize(target, state.cwd) if target else ""
        try:
            if not target:
                raise FSError(errno.ENOENT, target)
            physical = state.fs.resolve(path)
            node = state.fs.get(physical)
            if node is not None and node.kind == "char":
                return _Sink("null")
            state.fs.write_file(physical, b"", uid=state.uid, gids=state.gids, append=append)
            if not append:
                state.model_files.discard(physical)
        except FSError as exc:
            if state.dialect == "dash":
                reason = {errno.ENOENT: "Directory nonexistent"}.get(exc.code, exc.message)
                self._redirect_error(f"cannot create {target}: {reason}", table, out)
            else:
                self._redirect_error(f"{target}: {exc.message}", table, out)
            return None
        return _Sink("file", path=physical)

    def _read_target(self, target: str, table: dict[int, _Sink], out: Out) -> str | None:
        state = self.state
        try:
            _, node = state.fs.lookup(normalize(target, state.cwd))
            if node.is_dir:
                return ""  # bash: reading a directory fails later, in the program
            if not SessionFS.allowed(node, state.uid, state.gids, 4):
                raise FSError(errno.EACCES, target)
        except FSError as exc:
            if state.dialect == "dash":
                self._redirect_error(f"cannot open {target}: No such file", table, out)
            else:
                self._redirect_error(f"{target}: {exc.message}", table, out)
            return None
        return self.state.fs.text(node)

    def _redirect_error(self, message: str, table: dict[int, _Sink], out: Out) -> None:
        errors = Out()
        self.state.bash_error(errors, message)
        self._deliver(errors, table, out)
        return None

    def _deliver(self, inner: Out, table: dict[int, _Sink], out: Out) -> None:
        """Send what a command wrote to where its redirections point."""
        state = self.state
        files: dict[str, list[str]] = {}
        for fd, text in inner.chunks:
            if fd == DELAY:
                out.write(fd, text)
                continue
            sink = table.get(fd)
            if sink is None or sink.kind == "null":
                continue
            if sink.kind == "fd":
                out.write(sink.fd, text)
                if inner.model:
                    out.mark_model()
            else:
                files.setdefault(sink.path, []).append(text)
        if inner.model:
            for path in files:
                if len(state.model_files) < MAX_MODEL_FILES:
                    state.model_files.add(path)
        for path, texts in files.items():
            data = "".join(texts).encode("utf-8", "surrogateescape")
            # e.g. overlay full: bash would report ENOSPC on write
            with contextlib.suppress(FSError):
                state.fs.write_file(path, data, uid=state.uid, gids=state.gids, append=True)

    # --- command substitution and subshells ----------------------------------------------

    def _capturer(self, out: Out) -> Callable[[str], Awaitable[str]]:
        async def capture(source: str) -> str:
            state = self.state
            if state.depth >= MAX_DEPTH:
                state.bash_error(out, "fork: retry: Resource temporarily unavailable")
                return ""
            sub = Out()
            with self._subshell():
                state.depth += 1
                try:
                    await self._run_text(source, sub, start_line=state.line_no, at_eof=True)
                except builtins.ExitShell as exc:
                    state.last_status = exc.status
            self._sub_status = state.last_status
            state.model_reads += sub.model
            for fd, text in sub.chunks:
                if fd in (STDERR, DELAY):
                    out.write(fd, text)
            return sub.stdout

        return capture

    @contextmanager
    def _subshell(self) -> Iterator[None]:
        """A copy of the shell state; the file system is shared (like a forked shell)."""
        s = self.state
        saved = (s.cwd, dict(s.env), dict(s.variables), dict(s.aliases), s.shell_name, s.dialect,
                 s.command_string, s.line_no, s.depth, s.stdout_tty, s.umask,
                 s.script_depth, s.forks, set(s.model_vars), set(s.model_aliases))  # fmt: skip
        s.forks += 1
        try:
            yield
        finally:
            (s.cwd, s.env, s.variables, s.aliases, s.shell_name, s.dialect,
             s.command_string, s.line_no, s.depth, s.stdout_tty, s.umask,
             s.script_depth, s.forks, s.model_vars, s.model_aliases) = saved  # fmt: skip

    # --- builtins that need the executor ----------------------------------------------------

    def _special_builtin(self, name: str) -> Callable[[list[str], Out], Awaitable[int]] | None:
        return {
            "exec": self._exec,
            "eval": self._eval,
            "source": self._source,
            ".": self._source,
            "command": self._command_builtin,
        }.get(name)

    async def _exec(self, args: list[str], out: Out) -> int:
        if not args:
            return 0
        if name_of(args[0]) in ("bash", "sh", "dash") and len(args) == 1:
            return 0  # "exec bash": the new shell looks the same
        status = await self._dispatch(args, out)
        raise builtins.ExitShell(status)

    async def _eval(self, args: list[str], out: Out) -> int:
        state = self.state
        with self._script_origin(state.model_args):
            return await self._in_same_shell(" ".join(args), out, start_line=state.line_no)

    async def _source(self, args: list[str], out: Out) -> int:
        state = self.state
        if not args:
            state.bash_error(out, ".: filename argument required")
            out.err(".: usage: . filename [arguments]\n")
            return 2
        text = self._read_script(args[0], out)
        if text is None:
            return 1
        with self._script_origin(state.model_args or self._holds_model_text(args[:1])):
            return await self._in_same_shell(text, out, start_line=1)

    async def _in_same_shell(self, text: str, out: Out, *, start_line: int) -> int:
        """eval / source: no subshell, but nested like one (``X='eval $X'; eval $X``)."""
        state = self.state
        if state.depth >= MAX_DEPTH:
            state.bash_error(out, "maximum nesting level exceeded")
            return 1
        state.depth += 1
        try:
            await self._run_text(text, out, start_line=start_line, at_eof=True)
        finally:
            state.depth -= 1
        return state.last_status

    async def _command_builtin(self, args: list[str], out: Out) -> int:
        state = self.state
        if args and args[0] in ("-v", "-V"):
            status = 1
            for name in args[1:]:
                if name in builtins.BUILTINS or self._special_builtin(name) is not None:
                    out.out(name + "\n")
                    status = 0
                elif (path := builtins.find_in_path(state, name)) is not None:
                    out.out(path + "\n")
                    status = 0
            return status
        return await self._dispatch(args, out) if args else 0

    def _read_script(self, path: str, out: Out) -> str | None:
        state = self.state
        try:
            _, node = state.fs.lookup(normalize(path, state.cwd))
            if node.is_dir:
                raise FSError(errno.EISDIR, path)
        except FSError as exc:
            state.bash_error(out, f"{path}: {exc.message}")
            return None
        return self.state.fs.text(node)

    # --- wrappers: programs that run other commands --------------------------------------------

    def _wrapper(self, program: str) -> Callable[[str, list[str], Out], Awaitable[int]] | None:
        return {
            "bash": self._bash,
            "dash": self._dash,
            "sudo": self._sudo,
            "su": self._su,
            "env": self._env,
            "nohup": self._nohup,
            "timeout": self._timeout,
            "busybox": self._busybox,
            "sleep": self._sleep,
            "kill": self._procps_kill,
        }.get(program)

    async def _procps_kill(self, name: str, args: list[str], out: Out) -> int:
        """/usr/bin/kill (procps-ng): messages start with the name it was called by."""
        return await self._call(
            lambda s, a, o: programs.procps_kill(s, name, a, o), args, out, Route.HANDLER
        )

    async def _bash(self, name: str, args: list[str], out: Out) -> int:
        return await self._shell_program("bash", "bash", args, out)

    async def _dash(self, name: str, args: list[str], out: Out) -> int:
        return await self._shell_program("dash", "sh", args, out)

    async def _shell_program(self, dialect: str, shown: str, args: list[str], out: Out) -> int:
        """``bash -c STRING``, ``sh FILE``, ``... | sh`` (script from stdin)."""
        state = self.state
        self._routes.append(Route.BUILTIN)
        script: str | None = None
        model = state.model_args  # bash -c "$(apt list)"
        command_string = False
        rest = list(args)
        while rest and rest[0].startswith(("-", "+")) and rest[0] not in ("-", "--"):
            option = rest.pop(0)
            if "c" in option[1:]:
                if not rest:
                    state.bash_error(out, f"{option}: option requires an argument")
                    return 2
                script, command_string = rest.pop(0), True
                break
        if script is None and rest:
            path = rest[0] if rest[0] != "--" else (rest[1] if len(rest) > 1 else "")
            loaded = self._read_nested_script(dialect, shown, path, out)
            if isinstance(loaded, int):
                return loaded
            script = loaded
            model = model or self._holds_model_text([path])
        stdin, stdin_model = out.stdin, out.stdin_model
        if script is None:
            if stdin is None:
                # an interactive sub-shell: a new shell on top of this one (bash), or
                # nothing (dash's prompt is not modelled: mirage keeps the current one)
                if dialect == "bash" and self._nestable(out):
                    env = dict(state.env)
                    env["SHLVL"] = privilege.shell_level(env)
                    identity.push(state, state.user, login=False, env=env, cwd=state.cwd)
                return 0
            model = model or stdin_model
            script, stdin = stdin, None  # the script is what the shell reads from stdin
        if state.depth >= MAX_DEPTH:
            state.bash_error(out, "fork: retry: Resource temporarily unavailable")
            return 254
        inner = Out(
            stdin, tty=out.tty, parent=out, stdin_model=stdin_model
        )  # the nested shell's output streams
        with self._subshell(), self._script_origin(model):
            state.variables = {}
            state.aliases = {}
            state.shell_name = shown
            state.dialect = dialect  # type: ignore[assignment]
            state.command_string = command_string
            state.depth += 1
            state.script_depth += 1
            try:
                await self._run_text(script, inner, start_line=1, at_eof=True)
                status = state.last_status
            except builtins.ExitShell as exc:
                status = exc.status
            finally:
                inner.forward()
        return status

    def _read_nested_script(self, dialect: str, shown: str, path: str, out: Out) -> str | int:
        """The script's text, or the exit status after printing the shell's error."""
        state = self.state
        try:
            _, node = state.fs.lookup(normalize(path, state.cwd))
            if node.is_dir:
                raise FSError(errno.EISDIR, path)
        except FSError as exc:
            if dialect == "dash":  # ref: "sh: 0: cannot open nope.sh: No such file"
                out.err(f"sh: 0: cannot open {path}: No such file\n")
                return 2
            if exc.code == errno.EISDIR:  # ref: "/tmp: /tmp: Is a directory", 126
                out.err(f"{path}: {path}: Is a directory\n")
                return 126
            out.err(f"{shown}: {path}: {exc.message}\n")
            return 127
        return self.state.fs.text(node)

    async def _sudo(self, name: str, args: list[str], out: Out) -> int:
        """sudo-rs as on ref-ubuntu (mirage.engine.privilege): options, the password
        prompt, then the command (or a shell) as the target user."""
        state = self.state
        self._routes.append(Route.HANDLER)
        opts = privilege.parse_sudo(args)
        if opts is None:
            out.err("invalid option provided\n" + privilege.SUDO_USAGE)
            return 1
        flags = opts.flags
        if "h" in flags:
            out.out(privilege.SUDO_HELP)
            return 0
        if "V" in flags:
            facts = state.persona.sudo
            out.out((facts.version if facts else "sudo-rs") + "\n")
            return 0
        if flags & {"k", "K"}:
            state.sudo_until = 0.0
        actions = flags & {"e", "i", "l", "s", "v"}
        if not actions and not opts.command:
            if flags & {"k", "K"}:
                return 0
            out.err(privilege.SUDO_NO_ACTION + privilege.SUDO_USAGE)
            return 1
        wanted = opts.values.get("u", "root")
        target = state.persona.user(wanted)
        if target is None and wanted.startswith("#") and wanted[1:].isdigit():
            target = next((u for u in state.persona.users if u.uid == int(wanted[1:])), None)
        if target is None:
            out.err(f"sudo: user '{wanted}' not found\n")
            return 1
        invoker = state.user
        if not privilege.is_sudoer(state, invoker):
            out.err(privilege.NOT_SUDOER.format(user=invoker.name))
            return 1
        if invoker.uid != 0 and self.engine.clock() >= state.sudo_until:
            if "n" in flags:
                out.err("sudo: interactive authentication is required\n")
                return 1
            if "S" not in flags and state.mode != "interactive":
                out.err("sudo: A terminal is required to authenticate\n")
                return 1
            prompt = privilege.sudo_prompt(state, opts, invoker, target)
            # -S: stdin (a pipe; in exec, the channel at its end); at a terminal, the tty
            from_stdin = "S" in flags and (out.stdin is not None or state.reader is None)
            status = await privilege.authenticate_sudo(
                state, out, invoker, prompt, from_stdin=from_stdin
            )
            if status is not None:
                return status
            facts = state.persona.sudo
            state.sudo_until = self.engine.clock() + (facts.cache if facts else 900.0)
        if "v" in flags:
            return 0
        if "l" in flags:
            return self._sudo_list(invoker, opts, out)
        if "e" in flags:
            self._routes[-1] = Route.UNMODELLED  # sudoedit: an editor
            return 1
        login = "i" in flags
        shell = login or "s" in flags
        if shell:
            refused = privilege.unavailable(target)  # nologin: no shell to run
            if refused is not None:
                out.out(refused)
                return 1
        env = privilege.sudo_env(
            state, invoker, target, self._sudo_command(target, opts.command, shell=shell)
        )
        if login:
            env.update(LOGIN_PROFILE_ENV)  # measured: sudo -i env
        cwd = target.home if login and state.fs.exists(target.home) else state.cwd
        if not opts.command and shell:
            env["SHLVL"] = "1"
            if self._nestable(out):
                identity.push(state, target, login=login, env=env, cwd=cwd)
                return 0
        command = opts.command or ["bash"]  # in a pipe, $(...): the shell reads stdin
        if opts.command and shell:  # the target's shell runs it
            command = ["bash", "-c", " ".join(command)]
            env = privilege.command_env(env, cwd)
        with identity.running_as(state, target, env):
            state.cwd = cwd
            return await self._dispatch(command, out)

    def _sudo_path(self, name: str) -> str | None:
        """Where sudo finds a command: in secure_path (sudo -l id: /usr/bin/id)."""
        state = self.state
        if "/" in name:
            path = normalize(name, state.cwd)
            return path if state.fs.exists(path) else None
        facts = state.persona.sudo
        secure = facts.secure_path if facts else state.persona.system.path
        return builtins.find_in_path(state, name, secure.split(":"))

    def _sudo_command(self, target: User, command: list[str], *, shell: bool) -> list[str]:
        """SUDO_COMMAND as measured: the resolved path and the arguments
        (/usr/bin/env); with -i/-s the target's shell runs it (/usr/bin/bash -c env)."""
        state = self.state
        try:
            shell_path = state.fs.resolve(target.shell)
        except FSError:
            shell_path = target.shell
        if not command:
            return [shell_path]
        if shell:
            return [shell_path, "-c", " ".join(command)]
        return [self._sudo_path(command[0]) or command[0], *command[1:]]

    def _nestable(self, out: Out) -> bool:
        """Can a command start an interactive shell on this terminal (sudo -i, su,
        bash)? Only from the shell the attacker types to: not in a subshell, a pipe,
        $(...) or a script, and not with stdin that is not the terminal."""
        s = self.state
        return (
            s.mode == "interactive" and s.script_depth == 0 and s.forks == 0 and out.stdin is None
        )

    def _sudo_list(self, user: User, opts: privilege.SudoOptions, out: Out) -> int:
        """sudo -l, -ll, -l -U user, -l command as measured (sudo-rs prints no
        Defaults) for Ubuntu's rules: root and %sudo ALL=(ALL:ALL) ALL."""
        state = self.state
        host = state.persona.hostname
        other = opts.values.get("U")
        if other is not None:
            found = state.persona.user(other)
            if found is None:
                out.err(f"sudo: user '{other}' not found\n")  # assumption: as for -u
                return 1
            user = found
        if not privilege.is_sudoer(state, user):
            out.out(f"User {user.name} is not allowed to run sudo on {host}.\n")
            return 0
        if opts.command:
            path = self._sudo_path(opts.command[0])
            if path is None:  # assumption (not measured)
                out.err(f"sudo: '{opts.command[0]}': command not found\n")
                return 1
            out.out(" ".join([path, *opts.command[1:]]) + "\n")
            return 0
        heading = f"User {user.name} may run the following commands on {host}:\n"
        if "L" in opts.flags:  # -ll
            out.out(
                heading + "\nSudoers entry:\n    RunAsUsers: ALL\n    RunAsGroups: ALL\n"
                "    Commands:\n\tALL\n"
            )
        else:
            out.out(heading + "    (ALL : ALL) ALL\n")
        return 0

    async def _su(self, name: str, args: list[str], out: Out) -> int:
        """util-linux su as on ref-ubuntu: the target's password (mirage.engine.privilege),
        then a shell (or -c command) as the target."""
        state = self.state
        self._routes.append(Route.HANDLER)
        login, command, rest, words = False, None, list(args), []
        while rest:  # getopt: options may follow the user name (su - deploy -c cmd)
            option = rest.pop(0)
            if not option.startswith("-") or option == "--":
                if option == "--":
                    words += rest
                    break
                words.append(option)
            elif option in ("-", "-l", "--login"):
                login = True
            elif option in ("-c", "--command") and rest:
                command = rest.pop(0)
            elif option.startswith("--command="):
                command = option.split("=", 1)[1]
            elif option in ("-s", "--shell", "-g", "--group", "-G", "--supp-group") and rest:
                rest.pop(0)
            elif option in ("-m", "-p", "--preserve-environment", "-P", "--pty", "-f"):
                pass
            else:
                self._routes[-1] = Route.UNMODELLED
                return 1
        wanted = words[0] if words else "root"
        target = state.persona.user(wanted)
        if target is None:
            out.err(
                f"su: user {wanted} does not exist or the user entry does not contain all "
                "the required fields\n"
            )
            return 1
        if state.user.uid != 0:
            status = await privilege.authenticate_su(state, out, target)
            if status is not None:
                return status
        refused = privilege.unavailable(target)
        if refused is not None:
            out.out(refused)
            return 1
        env = privilege.su_env(state, target, login=login)
        cwd = target.home if login and state.fs.exists(target.home) else state.cwd
        if command is not None:
            env = privilege.command_env(env, cwd)
            with identity.running_as(state, target, env):
                state.cwd = cwd
                return await self._dispatch(["bash", "-c", command], out)
        env["SHLVL"] = privilege.shell_level(env)  # an interactive shell: one more
        if not self._nestable(out):  # a pipe, $(...): the shell reads stdin and ends
            with identity.running_as(state, target, env):
                state.cwd = cwd
                return await self._dispatch(["bash"], out)
        identity.push(state, target, login=login, env=env, cwd=cwd)
        return 0

    async def _env(self, name: str, args: list[str], out: Out) -> int:
        state = self.state
        rest = list(args)
        clear = False
        unset: list[str] = []
        while rest and rest[0].startswith("-") and rest[0] != "-":
            option = rest.pop(0)
            if option in ("-i", "--ignore-environment"):
                clear = True
            elif option == "-u" and rest:
                unset.append(rest.pop(0))
            elif option == "--":
                break
        assignments = []
        while rest and "=" in rest[0] and not rest[0].startswith("="):
            key, _, value = rest.pop(0).partition("=")
            assignments.append((key, value))
        if not rest:
            self._routes.append(Route.VFS)
            env = (
                {}
                if clear
                else {k: v for k, v in state.env.items() if v is not None and k not in unset}
            )
            env.update(assignments)
            out.out("".join(f"{k}={v}\n" for k, v in env.items()))
            return 0
        # The program is looked up before the environment changes (execvp in env).
        path = rest[0] if "/" in rest[0] else builtins.find_in_path(state, rest[0])
        if path is None:
            self._routes.append(Route.NOT_FOUND)
            out.err(f"env: '{rest[0]}': No such file or directory\n")
            return 127
        saved = dict(state.env)
        try:
            if clear:
                state.env = {}
            for key in unset:
                state.env.pop(key, None)
            for key, value in assignments:
                state.env[key] = value[:8192]
            if "/" in rest[0]:
                return await self._exec_path(rest[0], rest[1:], out)
            return await self._run_binary(state.fs.resolve(path), rest[0], rest[1:], out)
        finally:
            state.env = saved

    async def _nohup(self, name: str, args: list[str], out: Out) -> int:
        state = self.state
        if not args:
            self._routes.append(Route.VFS)
            out.err("nohup: missing operand\nTry 'nohup --help' for more information.\n")
            return 125
        if not out.tty:
            return await self._dispatch(args, out)
        out.err("nohup: ignoring input and appending output to 'nohup.out'\n")
        captured = Out(None)
        status = await self._dispatch(args, captured)
        captured.model = captured.model or self.state.model_input
        table = {
            STDOUT: _Sink("file", path=join(state.cwd, "nohup.out")),
            STDERR: _Sink("fd", STDERR),
        }
        try:
            state.fs.write_file(
                table[STDOUT].path, b"", uid=state.uid, gids=state.gids, append=True
            )
        except FSError:
            table[STDOUT] = _Sink("null")
        self._deliver(captured, table, out)
        return status

    async def _timeout(self, name: str, args: list[str], out: Out) -> int:
        """``timeout N CMD``: the command's pauses are cut at N seconds (status 124)."""
        rest = [a for a in args if not a.startswith("-")] if args else []
        if len(rest) < 2:
            self._routes.append(Route.VFS)
            out.err(
                "error: the following required arguments were not provided:\n"
                "  <duration>\n  <command>...\n\n"
                "Usage: timeout [OPTION] DURATION COMMAND...\n\n"
                "For more information, try '--help'.\n"
            )
            return 125
        start = args.index(rest[0])
        limit = _seconds(rest[0])
        inner = Out(out.stdin, tty=out.tty, stdin_model=out.stdin_model)
        status = await self._dispatch(args[start + 1 :], inner)
        if inner.model:
            out.mark_model()
        if limit is None or limit <= 0 or inner.delayed <= limit:
            for fd, text in inner.chunks:
                out.write(fd, text)
            return status
        waited = 0.0  # the command is killed when the limit is reached
        for fd, text in inner.chunks:
            if fd == DELAY:
                step = min(float(text), limit - waited)
                out.delay(step)
                waited += step
                if waited >= limit:
                    break
            else:
                out.write(fd, text)
        return 124

    async def _sleep(self, name: str, args: list[str], out: Out) -> int:
        """uutils sleep: really waits (the SSH layer pauses the output, Ctrl+C stops it)."""
        self._routes.append(Route.VFS)
        if not args:
            out.err("sleep: missing operand\nTry 'sleep --help' for more information.\n")
            return 1
        option = next((a for a in args if a.startswith("-") and a != "-"), None)
        if option in ("--help", "--version"):
            self._routes[-1] = Route.PENDING
            return 0
        if option is not None and option != "--":
            out.err(clap.unexpected_argument("sleep", option))
            return 1
        total, invalid = 0.0, []
        for arg in (a for a in args if a != "--"):
            seconds = _interval(arg)
            if seconds is None:
                invalid.append(arg)
            else:
                total += seconds
        if invalid:
            for arg in invalid:
                out.err(f"sleep: invalid time interval '{arg}'\n")
            out.err("Try 'sleep --help' for more information.\n")
            return 1
        out.delay(total)
        return 0

    async def _busybox(self, name: str, args: list[str], out: Out) -> int:
        state = self.state
        if not args or args[0] in ("--help", "--list"):
            self._routes.append(Route.PENDING)  # help text: persona outputs (M2b)
            return 0
        applet, rest = args[0], args[1:]
        if applet in BUSYBOX_OWN:
            self._routes.append(Route.HANDLER)
            return BUSYBOX_OWN[applet](state, rest, out)
        if applet not in BUSYBOX_APPLETS:
            self._routes.append(Route.HANDLER)
            out.err(f"{applet}: applet not found\n")
            return 127
        if applet in ("sh", "ash"):
            return await self._shell_program("dash", "sh", rest, out)
        if applet in builtins.BUILTINS:
            self._routes.append(Route.HANDLER)
            return builtins.BUILTINS[applet](state, rest, out)
        return await self._dispatch([applet, *rest], out)


# Unambiguous (linear: an operand can be megabytes via $(cat f)); ASCII digits only.
_INTERVAL = re.compile(
    r"\+?(?:(?P<dec>(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)|0[xX](?P<hex>[0-9a-fA-F]+)"
    r"|(?P<inf>inf|infinity))(?P<unit>[smhd]?)",
    re.IGNORECASE | re.ASCII,
)


def _interval(text: str) -> float | None:
    """A sleep operand (ref: "0.2", "1e1", "0x1", "inf", with s/m/h/d), else None."""
    m = _INTERVAL.fullmatch(text)
    if m is None:
        return None
    if m["inf"]:
        value = math.inf
    elif m["hex"]:
        digits = m["hex"].lstrip("0")
        value = float(int(digits or "0", 16)) if len(digits) <= 64 else math.inf
    else:
        value = float(m["dec"])
    return value * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m["unit"].lower()]


def _seconds(text: str) -> float | None:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    number, unit = (text[:-1], text[-1]) if text and text[-1] in units else (text, "s")
    try:
        return float(number) * units[unit]
    except ValueError:
        return None


def _dash_message(message: str) -> str:
    """bash's "syntax error near unexpected token `X'" in dash's words."""
    if message.endswith("bad substitution"):
        return "Bad substitution"
    marker = "unexpected token `"
    if marker in message:
        word = message.split(marker, 1)[1].rstrip("'")
        if word == "newline":
            return "Syntax error: end of file unexpected"
        return f'Syntax error: "{word}" unexpected'
    return "Syntax error: " + message


def _safe_name(name: str) -> bool:
    return (
        bool(name)
        and len(name) <= 32
        and name.isascii()
        and name.replace("-", "").replace("_", "").isalnum()
    )


def _stage_text(command: Simple | Group) -> str:
    """A pipeline element as ps would show it (literal words; expansions left out)."""
    if isinstance(command, Group):
        return "bash"
    words = [w.literal for w in command.words]
    return " ".join(w for w in words if w) or "bash"


def _load_history(fs: SessionFS, home: str) -> list[str]:
    try:
        _, node = fs.lookup(join(home, ".bash_history"))
    except FSError:
        return []
    lines = textutils.lines_of(node.data.decode("utf-8", errors="replace"))
    return [line for line in lines if line][-HISTSIZE:]
