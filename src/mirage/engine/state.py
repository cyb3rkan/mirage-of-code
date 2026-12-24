"""Per-session shell state (docs/SPEC.md §5.3.1)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from mirage.engine.handlers import Unhandled
from mirage.engine.vfs import SessionFS
from mirage.models import DELAY, STDERR, STDOUT, Reader, Sink
from mirage.persona.loader import Persona, User

Mode = Literal["interactive", "login", "exec"]
MAX_VAR_BYTES = 8192
MAX_VARS = 256
MAX_ALIASES = 128
HISTSIZE = 1000  # Ubuntu's bashrc
MAX_OUTPUT_CHARS = 1_000_000  # per command line, everything a command prints
MERGE_CHARS = 8192  # see Out.write
MAX_DELAY = 86_400.0  # per command line; the SSH layer also stops at the session timeout

# Aliases defined by Ubuntu's /root/.bashrc (= /usr/share/base-files/dot.bashrc on
# ref-ubuntu); only interactive shells read it. Non-root users get /etc/skel/.bashrc,
# which adds "alert". Both files are in the persona; a test keeps these in step.
ROOT_ALIASES = {
    "egrep": "egrep --color=auto",
    "fgrep": "fgrep --color=auto",
    "grep": "grep --color=auto",
    "l": "ls -CF",
    "la": "ls -A",
    "ll": "ls -alF",
    "ls": "ls --color=auto",
}
SKEL_ALIASES = {
    **ROOT_ALIASES,
    "alert": (
        r'notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" '
        r'"$(history|tail -n1|sed -e '
        + "'"
        + r"s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//"
        + "'"
        + r')"'
    ),
}


MAX_LINE_BYTES = 32 << 20  # file bytes per input line read by programs that work per byte


class Out:
    """What one command reads (``stdin``) and writes (stdout/stderr, in order).

    Output is kept in ``chunks``. The Out of an input line may have a ``sink``: then
    ``flush()`` hands the chunks not sent yet to it (the router flushes after every
    command, so a pause really sits between two commands). An Out with a ``parent``
    passes its chunks on to that Out instead (bash -c, groups and commands without
    redirections), so nested commands stream too. Other Outs only collect (pipes,
    redirections, $(...)).
    """

    def __init__(
        self,
        stdin: str | None = None,
        *,
        tty: bool = False,
        sink: Sink | None = None,
        parent: Out | None = None,
        stdin_model: bool = False,
    ) -> None:
        self.chunks: list[tuple[int, str]] = []
        self.stdin_model = stdin_model  # stdin holds text the LLM wrote (M8a)
        self.model = False  # so does this output
        self.stdin = stdin  # None: the terminal (nothing to read)
        self.tty = tty  # stdout is the terminal
        self.sink = sink
        self.parent = parent
        self._size = 0
        self._sent = 0  # chunks already handed on (never merged into again)

    def mark_model(self) -> None:
        node: Out | None = self
        while node is not None:
            node.model = True
            node = node.parent

    def forward(self) -> None:
        """Hand the chunks not sent yet to the parent (no-op without one)."""
        if self.parent is None:
            return
        for fd, text in self.chunks[self._sent :]:
            self.parent.write(fd, text)
        self._sent = len(self.chunks)

    async def flush(self) -> None:
        """Send what was written so far to the terminal (if this Out leads there)."""
        if self.parent is not None:
            self.forward()
            await self.parent.flush()
            return
        if self.sink is None:
            return
        while self._sent < len(self.chunks):
            fd, text = self.chunks[self._sent]
            self._sent += 1
            await self.sink(fd, text)

    def release(self) -> None:
        """A program that reads the terminal (mysql>) may print without end: what
        already reached the terminal is let go, so MAX_OUTPUT_CHARS bounds what is
        held, not the whole session (its text is no longer in the result)."""
        node: Out | None = self
        while node is not None:
            if node._size > MAX_OUTPUT_CHARS // 2 and node._sent:
                gone = node.chunks[: node._sent]
                node._size -= sum(len(t) for fd, t in gone if fd != DELAY)
                del node.chunks[: node._sent]
                node._sent = 0
            node = node.parent

    def drop_unsent(self) -> None:
        """Ctrl+C: what never reached the terminal is not part of the result."""
        del self.chunks[self._sent :]

    def _mergeable(self, fd: int) -> bool:
        return len(self.chunks) > self._sent and self.chunks[-1][0] == fd

    def write(self, fd: int, text: str) -> None:
        if fd == DELAY:  # copied from an inner Out (pipeline, redirection, subshell)
            self.delay(float(text))
            return
        if not text or self._size >= MAX_OUTPUT_CHARS:
            return
        text = text[: MAX_OUTPUT_CHARS - self._size]
        self._size += len(text)
        # merged into the previous chunk up to MERGE_CHARS: many small writes (find, a
        # loop of echo) would otherwise copy the whole output each time (quadratic)
        if self._mergeable(fd) and len(self.chunks[-1][1]) < MERGE_CHARS:
            self.chunks[-1] = (fd, self.chunks[-1][1] + text)
        else:
            self.chunks.append((fd, text))

    def out(self, text: str) -> None:
        self.write(STDOUT, text)

    def delay(self, seconds: float) -> None:
        """sleep: a pause at this point of the output (merged with a pause right before)."""
        if not seconds > 0:  # also NaN
            return
        seconds = min(seconds, MAX_DELAY - self.delayed)  # also "sleep inf" (inf - inf is NaN)
        if seconds <= 0:
            return
        if self._mergeable(DELAY):
            seconds += float(self.chunks[-1][1])
            self.chunks[-1] = (DELAY, repr(seconds))
        else:
            self.chunks.append((DELAY, repr(seconds)))

    @property
    def delayed(self) -> float:
        return sum(float(t) for fd, t in self.chunks if fd == DELAY)

    def without_delays(self) -> list[tuple[int, str]]:
        return [(fd, t) for fd, t in self.chunks if fd != DELAY]

    def err(self, text: str) -> None:
        self.write(STDERR, text)

    @property
    def stdout(self) -> str:
        return "".join(t for fd, t in self.chunks if fd == STDOUT)


@dataclass
class TrapSeen:
    """The LLM-agent trap of one SSH connection (docs/SPEC.md §11 M7), shared by its
    channels: the note's token, when the login banner carried it, and whether the token
    was used since (``mirage.trap.followed`` is logged once per note)."""

    token: str
    clock: Callable[[], float]
    password: str = field(
        repr=False
    )  # of this connection's note, in the banner and in the file (M7c)
    note: str  # its id in the log
    variant: str | None = None
    shown_at: float | None = None
    followed: set[str] = field(default_factory=set)  # ids of the notes that were used
    # M7b: the notes file of this connection (same bytes in all its channels) and
    # whether an output showed its note yet
    file_data: bytes | None = field(default=None, repr=False)
    file_variant: str | None = None
    file_technique: str | None = None
    file_shown: bool = False


@dataclass
class ShellState:
    persona: Persona
    user: User
    gids: set[int]
    mode: Mode
    fs: SessionFS
    cwd: str
    env: dict[str, str | None]  # None = exported without a value (e.g. OLDPWD)
    variables: dict[str, str] = field(default_factory=dict)  # shell (not exported)
    aliases: dict[str, str] = field(default_factory=dict)
    history: list[str] = field(default_factory=list)
    last_status: int = 0
    line_no: int = 0  # non-interactive shells report "line N"
    term: str | None = None
    width: int = 80
    height: int = 24
    # The shell that is "running" the current command: the login shell, or a
    # nested ``bash -c`` / ``sh`` (dash) started by the attacker.
    shell_name: str = "-bash"
    dialect: Literal["bash", "dash"] = "bash"
    command_string: bool = False  # bash -c "...": syntax errors say "-c: line N"
    stdout_tty: bool = False  # stdout of the current command is the terminal
    depth: int = 0  # nesting of $(...), bash -c, | sh
    forks: int = 0  # subshells around the command: ( ), $( ), a pipeline stage, bash -c
    script_depth: int = 0  # nesting of shells running a script (bash -c, | sh)
    commands_run: int = 0  # per input line, bounded
    work: int = 0  # CPU-heavy steps of the input line (find), bounded
    events: list[tuple[str, dict[str, object]]] = field(default_factory=list)
    crontabs: dict[str, str] = field(default_factory=dict)  # user -> crontab text
    # Honeytokens (mirage.engine.tokenwatch). Of the input line being run: the logged uses
    # (token -> their (how, accepted, user)), those seen in expanded arguments
    # (token -> program). Of the session: tokens used so far, and before this line.
    honeytokens_noted: dict[str, set[tuple[str, bool | None, str | None]]] = field(
        default_factory=dict
    )
    honeytokens_in_argv: dict[str, str] = field(default_factory=dict)
    # Where the LLM's own text went (docs/SPEC.md §11 M8a; mirage.engine.router): the
    # script being run, the current command's words, what it reads (stdin, a file); and
    # the session's files and variables that hold some. Out.model marks an output.
    model_origin: bool = False
    model_args: bool = False
    model_input: bool = False
    model_files: set[str] = field(default_factory=set)
    model_vars: set[str] = field(default_factory=set)
    model_aliases: set[str] = field(default_factory=set)
    model_reads: int = 0  # expansions that gave model text ($(...), a variable)
    # Of this input line: its text, model calls, those made by the model's own text,
    # refusals logged.
    input_line: str = ""
    llm_calls: int = 0
    llm_nested: int = 0
    llm_refused: set[str] = field(default_factory=set)
    bytes_worked: int = 0  # of MAX_LINE_BYTES, in this input line
    # the notes whose password was an argument, not only read (M7b)
    trap_tokens_used: set[str] = field(default_factory=set)
    honeytokens_known: set[str] = field(default_factory=set)
    honeytokens_known_before: frozenset[str] = frozenset()
    # The notes' passwords this shell knows (M7c): this connection's, and those of other
    # connections that were typed here; tokenwatch key -> password
    trap_notes: dict[str, str] = field(default_factory=dict, repr=False)
    note_scan_left: int = 0  # characters of arguments still searched for them on this line
    trap: TrapSeen | None = None  # the hidden-text trap of this connection (M7)
    # The SSH session as ps/w/who see it.
    pid: int = 0  # the login shell
    login_time: float = 0.0
    client_ip: str = ""
    client_port: int = 0
    tty_name: str | None = None  # "pts/0" with a PTY
    boot_id: str = ""
    last_pid: int = 0  # most recent "process" started in the session
    exec_command: str = ""  # the command of an exec session (ps shows "bash -c ...")
    # Commands of the pipeline being run (ps lists its siblings) and the current stage.
    pipeline: list[str] = field(default_factory=list)
    pipeline_index: int = 0
    dead_pids: set[int] = field(default_factory=set)  # killed persona processes
    kills: dict[int, tuple[int, float]] = field(default_factory=dict)  # pid: signal, time
    # The sink of the input line being run (the terminal), also when the output of
    # the current command is buffered (pipe, $(...)): a slow command watches it for
    # Ctrl+C (models.WATCH).
    terminal: Sink | None = None
    # Reads a line from the terminal for a running program (password prompts,
    # mysql>); None without one (exec, tests): the program sees no terminal input.
    reader: Reader | None = None
    # The password the SSH login was accepted with: the account's own password,
    # which sudo asks for (docs/SPEC.md §11 M6b). Never logged or shown.
    login_password: str | None = field(default=None, repr=False)
    login_user: str = ""
    mysql_connection: int = 0  # the last mysql> connection id shown
    sudo_until: float = 0.0  # sudo's cached authentication (timestamp_timeout)
    # Shells started from the terminal on top of the login shell (sudo -i, su): what
    # to restore on exit (mirage.engine.identity). ``top_shell``: how the shell at the
    # top names itself ("-bash" login shell, "bash" a nested interactive one).
    frames: list[object] = field(default_factory=list)
    top_shell: str = "-bash"

    @property
    def interactive(self) -> bool:
        return self.mode == "interactive" and self.script_depth == 0

    @property
    def tty(self) -> bool:
        """stdout of the current command is a terminal."""
        return self.stdout_tty

    @property
    def from_model(self) -> bool:
        """The running command, or a word of it, is the LLM's own text."""
        return self.model_origin or self.model_args

    def emit(self, eventid: str, **fields: object) -> None:
        """Queue an event; the SSH layer writes it through storage/events.py."""
        if len(self.events) < 64:
            self.events.append((eventid, fields))

    @property
    def home(self) -> str:
        return self.env.get("HOME") or self.user.home

    @property
    def uid(self) -> int:
        return self.user.uid

    @property
    def umask(self) -> int:
        return self.fs.umask

    @umask.setter
    def umask(self, value: int) -> None:
        self.fs.umask = value & 0o777

    def get_var(self, name: str) -> str | None:
        self.model_reads += name in self.model_vars
        if name in self.variables:
            return self.variables[name]
        return self.env.get(name)

    def set_var(self, name: str, value: str, *, export: bool = False) -> None:
        """Assign a variable, within memory limits (attackers can double strings in a loop)."""
        value = value[:MAX_VAR_BYTES]
        if value != self.variables.get(name, self.env.get(name)):  # not `export X`
            self.model_vars.discard(name)
        known = name in self.env or name in self.variables
        if not known and len(self.env) + len(self.variables) >= MAX_VARS:
            return
        if export or name in self.env:
            self.variables.pop(name, None)
            self.env[name] = value
        else:
            self.variables[name] = value

    def declare_exported(self, name: str) -> None:
        """``export NAME`` for a name without a value (same cap as set_var)."""
        if name in self.env:
            return
        if len(self.env) + len(self.variables) >= MAX_VARS:
            return
        self.env[name] = None

    def set_alias(self, name: str, value: str) -> None:
        if name not in self.aliases and len(self.aliases) >= MAX_ALIASES:
            return
        self.aliases[name] = value[:MAX_VAR_BYTES]
        (self.model_aliases.add if self.from_model else self.model_aliases.discard)(name)

    def error_prefix(self) -> str:
        """How bash prefixes its own error messages in this kind of shell.

        ref-ubuntu: interactive login shell "-bash: ", shell without PTY
        "-bash: line N: ", exec (bash -c) "bash: line N: ".
        """
        if self.interactive:
            return f"{self.top_shell}: "
        if self.dialect == "dash":
            return f"sh: {self.line_no}: "
        return f"{self.shell_name}: line {self.line_no}: "

    def syntax_prefix(self, line: int) -> str:
        if self.interactive:
            return f"{self.top_shell}: "
        if self.dialect == "dash":
            return f"sh: {line}: "
        c = "-c: " if self.command_string else ""
        return f"{self.shell_name}: {c}line {line}: "

    def bash_error(self, out: Out, message: str) -> None:
        out.err(f"{self.error_prefix()}{message}\n")


# what a login shell's /etc/profile.d adds (ref-ubuntu: SSH login, sudo -i, su -)
LOGIN_PROFILE_ENV: dict[str, str | None] = {
    "XDG_DATA_DIRS": "/usr/local/share:/usr/share:/var/lib/snapd/desktop",
    "DEBUGINFOD_URLS": "https://debuginfod.ubuntu.com ",
}


def initial_env(
    persona: Persona,
    user: User,
    *,
    mode: Mode,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    term: str | None,
    session_id: int,
) -> dict[str, str | None]:
    """The environment of a fresh SSH login (variables as seen on ref-ubuntu)."""
    port = persona.system.ssh_port
    env: dict[str, str | None] = {
        "HOME": user.home,
        "LOGNAME": user.name,
        "MAIL": f"/var/mail/{user.name}",
        "OLDPWD": None,
        "PATH": persona.system.path,
        "PWD": user.home,
        "SHELL": user.shell,
        "SHLVL": "1",
        "SSH_CLIENT": f"{src_ip} {src_port} {port}",
        "SSH_CONNECTION": f"{src_ip} {src_port} {dst_ip} {port}",
        "USER": user.name,
        "XDG_RUNTIME_DIR": f"/run/user/{user.uid}",
        "XDG_SESSION_CLASS": "user",
        "XDG_SESSION_ID": str(session_id),
        "XDG_SESSION_TYPE": "tty",
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{user.uid}/bus",
        "XDG_DATA_DIRS": LOGIN_PROFILE_ENV["XDG_DATA_DIRS"],
    }
    # pam_env reads /etc/default/locale for every SSH session, exec included (ref:
    # /etc/pam.d/sshd "pam_env.so envfile=/etc/default/locale").
    env["LANG"] = persona.system.lang
    if mode != "exec":
        env["DEBUGINFOD_URLS"] = LOGIN_PROFILE_ENV["DEBUGINFOD_URLS"]  # /etc/profile.d
    if term is not None:
        env["TERM"] = term
        env["SSH_TTY"] = "/dev/pts/0"
    return env


def spend(state: ShellState, count: int) -> None:
    """Count file bytes a program works through (md5sum, cat -v, od): many commands or
    operands in one line must not block the event loop. Over the limit: not answered."""
    state.bytes_worked += count
    if state.bytes_worked > MAX_LINE_BYTES:
        raise Unhandled
