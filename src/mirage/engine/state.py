"""Per-session shell state (docs/SPEC.md §5.3.1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from mirage.engine.vfs import SessionFS
from mirage.models import STDERR, STDOUT
from mirage.persona.loader import Persona, User

Mode = Literal["interactive", "login", "exec"]
MAX_VAR_BYTES = 8192
MAX_VARS = 256
MAX_ALIASES = 128
HISTSIZE = 1000  # Ubuntu's bashrc

# Aliases defined by Ubuntu's /root/.bashrc (= /usr/share/base-files/dot.bashrc on
# ref-ubuntu); only interactive shells read it. Non-root users get /etc/skel/.bashrc,
# which adds "alert". M2b moves the bashrc files into the persona.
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


class Out:
    """Collects what a command writes, keeping stdout/stderr order."""

    def __init__(self) -> None:
        self.chunks: list[tuple[int, str]] = []

    def out(self, text: str) -> None:
        if text:
            self.chunks.append((STDOUT, text))

    def err(self, text: str) -> None:
        if text:
            self.chunks.append((STDERR, text))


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

    @property
    def interactive(self) -> bool:
        return self.mode == "interactive"

    @property
    def tty(self) -> bool:
        """stdout is a terminal (PTY shell)."""
        return self.mode == "interactive"

    @property
    def home(self) -> str:
        return self.env.get("HOME") or self.user.home

    @property
    def uid(self) -> int:
        return self.user.uid

    def get_var(self, name: str) -> str | None:
        if name in self.variables:
            return self.variables[name]
        return self.env.get(name)

    def set_var(self, name: str, value: str, *, export: bool = False) -> None:
        """Assign a variable, within memory limits (attackers can double strings in a loop)."""
        value = value[:MAX_VAR_BYTES]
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

    def error_prefix(self) -> str:
        """How bash prefixes its own error messages in this kind of shell.

        ref-ubuntu: interactive login shell "-bash: ", shell without PTY
        "-bash: line N: ", exec (bash -c) "bash: line N: ".
        """
        if self.mode == "interactive":
            return "-bash: "
        name = "-bash" if self.mode == "login" else "bash"
        return f"{name}: line {self.line_no}: "

    def bash_error(self, out: Out, message: str) -> None:
        out.err(f"{self.error_prefix()}{message}\n")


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
        "XDG_DATA_DIRS": "/usr/local/share:/usr/share:/var/lib/snapd/desktop",
    }
    if mode != "exec":
        # set by login scripts (/etc/default/locale via pam_env, /etc/profile.d)
        env["LANG"] = persona.system.lang
        env["DEBUGINFOD_URLS"] = "https://debuginfod.ubuntu.com "
    if term is not None:
        env["TERM"] = term
        env["SSH_TTY"] = "/dev/pts/0"
    return env
