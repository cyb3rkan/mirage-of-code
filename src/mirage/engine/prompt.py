"""What bash prints around a command in an interactive shell.

Recorded on ref-ubuntu (docs/fingerprint.md):

- ``PROMPT_COMMAND`` from systemd's /etc/profile.d/80-systemd-osc-context.sh
  emits OSC 3008 "context" sequences (end of the previous command, start of the
  shell context) unless TERM is dumb; ``PS0`` emits the command start.
- PS1 from the bashrc: title ``ESC]0;user@host: dirBEL`` for xterm*/rxvt*, and a
  coloured prompt only for TERM=xterm-color (root's bashrc) or also *-256color
  (other users, /etc/skel/.bashrc).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from mirage.engine.state import ShellState

SIGNALS = {1: "HUP", 2: "INT", 3: "QUIT", 6: "ABRT", 9: "KILL", 13: "PIPE", 15: "TERM"}


def tilde(path: str, home: str) -> str:
    """bash's \\w: the home directory shown as ~."""
    if home and home != "/" and (path == home or path.startswith(home + "/")):
        return "~" + path[len(home) :]
    return path


def _osc_escape(value: str) -> str:
    """Escaping of the systemd script (sed): backslash, semicolon, control chars."""
    out = value.replace("\\", "\\x5c").replace(";", "\\x3b")
    return "".join("⍰" if ord(c) < 32 or ord(c) == 127 else c for c in out)


def ps1(state: ShellState) -> str:
    user = state.user.name
    host = state.persona.hostname
    where = tilde(state.cwd, state.home)
    sigil = "#" if state.uid == 0 else "$"
    term = state.term or ""
    colour = term == "xterm-color" or (state.uid != 0 and term.endswith("-256color"))
    if colour:
        prompt = f"\x1b[01;32m{user}@{host}\x1b[00m:\x1b[01;34m{where}\x1b[00m{sigil} "
    else:
        prompt = f"{user}@{host}:{where}{sigil} "
    if term.startswith(("xterm", "rxvt")):
        prompt = f"\x1b]0;{user}@{host}: {where}\x07" + prompt
    return prompt


@dataclass
class OscContext:
    """OSC 3008 state of one shell (UAPI.15 "hierarchical context signalling")."""

    machine_id: str
    boot_id: str
    pid: int
    shell_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    cmd_id: str | None = None

    def _common(self, state: ShellState) -> str:
        return (
            f";machineid={self.machine_id};user={state.user.name}"
            f";hostname={state.persona.hostname};bootid={self.boot_id};pid={self.pid:020d}"
        )

    def precmd(self, state: ShellState) -> str:
        """PROMPT_COMMAND output: close the previous command, (re)start the shell context."""
        if not _enabled(state):
            return ""
        out = ""
        if self.cmd_id is not None:
            status = state.last_status
            if status > 128 and status - 128 in SIGNALS:
                out += (
                    f"\x1b]3008;end={self.cmd_id};exit=failure;status={status}"
                    f";signal=SIG{SIGNALS[status - 128]}\x1b\\"
                )
            elif status != 0:
                out += f"\x1b]3008;end={self.cmd_id};exit=failure;status={status}\x1b\\"
            else:
                out += f"\x1b]3008;end={self.cmd_id};exit=success\x1b\\"
        out += (
            f"\x1b]3008;start={self.shell_id}{self._common(state)};type=shell"
            f";cwd={_osc_escape(state.cwd)}\x1b\\"
        )
        self.cmd_id = str(uuid.uuid4())
        return out

    def ps0(self, state: ShellState) -> str:
        if not _enabled(state) or self.cmd_id is None:
            return ""
        return (
            f"\x1b]3008;start={self.cmd_id}{self._common(state)};type=command"
            f";cwd={_osc_escape(state.cwd)}\x1b\\"
        )


def _enabled(state: ShellState) -> bool:
    return state.interactive and (state.term or "dumb") != "dumb"
