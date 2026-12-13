"""Live state for STATE programs that reach the LLM (docs/SPEC.md §5.3.4).

The output of a STATE program (procps, systemd, util-linux...) follows from the
session's state: a process the attacker killed must not show up as running. Most of
their forms are handlers; a form that is not may go to the LLM only if the prompt
carries a snapshot of the state it depends on and the answer is checked against it,
line by line (mirage.engine.llmfilter checks). Programs without such a snapshot here
stay "unmodelled": better nothing than a contradiction.

Kinds:
- ``processes`` (ps, pidof): live processes; a PID column must name a live process
  (or a new one, above every known PID), and a killed daemon's name must not appear.
- ``units`` (systemctl, service, journalctl): unit states; only known unit names, and a
  stopped unit is never "active (running)".
- ``disks`` (lsblk, blkid, findmnt, mount, fdisk): block devices and mounts; only the
  persona's devices.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from mirage.engine.handlers import procs, services
from mirage.engine.llmfilter import LineCheck
from mirage.engine.state import ShellState
from mirage.persona import facts

# resolved program file -> kind ("pidof" is a link to killall5: argv[0] decides)
_KINDS = {
    "ps": "processes",
    "systemctl": "units",
    "service": "units",
    "journalctl": "units",
    "lsblk": "disks",
    "blkid": "disks",
    "findmnt": "disks",
    "mount": "disks",
    "fdisk": "disks",
}
_INVOKED = {("killall5", "pidof"): "processes"}

_UNIT_RE = re.compile(
    r"[A-Za-z0-9@:._\\-]+\.(?:service|socket|timer|target|mount|automount|path|slice|scope"
    r"|device|swap)\b"
)
# Units that come and go with logins (journalctl shows them).
_DYNAMIC_UNIT_RE = re.compile(
    r"^(?:session-\d+\.scope|user@\d+\.service|user-runtime-dir@\d+\.service|user-\d+\.slice)$"
)
_DEVICE_RE = re.compile(
    r"\b(?:vd[a-z]\d*|sd[a-z]\d*|xvd[a-z]\d*|hd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|loop\d+|sr\d+"
    r"|mmcblk\d+(?:p\d+)?|dm-\d+|md\d+)\b"
)
_RUNNING = "active (running)"


@dataclass
class Snapshot:
    """The text for the prompt and the checks for every line of the answer."""

    kind: str
    text: str
    checks: list[LineCheck] = field(default_factory=list)


# Arguments that change the state (or the system): the model would print a success the
# state does not follow ("systemctl stop nginx", then nginx still active). Unmodelled.
_CHANGES_STATE = frozenset({
    "start", "stop", "restart", "reload", "try-restart", "reload-or-restart",
    "try-reload-or-restart", "force-reload", "condrestart", "kill", "clean", "freeze", "thaw",
    "enable", "disable", "reenable", "preset", "preset-all", "mask", "unmask", "link", "revert",
    "edit", "set-property", "set-default", "isolate", "daemon-reload", "daemon-reexec",
    "reset-failed", "reboot", "poweroff", "halt", "suspend", "hibernate", "hybrid-sleep",
    "default", "rescue", "emergency", "exit", "switch-root", "--full-restart",
    "--rotate", "--flush", "--sync", "--relinquish-var", "--smart-relinquish-var",
})  # fmt: skip


def kind_of(program: str, invoked: str, args: Sequence[str] = ()) -> str | None:
    """The snapshot kind of a STATE program, or None (no snapshot: unmodelled)."""
    kind = _INVOKED.get((program, invoked)) or _KINDS.get(program)
    if kind == "units" and any(a in _CHANGES_STATE or a.startswith("--vacuum") for a in args):
        return None
    if kind == "disks" and program in ("mount", "fdisk") and _changes_disks(program, args):
        return None
    return kind


def _changes_disks(program: str, args: Sequence[str]) -> bool:
    """mount with a device/target mounts; fdisk without -l edits a partition table."""
    if program == "fdisk":
        return not any(a in ("-l", "--list") or a.startswith("-l") for a in args)
    words = [a for a in args if not a.startswith("-")]
    return bool(words)


def snapshot(state: ShellState, kind: str, args: Sequence[str], invoked: str = "") -> Snapshot:
    if kind == "processes":
        return _processes(state, args if invoked == "pidof" else None)
    if kind == "units":
        return _units(state, args)
    if kind == "disks":
        return _disks(state)
    raise ValueError(kind)


# --- processes ---------------------------------------------------------------------------


def _processes(state: ShellState, pidof: Sequence[str] | None) -> Snapshot:
    saved = state.last_pid
    try:
        table = procs.process_table(state, "ps")
    finally:
        state.last_pid = saved  # looking is not running a command
    live = {p.pid for p in table}
    newest = max(live, default=0)
    daemons = procs.daemons(state)
    rows = ["PID USER COMMAND"]
    rows += [f"{p.pid} {p.user} {p.command}" for p in daemons]
    rows.append(f"{state.pid} {state.user.name} -bash (this login shell)")
    rows.append("(kernel threads and this session's sshd processes omitted)")
    alive_names = {p.comm for p in daemons}
    dead_names = {
        procs.Proc(f.pid, 0, f.user, f.command, 0.0, name=f.comm or "").comm
        for f in state.persona.processes
        if f.pid in state.dead_pids
    } - alive_names
    users = {u.name for u in state.persona.users}
    checks = [_pid_check(live, newest, set(state.dead_pids), users), _names_check(dead_names)]
    if pidof is not None:
        names = {a for a in pidof if not a.startswith("-")}
        named = {p.pid for p in table if p.comm in names or _argv0(p.command) in names}
        checks.append(_pidof_check(named))
    return Snapshot("processes", "\n".join(rows), checks)


def _argv0(command: str) -> str:
    words = command.split()
    return words[0].rsplit("/", 1)[-1] if words else ""


def _pidof_check(named: set[int]) -> LineCheck:
    """pidof prints only PIDs of the named programs (the model picks plausible others)."""

    def check(line: str) -> str | None:
        fields = line.split()
        if fields and all(f.isdigit() for f in fields) and not set(map(int, fields)) <= named:
            return "contradiction:pidof"
        return None

    return check


def _pid_check(live: set[int], newest: int, dead: set[int], users: set[str]) -> LineCheck:
    def check(line: str) -> str | None:
        fields = line.split()
        if not fields:
            return None
        pids: list[int] = []
        if all(f.isdigit() for f in fields):  # pidof
            pids = [int(f) for f in fields]
        elif len(fields) >= 3 and fields[0] in users and fields[1].isdigit():  # ps aux
            pids = [int(fields[1])]
        elif len(fields) >= 2 and fields[0].isdigit():  # top, ps -o pid,..., ps --forest
            pids = [int(fields[0])]
        for pid in pids:
            if pid in dead or (pid not in live and pid <= newest):
                return "contradiction:pid"
        return None

    return check


def _names_check(dead_names: set[str]) -> LineCheck:
    patterns = [re.compile(rf"(?<![\w-]){re.escape(n)}(?![\w-])") for n in sorted(dead_names)]

    def check(line: str) -> str | None:
        if any(p.search(line) for p in patterns):
            return "contradiction:process"
        return None

    return check


# --- units -------------------------------------------------------------------------------


def known_units(state: ShellState) -> set[str]:
    """Unit names the persona shows anywhere (its services and prepared outputs)."""
    persona = state.persona
    units = {s.unit for s in persona.services}
    for output in persona.outputs.values():
        units.update(_UNIT_RE.findall(output.text))
    for service in persona.services:
        units.update(_UNIT_RE.findall(service.status_text))
    return units


def _units(state: ShellState, args: Sequence[str]) -> Snapshot:
    rows = ["UNIT ACTIVE SUB"]
    stopped: set[str] = set()
    for service in state.persona.services:
        now = services.unit_state(state, service)
        rows.append(f"{service.unit} {now.active} {now.sub}")
        if now.sub != "running":
            stopped.add(service.unit)
    known = known_units(state)
    return Snapshot("units", "\n".join(rows), [_unit_check(known, stopped, args)])


def _unit_check(known: set[str], stopped: set[str], args: Sequence[str]) -> LineCheck:
    """Unknown unit names, and "active (running)" after a stopped unit was named (in the
    arguments or an earlier line: `systemctl status` names the unit a line above)."""
    stopped_words = {
        u: re.compile(
            rf"(?<![\w@.-]){re.escape(u.removesuffix('.service'))}"
            r"(?:\.service)?(?![\w@-])"
        )
        for u in stopped
    }
    named: set[str] = set()

    def mentions(text: str) -> set[str]:
        return {u for u, word in stopped_words.items() if word.search(text)}

    for arg in args:
        named |= mentions(arg)

    def check(line: str) -> str | None:
        for unit in _UNIT_RE.findall(line):
            # only services are a contradiction (a daemon that does not run here);
            # targets, sockets, timers... the persona does not list all of them
            if unit.endswith(".service") and unit not in known and not _DYNAMIC_UNIT_RE.match(unit):
                return "contradiction:unit"
        here = mentions(line)
        if here and (" running" in f" {line}" or "[ + ]" in line):  # service --status-all
            return "contradiction:unit_state"
        named.update(here)
        if named and _RUNNING in line:
            return "contradiction:unit_state"
        return None

    return check


# --- disks -------------------------------------------------------------------------------


def _disks(state: ShellState) -> Snapshot:
    persona = state.persona
    lsblk = persona.outputs.get("lsblk")
    mounts = [m for m in facts.mounts(persona, state.uid) if m.source.startswith("/dev/")]
    rows = [
        "Block devices (lsblk):",
        lsblk.text.rstrip("\n") if lsblk else persona.hardware.disk_device,
    ]
    rows.append(
        "Mounted: " + "; ".join(f"{m.source} on {m.target} type {m.fstype}" for m in mounts)
    )
    known = set(_DEVICE_RE.findall(rows[1])) | {m.source.removeprefix("/dev/") for m in mounts}
    return Snapshot("disks", "\n".join(rows), [_device_check(known)])


def _device_check(known: set[str]) -> LineCheck:
    def check(line: str) -> str | None:
        for device in _DEVICE_RE.findall(line):
            if device not in known:
                return "contradiction:device"
        return None

    return check
