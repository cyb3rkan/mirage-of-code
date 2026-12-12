"""systemctl and ss derived from the process table (persona.services, ProcessFact.listen).

A unit whose main process was killed shows what systemd leaves behind (ref, a probe
unit killed with TERM and KILL): a clean end (SIGHUP, SIGINT, SIGPIPE, SIGTERM, or a
signal the daemon answers by exiting 0) leaves it "inactive (dead)", any other signal
"failed (Result: signal)". Restart= is not modelled: a dead unit stays dead for the
session (docs/fingerprint.md). ss drops the sockets of dead processes.

The list layouts are the persona's prepared outputs (outputs/index.yaml, ``derive``);
this module re-renders their rows. Anything not measured raises ``Unhandled``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from mirage.engine.handlers import Unhandled, procs
from mirage.engine.handlers.timefmt import strftime
from mirage.engine.state import Out, ShellState
from mirage.persona import facts
from mirage.persona.loader import ServiceFact

LIST_KEY = "systemctl list-units --type=service --no-pager"
RUNNING_KEY = "systemctl list-units --type=service --state=running --no-pager"
SS_KEY = "ss -tulpn"
# systemd: a main process ended by one of these exited cleanly (unit "inactive")
_CLEAN_SIGNALS = frozenset({1, 2, 13, 15})
_LEGEND = (
    "Legend: LOAD   → Reflects whether the unit definition was properly loaded.\n"
    "        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n"
    "        SUB    → The low-level unit activation state, values depend on unit type.\n"
)
_HEADER = ("UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION")
_DOTS = {"active": "\u25cf", "inactive": "\u25cb", "failed": "\u00d7"}  # ● ○ and a cross
_JOURNAL_GROUPS = frozenset({4})  # adm (ref: ubuntu, in adm, reads the system journal)


def template_fields(state: ShellState) -> dict[str, str]:
    """Fields of the persona's output templates for this session."""
    fields = facts.template_fields(state.persona)
    fields["uid"] = str(state.uid)
    fields["user"] = state.user.name
    fields["user_unit"] = f"user@{state.uid}.service"
    fields["runtime_unit"] = f"user-runtime-dir@{state.uid}.service"
    return fields


# --- unit state ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnitState:
    active: str  # active / inactive / failed
    sub: str  # running / dead / failed
    signal: int = 0  # what ended the main process
    since: float = 0.0  # when
    exited: bool = False  # the daemon handled the signal and exited 0


def unit_state(state: ShellState, service: ServiceFact) -> UnitState:
    if service.pid not in state.dead_pids:
        return UnitState("active", "running")
    signal, when = state.kills.get(service.pid, (procs.SIGKILL, state.fs.now()))
    exited = signal in service.clean_exit
    if exited or signal in _CLEAN_SIGNALS:
        return UnitState("inactive", "dead", signal, when, exited)
    return UnitState("failed", "failed", signal, when)


def _services(state: ShellState) -> dict[str, ServiceFact]:
    return {s.unit: s for s in state.persona.services}


# --- list-units ---------------------------------------------------------------------------


def _prepared(state: ShellState, key: str) -> str:
    static = state.persona.outputs.get(key)
    if static is None:
        raise Unhandled
    return static.text.format_map(template_fields(state)) if static.template else static.text


def _rows(text: str) -> list[list[str]]:
    """The table rows of a prepared list: [unit, load, active, sub, description]."""
    rows = []
    for line in text.split("\n")[1:]:
        if not line.strip():
            break
        cells = line[2:].split(None, 4)
        if len(cells) == 5:
            rows.append(cells)
    return rows


def _table(rows: list[tuple[str, list[str]]], footer: str) -> str:
    if not rows:
        return "  " + " ".join(_HEADER) + "\n\n" + footer
    widths = [
        max(len(cells[i]) for cells in [list(_HEADER)] + [r for _, r in rows]) for i in range(4)
    ]

    def line(mark: str, cells: list[str]) -> str:
        columns = " ".join(cell.ljust(width) for cell, width in zip(cells, widths, strict=False))
        return f"{mark} {columns} {cells[4]}\n"

    body = line(" ", list(_HEADER)) + "".join(line(mark, cells) for mark, cells in rows)
    return body + "\n" + _LEGEND + "\n" + footer


def list_units(state: ShellState, text: str, mode: str) -> str:
    """Re-render a prepared list ("units", "running" or "failed") from the units' states."""
    services = _services(state)
    rows: list[tuple[str, list[str]]] = []
    for unit, load, active, sub, description in _rows(text):
        mark = " "
        service = services.get(unit)
        if service is not None:
            now = unit_state(state, service)
            if now.active != "active":
                if mode == "running" or now.active == "inactive":
                    continue  # inactive units are listed with --all only (ref)
                mark, active, sub = _DOTS["active"], now.active, now.sub
        if mode == "failed" and active != "failed":
            continue
        rows.append((mark, [unit, load, active, sub, description]))
    footer = f"{len(rows)} loaded units listed."
    if mode == "units":
        footer += (
            " Pass --all to see loaded but inactive units, too.\n"
            "To show all installed unit files use 'systemctl list-unit-files'."
        )
    return _table(rows, footer + "\n")


# --- ss -------------------------------------------------------------------------------------


def ss_table(state: ShellState, text: str) -> str:
    """The prepared "ss -tulpn" without the sockets of dead processes."""
    gone = {
        address
        for process in state.persona.processes
        if process.pid in state.dead_pids
        for address in process.listen
    }
    lines = text.split("\n")
    kept = [lines[0]] + [
        line for line in lines[1:] if not (len(line.split()) > 4 and line.split()[4] in gone)
    ]
    return "\n".join(kept)


def derive(kind: str, state: ShellState, text: str) -> str:
    """A prepared output (outputs/index.yaml ``derive``) as of the session's state."""
    if kind == "ss":
        return ss_table(state, text)
    return list_units(state, text, kind)


def ss(state: ShellState, args: list[str], out: Out) -> int:
    """ss with the letters of -tulpn in any order or grouping (other forms: fallback)."""
    letters = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if not args or any(not a.startswith("-") or a.startswith("--") for a in args):
        raise Unhandled
    if sorted(letters) != sorted("tulpn"):
        raise Unhandled
    out.out(ss_table(state, _prepared(state, SS_KEY)))
    return 0


# --- systemctl -------------------------------------------------------------------------------


def signal_name(number: int) -> str:
    """systemd signal_to_string(): bash's names up to 31, "RTMIN+n" for real-time ones."""
    if 1 <= number <= len(procs.SIGNAL_NAMES):
        return procs.SIGNAL_NAMES[number - 1]
    if 34 <= number <= 64:
        return f"RTMIN+{number - 34}"
    return str(number)


def _timestamp(ts: float) -> str:
    return strftime(ts, "%a %Y-%m-%d %H:%M:%S") + " UTC"


def relative(seconds: float) -> str:
    """systemd format_timestamp_relative(): "2min 32s ago", "1 day 3h ago"."""
    d = int(seconds * 1_000_000)
    s, minute, hour, day = 1_000_000, 60_000_000, 3_600_000_000, 86_400_000_000
    week, month, year = 7 * day, 2_629_800_000_000, 31_557_600_000_000

    def plural(n: int, word: str) -> str:
        return f"{n} {word}" + ("" if n == 1 else "s")

    if d >= year:
        text = f"{plural(d // year, 'year')} {plural(d % year // month, 'month')}"
    elif d >= month:
        text = f"{plural(d // month, 'month')} {plural(d % month // day, 'day')}"
    elif d >= week:
        text = f"{plural(d // week, 'week')} {plural(d % week // day, 'day')}"
    elif d >= 2 * day:
        text = f"{d // day} days"
    elif d >= 25 * hour:
        text = f"1 day {(d - day) // hour}h"
    elif d >= 6 * hour:
        text = f"{d // hour}h"
    elif d >= hour:
        text = f"{d // hour}h {d % hour // minute}min"
    elif d >= 5 * minute:
        text = f"{d // minute}min"
    elif d >= minute:
        text = f"{d // minute}min {d % minute // s}s"
    elif d >= s:
        text = f"{d // s}s"
    elif d >= 1000:
        text = f"{d // 1000}ms"
    elif d > 0:
        text = f"{d}us"
    else:
        return "now"
    return text + " ago"


def timespan(seconds: float) -> str:
    """systemd format_timespan() at millisecond accuracy: "4d 18h 34min 22.105s"."""
    ms = max(0, round(seconds * 1000))
    parts = []
    for name, size in (
        ("y", 31_557_600_000),
        ("month", 2_629_800_000),
        ("w", 604_800_000),
        ("d", 86_400_000),
        ("h", 3_600_000),
        ("min", 60_000),
    ):
        if ms >= size:
            parts.append(f"{ms // size}{name}")
            ms %= size
    if ms >= 1000:
        whole, frac = divmod(ms, 1000)
        parts.append(f"{whole}" + (f".{frac:03d}".rstrip("0") if frac else "") + "s")
    elif ms:
        parts.append(f"{ms}ms")
    return " ".join(parts) or "0"


def _quoted(command: str) -> str:
    """systemd quotes an argv[0] with spaces: a process title ("nginx: worker process")."""
    first = command.split(" ", 1)[0]
    return f'"{command}"' if first.endswith(":") else command


def _cgroup(state: ShellState, service: ServiceFact) -> list[str]:
    members = {service.pid}
    table = [p for p in state.persona.processes if p.pid not in state.dead_pids]
    while True:
        more = {p.pid for p in table if (p.ppid or 1) in members} - members
        if not more:
            break
        members |= more
    alive = sorted((p for p in table if p.pid in members), key=lambda p: p.pid)
    width = max((len(str(p.pid)) for p in alive), default=1)
    lines = [f"     CGroup: /system.slice/{service.unit}"]
    for i, process in enumerate(alive):
        branch = "└─" if i == len(alive) - 1 else "├─"
        lines.append(f"             {branch}{process.pid:>{width}} {_quoted(process.command)}")
    return lines


def _journal(state: ShellState, service: ServiceFact, now: UnitState, title: str) -> list[str]:
    start = facts.boot_timestamp(state.persona) + service.started
    prefix = f"{state.persona.hostname} systemd[1]:"
    unit = service.unit
    entries = [
        (start, f"{prefix} Starting {title}..."),
        (start, f"{prefix} Started {title}."),
    ]
    if now.active == "inactive":
        entries.append((now.since, f"{prefix} {unit}: Deactivated successfully."))
    elif now.active == "failed":
        name = signal_name(now.signal)
        entries.append(
            (
                now.since,
                f"{prefix} {unit}: Main process exited, code=killed, status={now.signal}/{name}",
            )
        )
        entries.append((now.since, f"{prefix} {unit}: Failed with result 'signal'."))
    return [f"{strftime(when, '%b %d %H:%M:%S')} {text}" for when, text in entries]


def status_text(state: ShellState, service: ServiceFact, lines: int | None) -> str:
    """systemctl status UNIT (ref layout); ``lines``: journal lines (None: the default 10)."""
    now = unit_state(state, service)
    description = next(
        (row[4] for row in _rows(_prepared(state, LIST_KEY)) if row[0] == service.unit), ""
    )
    title = f"{service.unit} - {description}"
    clock = state.fs.now()
    start = facts.boot_timestamp(state.persona) + service.started
    body = service.status_text.rstrip("\n").split("\n")
    text = [f"{_DOTS[now.active]} {title}", body[0]]
    if now.active == "active":
        text.append(f"     Active: active (running) since {_timestamp(start)}; "
                    f"{relative(clock - start)}")  # fmt: skip
    else:
        what = "inactive (dead)" if now.active == "inactive" else "failed (Result: signal)"
        text.append(f"     Active: {what} since {_timestamp(now.since)}; "
                    f"{relative(clock - now.since)}")  # fmt: skip
        text.append(f"   Duration: {timespan(now.since - start)}")
    for line in body[1:]:
        label = line.split(":", 1)[0].strip()
        if now.active == "active":
            text.append(line)
        elif label == "Main PID":
            how = (
                "code=exited, status=0/SUCCESS"
                if now.exited
                else f"code=killed, signal={signal_name(now.signal)}"
            )
            text.append(f"   Main PID: {service.pid} ({how})")
        elif label == "Memory":
            peak = re.search(r"\(peak: ([^)]+)\)", line)
            if peak:
                text.append(f"   Mem peak: {peak.group(1)}")
        elif label not in ("Status", "Tasks"):
            text.append(line)
    if now.active == "active":
        text += _cgroup(state, service)
    journal: list[str] = []
    if lines != 0 and (state.uid == 0 or state.gids & _JOURNAL_GROUPS):
        journal = _journal(state, service, now, title)[-(lines or 10) :]
    return "\n".join(text) + "\n" + ("\n" + "\n".join(journal) + "\n" if journal else "")


# systemd unit types: a name without one of these suffixes gets ".service" (php8.5-fpm)
_UNIT_SUFFIXES = (
    ".service", ".socket", ".target", ".device", ".mount", ".automount", ".swap",
    ".timer", ".path", ".slice", ".scope",
)  # fmt: skip


_UNIT_NAME = re.compile(r"[A-Za-z0-9:_.@\-]{1,255}")  # systemd unit_name_is_valid()


def _unit_name(name: str) -> str:
    if not _UNIT_NAME.fullmatch(name):
        raise Unhandled  # systemd escapes or maps it ("Invalid unit name ..."): not modelled
    if not name.endswith(_UNIT_SUFFIXES):
        return name + ".service"
    if not name.endswith(".service"):
        raise Unhandled  # sockets, timers, targets: not modelled
    return name


@dataclass
class _Options:
    type: str | None = None
    state: str | None = None
    lines: int | None = None
    quiet: bool = False


def _parse(args: list[str]) -> tuple[list[str], _Options]:
    words: list[str] = []
    options = _Options()
    rest = iter(args)
    for arg in rest:
        name, has_value, value = arg.partition("=")
        if arg in ("--no-pager", "-l", "--full", "--no-ask-password"):
            continue
        if arg in ("-q", "--quiet"):
            options.quiet = True
        elif arg == "--failed":
            options.state = "failed"
        elif name in ("-t", "--type", "--state", "-n", "--lines") or (
            arg[:2] in ("-t", "-n") and len(arg) > 2 and not arg.startswith("--")
        ):
            if not has_value and arg in ("-t", "--type", "--state", "-n", "--lines"):
                value = next(rest, "")
            elif not has_value:
                name, value = arg[:2], arg[2:]
            if name in ("-t", "--type"):
                options.type = value
            elif name == "--state":
                options.state = value
            else:
                if not (value.isascii() and value.isdigit()) or len(value) > 6:
                    raise Unhandled
                options.lines = int(value)
        elif arg.startswith("-"):
            raise Unhandled  # --all, --user, -H ...: not modelled
        else:
            words.append(arg)
    return words, options


def systemctl(state: ShellState, args: list[str], out: Out) -> int:
    words, options = _parse(args)
    command = words[0] if words else "list-units"
    units = words[1:]
    if command == "list-units" and not units:
        if options.state == "failed":
            mode = "failed"
        elif options.type == "service" and options.state in (None, "running"):
            mode = "running" if options.state == "running" else "units"
        else:
            raise Unhandled
        out.out(list_units(state, _prepared(state, LIST_KEY), mode))
        return 0
    services = _services(state)
    known = {row[0]: row for row in _rows(_prepared(state, LIST_KEY))}
    if command in ("is-active", "is-failed") and units:
        states = []
        for name in units:
            unit = _unit_name(name)
            if unit in services:
                states.append(unit_state(state, services[unit]).active)
            else:
                states.append(known[unit][2] if unit in known else "inactive")
        if not options.quiet:
            out.out("".join(s + "\n" for s in states))
        wanted = "active" if command == "is-active" else "failed"
        if wanted in states:
            return 0
        return 3 if command == "is-active" else 1
    if command == "status" and len(units) == 1:
        unit = _unit_name(units[0])
        service = services.get(unit)
        if service is None and unit not in known:
            out.err(f"Unit {unit} could not be found.\n")
            return 4
        if service is None or not service.status_text:
            raise Unhandled
        if options.lines != 0 and not service.journal:
            raise Unhandled  # its journal (sshd's, cron's own lines) is not modelled
        out.out(status_text(state, service, options.lines))
        return 0 if unit_state(state, service).active == "active" else 3
    raise Unhandled
