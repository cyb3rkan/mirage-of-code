"""Identity and system handlers: uname, id, groups, whoami, hostname, nproc, date,
free, df, lscpu, lsb_release, systemd-detect-virt, hostnamectl.

Texts and column layouts as on ref-ubuntu (uutils coreutils, GNU df, procps free).
"""

from __future__ import annotations

import math

from mirage.engine.handlers import Unhandled
from mirage.engine.handlers.timefmt import strftime
from mirage.engine.state import Out, ShellState
from mirage.engine.vfs import FSError, normalize
from mirage.persona import facts

# --- option parsing -------------------------------------------------------------------


def short_flags(args: list[str], allowed: str, long: dict[str, str]) -> tuple[set[str], list[str]]:
    """Split ``-abc`` / ``--long`` flags from operands. Unknown options raise Unhandled."""
    flags: set[str] = set()
    operands: list[str] = []
    only_operands = False
    for arg in args:
        if only_operands or arg == "-" or not arg.startswith("-"):
            operands.append(arg)
        elif arg == "--":
            only_operands = True
        elif arg.startswith("--"):
            if arg not in long:
                raise Unhandled
            flags.add(long[arg])
        else:
            for ch in arg[1:]:
                if ch not in allowed:
                    raise Unhandled
                flags.add(ch)
    return flags, operands


def _uutils_version(state: ShellState, program: str) -> str:
    name, _, number = state.persona.coreutils.version.rpartition(" ")
    return f"{program} ({name}) {number}\n"


def _clap_error(state: ShellState, out: Out, program: str, usage: str, arg: str) -> int:
    """uutils' argument error (clap); colored on a terminal (ref)."""
    if state.tty:
        error, quoted = "\x1b[31merror\x1b[0m", f"\x1b[33m{arg}\x1b[0m"
    else:
        error, quoted = "error", arg
    out.err(
        f"{error}: unexpected argument '{quoted}' found\n\n"
        f"Usage: {program} {usage}\n\nFor more information, try '--help'.\n"
    )
    return 1


# --- uname ----------------------------------------------------------------------------

_UNAME_LONG = {
    "--all": "a",
    "--kernel-name": "s",
    "--nodename": "n",
    "--kernel-release": "r",
    "--kernel-version": "v",
    "--machine": "m",
    "--processor": "p",
    "--hardware-platform": "i",
    "--operating-system": "o",
}


def uname(state: ShellState, args: list[str], out: Out) -> int:
    if "--version" in args:
        out.out(_uutils_version(state, "uname"))
        return 0
    if "--help" in args:
        raise Unhandled
    flags: set[str] = set()
    for arg in args:
        if arg in _UNAME_LONG:
            flags.add(_UNAME_LONG[arg])
        elif arg.startswith("-") and len(arg) > 1 and not arg.startswith("--"):
            bad = next((c for c in arg[1:] if c not in "asnrvmpio"), None)
            if bad is not None:
                return _clap_error(state, out, "uname", "[OPTION]...", f"-{bad}")
            flags.update(arg[1:])
        else:
            return _clap_error(state, out, "uname", "[OPTION]...", arg)
    fields = facts.uname_fields(state.persona)
    if "a" in flags:
        flags |= {"s", "n", "r", "v", "m", "o"}  # -a omits unknown -p and -i
    if not flags:
        flags = {"s"}
    out.out(" ".join(fields[f] for f in "snrvmpio" if f in flags) + "\n")
    return 0


# --- users ----------------------------------------------------------------------------


def _user_record(state: ShellState, name: str | None) -> tuple[str, int, int] | None:
    if name is None:
        return state.user.name, state.uid, state.user.gid
    if name.isascii() and name.isdigit():
        user = next((u for u in state.persona.users if u.uid == int(name)), None)
    else:
        user = state.persona.user(name)
    if user is None:
        return None
    return user.name, user.uid, user.gid


def _group_name(state: ShellState, gid: int) -> str | None:
    return state.persona.gid_names.get(gid)


def _id_part(state: ShellState, label: str, value: int, name: str | None) -> str:
    return f"{label}={value}({name})" if name is not None else f"{label}={value}"


def id_(state: ShellState, args: list[str], out: Out) -> int:
    if "--version" in args:
        out.out(_uutils_version(state, "id"))
        return 0
    long = {"--user": "u", "--group": "g", "--groups": "G", "--name": "n", "--real": "r"}
    flags, operands = short_flags(args, "ugGnr", long)
    if len(operands) > 1:
        raise Unhandled
    record = _user_record(state, operands[0] if operands else None)
    if record is None:
        out.err(f"id: '{operands[0]}': no such user\n")
        return 1
    name, uid, gid = record
    gids = facts.groups_of(state.persona, name, gid)
    selected = flags & {"u", "g", "G"}
    if len(selected) > 1:
        out.err('id: cannot print "only" of more than one choice\n')
        return 1
    if not selected:
        if flags & {"n", "r"}:
            out.err("id: printing only names or real IDs requires -u, -g, or -G\n")
            return 1
        groups = ",".join(_id_part(state, "", g, _group_name(state, g))[1:] for g in gids)
        out.out(
            f"{_id_part(state, 'uid', uid, name)} "
            f"{_id_part(state, 'gid', gid, _group_name(state, gid))} groups={groups}\n"
        )
        return 0
    if "u" in selected:
        values = [name if "n" in flags else str(uid)]
    elif "g" in selected:
        values = [(_group_name(state, gid) or str(gid)) if "n" in flags else str(gid)]
    else:
        values = [(_group_name(state, g) or str(g)) if "n" in flags else str(g) for g in gids]
    out.out(" ".join(values) + "\n")
    return 0


def groups(state: ShellState, args: list[str], out: Out) -> int:
    if any(a.startswith("-") for a in args):
        raise Unhandled
    status = 0
    for operand in args or [None]:
        record = _user_record(state, operand)
        if record is None:
            out.err(f"groups: '{operand}': no such user\n")
            status = 1
            continue
        name, _, gid = record
        names = [_group_name(state, g) or str(g) for g in facts.groups_of(state.persona, name, gid)]
        prefix = f"{operand} : " if operand is not None else ""
        out.out(prefix + " ".join(names) + "\n")
    return status


def whoami(state: ShellState, args: list[str], out: Out) -> int:
    if args == ["--version"]:
        out.out(_uutils_version(state, "whoami"))
        return 0
    if args:
        raise Unhandled
    out.out(state.user.name + "\n")
    return 0


def hostname(state: ShellState, args: list[str], out: Out) -> int:
    persona = state.persona
    if not args or args in (["-s"], ["--short"], ["-f"], ["--fqdn"], ["--long"], ["-A"]):
        out.out(persona.hostname + ("\n" if args != ["-A"] else " \n"))
        return 0
    if args in (["-i"], ["--ip-address"]):
        out.out("127.0.1.1\n")  # /etc/hosts
        return 0
    if args in (["-I"], ["--all-ip-addresses"]):
        out.out(f"{persona.network.address} \n")
        return 0
    if args in (["-d"], ["--domain"]):
        out.out("\n")
        return 0
    if len(args) == 1 and not args[0].startswith("-") and state.uid != 0:
        out.err("hostname: you must be root to change the host name\n")
        return 1
    raise Unhandled


def nproc(state: ShellState, args: list[str], out: Out) -> int:
    count = state.persona.hardware.cpus
    for arg in args:
        if arg == "--all":
            continue
        if arg.startswith("--ignore="):
            value = arg.split("=", 1)[1]
            if not (value.isascii() and value.isdigit()):
                raise Unhandled
            count = max(1, count - int(value))
        else:
            raise Unhandled
    out.out(f"{count}\n")
    return 0


# --- date -----------------------------------------------------------------------------

_DATE_RELATIVE = {"now": 0, "today": 0, "yesterday": -86400, "tomorrow": 86400}


def _locale_12h(state: ShellState) -> bool:
    for name in ("LC_ALL", "LC_TIME", "LANG"):
        value = state.get_var(name)
        if value:
            return value.startswith("en_US")
    return False


_MIN_TS, _MAX_TS = -62_135_596_800, 253_402_300_799  # 0001-01-01 .. 9999-12-31


def date(state: ShellState, args: list[str], out: Out) -> int:
    now = state.fs.now()
    fmt: str | None = None
    it = iter(args)
    for arg in it:
        if arg in ("-u", "--utc", "--universal"):
            continue
        if arg.startswith("+"):
            fmt = arg[1:]
        elif arg in ("-R", "--rfc-email"):
            fmt = "%a, %d %b %Y %H:%M:%S %z"
        elif arg in ("-I", "--iso-8601", "--iso-8601=date"):
            fmt = "%Y-%m-%d"
        elif arg == "--iso-8601=seconds" or arg == "-Iseconds":
            fmt = "%Y-%m-%dT%H:%M:%S%:z"
        elif arg == "--rfc-3339=seconds":
            fmt = "%Y-%m-%d %H:%M:%S%:z"
        elif arg == "--rfc-3339=date":
            fmt = "%Y-%m-%d"
        elif arg in ("-d", "--date") or arg.startswith("--date="):
            value = arg.split("=", 1)[1] if "=" in arg else next(it, None)
            if value is None:
                raise Unhandled
            value = value.strip().lower()
            if value in _DATE_RELATIVE:
                now += _DATE_RELATIVE[value]
            elif value.startswith("@") and (value[1:].isascii() and value[1:].isdigit()):
                now = float(value[1:])
                if not _MIN_TS <= now <= _MAX_TS:
                    raise Unhandled  # out of range: not modelled
            else:
                raise Unhandled
        elif arg == "--version":
            out.out(_uutils_version(state, "date"))
            return 0
        else:
            raise Unhandled
    if fmt is None:
        # uutils follows LC_TIME: en_US prints a 12-hour clock (ref)
        fmt = "%a %b %e %I:%M:%S %p %Z %Y" if _locale_12h(state) else "%a %b %e %H:%M:%S %Z %Y"
    out.out(strftime(now, fmt, zone=state.persona.timezone) + "\n")
    return 0


# --- free -----------------------------------------------------------------------------

_FREE_USAGE = """
Usage:
 free [options]

Options:
 -b, --bytes         show output in bytes
     --kilo          show output in kilobytes
     --mega          show output in megabytes
     --giga          show output in gigabytes
     --tera          show output in terabytes
     --peta          show output in petabytes
 -k, --kibi          show output in kibibytes
 -m, --mebi          show output in mebibytes
 -g, --gibi          show output in gibibytes
     --tebi          show output in tebibytes
     --pebi          show output in pebibytes
 -h, --human         show human-readable output
     --si            use powers of 1000 not 1024
 -l, --lohi          show detailed low and high memory statistics
 -L, --line          show output on a single line
 -t, --total         show total for RAM + swap
 -v, --committed     show committed memory and commit limit
 -s N, --seconds N   repeat printing every N seconds
 -c N, --count N     repeat printing N times, then exit
 -w, --wide          wide output

     --help     display this help and exit
 -V, --version  output version information and exit

For more details see free(1).
"""
_FREE_LONG = {
    "--bytes": "b",
    "--kibi": "k",
    "--mebi": "m",
    "--gibi": "g",
    "--human": "h",
    "--total": "t",
    "--kilo": "K",
    "--mega": "M",
    "--giga": "G",
    "--si": "S",
}


def _free_human(kib: int, si: bool) -> str:
    """procps -h: one decimal below 10, else whole units; 'Ki'-style units unless --si."""
    value = float(kib) * 1024
    if value == 0:
        return "0B"
    base = 1000 if si else 1024
    for unit in ("B", "K", "M", "G", "T", "P"):
        if value < base or unit == "P":
            suffix = unit if si or unit == "B" else unit + "i"
            if value < 10 and unit != "B":
                return f"{value:.1f}{suffix}"
            return f"{int(value)}{suffix}"
        value /= base
    raise AssertionError("unreachable")


def free(state: ShellState, args: list[str], out: Out) -> int:
    flags: set[str] = set()
    for arg in args:
        if arg.startswith("--"):
            if arg not in _FREE_LONG:
                if arg in ("--help", "--version", "--wide", "--lohi", "--line", "--committed"):
                    raise Unhandled
                out.err(f"free: unrecognized option '{arg}'\n{_FREE_USAGE}")
                return 1
            flags.add(_FREE_LONG[arg])
        elif arg.startswith("-") and len(arg) > 1:
            for ch in arg[1:]:
                if ch in "bkmght":
                    flags.add(ch)
                elif ch in "lLvscwV":
                    raise Unhandled
                else:
                    out.err(f"free: invalid option -- '{ch}'\n{_FREE_USAGE}")
                    return 1
        else:
            raise Unhandled
    si = "S" in flags
    m = facts.memory(state.persona)

    def show(kib: int) -> str:
        if "h" in flags:
            return _free_human(kib, si)
        if "b" in flags:
            return str(kib * 1024)
        if "K" in flags:
            return str(kib * 1024 // 1000)
        if "M" in flags:
            return str(kib * 1024 // 1000**2)
        if "G" in flags:
            return str(kib * 1024 // 1000**3)
        if "m" in flags:
            return str(kib // 1024)
        if "g" in flags:
            return str(kib // 1024**2)
        return str(kib)

    def row(label: str, values: list[int]) -> str:
        return f"{label:<8}" + "".join(f"{show(v):>12}" for v in values) + "\n"

    swap_used = m.swap_total - m.swap_free
    text = "               total        used        free      shared  buff/cache   available\n"
    text += row("Mem:", [m.total, m.used, m.free, m.shared, m.buff_cache, m.available])
    text += row("Swap:", [m.swap_total, swap_used, m.swap_free])
    if "t" in flags:
        text += row("Total:", [m.total + m.swap_total, m.used + swap_used, m.free + m.swap_free])
    out.out(text)
    return 0


# --- df -------------------------------------------------------------------------------


def _mount_of(mounts: list[facts.Mount], path: str) -> facts.Mount:
    best = mounts[1]  # "/"
    for mount in mounts:
        t = mount.target
        if (path == t or path.startswith(t.rstrip("/") + "/")) and len(t) > len(best.target):
            best = mount
    return best


def df(state: ShellState, args: list[str], out: Out) -> int:
    long = {"--human-readable": "h", "--print-type": "T", "--inodes": "i", "--local": "l"}
    flags, operands = short_flags(args, "hkTilP", long)
    mounts = facts.mounts(state.persona, state.uid)
    status = 0
    selected: list[facts.Mount] = []
    for operand in operands:
        path = normalize(operand, state.cwd)
        try:
            path = state.fs.resolve(path)
            state.fs.lookup(path)
        except FSError as exc:
            out.err(f"df: {operand}: {exc.message}\n")
            status = 1
            continue
        selected.append(_mount_of(mounts, path))
    if operands and not selected:
        return status
    rows = selected or mounts
    inodes = "i" in flags
    human = "h" in flags and not inodes
    header = ["Filesystem"]
    if "T" in flags:
        header.append("Type")
    if inodes:
        header += ["Inodes", "IUsed", "IFree", "IUse%"]
    else:
        header += ["Size" if human else "1K-blocks", "Used", "Avail" if human else "Available"]
        header.append("Capacity" if "P" in flags else "Use%")
    header.append("Mounted on")
    table = [header]
    for m in rows:
        cells = [m.source]
        if "T" in flags:
            cells.append(m.fstype)
        if inodes:
            ifree = m.inodes - m.iused
            pct = f"{math.ceil(m.iused * 100 / m.inodes)}%" if m.inodes else "-"
            cells += [str(m.inodes), str(m.iused), str(ifree), pct]
        else:
            size = m.used + m.avail
            pct = f"{math.ceil(m.used * 100 / size)}%" if size else "-"
            show = facts.human_ceil if human else str
            cells += [show(m.total), show(m.used), show(m.avail), pct]
        cells.append(m.target)
        table.append(cells)
    # GNU df minimum widths: source 14, type 4, numbers 5 (or 9 for 1K-blocks style)
    widths = [max(len(r[i]) for r in table) for i in range(len(header))]
    widths[0] = max(widths[0], 14)
    if "T" in flags:
        widths[1] = max(widths[1], 4)
    numeric_from = 2 if "T" in flags else 1
    for i in range(numeric_from, len(header) - 2):
        widths[i] = max(widths[i], 5)
    widths[-2] = max(widths[-2], 4)  # Use%
    lines = []
    for r in table:
        parts = []
        for i, cell in enumerate(r):
            if i == len(r) - 1:
                parts.append(cell)
            elif i < numeric_from:
                parts.append(cell.ljust(widths[i]))
            else:
                parts.append(cell.rjust(widths[i]))
        lines.append(" ".join(parts))
    out.out("\n".join(lines) + "\n")
    return status


# --- CPU and OS ----------------------------------------------------------------------

_VULNERABILITIES = (
    ("Gather data sampling", "Unknown: Dependent on hypervisor status"),
    ("Ghostwrite", "Not affected"),
    ("Indirect target selection", "Mitigation; Aligned branch/return thunks"),
    ("Itlb multihit", "Not affected"),
    ("L1tf", "Not affected"),
    ("Mds", "Not affected"),
    ("Meltdown", "Not affected"),
    (
        "Mmio stale data",
        "Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown",
    ),
    ("Old microcode", "Not affected"),
    ("Reg file data sampling", "Not affected"),
    ("Retbleed", "Not affected"),
    ("Spec rstack overflow", "Not affected"),
    ("Spec store bypass", "Mitigation; Speculative Store Bypass disabled via prctl"),
    ("Spectre v1", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"),
    (
        "Spectre v2",
        "Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; "
        "PBRSB-eIBRS SW sequence; BHI SW loop, KVM SW loop",
    ),
    ("Srbds", "Not affected"),
    ("Tsa", "Not affected"),
    ("Tsx async abort", "Mitigation; TSX disabled"),
    ("Vmscape", "Not affected"),
)


def lscpu(state: ShellState, args: list[str], out: Out) -> int:
    if args:
        raise Unhandled
    p = state.persona
    hw = p.hardware
    n = hw.cpus
    rows = [
        ("Architecture", p.kernel.machine),
        ("CPU op-mode(s)", "32-bit, 64-bit"),
        ("Address sizes", "40 bits physical, 48 bits virtual"),
        ("Byte Order", "Little Endian"),
        ("CPU(s)", str(n)),
        ("On-line CPU(s) list", facts.cpu_list(p)),
        ("Vendor ID", hw.cpu_vendor),
        ("BIOS Vendor ID", "QEMU"),
        ("Model name", hw.cpu_model),
        ("BIOS Model name", "pc-i440fx-8.2  CPU @ 2.0GHz"),
        ("BIOS CPU family", "1"),
        ("CPU family", str(hw.cpu_family)),
        ("Model", str(hw.cpu_model_number)),
        ("Thread(s) per core", "1"),
        ("Core(s) per socket", "1"),
        ("Socket(s)", str(n)),
        ("Stepping", str(hw.cpu_stepping)),
        ("BogoMIPS", facts.bogomips(p)),
        ("Flags", facts.cpu_flags(p)),
        ("Hypervisor vendor", "KVM"),
        ("Virtualization type", "full"),
        ("L1d cache", f"{32 * n} KiB ({n} instance{'s' if n > 1 else ''})"),
        ("L1i cache", f"{32 * n} KiB ({n} instance{'s' if n > 1 else ''})"),
        ("L2 cache", f"{4 * n} MiB ({n} instance{'s' if n > 1 else ''})"),
        ("L3 cache", f"{16 * n} MiB ({n} instance{'s' if n > 1 else ''})"),
        ("NUMA node(s)", "1"),
        ("NUMA node0 CPU(s)", facts.cpu_list(p)),
        *((f"Vulnerability {name}", value) for name, value in _VULNERABILITIES),
    ]
    width = max(len(label) for label, _ in rows) + 2
    out.out("".join(f"{label + ':':<{width}}{value}\n" for label, value in rows))
    return 0


def lsb_release(state: ShellState, args: list[str], out: Out) -> int:
    os_ = state.persona.os
    long = {
        "--all": "a",
        "--id": "i",
        "--description": "d",
        "--release": "r",
        "--codename": "c",
        "--short": "s",
    }
    flags, operands = short_flags(args, "aidrcs", long)
    if operands:
        raise Unhandled
    if not flags - {"s"}:
        out.err("No LSB modules are available.\n")
        return 0
    if "a" in flags:
        flags |= {"i", "d", "r", "c"}
    fields = [
        ("i", "Distributor ID", "Ubuntu"),
        ("d", "Description", os_.pretty_name),
        ("r", "Release", os_.version_id),
        ("c", "Codename", os_.codename),
    ]
    values = [(label, value) for key, label, value in fields if key in flags]
    if "s" in flags:
        out.out(" ".join(value for _, value in values) + "\n")
    else:
        out.out("".join(f"{label}:\t{value}\n" for label, value in values))
    return 0


def detect_virt(state: ShellState, args: list[str], out: Out) -> int:
    if args in ([], ["-v"], ["--vm"]):
        out.out(f"{state.persona.hardware.hypervisor}\n")
        return 0
    if args in (["-q"], ["--quiet"]):
        return 0
    if args in (["-c"], ["--container"]):
        out.out("none\n")
        return 1
    raise Unhandled


_FIRMWARE_DATE = 1396310400  # SeaBIOS 1.16.3 reports 04/01/2014 (all QEMU machines)


def _timespan(seconds: float) -> str:
    """systemd format_timespan() at day accuracy: "12y 8month 1w 3d"."""
    units = (("y", 31557600), ("month", 2629800), ("w", 604800), ("d", 86400))
    parts = []
    left = int(seconds)
    for name, size in units:
        value, left = divmod(left, size)
        if value:
            parts.append(f"{value}{name}")
    return " ".join(parts) or "0d"


def hostnamectl(state: ShellState, args: list[str], out: Out) -> int:
    if args not in ([], ["status"]):
        raise Unhandled
    p = state.persona
    now = state.fs.now()
    rows = [
        ("Static hostname", p.hostname),
        ("Icon name", "computer-vm"),
        ("Chassis", "vm \U0001f5b4"),
        ("Machine ID", p.system.machine_id),
        ("Boot ID", state.boot_id.replace("-", "")),
        ("Virtualization", p.hardware.hypervisor),
        ("Operating System", p.os.pretty_name),
        ("Kernel", f"Linux {p.kernel.release}"),
        ("Architecture", "x86-64"),
        ("Hardware Vendor", "QEMU"),
        ("Hardware Model", "Standard PC _i440FX + PIIX, 1996_"),
        ("Firmware Version", "1.16.3-debian-1.16.3-2"),
        ("Firmware Date", strftime(_FIRMWARE_DATE, "%a %Y-%m-%d")),
        ("Firmware Age", _timespan(now - _FIRMWARE_DATE)),
    ]
    width = max(len(label) for label, _ in rows)
    out.out("".join(f"{label:>{width}}: {value}\n" for label, value in rows))
    return 0
