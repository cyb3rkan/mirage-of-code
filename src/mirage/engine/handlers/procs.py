"""Process and session handlers: ps, w, who, uptime (procps 4 / uutils layouts on ref).

The process table is the persona's daemons, kernel threads and the attacker's own
SSH session (sshd-session, systemd --user, the login shell, the running command
and the other commands of its pipeline).
"""

from __future__ import annotations

import errno
from dataclasses import dataclass

from mirage.engine.handlers import Unhandled
from mirage.engine.handlers.timefmt import strftime
from mirage.engine.state import Out, ShellState
from mirage.persona import facts
from mirage.persona.loader import ProcessFact

# Kernel threads of ref-ubuntu without the Hyper-V ones; "{n}" is repeated per CPU.
_KTHREADS_BOOT = (
    "pool_workqueue_release",
    "kworker/R-rcu_gp",
    "kworker/R-sync_wq",
    "kworker/R-kvfree_rcu_reclaim",
    "kworker/R-slub_flushwq",
    "kworker/R-netns",
    "kworker/0:0H-kblockd",
    "kworker/R-mm_percpu_wq",
    "rcu_preempt",
    "rcu_exp_par_gp_kthread_worker/0",
    "rcu_exp_gp_kthread_worker",
    "kprobe-optimizer",
)
_KTHREADS_PER_CPU = ("cpuhp/{n}", "idle_inject/{n}", "migration/{n}", "ksoftirqd/{n}")
_KTHREADS_LATE = (
    "kdevtmpfs",
    "kworker/R-inet_frag_wq",
    "rcu_tasks_kthread",
    "rcu_tasks_rude_kthread",
    "kauditd",
    "khungtaskd",
    "oom_reaper",
    "kworker/R-writeback",
    "kcompactd0",
    "ksmd",
    "khugepaged",
    "kworker/R-kblockd",
    "kworker/R-blkcg_punt_bio",
    "kworker/R-kintegrityd",
    "irq/9-acpi",
    "kworker/R-tpm_dev_wq",
    "kworker/R-ata_sff",
    "kworker/R-md_bitmap",
    "kworker/R-edac-poller",
    "kworker/R-devfreq_wq",
    "watchdogd",
    "kswapd0",
    "ecryptfs-kthread",
    "kworker/R-kthrotld",
    "kworker/R-acpi_thermal_pm",
    "kworker/R-mld",
    "kworker/R-ipv6_addrconf",
    "kworker/R-kstrp",
    "scsi_eh_0",
    "kworker/R-scsi_tmf_0",
    "jbd2/vda1-8",
    "kworker/R-ext4-rsv-conversion",
    "psimon",
    "kworker/R-kmpathd",
    "kworker/R-kmpath_handlerd",
)


COMM_LEN = 15  # TASK_COMM_LEN - 1
_SCRIPT_INTERPRETERS = frozenset({"sh", "dash", "bash", "python3", "python3.14", "perl"})


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    user: str
    command: str  # full command line (args)
    start: float
    stat: str = "S"
    tty: str = "?"
    vsz: int = 0
    rss: int = 0
    cpu_time: str = "0:00"
    kernel: bool = False
    name: str = ""  # the kernel's comm when the command line does not tell (persona)

    @property
    def comm(self) -> str:
        """The kernel's comm (/proc/PID/stat): the executed file's name, 15 characters.

        A script run by its interpreter is named after the script (ref:
        "networkd-dispat", "chronyd-starter"); a daemon that rewrote its title
        ("nginx: worker process") keeps its executable's name.
        """
        if self.kernel:
            return self.command
        if self.name:
            return self.name
        words = self.command.split()
        first = words[0] if words else ""
        if first.endswith(":"):  # "sshd-session: root@pts/0", "nginx: worker process"
            return first[:-1][:COMM_LEN]
        name = first.rsplit("/", 1)[-1].lstrip("@-")
        if name in _SCRIPT_INTERPRETERS and len(words) > 1 and not words[1].startswith("-"):
            name = words[1].rsplit("/", 1)[-1]
        return name[:COMM_LEN]

    @property
    def args(self) -> str:
        return f"[{self.command}]" if self.kernel else self.command


def _kernel_threads(state: ShellState, boot: float) -> list[Proc]:
    names = ["kthreadd", *_KTHREADS_BOOT]
    for n in range(state.persona.hardware.cpus):
        names += [t.format(n=n) for t in _KTHREADS_PER_CPU]
    names += list(_KTHREADS_LATE)
    procs = []
    for index, name in enumerate(names):
        pid = 2 + index if index < 60 else 200 + index * 7
        stat = "I<" if name.startswith("kworker/R-") or name.endswith("H-kblockd") else "S"
        if name in ("rcu_preempt", "rcu_tasks_kthread", "rcu_tasks_rude_kthread"):
            stat = "I"
        if name in ("ksmd", "khugepaged"):
            stat = "SN"
        procs.append(Proc(pid, 0 if pid == 2 else 2, "root", name, boot, stat, kernel=True))
    return procs


def _tty(state: ShellState) -> str:
    return state.tty_name or "?"


def session_processes(state: ShellState, now: float, self_args: str) -> list[Proc]:
    """The attacker's SSH session; the last entries are the running command(s)."""
    user = state.user.name
    tty = _tty(state)
    shell = state.pid
    login = state.login_time
    channel = f"{user}@{state.tty_name}" if state.tty_name else f"{user}@notty"
    if state.mode != "exec":
        shell_cmd = "-bash"
    else:
        shell_cmd = f"bash -c {state.exec_command}" if state.exec_command else "bash"
    procs = [
        Proc(
            shell - 57,
            1,
            user,
            "/usr/lib/systemd/systemd --user",
            login,
            "Ss",
            vsz=22468,
            rss=13020,
        ),
        Proc(shell - 55, shell - 57, user, "(sd-pam)", login, "S", vsz=23016, rss=4080),
        Proc(
            shell - 9,
            1236,
            "root",
            f"sshd-session: {user} [priv]",
            login,
            "Ss",
            vsz=18428,
            rss=12076,
        ),
        Proc(
            shell - 1, shell - 9, user, f"sshd-session: {channel}", login, "S", vsz=18568, rss=7696
        ),
        Proc(shell, shell - 1, user, shell_cmd, login, "Ss", tty, 8936, 5524),
    ]
    fg = "+" if tty != "?" else ""
    stages = state.pipeline or [self_args]
    base = state.last_pid
    for index, text in enumerate(stages):
        own = index == state.pipeline_index or not state.pipeline
        procs.append(
            Proc(
                base - state.pipeline_index + index,
                shell,
                user,
                self_args if own else text,
                now,
                ("R" if own else "S") + fg,
                tty,
                9764 if own else 6716,
                4680 if own else 2704,
            )
        )
    return procs


def process_table(state: ShellState, self_args: str) -> list[Proc]:
    persona = state.persona
    now = state.fs.now()
    boot = facts.boot_timestamp(persona)
    state.last_pid += 1 + len(state.pipeline)
    procs = [_from_fact(p, boot) for p in persona.processes if p.pid == 1]
    procs += _kernel_threads(state, boot)
    procs += [_from_fact(p, boot) for p in persona.processes if p.pid != 1]
    procs += session_processes(state, now, self_args)
    return sorted((p for p in procs if p.pid not in state.dead_pids), key=lambda p: p.pid)


def _from_fact(fact: ProcessFact, boot: float) -> Proc:
    ppid = fact.ppid if fact.ppid is not None else (0 if fact.pid == 1 else 1)
    return Proc(
        fact.pid,
        ppid,
        fact.user,
        fact.command,
        boot,
        fact.stat,
        fact.tty,
        fact.vsz,
        fact.rss,
        fact.cpu_time,
        name=fact.comm or "",
    )


def daemons(state: ShellState) -> list[Proc]:
    """The persona's services that are still running (what pkill/killall can match)."""
    boot = facts.boot_timestamp(state.persona)
    return [_from_fact(p, boot) for p in state.persona.processes if p.pid not in state.dead_pids]


# --- signals (kill, pkill, killall) ---------------------------------------------------

# Linux x86_64, in the order of bash's "kill -l" (ref): 1..31, then 34..64 real-time.
SIGNAL_NAMES = (
    "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2",
    "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG",
    "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
)  # fmt: skip
SIGKILL, SIGTERM = 9, 15
# Signals after which a process keeps running: 0 only checks permissions; the rest are
# ignored, stop/continue it, or are handled by the persona's daemons (nginx and
# mysqld reload/reopen logs on HUP/USR1, ...). Assumption: docs/fingerprint.md.
_HARMLESS = frozenset({0, 1, 10, 12, 17, 18, 19, 20, 21, 22, 23, 28})
# Signals a shell survives: ignored by default, or stop/continue (a stopped login shell
# is not modelled); an interactive bash also ignores INT, QUIT and TERM ("kill $$").
_SHELL_SURVIVES = frozenset({0, 17, 18, 19, 20, 21, 22, 23, 28})
_SHELL_IGNORES = frozenset({2, 3, 15})


def kills_shell(state: ShellState, signal: int, *, login_shell: bool = True) -> bool:
    if signal in _SHELL_SURVIVES:
        return False
    return not (login_shell and state.interactive and signal in _SHELL_IGNORES)


def signal_name(number: int) -> str | None:
    """1 -> "HUP", 34 -> "RTMIN", 50 -> "RTMAX-14" (bash's names)."""
    if 1 <= number <= len(SIGNAL_NAMES):
        return SIGNAL_NAMES[number - 1]
    if number == 34:
        return "RTMIN"
    if 35 <= number <= 49:
        return f"RTMIN+{number - 34}"
    if 50 <= number <= 63:
        return f"RTMAX-{64 - number}"
    if number == 64:
        return "RTMAX"
    return None


def signal_number(spec: str) -> int | None:
    """A signal by number or name ("9", "KILL", "SIGKILL", "kill"), else None."""
    if spec.isascii() and spec.isdigit():
        number = int(spec) if len(spec) <= 3 else -1
        return number if number == 0 or signal_name(number) is not None else None
    name = spec.upper()
    name = name[3:] if name.startswith("SIG") else name
    for number in range(1, 65):
        if signal_name(number) == name:
            return number
    return None


def signal_table() -> str:
    """bash's "kill -l": five per line, a tab after each entry but the fifth."""
    lines, row = [], []
    for number in (*range(1, 32), *range(34, 65)):
        row.append(f"{number:2d}) SIG{signal_name(number)}")
        if len(row) == 5:
            lines.append("\t".join(row) + "\n")
            row = []
    if row:
        lines.append("".join(entry + "\t" for entry in row) + "\n")
    return "".join(lines)


class ShellKilled(Exception):
    """The attacker killed their own shell (or its sshd-session): the session ends."""

    def __init__(self, signal: int) -> None:
        super().__init__(signal)
        self.signal = signal


def send_signal(state: ShellState, pid: int, signal: int) -> int | None:
    """Signal one process of the table. Returns None (sent) or an errno (EPERM/ESRCH).

    A fatal signal marks a persona daemon and its children dead for the rest of the
    session (ps, pkill, killall no longer see them); init and kernel threads ignore
    it. Killing the attacker's own shell or its sshd-session raises ``ShellKilled``.
    """
    target = next((p for p in _signal_targets(state) if p.pid == pid), None)
    if target is None or pid in state.dead_pids:
        return errno.ESRCH
    if state.uid != 0 and target.user != state.user.name:
        return errno.EPERM
    shell = state.pid
    if pid in (shell, shell - 1, shell - 9):  # the login shell, its sshd-session processes
        if kills_shell(state, signal, login_shell=pid == shell):
            raise ShellKilled(signal)
        return None
    if signal in _HARMLESS or pid == 1 or target.kernel:
        return None
    dead = {pid}
    if not target.command.startswith("sshd:"):  # ssh.service: KillMode=process
        session = {shell - 57, shell - 55, shell - 9, shell - 1, shell}
        table = [p for p in _signal_targets(state) if p.pid not in session]
        while True:  # systemd stops the rest of the unit's cgroup (nginx workers, ...)
            children = {p.pid for p in table if p.ppid in dead} - dead
            if not children:
                break
            dead |= children
    state.dead_pids |= dead
    now = state.fs.now()
    for killed in dead:  # systemctl shows how each unit's main process ended
        state.kills[killed] = (signal, now)
    return None


def candidates(state: ShellState) -> list[Proc]:
    """What pgrep/pkill/killall can match: the daemons and the attacker's login shell."""
    return [*daemons(state), session_processes(state, state.fs.now(), "")[4]]


def _signal_targets(state: ShellState) -> list[Proc]:
    """Every process a signal can reach (the table without the running command)."""
    boot = facts.boot_timestamp(state.persona)
    procs = [_from_fact(p, boot) for p in state.persona.processes]
    procs += _kernel_threads(state, boot)
    procs += session_processes(state, state.fs.now(), "")[:5]
    return [p for p in procs if p.pid not in state.dead_pids]


def _user_col(name: str) -> str:
    return name if len(name) <= 8 else name[:7] + "+"


def _start(ts: float, now: float) -> str:
    """procps START/STIME: time today, else month and day, else year."""
    if now - ts < 86400:
        return strftime(ts, "%H:%M")
    if strftime(ts, "%Y") == strftime(now, "%Y"):
        return strftime(ts, "%b%d")
    return strftime(ts, "%Y")


def _long_time(cpu_time: str) -> str:
    minutes, seconds = (int(x) for x in cpu_time.split(":"))
    return f"{minutes // 60:02d}:{minutes % 60:02d}:{seconds:02d}"


def ps(state: ShellState, args: list[str], out: Out) -> int:
    bsd: set[str] = set()
    unix: set[str] = set()
    users: list[str] = []
    pids: list[int] = []
    it = iter(args)
    for arg in it:
        if arg.startswith("--"):
            raise Unhandled
        if arg.startswith("-"):
            letters = arg[1:]
            if letters in ("aux", "axu", "auxww", "auxw"):
                bsd.update("aux")
                continue
            for i, ch in enumerate(letters):
                if ch in "eAfx":
                    unix.add(ch)
                elif ch in "up":
                    value = letters[i + 1 :] or next(it, None)
                    if value is None:
                        raise Unhandled
                    for item in value.split(","):
                        if ch == "u":
                            users.append(item)
                        elif item.isascii() and item.isdigit():
                            pids.append(int(item))
                        else:
                            raise Unhandled
                    break
                else:
                    raise Unhandled
        else:
            if set(arg) - set("auxw"):
                raise Unhandled
            bsd.update(arg)
    now = state.fs.now()
    table = process_table(state, " ".join(["ps", *args]))
    mem_total = state.persona.hardware.mem_total_kib
    me = state.user.name
    tty = _tty(state)
    if pids:
        rows = [p for p in table if p.pid in pids]
    elif users:
        rows = [p for p in table if p.user in users]
    elif ("a" in bsd and "x" in bsd) or unix & {"e", "A"}:
        rows = table
    elif "x" in bsd or "x" in unix:
        rows = [p for p in table if p.user == me]
    elif "a" in bsd:
        rows = [p for p in table if p.tty != "?"]
    else:
        rows = [p for p in table if p.user == me and p.tty == tty]
    if "u" in bsd:
        header = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
        lines = [
            f"{_user_col(p.user):<8} {p.pid:>7} {0.0:>4.1f} {p.rss * 100 / mem_total:>4.1f} "
            f"{p.vsz:>6} {p.rss:>5} {p.tty:<8} {p.stat:<4} {_start(p.start, now):>5} "
            f"{p.cpu_time:>6} {p.args}"
            for p in rows
        ]
    elif bsd or "x" in unix:
        header = "    PID TTY      STAT   TIME COMMAND"
        lines = [f"{p.pid:>7} {p.tty:<8} {p.stat:<4} {p.cpu_time:>6} {p.args}" for p in rows]
    elif "f" in unix:
        header = "UID          PID    PPID  C STIME TTY          TIME CMD"
        lines = [
            f"{_user_col(p.user):<8} {p.pid:>7} {p.ppid:>7}  0 {_start(p.start, now):>5} "
            f"{p.tty:<8} {_long_time(p.cpu_time)} {p.args}"
            for p in rows
        ]
    else:
        header = "    PID TTY          TIME CMD"
        lines = [f"{p.pid:>7} {p.tty:<8} {_long_time(p.cpu_time)} {p.comm}" for p in rows]
    text_lines = [header, *lines]
    if state.tty and "ww" not in "".join(args):
        width = 132 if "w" in bsd else state.width
        text_lines = [line[:width] for line in text_lines]
    out.out("\n".join(text_lines) + "\n")
    return 0 if rows else 1


# --- uptime, w, who -------------------------------------------------------------------


def _uptime_line(state: ShellState, now: float) -> str:
    up = facts.uptime_seconds(state.persona, now)
    one, five, fifteen = facts.load_average(now)
    return (
        f" {strftime(now, '%H:%M:%S')} {facts.uptime_text(up)},  1 user,  "
        f"load average: {one:.2f}, {five:.2f}, {fifteen:.2f}"
    )


def uptime(state: ShellState, args: list[str], out: Out) -> int:
    now = state.fs.now()
    if not args:
        out.out(_uptime_line(state, now) + "\n")
    elif args in (["-p"], ["--pretty"]):
        out.out(facts.uptime_pretty(facts.uptime_seconds(state.persona, now)) + "\n")
    elif args in (["-s"], ["--since"]):
        out.out(strftime(facts.boot_timestamp(state.persona), "%Y-%m-%d %H:%M:%S") + "\n")
    else:
        raise Unhandled
    return 0


def w(state: ShellState, args: list[str], out: Out) -> int:
    if args not in ([], ["-h"], ["--no-header"]):
        raise Unhandled
    now = state.fs.now()
    user = _user_col(state.user.name)
    login = strftime(state.login_time, "%H:%M")
    source = state.client_ip[:16]
    lines = []
    if not args:
        lines.append(_uptime_line(state, now))
        lines.append("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT")
    if state.tty_name:
        what = " ".join(["w", *args])
        lines.append(
            f"{user:<8} {state.tty_name:<8} {source:<16} {login:<8} 0.00s  0.00s   ?    {what}"
        )
    else:
        what = f"sshd-session: {state.user.name}"[:15]
        lines.append(f"{user:<8} {'':<8} {source:<16} {login:<8} {'':5}  0.00s  0.01s {what}")
    out.out("\n".join(lines) + "\n")
    return 0


def who(state: ShellState, args: list[str], out: Out) -> int:
    # Ubuntu 26.04 keeps no utmp: plain `who` prints nothing (ref).
    if not args:
        return 0
    if args in (["-b"], ["--boot"], ["-a"], ["--all"]):
        boot = strftime(facts.boot_timestamp(state.persona), "%Y-%m-%d %H:%M")
        out.out(f"           system boot  {boot}\n")
        return 0
    raise Unhandled
