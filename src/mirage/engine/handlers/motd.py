"""The login banner: Ubuntu's update-motd output and sshd's "Last login" line,
computed from persona facts (layout of ref-ubuntu, landscape-sysinfo columns)."""

from __future__ import annotations

from mirage.engine.handlers import procs
from mirage.engine.handlers.timefmt import strftime
from mirage.engine.state import ShellState
from mirage.persona import facts

_HEADER = """Welcome to {pretty} (GNU/Linux {release} {machine})

 * Documentation:  https://docs.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

 System information as of {when}

"""
_FOOTER = """

Expanded Security Maintenance for Applications is not enabled.

51 updates can be applied immediately.
To see these additional updates run: apt list --upgradable

Enable ESM Apps to receive additional future security updates.
See https://ubuntu.com/esm or run: sudo pro status


"""
# The previous login sshd reports (wtmpdb): the administrator, over the company VPN.
_LAST_LOGIN_AFTER_BOOT = {"root": 5032, "deploy": 61200}
_LAST_LOGIN_FROM = "10.8.0.6"


def _sysinfo(pairs: list[tuple[str, str]]) -> str:
    """landscape-sysinfo layout: two columns, filled row by row; a key is padded to the
    longest key of its column + 1, a value to the longest value of its column + 3."""
    rows = (len(pairs) + 1) // 2
    columns = [pairs[:rows], pairs[rows:]]
    widths = [(max(len(k) for k, _ in col) + 1, max(len(v) for _, v in col) + 3) for col in columns]
    lines = []
    for i in range(rows):
        line = "  "
        for col, (key_w, value_w) in zip(columns, widths, strict=True):
            if i < len(col):
                key, value = col[i]
                line += f"{key:<{key_w}}{value:<{value_w}}"
        lines.append(line.rstrip() + "\n")
    return "".join(lines)


def motd(state: ShellState, *, pty: bool) -> str:
    p = state.persona
    now = state.fs.now()
    hw = p.hardware
    gib = hw.disk_total_kib / 1024 / 1024
    usage = f"{hw.disk_used_kib * 100 / hw.disk_total_kib:.1f}% of {gib:.2f}GB"
    memory = f"{round(hw.mem_used_kib * 100 / hw.mem_total_kib)}%"
    processes = len(procs.process_table(state, "run-parts")) - 1
    load = facts.load_average(now)[0]
    text = _HEADER.format(
        pretty=p.os.pretty_name,
        release=p.kernel.release,
        machine=p.kernel.machine,
        when=strftime(now, "%a %b %e %I:%M:%S %p %Z %Y"),
    )
    text += _sysinfo([
        ("System load:", f"{load:.2f}"),
        ("Usage of /:", usage),
        ("Memory usage:", memory),
        ("Swap usage:", "0%"),  # the persona has no swap
        ("Processes:", str(processes)),
        ("Users logged in:", "0"),  # no utmp on Ubuntu 26.04
        (f"IPv4 address for {p.network.interface}:", p.network.address),
    ])  # fmt: skip
    text += _FOOTER
    after = _LAST_LOGIN_AFTER_BOOT.get(state.user.name)
    if pty and after is not None:
        last = facts.boot_timestamp(p) + after
        text += f"Last login: {strftime(last, '%a %b %e %H:%M:%S %Y')} from {_LAST_LOGIN_FROM}\n"
    return text
