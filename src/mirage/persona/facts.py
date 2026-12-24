"""Facts derived from the persona (docs/SPEC.md §5.2).

Everything a command or a generated file shows about the machine is computed here
from persona.yaml, so the same fact looks the same everywhere: /etc/passwd and
``id``, /proc/meminfo and ``free``, /proc/cpuinfo and ``lscpu`` and ``nproc``.
Pure functions of the persona (and of the clock for time-dependent values).
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from datetime import datetime

from mirage.persona.loader import Persona, as_utc

# /etc/hosts of an Ubuntu cloud image (ref layout, hostname from the persona).
_HOSTS = """127.0.0.1 localhost
127.0.1.1 {hostname}

# The following lines are desirable for IPv6 capable hosts
::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
"""

_OS_RELEASE = """PRETTY_NAME="{pretty_name}"
NAME="Ubuntu"
VERSION_ID="{version_id}"
VERSION="{version}"
VERSION_CODENAME={codename}
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME={codename}
LOGO=ubuntu-logo
"""

_LSB_RELEASE = """DISTRIB_ID=Ubuntu
DISTRIB_RELEASE={version_id}
DISTRIB_CODENAME={codename}
DISTRIB_DESCRIPTION="{pretty_name}"
"""


# --- users ------------------------------------------------------------------------


def passwd(persona: Persona) -> str:
    return "".join(
        f"{u.name}:x:{u.uid}:{u.gid}:{u.gecos}:{u.home}:{u.shell}\n" for u in persona.users
    )


def group(persona: Persona) -> str:
    return "".join(f"{g.name}:x:{g.gid}:{','.join(g.members)}\n" for g in persona.groups)


def gshadow(persona: Persona) -> str:
    return "".join(f"{g.name}:!*::{','.join(g.members)}\n" for g in persona.groups)


def shadow(persona: Persona) -> str:
    changed = int(as_utc(persona.filesystem.mtime).timestamp() // 86400)  # days since epoch
    return "".join(f"{u.name}:{u.shadow}:{changed}:0:99999:7:::\n" for u in persona.users)


def groups_of(persona: Persona, name: str, gid: int) -> list[int]:
    """Primary group first, then supplementary groups in /etc/group order (like id)."""
    gids = [gid]
    for g in persona.groups:
        if name in g.members and g.gid not in gids:
            gids.append(g.gid)
    return gids


# --- OS and kernel --------------------------------------------------------------------


def os_release(persona: Persona) -> str:
    return _OS_RELEASE.format_map(persona.os.model_dump())


def lsb_release_file(persona: Persona) -> str:
    return _LSB_RELEASE.format_map(persona.os.model_dump())


def issue(persona: Persona) -> str:
    return f"{persona.os.pretty_name} \\n \\l\n\n"


def issue_net(persona: Persona) -> str:
    return f"{persona.os.pretty_name}\n"


def proc_version(persona: Persona) -> str:
    k = persona.kernel
    return f"Linux version {k.release} {k.build} {k.version}\n"


def uname_fields(persona: Persona) -> dict[str, str]:
    k = persona.kernel
    return {
        "s": "Linux",
        "n": persona.hostname,
        "r": k.release,
        "v": k.version,
        "m": k.machine,
        "p": "unknown",  # ref (uutils)
        "i": "unknown",
        "o": "GNU/Linux",
    }


def hosts(persona: Persona) -> str:
    return _HOSTS.format(hostname=persona.hostname)


def sshd_config(persona: Persona, template: str) -> str:
    """The distribution's sshd_config with the persona's settings applied.

    A setting already shown as its commented default (``#MaxStartups 10:30:100``)
    stays commented, as an administrator would leave it.
    """
    lines = template.splitlines()
    settings = persona.ssh.sshd_config.model_dump(by_alias=True)
    for key, value in settings.items():
        pattern = re.compile(rf"^(#?)\s*{key}\s+(.*)$")
        for i, line in enumerate(lines):
            m = pattern.match(line)
            if m is None:
                continue
            if not (m.group(1) and m.group(2).strip() == value):
                lines[i] = f"{key} {value}"
            break
        else:
            lines.append(f"{key} {value}")
    return "\n".join(lines) + "\n"


# --- CPU ------------------------------------------------------------------------------


def bogomips(persona: Persona) -> str:
    return f"{persona.hardware.cpu_mhz * 2:.2f}"


def cpu_flags(persona: Persona) -> str:
    return " ".join(persona.hardware.cpu_flags.split())


def cpuinfo(persona: Persona) -> str:
    hw = persona.hardware
    blocks = []
    for cpu in range(hw.cpus):
        # QEMU's default topology: one core per socket.
        blocks.append(
            f"processor\t: {cpu}\n"
            f"vendor_id\t: {hw.cpu_vendor}\n"
            f"cpu family\t: {hw.cpu_family}\n"
            f"model\t\t: {hw.cpu_model_number}\n"
            f"model name\t: {hw.cpu_model}\n"
            f"stepping\t: {hw.cpu_stepping}\n"
            "microcode\t: 0x1\n"
            f"cpu MHz\t\t: {hw.cpu_mhz:.3f}\n"
            "cache size\t: 16384 KB\n"
            f"physical id\t: {cpu}\n"
            "siblings\t: 1\n"
            "core id\t\t: 0\n"
            "cpu cores\t: 1\n"
            f"apicid\t\t: {cpu}\n"
            f"initial apicid\t: {cpu}\n"
            "fpu\t\t: yes\n"
            "fpu_exception\t: yes\n"
            "cpuid level\t: 13\n"
            "wp\t\t: yes\n"
            f"flags\t\t: {cpu_flags(persona)}\n"
            f"bugs\t\t: {hw.cpu_bugs}\n"
            f"bogomips\t: {bogomips(persona)}\n"
            "clflush size\t: 64\n"
            "cache_alignment\t: 64\n"
            "address sizes\t: 40 bits physical, 48 bits virtual\n"
            "power management:\n\n"
        )
    return "".join(blocks)


def cpu_list(persona: Persona) -> str:
    n = persona.hardware.cpus
    return "0" if n == 1 else f"0-{n - 1}"


# --- memory ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Memory:
    """Kibibytes, as /proc/meminfo and free(1) see them."""

    total: int
    used: int
    free: int
    shared: int
    buffers: int
    cached: int  # page cache + reclaimable slab (free's "buff/cache" = buffers + cached)
    available: int
    swap_total: int
    swap_free: int

    @property
    def buff_cache(self) -> int:
        return self.buffers + self.cached


def memory(persona: Persona) -> Memory:
    hw = persona.hardware
    buffers = hw.mem_buffcache_kib // 25
    cached = hw.mem_buffcache_kib - buffers
    free = hw.mem_total_kib - hw.mem_used_kib - hw.mem_buffcache_kib
    available = min(hw.mem_total_kib, free + hw.mem_buffcache_kib * 9 // 10)
    return Memory(
        total=hw.mem_total_kib,
        used=hw.mem_used_kib,
        free=free,
        shared=hw.mem_shared_kib,
        buffers=buffers,
        cached=cached,
        available=available,
        swap_total=hw.swap_total_kib,
        swap_free=hw.swap_total_kib,
    )


def meminfo(persona: Persona) -> str:
    m = memory(persona)
    sreclaimable = m.cached // 20
    page_cache = m.cached - sreclaimable
    anon = m.used * 3 // 5
    active_file = page_cache * 2 // 5
    inactive_file = page_cache - active_file
    slab = sreclaimable * 2
    rows: list[tuple[str, int | None]] = [
        ("MemTotal", m.total),
        ("MemFree", m.free),
        ("MemAvailable", m.available),
        ("Buffers", m.buffers),
        ("Cached", page_cache),
        ("SwapCached", 0),
        ("Active", anon + active_file),
        ("Inactive", inactive_file),
        ("Active(anon)", anon),
        ("Inactive(anon)", 0),
        ("Active(file)", active_file),
        ("Inactive(file)", inactive_file),
        ("Unevictable", 30720),
        ("Mlocked", 27648),
        ("SwapTotal", m.swap_total),
        ("SwapFree", m.swap_free),
        ("Zswap", 0),
        ("Zswapped", 0),
        ("Dirty", 412),
        ("Writeback", 0),
        ("AnonPages", anon),
        ("Mapped", page_cache // 12),
        ("Shmem", m.shared),
        ("KReclaimable", sreclaimable),
        ("Slab", slab),
        ("SReclaimable", sreclaimable),
        ("SUnreclaim", slab - sreclaimable),
        ("KernelStack", 4256),
        ("PageTables", 13640),
        ("SecPageTables", 0),
        ("NFS_Unstable", 0),
        ("Bounce", 0),
        ("WritebackTmp", 0),
        ("CommitLimit", m.total // 2 + m.swap_total),
        ("Committed_AS", m.used * 2),
        ("VmallocTotal", 34359738367),
        ("VmallocUsed", 38244),
        ("VmallocChunk", 0),
        ("Percpu", 2688),
        ("HardwareCorrupted", 0),
        ("AnonHugePages", 0),
        ("ShmemHugePages", 0),
        ("ShmemPmdMapped", 0),
        ("FileHugePages", 0),
        ("FilePmdMapped", 0),
        ("CmaTotal", 0),
        ("CmaFree", 0),
        ("Unaccepted", 0),
        ("Balloon", 0),
        ("HugePages_Total", None),
        ("HugePages_Free", None),
        ("HugePages_Rsvd", None),
        ("HugePages_Surp", None),
        ("Hugepagesize", 2048),
        ("Hugetlb", 0),
        ("DirectMap4k", 155508),
        ("DirectMap2M", m.total - 155508 + 233472),
        ("DirectMap1G", 0),
    ]
    out = []
    for key, value in rows:
        label = f"{key}:"
        if value is None:  # HugePages_* are counts, without "kB"
            out.append(f"{label:<16}{0:>8}\n")
        else:
            out.append(f"{label:<16}{value:>8} kB\n")
    return "".join(out)


# --- disks ----------------------------------------------------------------------------


@dataclass(frozen=True)
class Mount:
    source: str
    fstype: str
    total: int  # 1K blocks
    used: int
    avail: int
    target: str
    inodes: int = 0
    iused: int = 0


def _tmpfs(size: int, used: int, target: str, source: str = "tmpfs") -> Mount:
    inodes = max(1024, size // 4)
    return Mount(source, "tmpfs", size, used, size - used, target, inodes, 1 + used // 8)


def mounts(persona: Persona, uid: int) -> list[Mount]:
    """df's view: an Ubuntu cloud image on a virtio disk (layout of ref's df, KVM devices)."""
    hw = persona.hardware
    mem = hw.mem_total_kib
    reserved = hw.disk_total_kib // 20  # ext4 reserves 5% for root
    root_avail = max(0, hw.disk_total_kib - hw.disk_used_kib - reserved)
    root_inodes = hw.disk_total_kib // 16

    def creds(unit: str) -> Mount:
        return _tmpfs(1024, 0, f"/run/credentials/{unit}", source="none")

    return [
        _tmpfs(mem // 5, 1148, "/run"),
        Mount(
            hw.disk_device,
            "ext4",
            hw.disk_total_kib,
            hw.disk_used_kib,
            root_avail,
            "/",
            root_inodes,
            hw.disk_used_kib // 48,
        ),
        _tmpfs(mem // 2, 0, "/dev/shm"),  # noqa: S108 - a virtual mount point
        creds("systemd-journald.service"),
        creds("systemd-resolved.service"),
        Mount("/dev/vda16", "ext4", 901520, 113732, 724660, "/boot", 58496, 600),
        Mount("/dev/vda15", "vfat", 106832, 6250, 100582, "/boot/efi", 0, 0),
        _tmpfs(mem // 2, 52, "/tmp"),  # noqa: S108 - a virtual mount point
        creds("systemd-networkd.service"),
        creds("serial-getty@ttyS0.service"),
        creds("getty@tty1.service"),
        _tmpfs(mem // 10, 12, f"/run/user/{uid}"),
    ]


def human_ceil(kib: int) -> str:
    """GNU df -h: powers of 1024, rounded up, one decimal below 10."""
    value = float(kib) * 1024
    if value == 0:
        return "0"
    for unit in ("", "K", "M", "G", "T", "P"):
        if value < 1024 or unit == "P":
            if not unit:
                return str(math.ceil(value))
            if value < 10:
                shown = math.ceil(value * 10) / 10
                if shown < 10:
                    return f"{shown:.1f}{unit}"
                value = shown
            return f"{math.ceil(value)}{unit}"
        value /= 1024
    raise AssertionError("unreachable")


# --- time -----------------------------------------------------------------------------


def boot_timestamp(persona: Persona) -> float:
    return as_utc(persona.boot_time).timestamp()


def uptime_seconds(persona: Persona, now: float) -> float:
    return max(1.0, now - boot_timestamp(persona))


def load_average(now: float) -> tuple[float, float, float]:
    """A quiet web server: small, slowly changing values (deterministic for a time)."""
    minute = int(now // 60)
    one = 0.02 + (minute * 37 % 19) / 100
    five = 0.05 + (minute // 5 * 23 % 11) / 100
    fifteen = 0.04 + (minute // 15 * 13 % 7) / 100
    return round(one, 2), round(five, 2), round(fifteen, 2)


def uptime_text(seconds: float) -> str:
    """procps: "up 1 day,  2:03" / "up 3:27" / "up 5 min"."""
    minutes = int(seconds // 60)
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    text = "up "
    if days:
        text += f"{days} day{'s' if days != 1 else ''}, "
    if hours:
        text += f"{hours:2d}:{minutes:02d}"
    else:
        text += f"{minutes} min"
    return text


def uptime_pretty(seconds: float) -> str:
    """uptime -p (procps): "up 1 day, 3 hours, 27 minutes"."""
    minutes = int(seconds // 60)
    weeks, minutes = divmod(minutes, 7 * 1440)
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    parts = []
    for value, word in ((weeks, "week"), (days, "day"), (hours, "hour"), (minutes, "minute")):
        if value:
            parts.append(f"{value} {word}{'s' if value != 1 else ''}")
    return "up " + (", ".join(parts) if parts else "0 minutes")


def proc_uptime(persona: Persona, now: float) -> str:
    up = uptime_seconds(persona, now)
    idle = up * persona.hardware.cpus * 0.97
    return f"{up:.2f} {idle:.2f}\n"


def proc_loadavg(persona: Persona, now: float, last_pid: int) -> str:
    one, five, fifteen = load_average(now)
    return f"{one:.2f} {five:.2f} {fifteen:.2f} 1/{150 + len(persona.processes)} {last_pid}\n"


# --- network --------------------------------------------------------------------------


def link_local(mac: str) -> str:
    """The EUI-64 IPv6 link-local address of a MAC."""
    b = [int(x, 16) for x in mac.split(":")]
    b[0] ^= 0x02
    words = [(b[0] << 8) | b[1], (b[2] << 8) | 0xFF, (0xFE << 8) | b[3], (b[4] << 8) | b[5]]
    # inet_ntop's form: a zero first word joins the "::"
    return str(ipaddress.IPv6Address("fe80::" + ":".join(f"{w:x}" for w in words)))


def broadcast(address: str, prefix: int) -> str:
    value = int.from_bytes(bytes(int(x) for x in address.split(".")), "big")
    value |= (1 << (32 - prefix)) - 1
    return ".".join(str(b) for b in value.to_bytes(4, "big"))


def network_address(address: str, prefix: int) -> str:
    value = int.from_bytes(bytes(int(x) for x in address.split(".")), "big")
    value &= ~((1 << (32 - prefix)) - 1) & 0xFFFFFFFF
    return ".".join(str(b) for b in value.to_bytes(4, "big"))


UPLINK_RESOLV_CONF = "/run/systemd/resolve/resolv.conf"


def uplink_resolv_conf(persona: Persona) -> str:
    """systemd-resolved's list of the uplink servers (its template, resolved-resolv-conf.c).
    /etc/resolv.conf links to the stub file next to it, which names 127.0.0.53."""
    servers = "".join(f"nameserver {ip}\n" for ip in persona.network.dns)
    return f"""\
# This is {UPLINK_RESOLV_CONF} managed by man:systemd-resolved(8).
# Do not edit.
#
# This file might be symlinked as /etc/resolv.conf. If you're looking at
# /etc/resolv.conf and seeing this text, you have followed the symlink.
#
# This is a dynamic resolv.conf file for connecting local clients directly to
# all known uplink DNS servers. This file lists all configured search domains.
#
# Third party programs should typically not access this file directly, but only
# through the symlink at /etc/resolv.conf. To manage man:resolv.conf(5) in a
# different way, replace this symlink by a static file or a different symlink.
#
# See man:systemd-resolved.service(8) for details about the supported modes of
# operation for /etc/resolv.conf.

{servers}search .
"""


# --- generated files ------------------------------------------------------------------


def generated_files(persona: Persona) -> dict[str, str]:
    """Files rendered from facts. A file in the persona's files/ wins over these
    (the consistency test checks that it agrees with the facts)."""
    files = {
        "/etc/passwd": passwd(persona),
        "/etc/group": group(persona),
        "/etc/shadow": shadow(persona),
        "/etc/gshadow": gshadow(persona),
        "/etc/hostname": persona.hostname + "\n",
        "/etc/hosts": hosts(persona),
        "/etc/machine-id": persona.system.machine_id + "\n",
        "/etc/issue": issue(persona),
        "/etc/issue.net": issue_net(persona),
        "/etc/lsb-release": lsb_release_file(persona),
        "/usr/lib/os-release": os_release(persona),
        "/proc/version": proc_version(persona),
        "/proc/cpuinfo": cpuinfo(persona),
        "/proc/meminfo": meminfo(persona),
    }
    if persona.network.dns:
        files[UPLINK_RESOLV_CONF] = uplink_resolv_conf(persona)
    return files


def rendered_files(persona: Persona) -> dict[str, str]:
    """Persona files that are templates: the facts are applied to them (these win)."""
    files = {}
    template = persona.files.get("/etc/ssh/sshd_config")
    if template is not None:
        files["/etc/ssh/sshd_config"] = sshd_config(persona, template.decode("utf-8"))
    return files


def template_fields(persona: Persona) -> dict[str, str]:
    """Fields for outputs/index.yaml templates (``{hostname}`` ...)."""
    hw = persona.hardware
    net = persona.network
    return {
        "hostname": persona.hostname,
        "kernel_release": persona.kernel.release,
        "os_pretty_name": persona.os.pretty_name,
        "machine_id": persona.system.machine_id,
        "cpus": str(hw.cpus),
        "cpu_model": hw.cpu_model,
        "address": net.address,
        "interface": net.interface,
        "disk_gib": str(round(hw.disk_total_kib / 1024 / 1024 * 1.0244)),
        "root_gib": f"{hw.disk_total_kib / 1024 / 1024 * 1.0244 - 1:.1f}",
    }


def format_time(value: datetime, fmt: str) -> str:
    return as_utc(value).strftime(fmt)
