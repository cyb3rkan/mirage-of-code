"""Which programs the LLM may ever answer (docs/SPEC.md §5.3.2, §5.3.4).

A program that exists in the persona but has no prepared output or handler for the
given arguments is "pending": in M3 the LLM may answer it. Whether it may is decided
by the Debian package that ships the program (persona ``programs.tsv``):

- ``NEVER``: the output depends on the virtual file system or stdin (coreutils,
  findutils, grep, sed, archives, ...), the program is interactive (editors, pagers,
  REPLs), an interpreter, a network client (the server is egress-filtered: nothing
  answers) or handles credentials. The LLM does not know the session's files or
  input, so it would contradict them; these stay empty ("unmodelled").
- ``STATE``: the output is derived from the session state (process table, units,
  sockets, mounts, ...). Common forms are handlers; the rest may go to the LLM only
  with a snapshot of that state in the prompt and an output filter against it (M3b).
- ``FREE``: everything else (apt, dpkg, journal-free daemons' --help ...).

The policy fails closed: a program the persona does not list with a package (a
script the attacker wrote, a persona.yaml-only path) is ``NEVER``, and so is any
program that runs another command (``time``, ``strace``, ``systemd-run``...: its
arguments are a command line, maybe an interpreter's code). The router also treats
every file the session changed as ``NEVER`` (an attacker can replace /usr/bin/ss).
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum

from mirage.engine.vfs import name_of
from mirage.persona.loader import Persona


class LLMUse(StrEnum):
    NEVER = "never"
    STATE = "state"
    FREE = "free"


_NEVER_PACKAGES = frozenset({
    # files, text, stdin, archives
    "3cpio", "base-passwd", "bc", "bsdextrautils", "bsdutils", "coreutils-from-uutils",
    "cpio", "debianutils", "diffutils", "file", "findutils", "gawk", "gettext-base",
    "gnu-coreutils", "grep", "gzip", "jq", "libc-bin", "mawk", "patch", "rust-coreutils",
    "sed", "sensible-utils", "squashfs-tools", "tar", "ucf", "xxd", "xz-utils", "zstd",
    # interactive: editors, pagers, terminals, documentation
    "console-setup", "ed", "groff-base", "htop", "info", "install-info", "kbd", "less",
    "man-db", "nano", "ncurses-bin", "pinentry-curses", "screen", "tmux", "vim",
    "vim-common", "vim-runtime", "vim-tiny", "whiptail",
    # interpreters and shells (docs/SPEC.md §5.4: never the LLM)
    "bash", "busybox-static", "dash", "libperl5.40", "mysql-client", "mysql-client-core",
    "perl", "perl-base", "php-common", "php8.5-cli", "python3", "python3-minimal",
    "python3.14", "python3.14-minimal", "tcl", "tcl8.6",
    # network clients: nothing answers from an egress-filtered server
    "bind9-dnsutils", "bind9-host", "curl", "git", "inetutils-telnet", "iputils-ping",
    "iputils-tracepath", "mtr-tiny", "netcat-openbsd", "openssh-client", "rsync",
    "ssh-import-id", "tcpdump", "tnftp", "wget",
    # credentials and keys
    "adduser", "dirmngr", "gnupg-utils", "gpg", "gpg-agent", "gpg-wks-client", "gpgconf",
    "gpgsm", "gpgv", "libpam-modules-bin", "libpam-runtime", "login", "passwd", "sudo",
    "sudo-rs",
    # a VMware guest's tools on a KVM server would only fail
    "open-vm-tools",
    # files: their output is the VFS's content (binary/text dumps, encryption, viewers)
    "binutils", "binutils-x86-64-linux-gnu", "libglib2.0-bin", "ntfs-3g", "openssl",
    "python3-babel", "python3-chardet", "python3-jsonpatch", "python3-jsonpointer",
    "python3-jsonschema", "python3-markdown-it", "python3-pygments",
    "debconf", "mysql-server-core",  # debconf databases, MySQL data files, interactive setup
    # network clients and servers, terminals (M3b review)
    "cloud-guest-utils", "crash", "linux-tools-common", "python3-serial", "python3-twisted",
    # programs that run a command line or a script
    "bpftrace", "eatmydata", "libcap2-bin", "time",
})  # fmt: skip

_STATE_PACKAGES = frozenset({
    "apparmor", "bpfcc-tools", "btrfs-progs", "chrony", "cloud-init-base", "landscape-common",
    "cron", "dbus-bin", "dmidecode", "dmsetup", "e2fsprogs", "ethtool", "fdisk", "gdisk",
    "hdparm", "hostname", "init-system-helpers", "iproute2", "iptables", "kmod", "lshw",
    "lsof", "lvm2", "mdadm", "mount", "multipath-tools", "netplan.io", "nftables",
    "numactl", "open-iscsi", "parted", "pciutils", "procps", "psmisc", "sg3-utils",
    "snapd", "strace", "sysstat", "systemd", "systemd-resolved", "systemd-sysv",
    "sysvinit-utils", "trace-cmd", "udev", "ufw", "usbutils", "util-linux",
    "util-linux-extra", "xfsprogs",
})  # fmt: skip

# Programs that do not follow their package (by the resolved file name).
_PROGRAMS: dict[str, LLMUse] = {
    # util-linux text, terminal and namespace tools
    **dict.fromkeys(
        (
            "chroot", "col", "colcrt", "colrm", "column", "flock", "getopt", "hexdump",
            "look", "more", "nsenter", "rev", "runuser", "script", "scriptlive",
            "scriptreplay", "setsid", "su", "unshare", "whereis",
        ),
        LLMUse.NEVER,
    ),
    # they run the command line in their arguments (an interpreter's code, maybe)
    **dict.fromkeys(
        (
            "choom", "chrt", "dbus-run-session", "i386", "ionice", "linux32", "linux64",
            "logsave", "ltrace", "numactl", "perf", "pkexec", "prlimit", "run-parts", "run0",
            "setarch", "setpriv", "start-stop-daemon", "strace", "systemd-cat",
            "systemd-inhibit", "systemd-run", "systemd-socket-activate", "taskset",
            "trace-cmd", "uclampset", "watch", "x86_64",
        ),
        LLMUse.NEVER,
    ),
}  # fmt: skip


# Programs that run a command line in some subcommand: "ip netns exec NS CMD...".
_EXEC_WORDS = {"ip": frozenset({"exec"})}


def llm_use(persona: Persona, physical: str, args: Sequence[str] = ()) -> LLMUse:
    """How the LLM may answer the program at ``physical`` (a resolved path) run with
    ``args``."""
    name = name_of(physical)
    if _EXEC_WORDS.get(name, frozenset()) & set(args):
        return LLMUse.NEVER
    program = _PROGRAMS.get(name)
    if program is not None:
        return program
    if physical.startswith(persona.coreutils.directory + "/"):
        return LLMUse.NEVER
    package = persona.packages.get(physical)
    if package in (None, "-") or package in _NEVER_PACKAGES:  # unknown: fail closed
        return LLMUse.NEVER
    if package in _STATE_PACKAGES:
        return LLMUse.STATE
    return LLMUse.FREE
