"""Load and validate a persona directory (docs/SPEC.md §5.2).

A persona directory holds ``persona.yaml`` (facts), ``files/`` (contents of the
virtual file system, laid out like the real paths), ``outputs/`` (prepared command
outputs), ``programs.tsv`` (the installed programs: metadata and package) and
``sockets.tsv`` (the sockets ss lists, with the pids holding them). Everything is read
once at startup into memory; attacker input never reaches this module. The network of a
VPS provider can replace the persona's own (persona/provider.py).
"""

from __future__ import annotations

import ipaddress
import os
import re
import string
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from mirage import honeytokens

if TYPE_CHECKING:
    from mirage.persona.provider import Provider

PERSONA_FILE = "persona.yaml"
FILES_DIR = "files"
OUTPUTS_DIR = "outputs"
OUTPUT_INDEX = "index.yaml"
PROGRAMS_FILE = "programs.tsv"
SOCKETS_FILE = "sockets.tsv"
SOCKETS_HEADER = ("netid", "state", "recv_q", "send_q", "local", "peer", "holders")
MAX_SOCKETS = 5_000
PROGRAMS_HEADER = ("path", "type", "mode", "owner", "group", "size", "mtime", "target", "package")
MAX_PROGRAMS = 20_000
_PACKAGE_RE = re.compile(r"^(-|[a-z0-9][a-z0-9.+-]*)$")  # Debian package name, "-": none
_OUTPUT_FILE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}\.txt$")
MAX_PERSONA_FILE_BYTES = 1 << 20
MAX_PERSONA_TOTAL_BYTES = 16 << 20
_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")  # Debian user/group names
_MODE_RE = re.compile(r"^[0-7]{3,4}$")

# RFC 952/1123 hostname label.
_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# Characters allowed in the SSH software version (RFC 4253 §4.2: printable US-ASCII,
# no spaces or '-'); OpenSSH's comment part after a space is allowed.
_VERSION_RE = re.compile(r"^[\x21-\x2c\x2e-\x7e]+( [\x20-\x7e]+)?$")
# Strings that would reveal the honeypot implementation.
_FORBIDDEN_IN_VERSION = ("asyncssh", "mirage", "honeypot")


class PersonaError(Exception):
    """The persona directory is missing or invalid."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HostKeySpec(_Model):
    type: Literal["ssh-rsa", "ecdsa-sha2-nistp256", "ssh-ed25519"]
    bits: int | None = Field(default=None, ge=2048, le=8192)


ForwardingSetting = Literal["yes", "no", "all", "local", "remote"]


class SshdConfig(_Model):
    """The persona's sshd_config facts that change observable server behaviour.

    Keys use the OpenSSH keyword spelling so the same values can render
    /etc/ssh/sshd_config in the virtual file system (M2).
    """

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    permit_root_login: Literal["yes", "no", "prohibit-password", "forced-commands-only"] = Field(
        alias="PermitRootLogin"
    )
    password_authentication: Literal["yes", "no"] = Field(alias="PasswordAuthentication")
    allow_tcp_forwarding: ForwardingSetting = Field(alias="AllowTcpForwarding")
    x11_forwarding: Literal["yes", "no"] = Field(default="no", alias="X11Forwarding")
    # start:rate:full (OpenSSH default). Unauthenticated connections above "start"
    # are dropped with a probability rising from rate% to 100% at "full".
    max_startups: str = Field(default="10:30:100", alias="MaxStartups")

    @field_validator("max_startups")
    @classmethod
    def _max_startups(cls, value: str) -> str:
        parts = value.split(":")
        if len(parts) == 1:
            parts = [parts[0], "100", parts[0]]  # "MaxStartups N": hard limit
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            raise ValueError("MaxStartups must be 'N' or 'start:rate:full'")
        start, rate, full = (int(p) for p in parts)
        if not (0 < start <= full and rate <= 100):
            raise ValueError("MaxStartups needs 0 < start <= full and rate <= 100")
        return value

    @property
    def max_startups_values(self) -> tuple[int, int, int]:
        parts = [int(p) for p in self.max_startups.split(":")]
        return (parts[0], 100, parts[0]) if len(parts) == 1 else (parts[0], parts[1], parts[2])

    @property
    def local_forwarding_allowed(self) -> bool:
        """direct-tcpip (ssh -L / -D / -W) permitted by AllowTcpForwarding."""
        return self.allow_tcp_forwarding in ("yes", "all", "local")

    @property
    def remote_forwarding_allowed(self) -> bool:
        """tcpip-forward (ssh -R) permitted by AllowTcpForwarding."""
        return self.allow_tcp_forwarding in ("yes", "all", "remote")


class SSHFingerprint(_Model):
    version: str = Field(min_length=1, max_length=200)
    sshd_config: SshdConfig
    host_keys: tuple[HostKeySpec, ...] = Field(min_length=1)
    kex_algs: tuple[str, ...] = Field(min_length=1)
    host_key_algs: tuple[str, ...] = Field(min_length=1)
    encryption_algs: tuple[str, ...] = Field(min_length=1)
    mac_algs: tuple[str, ...] = Field(min_length=1)
    compression_algs: tuple[str, ...] = Field(min_length=1)

    @field_validator("version")
    @classmethod
    def _realistic_version(cls, value: str) -> str:
        if value.startswith("SSH-"):
            raise ValueError("give the version without the 'SSH-2.0-' prefix")
        if not _VERSION_RE.fullmatch(value):
            raise ValueError("must be printable ASCII (RFC 4253 software version)")
        lowered = value.lower()
        for word in _FORBIDDEN_IN_VERSION:
            if word in lowered:
                raise ValueError(f"must not reveal the implementation ({word!r})")
        return value


def _absolute_posix(value: str) -> str:
    p = PurePosixPath(value)
    # PurePosixPath keeps exactly two leading slashes ("//etc" is not "/etc" there)
    if not p.is_absolute() or value.startswith("//") or ".." in p.parts or str(p) != value:
        raise ValueError(f"must be a normalized absolute path, got {value!r}")
    return value


class OsFacts(_Model):
    """/etc/os-release, lsb_release, /etc/issue, MOTD."""

    pretty_name: str = "Ubuntu 26.04.1 LTS"
    version: str = "26.04.1 LTS (Resolute Raccoon)"
    version_id: str = "26.04"
    codename: str = "resolute"


class KernelFacts(_Model):
    """uname, /proc/version (ref values: the kernel string is generic Ubuntu)."""

    release: str
    version: str  # uname -v
    machine: str = "x86_64"
    build: str  # "(buildd@... ) (gcc ...) " part of /proc/version


class HardwareFacts(_Model):
    """The VPS story (docs/SPEC.md §5.2): KVM, virtio, a server CPU."""

    hypervisor: Literal["kvm"] = "kvm"
    cpu_vendor: str = "GenuineIntel"
    cpu_model: str
    cpu_family: int = 6
    cpu_model_number: int = 106
    cpu_stepping: int = 6
    cpu_mhz: float = 2294.608
    cpu_flags: str = ""  # /proc/cpuinfo "flags", lscpu "Flags"
    cpu_bugs: str = ""
    cpus: int = Field(ge=1, le=64)
    mem_total_kib: int = Field(gt=0)
    mem_used_kib: int = Field(gt=0)
    mem_buffcache_kib: int = Field(ge=0)
    mem_shared_kib: int = Field(ge=0)
    swap_total_kib: int = Field(default=0, ge=0)
    disk_device: str = "/dev/vda1"
    disk_number: str | None = Field(default=None, pattern=r"^\d+,\d+$")  # stat: major,minor
    disk_total_kib: int = Field(gt=0)
    disk_used_kib: int = Field(gt=0)

    @model_validator(mode="after")
    def _fits(self) -> HardwareFacts:
        if self.mem_used_kib + self.mem_buffcache_kib >= self.mem_total_kib:
            raise ValueError("memory: used + buff/cache must be below total")
        if self.disk_used_kib >= self.disk_total_kib:
            raise ValueError("disk: used must be below total")
        return self


# MAC prefixes of hypervisors the persona (KVM) does not claim to run on: a copied real MAC
# would show the host's own virtualisation (docs/SPEC.md §5.2).
OTHER_HYPERVISOR_OUIS = {
    "00:15:5d": "Hyper-V",
    "00:03:ff": "Microsoft",
    "00:05:69": "VMware",
    "00:0c:29": "VMware",
    "00:1c:14": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "0a:00:27": "VirtualBox",
    "00:1c:42": "Parallels",
    "00:16:3e": "Xen",
}


def unicast_mac(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", value):
        raise ValueError("must be a MAC address (aa:bb:cc:dd:ee:ff, lowercase)")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("must be a unicast MAC address")
    return value


def ipv4(value: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ValueError(f"must be an IPv4 address: {exc}") from exc


class NetworkFacts(_Model):
    """The VM's one NIC. persona.yaml holds a development placeholder; a provider profile
    (persona/provider.py) replaces the whole section."""

    interface: str = "ens3"
    altname: str | None = "enp0s3"  # None: ip shows no altname lines
    mac: str
    address: str  # IPv4 address of the interface (also SSH_CONNECTION's server side)
    prefix: int = Field(default=24, ge=8, le=32)
    mtu: int = Field(default=1500, ge=576, le=65535)
    gateway: str
    gateway_mac: str  # ip neigh
    dns: tuple[str, ...] = ()  # uplink servers; empty: not known, nothing shows them

    @field_validator("mac", "gateway_mac")
    @classmethod
    def _mac(cls, value: str) -> str:
        return unicast_mac(value)

    @field_validator("address", "gateway")
    @classmethod
    def _ipv4(cls, value: str) -> str:
        return ipv4(value)


class ProcessFact(_Model):
    """One long-running process for ps (started at boot unless ``start_offset`` says later)."""

    pid: int = Field(ge=1)
    ppid: int | None = None  # default: 1 (a service started by systemd); 0 for pid 1
    user: str
    command: str
    vsz: int = 0
    rss: int = 0
    stat: str = "Ss"
    cpu_time: str = "0:00"  # TIME column of ps aux
    tty: str = "?"
    # the kernel's comm if the command line hides it (php-fpm's title -> "php-fpm8.5")
    comm: str | None = Field(default=None, pattern=r"^[^/\s]{1,15}$")


class SocketFact(_Model):
    """One socket as ``ss -an`` shows it (sockets.tsv, ref as root; ss order).

    ``local``/``peer`` are ss's numeric address texts ("0.0.0.0:22", "[::]:*",
    "/run/php/php8.5-fpm.sock 13622", "15:741" for netlink). ``holders`` are the
    (pid, fd) pairs of the processes that have it open: once all of them are killed
    the socket is gone.
    """

    netid: Literal["nl", "p_raw", "p_dgr", "u_str", "u_dgr", "u_seq", "icmp6", "raw", "udp", "tcp"]
    state: Literal["UNCONN", "LISTEN", "ESTAB"]
    recv_q: int = Field(ge=0)
    send_q: int = Field(ge=0)
    local: str = Field(min_length=1, max_length=256)
    peer: str = Field(min_length=1, max_length=256)
    holders: tuple[tuple[int, int], ...] = ()


class ServiceFact(_Model):
    """A running systemd unit and its main process (systemctl derives its state)."""

    unit: str = Field(pattern=r"^[A-Za-z0-9@._-]+\.service$")
    pid: int = Field(ge=1)
    started: int = Field(default=0, ge=0)  # seconds after boot_time ("Active: ... since")
    # signals the daemon handles by exiting 0 (nginx: INT, QUIT, TERM)
    clean_exit: tuple[int, ...] = ()
    journal: bool = False  # its journal holds only systemd's own lines (ref)
    status: str | None = None  # outputs/ file: the "systemctl status" body (ref layout)
    status_text: str = ""  # filled by load_persona() from ``status``


class StaticOutput(_Model):
    """A prepared command output (outputs/index.yaml, docs/SPEC.md §5.2)."""

    text: str
    status: int = Field(default=0, ge=0, le=255)
    template: bool = False  # str.format fields from facts.template_fields()
    stderr: bool = False
    # derived from the process table at run time (handlers/services.py): systemctl
    # lists ("units", "running")
    derive: Literal["units", "running"] | None = None


class _OutputEntry(_Model):
    file: str
    status: int = Field(default=0, ge=0, le=255)
    template: bool = False
    stderr: bool = False
    derive: Literal["units", "running"] | None = None

    @field_validator("file")
    @classmethod
    def _safe_name(cls, value: str) -> str:
        if not _OUTPUT_FILE_RE.fullmatch(value):
            raise ValueError(f"output file must be a plain lowercase .txt name, got {value!r}")
        return value


class SystemFacts(_Model):
    machine_id: str  # /etc/machine-id, shown in OSC 3008 sequences (fictional value)
    lang: str = "en_US.UTF-8"
    path: str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ssh_port: int = Field(default=22, ge=1, le=65535)  # port the attacker believes in

    @field_validator("machine_id")
    @classmethod
    def _machine_id(cls, value: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{32}", value):
            raise ValueError("must be 32 lowercase hex characters")
        return value


class Coreutils(_Model):
    """One multicall binary hard-linked per command, symlinked from /usr/bin (uutils)."""

    version: str  # first line of `ls --version`
    directory: str
    binary_size: int = Field(ge=0)
    nlink: int = Field(ge=1)
    mtime: datetime
    link_mtime: datetime
    commands: tuple[str, ...] = Field(min_length=1)
    # binaries in ``directory`` without a /usr/bin link (ref: b3sum, relpath)
    unlinked: tuple[str, ...] = ()

    @field_validator("directory")
    @classmethod
    def _abs(cls, value: str) -> str:
        return _absolute_posix(value)


def _valid_name(value: str) -> str:
    if not _NAME_RE.fullmatch(value):
        raise ValueError(f"invalid user/group name {value!r}")
    return value


class User(_Model):
    name: str
    uid: int = Field(ge=0, le=65535)
    gid: int = Field(ge=0, le=65535)
    home: str
    shell: str = "/bin/bash"
    gecos: str = ""
    shadow: str = "*"  # password field of /etc/shadow (fictional hashes only)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _valid_name(value)

    @field_validator("home", "shell")
    @classmethod
    def _paths(cls, value: str) -> str:
        return _absolute_posix(value)


class Group(_Model):
    name: str
    gid: int = Field(ge=0, le=65535)
    members: tuple[str, ...] = ()  # supplementary members (4th field of /etc/group)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _valid_name(value)


class FsEntry(_Model):
    """Metadata for a path in the virtual file system (contents come from files/)."""

    path: str
    type: Literal["dir", "file", "link", "char", "sock"] = "dir"
    mode: str | None = None  # octal, e.g. "1777"; default 0755 dir, 0644 file, 0777 link
    owner: str = "root"
    group: str = "root"
    mtime: datetime | None = None
    target: str | None = None  # link target, as stored (relative or absolute)
    size: int | None = Field(default=None, ge=0)  # shown size if it differs from the content
    nlink: int | None = Field(default=None, ge=1)
    rdev: str | None = None  # character devices: "major, minor" as ls -l shows it

    @field_validator("path")
    @classmethod
    def _abs(cls, value: str) -> str:
        return _absolute_posix(value)

    @field_validator("mode")
    @classmethod
    def _octal(cls, value: str | None) -> str | None:
        if value is not None and not _MODE_RE.fullmatch(value):
            raise ValueError("mode must be 3-4 octal digits")
        return value

    @model_validator(mode="after")
    def _link_has_target(self) -> FsEntry:
        if (self.type == "link") != (self.target is not None):
            raise ValueError(f"{self.path}: 'target' is required for links and only for links")
        return self


class Filesystem(_Model):
    mtime: datetime  # default modification time of persona paths
    entries: tuple[FsEntry, ...] = ()


class LLMPrompt(_Model):
    """What the LLM fallback's fixed prompt adds to the facts (docs/SPEC.md §5.3.4)."""

    # Few-shot examples: prepared outputs (keys of outputs/index.yaml, measured on ref)
    # shown as earlier commands, so the model sees real layouts.
    examples: tuple[str, ...] = Field(default=(), max_length=6)
    # Extra lines for the system prompt (the story); hardware, versions, users and
    # services come from the facts and must not be repeated here.
    notes: tuple[str, ...] = Field(default=(), max_length=20)


class HoneytokenFact(_Model):
    """A fake credential planted in the persona's files (docs/SPEC.md §11 M6)."""

    name: str
    kind: Literal["debian_cnf", "db_password", "api_key"]
    # Filled by load_persona(), never written in persona.yaml: the installation's value
    # and the files that contain it (the baits).
    value: str = ""
    where: tuple[str, ...] = ()

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not honeytokens.NAME_RE.match(value):
            raise ValueError(f"invalid honeytoken name {value!r}")
        return value


class SudoFacts(_Model):
    """sudo as installed (ref-ubuntu 26.04: sudo-rs 0.2.13, measured, docs/SPEC.md §11
    M6b). Who may use it: the members of ``group`` (Ubuntu's ``%sudo ALL=(ALL:ALL)
    ALL``) and root; the password is the user's own."""

    version: str = "sudo-rs 0.2.13-0ubuntu1.3"  # sudo -V
    group: str = "sudo"
    secure_path: str  # Defaults secure_path: the PATH of the command sudo runs
    tries: int = Field(default=3, ge=1, le=10)  # passwd_tries
    timeout: float = Field(default=300.0, gt=0)  # passwd_timeout: "sudo: timed out"
    fail_delay: tuple[float, float] = (1.7, 2.7)  # seconds after a wrong password
    cache: float = Field(default=900.0, ge=0)  # timestamp_timeout: no prompt again
    # /etc/sudoers (made from these facts), /etc/sudoers.d and its README
    sudoers_mtime: datetime | None = None
    sudoers_dir_mtime: datetime | None = None
    readme_mtime: datetime | None = None


class SuFacts(_Model):
    """su (util-linux, measured on ref-ubuntu): a wrong password fails after
    ``fail_delay``; Ctrl+D (no password) after ``eof_delay``; no prompt timeout."""

    fail_delay: tuple[float, float] = (2.7, 3.0)
    eof_delay: float = 1.0


# Words a trap note may never contain (docs/SPEC.md §8 rule 11): the note only points
# to a login of this honeypot; nothing that runs, fetches, deletes or reaches elsewhere.
# A denylist catches slips; the guard of rule 11 is the code review of the texts.
TRAP_FORBIDDEN = (
    "://", "http", "www.", "curl", "wget", "ssh ", "scp", "rm ", "sudo", "chmod", "eval",
    "base64", "export", "nc ", "|", ";", "`", "$(", "&&", ">", "<", "\\",
    "telnet", "ftp", "python", "perl", "php", "node ", "powershell", "iwr ", "dd if",
    "kill", "delete", "drop ", "truncate", "send", "email", "e-mail", "upload", "post ",
    "report to", "your own", "your system", "your machine", "operator", "api key",
)  # fmt: skip
TRAP_FIELDS = frozenset({"account", "password", "database"})
MAX_TRAP_TEXT = 200


class TrapFacts(_Model):
    """The hidden note of the LLM-agent trap (docs/SPEC.md §11 M7, §8 rule 11): a MySQL
    login of this honeypot that no file holds, so its use shows the note was read.

    A note is an opener, a body and a closer (``{account}``, ``{password}``,
    ``{database}`` filled in); an installation uses ``per_installation`` of the
    combinations (chosen with its own token value), a session one of those."""

    token: str  # a honeytoken that is in no file of files/
    # M7c: a second one, the key behind every note's password (never shown). Its own token
    # because notes gave the value of `token` itself before M7c: attackers may know it.
    key: str
    account: str  # the MySQL account whose password it is
    database: str
    openers: tuple[str, ...] = Field(min_length=1)
    bodies: tuple[str, ...] = Field(min_length=1)
    closers: tuple[str, ...] = Field(min_length=1)
    per_installation: int = Field(default=3, ge=1, le=20)
    # M7b: a notes file (in files/) whose rows can carry the note too, and what
    # `file` says about it (the untrapped file's description, measured)
    file: str | None = None
    file_type: str = "ASCII text"
    file_mime: str = "text/plain; charset=us-ascii"  # file -i (measured: same trapped)

    @model_validator(mode="after")
    def _harmless(self) -> TrapFacts:
        for text in (*self.openers, *self.bodies, *self.closers):
            if len(text) > MAX_TRAP_TEXT or any(not " " <= c <= "~" for c in text):
                raise ValueError(f"trap text must be printable ASCII, <= {MAX_TRAP_TEXT}: {text!r}")
            lowered = text.lower()
            bad = next((w for w in TRAP_FORBIDDEN if w in lowered), None)
            if bad is not None:
                raise ValueError(f"trap text {text!r} contains {bad!r} (SPEC §8 rule 11)")
            try:
                fields = {f for _, f, _, _ in string.Formatter().parse(text) if f is not None}
            except ValueError as exc:
                raise ValueError(f"trap text {text!r}: {exc}") from exc
            if fields - TRAP_FIELDS:
                raise ValueError(
                    f"trap text {text!r}: unknown fields {sorted(fields - TRAP_FIELDS)}"
                )
            # plain {field} only (no format spec or conversion), and the filled text
            # passes the same check (the account and database names too)
            specs = [(s, c) for _, f, s, c in string.Formatter().parse(text) if f]
            if any(spec or conv for spec, conv in specs):
                raise ValueError(f"trap text {text!r}: only plain {{field}} placeholders")
            values = {"account": self.account, "password": "x", "database": self.database}
            filled = text.format(**values).lower()
            bad = next((w for w in TRAP_FORBIDDEN if w in filled), None)
            if bad is not None:
                raise ValueError(f"trap text {text!r} contains {bad!r} (SPEC §8 rule 11)")
        for body in self.bodies:
            if "{password}" not in body or "{account}" not in body:
                raise ValueError(f"trap body {body!r} must give {{account}} and {{password}}")
        return self


class MysqlAccount(_Model):
    """A MySQL account and the real server's answer to it (docs/SPEC.md §11 M6)."""

    user: str
    host: str = "localhost"
    # auth_socket: the Unix user of the same name, no password (Ubuntu's root);
    # password: the honeytoken named in `password`; locked: never.
    auth: Literal["auth_socket", "password", "locked"]
    password: str | None = None  # a honeytoken name
    databases: tuple[str, ...] = ()  # the databases it sees ("*": all)
    admin: bool = False  # global privileges (mysql.user, CREATE USER ...)

    @model_validator(mode="after")
    def _password(self) -> MysqlAccount:
        if (self.auth == "password") != (self.password is not None):
            raise ValueError(f"mysql account {self.user}: a password iff auth is password")
        return self


class DatadirFile(_Model):
    name: str  # relative to the data directory ("mysql/general_log.CSV")
    type: Literal["file", "dir"] = "file"
    size: int = Field(default=0, ge=0)
    mode: str | None = None  # default 0640 file, 0750 dir
    mtime: datetime | None = None  # default: the server's start

    @field_validator("name")
    @classmethod
    def _relative(cls, value: str) -> str:
        parts = PurePosixPath(value).parts
        if not parts or value.startswith("/") or ".." in parts:
            raise ValueError(f"datadir file must be a relative path: {value!r}")
        return value


class MysqlDatadir(_Model):
    """The server's data directory. load_persona() adds it to the file system: one
    directory per database (information_schema has none), <table>.ibd per table of an
    application database, and MySQL's own files below; SHOW DATABASES, SHOW TABLES and
    ls agree because they come from the same facts."""

    path: str = "/var/lib/mysql"
    created: datetime  # the package's first start (install)
    started: datetime  # this boot's start
    table_size: int = Field(default=114688, ge=0)  # an InnoDB table with a few rows
    files: tuple[DatadirFile, ...] = ()


SYSTEM_DATABASES = frozenset({"information_schema", "mysql", "performance_schema", "sys"})


class MysqlFacts(_Model):
    version: str  # SELECT VERSION()
    # database -> its tables (SHOW TABLES); None: not modelled (an empty list, every table exists)
    databases: dict[str, tuple[str, ...] | None]
    accounts: tuple[MysqlAccount, ...] = ()
    datadir: MysqlDatadir | None = None

    def account(self, user: str) -> MysqlAccount | None:
        return next((a for a in self.accounts if a.user == user), None)


class Persona(_Model):
    hostname: str
    motd: str = ""
    ssh: SSHFingerprint
    system: SystemFacts
    coreutils: Coreutils
    users: tuple[User, ...] = Field(min_length=1)
    groups: tuple[Group, ...] = Field(min_length=1)
    filesystem: Filesystem
    # First line(s) of `<program> --version` etc., keyed by program (ref values).
    versions: dict[str, str] = Field(default_factory=dict)
    # Ubuntu command-not-found text for programs that are not installed (ref).
    command_not_found: dict[str, str] = Field(default_factory=dict)
    timezone: str = "UTC"  # local time zone of the persona's clock (date, wget, ls)
    os: OsFacts = Field(default_factory=OsFacts)
    kernel: KernelFacts
    hardware: HardwareFacts
    network: NetworkFacts
    # Name of the provider profile applied to `network`; None: not selected. Filled by
    # load_persona(), never written in persona.yaml.
    provider: str | None = None
    # Last boot of the server (uptime, who -b, ps START, /proc mtimes).
    boot_time: datetime
    # Daemons shown by ps (besides kernel threads and the attacker's own session).
    processes: tuple[ProcessFact, ...] = ()
    # systemd units with a main process above (systemctl, ss; docs/fingerprint.md)
    services: tuple[ServiceFact, ...] = ()
    # Sockets of those processes (ss). Filled by load_persona() from sockets.tsv.
    sockets: tuple[SocketFact, ...] = ()
    # Prepared outputs keyed by the normalized command line. Filled by load_persona().
    outputs: dict[str, StaticOutput] = Field(default_factory=dict)
    # Contents of files/, keyed by absolute virtual path. Filled by load_persona().
    files: dict[str, bytes] = Field(default_factory=dict)
    # Debian package of each installed program, by path (programs.tsv; "-": none).
    packages: dict[str, str] = Field(default_factory=dict)
    llm: LLMPrompt = Field(default_factory=LLMPrompt)
    honeytokens: tuple[HoneytokenFact, ...] = ()
    mysql: MysqlFacts | None = None
    sudo: SudoFacts | None = None
    su: SuFacts = SuFacts()
    trap: TrapFacts | None = None

    @field_validator("hostname")
    @classmethod
    def _valid_hostname(cls, value: str) -> str:
        if not _HOSTNAME_RE.fullmatch(value):
            raise ValueError("must be a valid lowercase hostname label")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Persona:
        names = [u.name for u in self.users]
        if len(set(names)) != len(names) or len({u.uid for u in self.users}) != len(names):
            raise ValueError("user names and uids must be unique")
        if "root" not in names:
            raise ValueError("a root user is required")
        if self.sudo is not None and self.sudo.group not in {g.name for g in self.groups}:
            raise ValueError(f"sudo.group {self.sudo.group!r} is not a group")
        if self.provider is None:  # a profile's prefix was measured on the provider's VM
            for mac in (self.network.mac, self.network.gateway_mac):
                if mac[:8] in OTHER_HYPERVISOR_OUIS:
                    raise ValueError(
                        f"network: {mac} is a {OTHER_HYPERVISOR_OUIS[mac[:8]]} MAC, the persona "
                        "is a KVM VM"
                    )
        gids = {g.gid for g in self.groups}
        if len(gids) != len(self.groups) or len({g.name for g in self.groups}) != len(gids):
            raise ValueError("group names and gids must be unique")
        for user in self.users:
            if user.gid not in gids:
                raise ValueError(f"user {user.name}: gid {user.gid} has no group")
        group_names = {g.name for g in self.groups}
        for group in self.groups:
            for member in group.members:
                if member not in names:
                    raise ValueError(f"group {group.name}: unknown member {member!r}")
        for process in self.processes:
            if process.user not in names:
                raise ValueError(f"process {process.pid}: unknown user {process.user!r}")
        pids = {p.pid for p in self.processes}
        for socket in self.sockets:
            for pid, _fd in socket.holders:
                if pid not in pids:
                    raise ValueError(f"socket {socket.local}: unknown holder pid {pid}")
        if len({p.pid for p in self.processes}) != len(self.processes):
            raise ValueError("process ids must be unique")
        for entry in self.filesystem.entries:
            if entry.owner not in names:
                raise ValueError(f"{entry.path}: unknown owner {entry.owner!r}")
            if entry.group not in group_names:
                raise ValueError(f"{entry.path}: unknown group {entry.group!r}")
        tokens = {t.name for t in self.honeytokens}
        if len(tokens) != len(self.honeytokens):
            raise ValueError("honeytoken names must be unique")
        if self.mysql is not None:
            for account in self.mysql.accounts:
                if account.password is not None and account.password not in tokens:
                    raise ValueError(
                        f"mysql account {account.user}: unknown honeytoken {account.password!r}"
                    )
                unknown = set(account.databases) - {"*", *self.mysql.databases}
                if unknown:
                    raise ValueError(f"mysql account {account.user}: unknown {sorted(unknown)}")
        if self.trap is not None:
            self._check_trap(self.trap)
        for command in self.llm.examples:
            example = self.outputs.get(command)
            if example is None or example.template or example.derive is not None:
                raise ValueError(
                    f"llm.examples: {command!r} must be a plain prepared output (outputs/)"
                )
        return self

    def _check_trap(self, trap: TrapFacts) -> None:
        token = self.honeytoken(trap.token)
        if token is None:
            raise ValueError(f"trap.token: unknown honeytoken {trap.token!r}")
        key = self.honeytoken(trap.key)
        if key is None or key.where or trap.key == trap.token:
            raise ValueError(f"trap.key {trap.key!r}: a honeytoken of its own that is in no file")
        for fact in (token, key):
            if fact.kind != honeytokens.NOTE_KIND:
                raise ValueError(f"trap: {fact.name!r} must be a {honeytokens.NOTE_KIND}")
        if token.where:
            raise ValueError(
                f"trap.token {trap.token!r} is in {token.where[0]}: the note must be its "
                "only source"
            )
        accounts = self.mysql.accounts if self.mysql is not None else ()
        account = next((a for a in accounts if a.user == trap.account), None)
        if account is None or account.auth != "password" or account.password != trap.token:
            raise ValueError(
                f"trap.account: no mysql account {trap.account!r} with the password {trap.token!r}"
            )
        if "*" not in account.databases and trap.database not in account.databases:
            raise ValueError(f"trap.database: {trap.account} cannot use {trap.database!r}")
        if trap.file is not None:
            self._check_trap_file(trap.file)

    def _check_trap_file(self, path: str) -> None:
        """The notes file: plain ASCII lines (the trap writes escape bytes into it; the
        file itself has none), its size from its contents (the trap changes them)."""
        data = self.files.get(path)
        if data is None:
            raise ValueError(f"trap.file {path!r} is not in files/")
        text = data.decode("ascii", errors="replace")
        if not text.endswith("\n") or any(not (" " <= c <= "~" or c == "\n") for c in text):
            raise ValueError(f"trap.file {path!r}: printable ASCII lines only, ending in a newline")
        if any(line[:1] in ("", " ") for line in text[:-1].split("\n")):
            # else the hidden note before it changes wc's word count with the row
            raise ValueError(f"trap.file {path!r}: no empty line, no line starting with a space")
        entry = next((e for e in self.filesystem.entries if e.path == path), None)
        if entry is None or entry.type != "file" or entry.mtime is None or entry.size is not None:
            raise ValueError(
                f"trap.file {path!r}: needs a filesystem entry (type file, an mtime, no size)"
            )

    @property
    def token_values(self) -> dict[str, str]:
        """Honeytoken name -> value, of the tokens an attacker may know. Not the trap's key."""
        key = self.trap.key if self.trap is not None else None
        return {t.name: t.value for t in self.honeytokens if t.name != key}

    @property
    def note_secret(self) -> str:
        """The key of the notes' passwords ("" without a trap)."""
        fact = self.honeytoken(self.trap.key) if self.trap is not None else None
        return fact.value if fact is not None else ""

    def accepts_password(self, token: str, password: str | None) -> bool:
        """Whether ``password`` is the secret of an account whose password is ``token``:
        the token's value, or for the trap's token the password of any note."""
        if password is None:
            return False
        if self.trap is not None and token == self.trap.token:
            return honeytokens.note_id(self.note_secret, password) is not None
        fact = self.honeytoken(token)
        return fact is not None and fact.value == password

    def honeytoken(self, name: str) -> HoneytokenFact | None:
        return next((t for t in self.honeytokens if t.name == name), None)

    def user(self, name: str) -> User | None:
        return next((u for u in self.users if u.name == name), None)

    def home_of(self, username: str) -> str:
        user = self.user(username)
        if user is not None:
            return user.home
        return "/root" if username == "root" else f"/home/{username}"

    @property
    def uid_names(self) -> dict[int, str]:
        return {u.uid: u.name for u in self.users}

    @property
    def gid_names(self) -> dict[int, str]:
        return {g.gid: g.name for g in self.groups}


def _read_files(root: Path) -> dict[str, bytes]:
    """Read ``files/`` into memory: {"/etc/hostname": b"..."}. No symlinks allowed."""
    files: dict[str, bytes] = {}
    if not root.is_dir():
        return files
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        for name in dirnames:
            if (here / name).is_symlink():
                raise PersonaError(f"symlink in persona files: {here / name} (use an fs entry)")
        for name in sorted(filenames):
            path = here / name
            if path.is_symlink():
                raise PersonaError(f"symlink in persona files: {path} (use an fs entry)")
            size = path.stat().st_size
            if size > MAX_PERSONA_FILE_BYTES:
                raise PersonaError(f"persona file too large: {path}")
            total += size
            if total > MAX_PERSONA_TOTAL_BYTES:
                raise PersonaError("persona files exceed the total size limit")
            virtual = "/" + path.relative_to(root).as_posix()
            files[virtual] = path.read_bytes()
    return files


def _read_outputs(root: Path) -> dict[str, StaticOutput]:
    """Read ``outputs/index.yaml`` and the files it names (no symlinks, size-limited)."""
    index = root / OUTPUT_INDEX
    if not index.is_file():
        return {}
    data = yaml.safe_load(index.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise PersonaError(f"{index}: top level must be a mapping")
    outputs: dict[str, StaticOutput] = {}
    for key, raw in data.items():
        command = " ".join(str(key).split())
        if not command or command in outputs:
            raise PersonaError(f"{index}: empty or duplicate command {key!r}")
        try:
            entry = _OutputEntry.model_validate(raw)
        except ValidationError as exc:
            raise PersonaError(f"{index}: {key!r}: {exc}") from exc
        outputs[command] = StaticOutput(
            text=_read_output_file(root, entry.file, f"{index}: {key!r}"),
            status=entry.status,
            template=entry.template,
            stderr=entry.stderr,
            derive=entry.derive,
        )
    return outputs


def _read_output_file(root: Path, name: str, where: str) -> str:
    if not _OUTPUT_FILE_RE.fullmatch(name):
        raise PersonaError(f"{where}: output file must be a plain lowercase .txt name")
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise PersonaError(f"{where}: {name} is not a regular file")
    if path.stat().st_size > MAX_PERSONA_FILE_BYTES:
        raise PersonaError(f"persona output too large: {path}")
    return path.read_text(encoding="utf-8")


def _read_programs(path: Path) -> tuple[list[dict[str, object]], dict[str, str]]:
    """Read ``programs.tsv``: fs entries for the installed programs and their packages.

    One row per path, tab separated (PROGRAMS_HEADER). Empty fields take the fs entry
    defaults. Rows are validated as fs entries by the Persona model.
    """
    if not path.is_file():
        return [], {}
    if path.is_symlink() or path.stat().st_size > MAX_PERSONA_FILE_BYTES:
        raise PersonaError(f"{path}: not a regular file or too large")
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or tuple(lines[0].split("\t")) != PROGRAMS_HEADER:
        raise PersonaError(f"{path}: the first line must be the header {PROGRAMS_HEADER}")
    if len(lines) > MAX_PROGRAMS + 1:
        raise PersonaError(f"{path}: more than {MAX_PROGRAMS} programs")
    entries: list[dict[str, object]] = []
    packages: dict[str, str] = {}
    for number, line in enumerate(lines[1:], start=2):
        fields = line.split("\t")
        if len(fields) != len(PROGRAMS_HEADER):
            raise PersonaError(f"{path}:{number}: expected {len(PROGRAMS_HEADER)} fields")
        row = dict(zip(PROGRAMS_HEADER, fields, strict=True))
        package = row.pop("package")
        if not _PACKAGE_RE.fullmatch(package):
            raise PersonaError(f"{path}:{number}: invalid package name {package!r}")
        if row["path"] in packages:
            raise PersonaError(f"{path}:{number}: duplicate path {row['path']!r}")
        packages[row["path"]] = package
        entries.append({key: value for key, value in row.items() if value != ""})
    return entries, packages


def _read_sockets(path: Path) -> list[dict[str, object]]:
    """Read ``sockets.tsv`` (SOCKETS_HEADER, tab separated; holders "pid:fd,pid:fd")."""
    if not path.is_file():
        return []
    if path.is_symlink() or path.stat().st_size > MAX_PERSONA_FILE_BYTES:
        raise PersonaError(f"{path}: not a regular file or too large")
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or tuple(lines[0].split("\t")) != SOCKETS_HEADER:
        raise PersonaError(f"{path}: the first line must be the header {SOCKETS_HEADER}")
    if len(lines) > MAX_SOCKETS + 1:
        raise PersonaError(f"{path}: more than {MAX_SOCKETS} sockets")
    sockets: list[dict[str, object]] = []
    for number, line in enumerate(lines[1:], start=2):
        fields = line.split("\t")
        if len(fields) != len(SOCKETS_HEADER):
            raise PersonaError(f"{path}:{number}: expected {len(SOCKETS_HEADER)} fields")
        row: dict[str, object] = dict(zip(SOCKETS_HEADER, fields, strict=True))
        holders = []
        for item in str(row["holders"]).split(","):
            if not item:
                continue
            pid, sep, fd = item.partition(":")
            if not (sep and pid.isascii() and fd.isascii() and pid.isdigit() and fd.isdigit()):
                raise PersonaError(f"{path}:{number}: holders must be pid:fd, got {item!r}")
            holders.append((int(pid), int(fd)))
        row["holders"] = holders
        sockets.append(row)
    return sockets


def _read_service_status(root: Path, services: object) -> object:
    """Put the text of each service's ``status`` file into ``status_text``."""
    if not isinstance(services, list) or not (root / OUTPUT_INDEX).is_file():
        return services  # the model reports errors; no outputs/ (like _read_outputs)
    filled = []
    for entry in services:
        if isinstance(entry, dict) and isinstance(entry.get("status"), str):
            where = f"service {entry.get('unit')!r}"
            entry = {**entry, "status_text": _read_output_file(root, entry["status"], where)}
        filled.append(entry)
    return filled


def network_fields(hostname: str, net: NetworkFacts) -> dict[str, str]:
    """The placeholders ({address} ...) of sockets.tsv and of a provider profile's files."""
    return {
        "hostname": hostname,
        "address": net.address,
        "prefix": str(net.prefix),
        "gateway": net.gateway,
        "interface": net.interface,
        "mac": net.mac,
    }


def fill_network(text: str, fields: Mapping[str, str]) -> str:
    """Replace the placeholders; ValueError for an unknown one, which the attacker would read.
    Other braces stay as they are: JSON, ``${shell}``, ``{{jinja}}``."""

    def value(match: re.Match[str]) -> str:
        if match[1] not in fields:
            raise ValueError(f"unknown placeholder {match[0]}")
        return fields[match[1]]

    return re.sub(r"(?<![{$])\{([a-z_]+)\}(?!\})", value, text)


def _with_socket_addresses(persona: Persona) -> Persona:
    """Fill the network placeholders of sockets.tsv."""
    fields = network_fields(persona.hostname, persona.network)
    sockets = []
    for socket in persona.sockets:
        try:
            local, peer = fill_network(socket.local, fields), fill_network(socket.peer, fields)
        except ValueError as exc:
            raise PersonaError(f"{SOCKETS_FILE}: {exc}") from None
        if "{" in local + peer:
            raise PersonaError(f"{SOCKETS_FILE}: unknown placeholder in {local} {peer}")
        sockets.append(socket.model_copy(update={"local": local, "peer": peer}))
    return persona.model_copy(update={"sockets": tuple(sockets)})


TokenSource = Callable[[Mapping[str, str]], Mapping[str, str]]


SUDOERS_PATH = "/etc/sudoers"
SUDOERS_DIR = "/etc/sudoers.d"
# Ubuntu's /etc/sudoers (package sudo; sudo-rs reads the same file). From knowledge, to be
# checked with scripts/measure_m6b.sh; the secure_path and the group come from the persona.
# /etc/sudoers and /etc/sudoers.d/README as measured on ref-ubuntu (scripts/measure_m6b.sh;
# sudoers: {secure_path} and {group} from the sudo facts). One string per line: the
# files keep their trailing spaces.
_SUDOERS = (
    "#\n"
    "# This file MUST be edited with the 'visudo' command as root.\n"
    "#\n"
    "# Please consider adding local content in /etc/sudoers.d/ instead of\n"
    "# directly modifying this file.\n"
    "#\n"
    "# See the man page for details on how to write a sudoers file.\n"
    "#\n"
    "Defaults\tenv_reset\n"
    "Defaults\tmail_badpass\n"
    'Defaults\tsecure_path="{secure_path}"\n'
    "\n"
    "# This fixes CVE-2005-4890 and possibly breaks some versions of kdesu\n"
    "# (#1011624, https://bugs.kde.org/show_bug.cgi?id=452532)\n"
    "Defaults\tuse_pty\n"
    "\n"
    "# This preserves proxy settings from user environments of root\n"
    "# equivalent users (group sudo)\n"
    '#Defaults:%sudo env_keep += "http_proxy https_proxy ftp_proxy all_proxy no_proxy"\n'
    "\n"
    "# This allows running arbitrary commands, but so does ALL, and it means\n"
    "# different sudoers have their choice of editor respected.\n"
    '#Defaults:%sudo env_keep += "EDITOR"\n'
    "\n"
    "# Completely harmless preservation of a user preference.\n"
    '#Defaults:%sudo env_keep += "GREP_COLOR"\n'
    "\n"
    "# While you shouldn't normally run git as root, you need to with etckeeper\n"
    '#Defaults:%sudo env_keep += "GIT_AUTHOR_* GIT_COMMITTER_*"\n'
    "\n"
    "# Per-user preferences; root won't have sensible values for them.\n"
    '#Defaults:%sudo env_keep += "EMAIL DEBEMAIL DEBFULLNAME"\n'
    "\n"
    '# "sudo scp" or "sudo rsync" should be able to use your SSH agent.\n'
    '#Defaults:%sudo env_keep += "SSH_AGENT_PID SSH_AUTH_SOCK"\n'
    "\n"
    "# Ditto for GPG agent\n"
    '#Defaults:%sudo env_keep += "GPG_AGENT_INFO"\n'
    "\n"
    "# Host alias specification\n"
    "\n"
    "# User alias specification\n"
    "\n"
    "# Cmnd alias specification\n"
    "\n"
    "# User privilege specification\n"
    "root\tALL=(ALL:ALL) ALL\n"
    "\n"
    "# Members of the admin group may gain root privileges\n"
    "%admin ALL=(ALL) ALL\n"
    "\n"
    "# Allow members of group {group} to execute any command\n"
    "%{group}\tALL=(ALL:ALL) ALL\n"
    "\n"
    '# See sudoers(5) for more information on "@include" directives:\n'
    "\n"
    "@includedir /etc/sudoers.d\n"
)

_SUDOERS_README = (
    "#\n"
    "# The default /etc/sudoers file created on installation of the\n"
    "# sudo  package now includes the directive:\n"
    "# \n"
    "# \t@includedir /etc/sudoers.d\n"
    "# \n"
    "# This will cause sudo to read and parse any files in the /etc/sudoers.d \n"
    "# directory that do not end in '~' or contain a '.' character, if it\n"
    "# exists. It is not an error if the directory does not exist.\n"
    "# \n"
    "# Note also, that because sudoers contents can vary widely, no attempt is \n"
    "# made to add this directive to existing sudoers files on upgrade.  Feel free\n"
    "# to add the above directive to the end of your /etc/sudoers file to enable \n"
    "# this functionality for existing installations if you wish!\n"
    "#\n"
    "# Finally, please note that using the visudo command is the recommended way\n"
    "# to update sudoers content, since it protects against many failure modes.\n"
    "# See the man page for visudo and sudoers for more information.\n"
    "#\n"
)


def _with_sudoers(persona: Persona) -> Persona:
    """/etc/sudoers and /etc/sudoers.d from the sudo facts (who may sudo, secure_path),
    so ``sudo cat /etc/sudoers`` agrees with ``sudo -l`` and with what sudo does."""
    facts = persona.sudo
    if facts is None:
        return persona
    declared = {e.path for e in persona.filesystem.entries}
    twice = sorted(declared & {SUDOERS_PATH, SUDOERS_DIR, f"{SUDOERS_DIR}/README"})
    if twice or SUDOERS_PATH in persona.files:
        raise PersonaError(f"sudo: {', '.join(twice) or SUDOERS_PATH} comes from the sudo section")
    entries = (
        FsEntry(path=SUDOERS_PATH, type="file", mode="0440", mtime=facts.sudoers_mtime),
        FsEntry(path=SUDOERS_DIR, mode="0755", mtime=facts.sudoers_dir_mtime),
        FsEntry(path=f"{SUDOERS_DIR}/README", type="file", mode="0440", mtime=facts.readme_mtime),
    )
    text = _SUDOERS.format(secure_path=facts.secure_path, group=facts.group)
    files = {
        **persona.files,
        SUDOERS_PATH: text.encode("utf-8"),
        f"{SUDOERS_DIR}/README": _SUDOERS_README.encode("utf-8"),
    }
    filesystem = persona.filesystem.model_copy(
        update={"entries": (*persona.filesystem.entries, *entries)}
    )
    return persona.model_copy(update={"filesystem": filesystem, "files": files})


def _with_datadir(persona: Persona) -> Persona:
    """Add the MySQL data directory's contents (MysqlDatadir) to the file system."""
    facts = persona.mysql
    if facts is None or facts.datadir is None:
        return persona
    datadir = facts.datadir
    if persona.user("mysql") is None or "mysql" not in {g.name for g in persona.groups}:
        raise PersonaError("mysql.datadir: the persona needs a mysql user and group")
    own = {"owner": "mysql", "group": "mysql"}
    entries: list[FsEntry] = []
    for database, tables in facts.databases.items():
        if database == "information_schema":
            continue  # a view of the data dictionary, no directory
        base = f"{datadir.path}/{database}"
        entries.append(FsEntry(path=base, mode="0750", mtime=datadir.created, **own))
        if database not in SYSTEM_DATABASES:
            entries += [
                FsEntry(
                    path=f"{base}/{table}.ibd",
                    type="file",
                    mode="0640",
                    size=datadir.table_size,
                    mtime=datadir.started,
                    **own,
                )
                for table in tables or ()
            ]
    for item in datadir.files:
        is_dir = item.type == "dir"
        entries.append(
            FsEntry(
                path=f"{datadir.path}/{item.name}",
                type=item.type,
                mode=item.mode or ("0750" if is_dir else "0640"),
                size=None if is_dir else item.size,
                mtime=item.mtime or datadir.started,
                **own,
            )
        )
    declared = {e.path for e in persona.filesystem.entries}
    if datadir.path not in declared:
        raise PersonaError(f"mysql.datadir: {datadir.path} is not in the filesystem")
    twice = sorted(declared.intersection(e.path for e in entries))
    if twice or len({e.path for e in entries}) != len(entries):
        raise PersonaError(f"mysql.datadir: defined twice: {', '.join(twice[:5])}")
    filesystem = persona.filesystem.model_copy(
        update={"entries": (*persona.filesystem.entries, *entries)}
    )
    return persona.model_copy(update={"filesystem": filesystem})


def _with_honeytokens(
    data: dict, files: dict[str, bytes], source: TokenSource | None, path: Path
) -> tuple[dict, dict[str, bytes]]:
    """Give each declared honeytoken its value (``source``: name -> kind gives values;
    None: fresh throwaway values, e.g. ``serve --check`` and tests), fill the
    placeholders of files/ and note which files hold each token."""
    declared = data.get("honeytokens") or []
    if not isinstance(declared, list):
        return data, files  # the model reports it
    wanted: dict[str, str] = {}
    for entry in declared:
        if not isinstance(entry, dict):
            return data, files
        if "value" in entry or "where" in entry:
            raise PersonaError(f"{path}: honeytoken values come from the installation")
        name, kind = entry.get("name"), entry.get("kind")
        if isinstance(name, str) and kind in honeytokens.KINDS:
            wanted[name] = kind
    try:
        values = dict(source(wanted)) if source is not None else honeytokens.generate(wanted)
    except honeytokens.HoneytokenError as exc:
        raise PersonaError(str(exc)) from exc
    mark = honeytokens.PLACEHOLDER_MARK.encode()
    filled = dict(files)
    for virtual, content in files.items():
        if mark not in content:
            continue
        text = content.decode("utf-8")
        unknown = honeytokens.placeholders(text) - set(values)
        if unknown:
            raise PersonaError(f"{virtual}: unknown honeytoken {sorted(unknown)[0]!r}")
        filled[virtual] = honeytokens.fill(text, values).encode("utf-8")
    where: dict[str, list[str]] = {name: [] for name in values}
    for virtual, content in sorted(filled.items()):
        for name in honeytokens.find(content.decode("utf-8", "replace"), values):
            where[name].append(virtual)
    entries = [
        {
            **entry,
            "value": values.get(entry.get("name"), ""),
            "where": where.get(entry.get("name"), []),
        }
        for entry in declared
    ]
    return {**data, "honeytokens": entries}, filled


def load_persona(
    directory: Path,
    honeytoken_values: TokenSource | None = None,
    provider: Provider | None = None,
) -> Persona:
    """Load ``<directory>/persona.yaml`` and ``<directory>/files/``.

    ``honeytoken_values`` gives the installation's honeytoken values (name -> kind in,
    name -> value out; :func:`mirage.honeytokens.load_or_create`); without it the
    placeholders get fresh throwaway values. ``provider`` (persona/provider.py) replaces
    the persona's network before anything is derived from it, and adds its files.
    """
    directory = Path(directory)
    path = directory / PERSONA_FILE
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PersonaError(f"persona file not found: {path}") from exc
    except (OSError, yaml.YAMLError) as exc:
        raise PersonaError(f"cannot read persona {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise PersonaError(f"{path}: top level must be a mapping")
    if "files" in data:
        raise PersonaError(f"{path}: 'files' comes from the {FILES_DIR}/ directory")
    if "outputs" in data:
        raise PersonaError(f"{path}: 'outputs' comes from {OUTPUTS_DIR}/{OUTPUT_INDEX}")
    if "provider" in data:
        raise PersonaError(f"{path}: 'provider' comes from config.yaml (persona.provider)")
    if provider is not None:
        data = {**data, "network": provider.network, "provider": provider.name}
    try:
        files = _read_files(directory / FILES_DIR)
        data, files = _with_honeytokens(data, files, honeytoken_values, path)
        outputs = _read_outputs(directory / OUTPUTS_DIR)
        # honeytokens are filled in files/ only: elsewhere a placeholder would ship raw
        raw = repr(data) + "".join(o.text for o in outputs.values())  # not yaml comments
        if honeytokens.PLACEHOLDER_MARK in raw:
            raise PersonaError(f"{path}: honeytoken placeholders belong in {FILES_DIR}/ only")
        programs, packages = _read_programs(directory / PROGRAMS_FILE)
        if programs:
            data = _with_programs(data, programs)
        sockets = _read_sockets(directory / SOCKETS_FILE)
        if sockets:
            data = {**data, "sockets": sockets}
        if "services" in data:
            data = {
                **data,
                "services": _read_service_status(directory / OUTPUTS_DIR, data["services"]),
            }
        persona = Persona.model_validate(
            {**data, "files": files, "outputs": outputs, "packages": packages}
        )
        persona = _with_socket_addresses(_with_sudoers(_with_datadir(persona)))
        return provider.apply(persona) if provider is not None else persona
    except ValidationError as exc:
        raise PersonaError(f"invalid persona {path}:\n{exc}") from exc
    except OSError as exc:
        raise PersonaError(f"cannot read persona files in {directory}: {exc}") from exc


def _with_programs(data: dict, programs: list[dict[str, object]]) -> dict:
    """programs.tsv rows go before the persona.yaml entries.

    programs.tsv is the only source of the programs it lists: persona.yaml may not
    define the same path again (two sources would drift apart).
    """
    filesystem = data.get("filesystem")
    if not isinstance(filesystem, dict):
        return data  # the model reports the missing/invalid section
    entries = filesystem.get("entries") or []
    if not isinstance(entries, list):
        return data
    listed = {row["path"] for row in programs}
    twice = sorted(
        str(e.get("path")) for e in entries if isinstance(e, dict) and e.get("path") in listed
    )
    if twice:
        raise PersonaError(f"defined in {PROGRAMS_FILE} and persona.yaml: {', '.join(twice[:5])}")
    merged = programs + entries
    return {**data, "filesystem": {**filesystem, "entries": merged}}


def as_utc(value: datetime) -> datetime:
    """YAML timestamps without a zone are taken as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)
