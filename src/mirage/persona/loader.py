"""Load and validate a persona directory (docs/SPEC.md §5.2).

A persona directory holds ``persona.yaml`` (facts), ``files/`` (contents of the
virtual file system, laid out like the real paths), ``outputs/`` (prepared command
outputs), ``programs.tsv`` (the installed programs: metadata and package) and
``sockets.tsv`` (the sockets ss lists, with the pids holding them). Everything is read
once at startup into memory; attacker input never reaches this module.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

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
    if not p.is_absolute() or ".." in p.parts or str(p) != value:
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
    disk_total_kib: int = Field(gt=0)
    disk_used_kib: int = Field(gt=0)

    @model_validator(mode="after")
    def _fits(self) -> HardwareFacts:
        if self.mem_used_kib + self.mem_buffcache_kib >= self.mem_total_kib:
            raise ValueError("memory: used + buff/cache must be below total")
        if self.disk_used_kib >= self.disk_total_kib:
            raise ValueError("disk: used must be below total")
        return self


class NetworkFacts(_Model):
    interface: str = "ens3"
    altname: str = "enp0s3"
    mac: str
    address: str  # IPv4 address of the interface (also SSH_CONNECTION's server side)
    prefix: int = Field(default=24, ge=8, le=32)
    gateway: str

    @field_validator("mac")
    @classmethod
    def _mac(cls, value: str) -> str:
        if not re.fullmatch(r"52:54:00(:[0-9a-f]{2}){3}", value):
            raise ValueError("must be a KVM/QEMU MAC (52:54:00:xx:xx:xx, lowercase)")
        return value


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
        for command in self.llm.examples:
            example = self.outputs.get(command)
            if example is None or example.template or example.derive is not None:
                raise ValueError(
                    f"llm.examples: {command!r} must be a plain prepared output (outputs/)"
                )
        return self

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


def load_persona(directory: Path) -> Persona:
    """Load ``<directory>/persona.yaml`` and ``<directory>/files/``."""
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
    try:
        files = _read_files(directory / FILES_DIR)
        outputs = _read_outputs(directory / OUTPUTS_DIR)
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
        return Persona.model_validate(
            {**data, "files": files, "outputs": outputs, "packages": packages}
        )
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
