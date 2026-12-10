"""Load and validate a persona directory (docs/SPEC.md §5.2).

A persona directory holds ``persona.yaml`` (facts) and ``files/`` (contents of
the virtual file system, laid out like the real paths). Everything is read once
at startup into memory; attacker input never reaches this module.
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
    type: Literal["dir", "file", "link", "char"] = "dir"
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
    # Contents of files/, keyed by absolute virtual path. Filled by load_persona().
    files: dict[str, bytes] = Field(default_factory=dict)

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
        for entry in self.filesystem.entries:
            if entry.owner not in names:
                raise ValueError(f"{entry.path}: unknown owner {entry.owner!r}")
            if entry.group not in group_names:
                raise ValueError(f"{entry.path}: unknown group {entry.group!r}")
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
    try:
        files = _read_files(directory / FILES_DIR)
        return Persona.model_validate({**data, "files": files})
    except ValidationError as exc:
        raise PersonaError(f"invalid persona {path}:\n{exc}") from exc
    except OSError as exc:
        raise PersonaError(f"cannot read persona files in {directory}: {exc}") from exc


def as_utc(value: datetime) -> datetime:
    """YAML timestamps without a zone are taken as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)
