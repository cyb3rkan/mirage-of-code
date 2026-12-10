"""Load and validate a persona directory (docs/SPEC.md §5.2).

M1 scope: identity (hostname, MOTD) and the SSH fingerprint. M2 extends the
model with users, files and command outputs.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

PERSONA_FILE = "persona.yaml"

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


class Persona(_Model):
    hostname: str
    motd: str = ""
    ssh: SSHFingerprint

    @field_validator("hostname")
    @classmethod
    def _valid_hostname(cls, value: str) -> str:
        if not _HOSTNAME_RE.fullmatch(value):
            raise ValueError("must be a valid lowercase hostname label")
        return value

    def home_of(self, username: str) -> str:
        """Home directory of a user. M1 simplification until M2 adds /etc/passwd."""
        return "/root" if username == "root" else f"/home/{username}"


def load_persona(directory: Path) -> Persona:
    """Load ``<directory>/persona.yaml``."""
    path = Path(directory) / PERSONA_FILE
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PersonaError(f"persona file not found: {path}") from exc
    except (OSError, yaml.YAMLError) as exc:
        raise PersonaError(f"cannot read persona {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise PersonaError(f"{path}: top level must be a mapping")
    try:
        return Persona.model_validate(data)
    except ValidationError as exc:
        raise PersonaError(f"invalid persona {path}:\n{exc}") from exc
