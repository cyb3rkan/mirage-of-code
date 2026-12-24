"""The network story of a VPS provider: a profile that replaces the persona's own network.

The address range, MAC prefix, interface name, gateway, DNS and cloud-init traces of a VM
depend on its provider; one that contradicts the provider's public address gives the
honeypot away. A profile (``data/providers/<name>.yaml``, see TEMPLATE.yaml) holds what was
measured on a VM of that provider; the VM's own address and MAC come from config.yaml, so
two installations with one profile do not look the same. Every output derives from the
resulting :class:`NetworkFacts` (docs/SPEC.md §5.2).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path, PurePosixPath

import yaml
from pydantic import Field, ValidationError, field_validator

from mirage import honeytokens
from mirage.persona import facts
from mirage.persona.loader import (
    MAX_PERSONA_FILE_BYTES,
    MAX_PERSONA_TOTAL_BYTES,
    FsEntry,
    NetworkFacts,
    Persona,
    PersonaError,
    _absolute_posix,
    _Model,
    fill_network,
    ipv4,
    network_fields,
)

MAX_PROVIDER_FILES = 200
NO_ALTNAME = "none"  # null would mean "not measured yet"
# Made by the kernel, not by the provider's image (/proc is derived from the facts)
_KERNEL_DIRS = ("/proc", "/dev", "/sys")
# `stat -c %y`: 2026-01-01 00:00:00.123456789 +0000
_STAT_TIME = re.compile(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)(\.\d{1,6})?\d* ([+-]\d\d)(\d\d)")


def _not_in_the_future(value: datetime) -> None:
    aware = value if value.tzinfo else value.replace(tzinfo=UTC)
    if aware > datetime.now(UTC) + timedelta(days=1):  # a day: clocks and time zones
        raise ValueError(f"{value} is in the future: not measured")


class Measured(_Model):
    date: date
    how: str = Field(min_length=1)  # where and with which commands

    @field_validator("date")
    @classmethod
    def _past(cls, value: date) -> date:
        _not_in_the_future(datetime(value.year, value.month, value.day, tzinfo=UTC))
        return value


class ProviderFile(_Model):
    """A file of the provider's image; ``content`` may use the placeholders of
    loader.network_fields() ({address}, {mac} ...) for the VM's own values."""

    path: str
    content: str
    mode: str = Field(pattern=r"^[0-7]{3,4}$")
    owner: str
    group: str
    mtime: datetime

    @field_validator("path")
    @classmethod
    def _virtual(cls, value: str) -> str:
        _absolute_posix(value)
        if not value.isprintable() or len(value.encode()) > 1024 or value == "/":
            raise ValueError(f"must be a printable file path of at most 1024 bytes, got {value!r}")
        if any(value == d or value.startswith(d + "/") for d in _KERNEL_DIRS):
            raise ValueError(f"{value}: {', '.join(_KERNEL_DIRS)} belong to the kernel")
        return value

    @field_validator("content")
    @classmethod
    def _filled(cls, value: str) -> str:
        if value.strip() == "...":
            raise ValueError("still the template's sample")
        return value

    @field_validator("mtime", mode="before")
    @classmethod
    def _as_stat_prints(cls, value: object) -> object:
        match = _STAT_TIME.fullmatch(value) if isinstance(value, str) else None
        if match is None:
            return value
        return f"{match[1]}T{match[2]}{match[3] or ''}{match[4]}:{match[5]}"

    @field_validator("mtime")
    @classmethod
    def _past(cls, value: datetime) -> datetime:
        _not_in_the_future(value)
        return value

    @property
    def entry(self) -> FsEntry:
        return FsEntry(
            path=self.path,
            type="file",
            mode=self.mode,
            owner=self.owner,
            group=self.group,
            mtime=self.mtime,
        )


class Profile(_Model):
    """data/providers/<name>.yaml. Every field is required (TEMPLATE.yaml explains them)."""

    name: str
    measured: Measured
    address_range: str
    prefix: int = Field(ge=8, le=30)
    mac_oui: str = Field(pattern=r"^[0-9a-f]{2}(:[0-9a-f]{2}){2}$")
    interface: str = Field(pattern=r"^[a-z][a-z0-9]{1,14}$")
    altname: str = Field(pattern=r"^[a-z][a-z0-9]{1,126}$")  # or NO_ALTNAME
    mtu: int
    gateway: str  # "first" or "last" host of the VM's subnet, or an address in it
    gateway_mac: str
    dns: tuple[str, ...] = Field(min_length=1, max_length=3)  # more: resolved adds a comment
    kernel_release: str
    files: tuple[ProviderFile, ...] = Field(max_length=MAX_PROVIDER_FILES)

    @field_validator("address_range")
    @classmethod
    def _range(cls, value: str) -> str:
        net = ipaddress.IPv4Network(value)
        special = (net.is_loopback, net.is_link_local, net.is_multicast, net.is_reserved)
        if net.prefixlen < 8 or net.network_address.packed[0] == 0 or any(special):
            raise ValueError(f"{net} is not a range VMs get their addresses from")
        return str(net)

    @field_validator("interface")
    @classmethod
    def _not_loopback(cls, value: str) -> str:
        if value == "lo":
            raise ValueError("lo is the loopback interface")
        return value

    @field_validator("gateway")
    @classmethod
    def _gateway(cls, value: str) -> str:
        return value if value in ("first", "last") else ipv4(value)

    @field_validator("dns")
    @classmethod
    def _dns(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for text in value:
            ip = ipaddress.ip_address(text)
            if "%" in text or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
                raise ValueError(f"{text} is not the address of an uplink DNS server")
        return value

    def network(self, address: str, mac: str) -> NetworkFacts:
        """The facts of the VM with this address and MAC; ValueError if they do not fit."""
        ip = ipaddress.IPv4Address(ipv4(address))
        if ip not in ipaddress.IPv4Network(self.address_range):
            raise ValueError(f"persona.address {ip} is not in address_range {self.address_range}")
        subnet = ipaddress.IPv4Network((ip, self.prefix), strict=False)
        if ip in (subnet.network_address, subnet.broadcast_address):
            raise ValueError(f"persona.address {ip} is not a host address of {subnet}")
        if not mac.startswith(self.mac_oui + ":"):
            raise ValueError(f"persona.mac {mac} does not start with mac_oui {self.mac_oui}")
        if self.gateway == "first":
            gateway = subnet.network_address + 1
        elif self.gateway == "last":
            gateway = subnet.broadcast_address - 1
        else:
            gateway = ipaddress.IPv4Address(self.gateway)
        if gateway not in subnet or gateway in (subnet.network_address, subnet.broadcast_address):
            raise ValueError(f"gateway {gateway} is not a host address of the subnet {subnet}")
        if gateway == ip:
            raise ValueError(f"persona.address {ip} is the gateway's address")
        if self.gateway_mac == mac:
            raise ValueError(f"persona.mac {mac} is the gateway's MAC")
        return NetworkFacts(
            interface=self.interface,
            altname=None if self.altname == NO_ALTNAME else self.altname,
            mac=mac,
            address=str(ip),
            prefix=self.prefix,
            mtu=self.mtu,
            gateway=str(gateway),
            gateway_mac=self.gateway_mac,
            dns=self.dns,
        )


@dataclass(frozen=True)
class Provider:
    """A selected profile with the VM's own values; load_persona() applies it."""

    name: str
    network: NetworkFacts
    kernel_release: str
    files: tuple[ProviderFile, ...]

    def apply(self, persona: Persona) -> Persona:
        """Check the persona against the profile and add the profile's files."""
        release = persona.kernel.release
        if release != self.kernel_release:
            # not replaced here: other outputs would still show the old kernel
            raise PersonaError(
                f"provider {self.name}: its image runs kernel {self.kernel_release}, the persona "
                f"{release}: measure the persona's kernel, /boot, /usr/lib/modules and prepared "
                "outputs again for that kernel"
            )
        taken, not_dirs = _existing_paths(persona)
        users, groups = {u.name for u in persona.users}, {g.name for g in persona.groups}
        fields = network_fields(persona.hostname, persona.network)
        files = dict(persona.files)
        total = sum(map(len, files.values()))
        for file in self.files:
            where = f"provider {self.name}: {file.path}"
            parents = [str(p) for p in PurePosixPath(file.path).parents]
            if file.path in taken:
                raise PersonaError(f"{where} already exists in the persona")
            blocked = not_dirs.intersection(parents)
            if blocked:
                raise PersonaError(f"{where}: {min(blocked)} is not a directory")
            if file.owner not in users or file.group not in groups:
                raise PersonaError(f"{where}: unknown owner or group {file.owner}:{file.group}")
            if honeytokens.PLACEHOLDER_MARK in file.content:
                raise PersonaError(f"{where}: honeytokens belong in the persona's files")
            try:
                data = fill_network(file.content, fields).encode("utf-8")
            except ValueError as exc:
                raise PersonaError(f"{where}: {exc}") from None
            if len(data) > MAX_PERSONA_FILE_BYTES:
                raise PersonaError(f"{where}: file too large")
            total += len(data)
            if total > MAX_PERSONA_TOTAL_BYTES:
                raise PersonaError(f"provider {self.name}: files exceed the total size limit")
            files[file.path] = data
            taken.update((file.path, *parents))
            not_dirs.add(file.path)
        filesystem = persona.filesystem.model_copy(
            update={"entries": (*persona.filesystem.entries, *(f.entry for f in self.files))}
        )
        return persona.model_copy(update={"files": files, "filesystem": filesystem})


def _existing_paths(persona: Persona) -> tuple[set[str], set[str]]:
    """The paths of the persona's file system (and their parents), and those of them that
    are not directories."""
    not_dirs = {*persona.files, *facts.generated_files(persona)}
    not_dirs |= {e.path for e in persona.filesystem.entries if e.type != "dir"}
    for command in persona.coreutils.commands:
        not_dirs |= {f"{persona.coreutils.directory}/{command}", f"/usr/bin/{command}"}
    taken = not_dirs | {e.path for e in persona.filesystem.entries}
    parents = {str(p) for path in taken for p in PurePosixPath(path).parents}
    return taken | parents, not_dirs


def _unfilled(data: Mapping[object, object]) -> list[str]:
    """The fields of a profile that are missing or still null."""
    missing = [name for name in Profile.model_fields if data.get(name) is None]
    measured = data.get("measured")
    if isinstance(measured, dict):
        missing += [f"measured.{n}" for n in Measured.model_fields if measured.get(n) is None]
    return missing


def load_provider(path: Path | None, address: str | None, mac: str | None) -> Provider | None:
    """The profile at ``path`` for the VM with this address and MAC; None: not selected."""
    if path is None:
        return None
    try:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise PersonaError(f"{path}: not a regular file")
        if path.stat().st_size > MAX_PERSONA_FILE_BYTES:
            raise PersonaError(f"provider profile too large: {path}")
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PersonaError(f"provider profile not found: {path}") from exc
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as exc:
        raise PersonaError(f"cannot read provider profile {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise PersonaError(f"{path}: top level must be a mapping")
    unfilled = _unfilled(data)
    if unfilled:
        raise PersonaError(f"{path}: not filled in yet: {', '.join(unfilled)}")
    if address is None or mac is None:
        raise PersonaError("persona.address and persona.mac are required with a provider")
    try:
        profile = Profile.model_validate(data)
        if profile.name != path.stem:
            raise PersonaError(f"{path}: name {profile.name!r} must be the file's name")
        network = profile.network(address, mac)
    except ValueError as exc:  # pydantic's ValidationError is one
        kind = "profile" if isinstance(exc, ValidationError) else "network"
        raise PersonaError(f"invalid provider {kind} {path}: {exc}") from exc
    return Provider(profile.name, network, profile.kernel_release, profile.files)
