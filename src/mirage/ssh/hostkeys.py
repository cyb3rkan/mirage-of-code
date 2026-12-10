"""Per-installation SSH host keys.

Keys are generated on first start and reused afterwards: a fixed key shipped
with the code would be a fingerprint shared by every installation. File names
follow OpenSSH (``ssh_host_<type>_key`` + ``.pub``).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Sequence
from pathlib import Path

import asyncssh

from mirage.persona.loader import HostKeySpec

logger = logging.getLogger(__name__)

KEY_FILES = {
    "ssh-rsa": "ssh_host_rsa_key",
    "ecdsa-sha2-nistp256": "ssh_host_ecdsa_key",
    "ssh-ed25519": "ssh_host_ed25519_key",
}
DEFAULT_RSA_BITS = 3072
IS_POSIX = os.name == "posix"


class HostKeyError(Exception):
    """A host key file exists but does not match the persona."""


def _generate(spec: HostKeySpec) -> asyncssh.SSHKey:
    if spec.type == "ssh-rsa":
        return asyncssh.generate_private_key("ssh-rsa", key_size=spec.bits or DEFAULT_RSA_BITS)
    return asyncssh.generate_private_key(spec.type)


def _write_new_file(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` exclusively with ``mode`` (POSIX) and write ``data``."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    if IS_POSIX:
        os.chmod(path, mode)


def load_or_create_host_keys(
    directory: Path, specs: Sequence[HostKeySpec]
) -> list[asyncssh.SSHKey]:
    """Return one private key per spec, generating missing ones."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    if IS_POSIX:
        os.chmod(directory, 0o700)
    else:
        logger.debug("host key permissions are not restricted on this platform")

    keys: list[asyncssh.SSHKey] = []
    for spec in specs:
        path = directory / KEY_FILES[spec.type]
        if path.exists():
            key = asyncssh.read_private_key(str(path))
            if key.get_algorithm() != spec.type:
                raise HostKeyError(
                    f"{path} holds a {key.get_algorithm()} key, expected {spec.type}"
                )
        else:
            key = _generate(spec)
            _write_new_file(path, key.export_private_key("openssh"), 0o600)
            _write_new_file(path.with_name(path.name + ".pub"), key.export_public_key(), 0o644)
            logger.info("generated host key %s (%s)", path.name, key.get_fingerprint())
        keys.append(key)
    return keys
