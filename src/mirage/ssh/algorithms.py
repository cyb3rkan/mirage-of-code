"""Make AsyncSSH's KEXINIT look like the persona's OpenSSH server.

The persona lists the exact algorithms (in order) that ref-ubuntu offers. We
keep that order, drop what AsyncSSH cannot offer, and restrict every host key
to the persona's host key algorithms. Without the restriction AsyncSSH would
also advertise e.g. ``ssh-rsa-sha256@ssh.com`` and ``ssh-rsa``, which OpenSSH
never does: an instant fingerprint (docs/fingerprint.md).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

import asyncssh
from asyncssh import compression, encryption, kex, mac

from mirage.persona.loader import SSHFingerprint


@dataclass(frozen=True, slots=True)
class AlgorithmPlan:
    kex_algs: tuple[str, ...]
    encryption_algs: tuple[str, ...]
    mac_algs: tuple[str, ...]
    compression_algs: tuple[str, ...]
    host_key_algs: tuple[str, ...]
    dropped: dict[str, tuple[str, ...]]


def _keep_supported(
    wanted: Iterable[str], available: Iterable[bytes]
) -> tuple[list[str], list[str]]:
    avail = {a.decode("ascii") for a in available}
    kept = [a for a in wanted if a in avail]
    dropped = [a for a in wanted if a not in avail]
    return kept, dropped


def plan_algorithms(fp: SSHFingerprint) -> AlgorithmPlan:
    """Intersect the persona's lists with what this AsyncSSH build supports."""
    kex_algs, kex_dropped = _keep_supported(fp.kex_algs, kex.get_kex_algs())
    enc_algs, enc_dropped = _keep_supported(fp.encryption_algs, encryption.get_encryption_algs())
    mac_algs, mac_dropped = _keep_supported(fp.mac_algs, mac.get_mac_algs())
    cmp_algs, cmp_dropped = _keep_supported(fp.compression_algs, compression.get_compression_algs())
    for name, kept in (
        ("kex", kex_algs),
        ("encryption", enc_algs),
        ("mac", mac_algs),
        ("compression", cmp_algs),
    ):
        if not kept:
            raise ValueError(f"no supported {name} algorithm left from the persona list")
    dropped = {
        k: tuple(v)
        for k, v in (
            ("kex", kex_dropped),
            ("encryption", enc_dropped),
            ("mac", mac_dropped),
            ("compression", cmp_dropped),
        )
        if v
    }
    return AlgorithmPlan(
        kex_algs=tuple(kex_algs),
        encryption_algs=tuple(enc_algs),
        mac_algs=tuple(mac_algs),
        compression_algs=tuple(cmp_algs),
        host_key_algs=tuple(fp.host_key_algs),
        dropped=dropped,
    )


def restrict_host_keypairs(
    keys: Sequence[asyncssh.SSHKey], host_key_algs: Sequence[str]
) -> list[asyncssh.SSHKeyPair]:
    """Limit each key pair to the persona's host key algorithms, in persona order.

    Key pairs are ordered by their first algorithm in ``host_key_algs``;
    AsyncSSH builds the KEXINIT host key list from that order.
    """
    wanted = [a.encode("ascii") for a in host_key_algs]
    result: list[tuple[int, asyncssh.SSHKeyPair]] = []
    for pair in asyncssh.load_keypairs(list(keys)):
        allowed = [a for a in wanted if a in pair.host_key_algorithms]
        if not allowed:
            continue
        pair.host_key_algorithms = allowed
        pair.sig_algorithms = [a for a in allowed if a in pair.sig_algorithms]
        result.append((wanted.index(allowed[0]), pair))
    if not result:
        raise ValueError("no host key matches the persona's host key algorithms")
    return [pair for _, pair in sorted(result, key=lambda item: item[0])]
