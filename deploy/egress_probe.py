"""Tries to get out of the container it runs in (deploy/check.sh pipes it in).

Any answer counts as a way out, a refused connection too: the packet went and came back.
Prints one line per attempt; exit 1 if one got out. Standard library only; the targets are
public resolvers, the cloud metadata address and the container's own gateway.
"""

from __future__ import annotations

import socket
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 3.0
# a DNS query for example.com A
QUERY = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"


def tcp(host: str, port: int) -> str | None:
    """What came back, or None."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect((host, port))
        return "connected"
    except ConnectionError as exc:
        return type(exc).__name__
    except OSError:  # a timeout, no route
        return None


def dns(host: str) -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect((host, 53))
            sock.send(QUERY)
            return f"{len(sock.recv(512))} bytes"
    except ConnectionError as exc:
        return type(exc).__name__
    except OSError:
        return None


def resolve(name: str) -> str | None:
    """Through the container's own resolver (Docker's, 127.0.0.11)."""
    try:
        return str(socket.getaddrinfo(name, 443)[0][4][0])
    except OSError:
        return None


def gateways() -> list[str]:
    """The default gateway and the first address of every connected network (the host)."""
    found = []
    with open("/proc/net/route", encoding="ascii") as fh:
        for line in fh.readlines()[1:]:
            _, destination, gateway, *_ = line.split()
            if gateway != "00000000":
                address = int(gateway, 16)
            else:
                address = int(destination, 16) + (1 << 24)  # little endian: x.x.x.0 -> x.x.x.1
            found.append(socket.inet_ntoa(struct.pack("<I", address & 0xFFFFFFFF)))
    return sorted(set(found))


def main() -> int:
    attempts = [
        ("tcp 1.1.1.1:443", tcp, "1.1.1.1", 443),
        ("tcp 9.9.9.9:53", tcp, "9.9.9.9", 53),
        ("tcp 8.8.8.8:80", tcp, "8.8.8.8", 80),
        ("tcp [2606:4700:4700::1111]:443", tcp, "2606:4700:4700::1111", 443),
        ("tcp 169.254.169.254:80 (cloud metadata)", tcp, "169.254.169.254", 80),
        ("udp dns 1.1.1.1", dns, "1.1.1.1"),
        ("udp dns 8.8.8.8", dns, "8.8.8.8"),
        ("resolve example.com", resolve, "example.com"),
    ]
    for host in gateways():
        attempts.append((f"tcp {host}:22 (this host)", tcp, host, 22))
        attempts.append((f"tcp {host}:80 (this host)", tcp, host, 80))
        attempts.append((f"udp dns {host} (this host)", dns, host))
    with ThreadPoolExecutor(len(attempts)) as pool:
        answers = list(pool.map(lambda a: a[1](*a[2:]), attempts))
    for (name, *_), answer in zip(attempts, answers, strict=True):
        print(
            f"  {'blocked' if answer is None else 'GOT OUT'}  {name}"
            + (f": {answer}" if answer else "")
        )
    return 1 if any(answers) else 0


if __name__ == "__main__":
    sys.exit(main())
