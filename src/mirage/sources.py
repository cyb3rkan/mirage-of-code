"""What the honeypot remembers about a source address (docs/SPEC.md §11 M8a).

One :class:`SourceTable` per process, in memory only, shared by the SSH layer (open
connections) and the LLM service (budget over a sliding window, place in the queue).
At most ``max_sources`` entries: the least recently used one goes first, so many
addresses cannot exhaust memory. An address with an open connection or a waiting LLM
call is never dropped (that would reset its counters while they are in use).
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict, deque
from dataclasses import dataclass, field

IPV6_PREFIX = 64  # one customer owns at least a /64: its addresses are one source


def source_key(address: str) -> str:
    """The key an address is counted under: an IPv4 address (also when mapped into
    IPv6), the /64 of an IPv6 address, the text itself if it is neither."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address[:64]
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ip)
    if ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    network = int(ip) >> (128 - IPV6_PREFIX) << (128 - IPV6_PREFIX)
    return f"{ipaddress.IPv6Address(network)}/{IPV6_PREFIX}"


@dataclass(slots=True)
class LLMCharge:
    """One model call of a source: when it started and the tokens it cost so far."""

    at: float
    tokens: int = 0


@dataclass(slots=True)
class Source:
    connections: int = 0
    llm_calls: deque[LLMCharge] = field(default_factory=deque)  # of the window
    llm_queued: int = 0  # calls waiting for or using the model
    llm_served: float = 0.0  # its place in the queue: turn of its last call (0: unknown)

    @property
    def in_use(self) -> bool:
        return self.connections > 0 or self.llm_queued > 0

    def llm_usage(self, now: float, window: float) -> tuple[int, int]:
        """(calls, tokens) of the last ``window`` seconds; older ones are forgotten."""
        while self.llm_calls and self.llm_calls[0].at <= now - window:
            self.llm_calls.popleft()
        return len(self.llm_calls), sum(c.tokens for c in self.llm_calls)


class SourceTable:
    def __init__(self, max_sources: int = 10_000) -> None:
        self._max = max_sources
        self._sources: OrderedDict[str, Source] = OrderedDict()

    def __len__(self) -> int:
        return len(self._sources)

    def connections(self, address: str) -> int:
        """Open connections of ``address`` (an unknown address is not remembered)."""
        source = self._sources.get(source_key(address))
        return source.connections if source is not None else 0

    def get(self, address: str) -> Source:
        """The entry of ``address``, made if needed; now the most recently used one."""
        key = source_key(address)
        source = self._sources.get(key)
        if source is None:
            source = self._sources[key] = Source()
            if len(self._sources) > self._max:
                self._evict(key)
        self._sources.move_to_end(key)
        return source

    def _evict(self, new: str) -> None:
        for key, source in self._sources.items():  # least recently used first
            if key != new and not source.in_use:
                del self._sources[key]
                return
