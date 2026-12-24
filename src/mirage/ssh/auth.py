"""Which username/password pairs the honeypot accepts (docs/SPEC.md §5.1)."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path

from mirage.config import AuthConfig
from mirage.sources import source_key

MAX_TRACKED_SOURCES = 10_000
MAX_ACCEPTED_PAIRS = 32  # per source (nth_attempt): later ones are accepted, not kept


def load_credentials_file(path: Path) -> frozenset[tuple[str, str]]:
    """Read ``username:password`` lines (``#`` comments and blank lines ignored)."""
    pairs: set[tuple[str, str]] = set()
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        username, password = line.split(":", 1)
        pairs.add((username, password))
    return frozenset(pairs)


class AuthPolicy:
    """Decide whether a password attempt succeeds.

    - ``list``: only the configured pairs.
    - ``list_or_common``: configured pairs + a list of common weak pairs.
    - ``nth_attempt``: configured pairs, or the Nth attempt from the same source
      IP (Cowrie-like); a pair accepted that way keeps working for that IP.

    Per-source state is bounded (LRU) so a scan cannot exhaust memory.
    """

    def __init__(
        self,
        config: AuthConfig,
        common: frozenset[tuple[str, str]] = frozenset(),
        *,
        max_sources: int = MAX_TRACKED_SOURCES,
    ) -> None:
        self._policy = config.policy
        self._nth = config.nth_attempt
        self._listed = frozenset((c.username, c.password) for c in config.credentials)
        self._common = common
        self._max_sources = max_sources
        self._attempts: OrderedDict[str, int] = OrderedDict()
        self._accepted: OrderedDict[str, set[tuple[str, str]]] = OrderedDict()

    @classmethod
    def from_config(cls, config: AuthConfig) -> AuthPolicy:
        common: frozenset[tuple[str, str]] = frozenset()
        if config.policy == "list_or_common" and config.common_credentials_file is not None:
            common = load_credentials_file(config.common_credentials_file)
        return cls(config, common)

    def _touch(self, table: OrderedDict, key: str, default):  # type: ignore[type-arg]
        value = table.pop(key, default)
        table[key] = value
        while len(table) > self._max_sources:
            table.popitem(last=False)
        return value

    def check(self, src_ip: str, username: str, password: str) -> bool:
        pair = (username, password)
        if pair in self._listed:
            return True
        if self._policy == "list_or_common":
            return pair in self._common
        if self._policy == "nth_attempt":
            src_ip = source_key(src_ip)
            accepted = self._touch(self._accepted, src_ip, set())
            if pair in accepted:
                return True
            count = self._touch(self._attempts, src_ip, 0) + 1
            self._attempts[src_ip] = count
            if count >= self._nth:
                if len(accepted) < MAX_ACCEPTED_PAIRS:
                    accepted.add(pair)
                self._attempts[src_ip] = 0
                return True
        return False
