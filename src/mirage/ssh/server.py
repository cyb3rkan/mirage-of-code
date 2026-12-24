"""The SSH honeypot server (docs/SPEC.md §5.1).

:class:`Honeypot` owns the listener and shared state; :class:`MirageServer`
is created by AsyncSSH for every TCP connection (one session = one connection).
"""

from __future__ import annotations

import asyncio
import logging
import random
import secrets
import time
from collections import Counter
from collections.abc import Coroutine, Iterator
from contextlib import contextmanager
from typing import Any

import asyncssh

from mirage import honeytokens
from mirage.config import MirageConfig
from mirage.models import EventId, SessionInfo
from mirage.persona.loader import Persona
from mirage.sources import Source, SourceTable
from mirage.ssh.algorithms import AlgorithmPlan, plan_algorithms, restrict_host_keypairs
from mirage.ssh.auth import AuthPolicy
from mirage.ssh.commands import ShellFactory
from mirage.ssh.hostkeys import load_or_create_host_keys
from mirage.ssh.session import MirageSession
from mirage.storage.events import EventLog

logger = logging.getLogger(__name__)

TOO_MANY_AUTH_FAILURES = "Too many authentication failures"
# OpenSSH >= 8.5 drop_connection(): written instead of the banner, then FIN (ref-ubuntu).
DROP_MESSAGE = b"Not allowed at this time\r\n"
DROP_REPORT_SECONDS = 10.0  # dropped connections are logged as one summary per interval
MAX_DROP_SOURCES = 20


class FingerprintError(RuntimeError):
    """The persona's SSH fingerprint cannot be reproduced on this host."""


def fingerprint_problems(persona: Persona) -> list[str]:
    """What would give this host away as not the persona's server; with
    ``server.strict_fingerprint`` any of them keeps the honeypot from starting."""
    problems = []
    dropped = plan_algorithms(persona.ssh).dropped
    if dropped:
        missing = "; ".join(f"{k}: {', '.join(v)}" for k, v in dropped.items())
        problems.append(
            f"persona algorithms not available ({missing}): install liboqs/libnettle "
            "(docs/deploy.md)"
        )
    if persona.provider is None:
        problems.append(
            "no provider profile selected (persona.provider): the network story (address, MAC, "
            "interface) is a placeholder; see docs/deploy.md"
        )
    return problems


class Honeypot:
    def __init__(
        self,
        config: MirageConfig,
        persona: Persona,
        events: EventLog,
        shells: ShellFactory,
        sources: SourceTable | None = None,
    ) -> None:
        self.config = config
        self.persona = persona
        self.events = events
        self.shells = shells
        # shared with the LLM service (mirage.cli): one entry per source address
        self.sources = sources if sources is not None else SourceTable(config.limits.max_sources)
        self.policy = AuthPolicy.from_config(config.auth)
        # the LLM-agent trap is on when the shells can show it (Engine.trap_config: on in
        # config and the persona has one); the SSH layer only logs it
        self.trap_enabled = getattr(shells, "trap_config", None) is not None
        self.plan: AlgorithmPlan = plan_algorithms(persona.ssh)
        self._active = 0
        self._startups = 0  # accepted connections that have not authenticated yet
        self._acceptor: asyncssh.SSHAcceptor | None = None
        self._connections: set[MirageServer] = set()
        self._background: set[asyncio.Task[Any]] = set()
        self._dropped: Counter[str] = Counter()
        self._drop_sources: set[str] = set()
        self._drop_report: asyncio.TimerHandle | None = None

    @property
    def active_connections(self) -> int:
        return self._active

    @property
    def startups(self) -> int:
        return self._startups

    def refusal(self, src_ip: str) -> str | None:
        """Why a new connection from ``src_ip`` is dropped (None: it is accepted). A
        dropped one leaves no state behind."""
        limits = self.config.limits
        if self._active >= limits.max_connections:
            return "max_connections"
        if self.sources.connections(src_ip) >= limits.max_connections_per_source:
            return "max_connections_per_source"
        return "max_startups" if self.should_drop() else None

    def acquire(self, src_ip: str) -> Source:
        self._active += 1
        source = self.sources.get(src_ip)
        source.connections += 1
        return source

    def release(self, source: Source) -> None:
        self._active -= 1
        source.connections -= 1

    def should_drop(self) -> bool:
        """OpenSSH should_drop_connection() for the persona's MaxStartups start:rate:full."""
        start, rate, full = self.persona.ssh.sshd_config.max_startups_values
        startups = self._startups
        if startups < start:
            return False
        if startups >= full or rate == 100:
            return True
        p = (100 - rate) * (startups - start) // (full - start) + rate
        return secrets.randbelow(100) < p

    def startup_begin(self) -> None:
        self._startups += 1

    def startup_end(self) -> None:
        self._startups = max(0, self._startups - 1)

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        task = asyncio.get_running_loop().create_task(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task

    def note_drop(self, reason: str, src_ip: str) -> None:
        """Count a dropped connection; a flood becomes one event per interval."""
        self._dropped[reason] += 1
        if len(self._drop_sources) < MAX_DROP_SOURCES:
            self._drop_sources.add(src_ip)
        if self._drop_report is None:
            self._drop_report = asyncio.get_running_loop().call_later(
                DROP_REPORT_SECONDS, self._report_drops
            )

    def _report_drops(self) -> None:
        self._drop_report = None
        counts, sources = dict(self._dropped), sorted(self._drop_sources)
        self._dropped.clear()
        self._drop_sources.clear()
        if counts:
            self.spawn(
                self.events.emit(
                    EventId.CONNECTION_DROPPED,
                    None,
                    counts=counts,
                    src_ips=sources,
                    interval_seconds=DROP_REPORT_SECONDS,
                )
            )

    async def start(self) -> asyncssh.SSHAcceptor:
        problems = fingerprint_problems(self.persona)
        if problems and self.config.server.strict_fingerprint:
            raise FingerprintError(
                "; ".join(problems) + "; or set server.strict_fingerprint: false"
            )
        keys = await asyncio.to_thread(
            load_or_create_host_keys, self.config.server.host_key_dir, self.persona.ssh.host_keys
        )
        host_keys = restrict_host_keypairs(keys, self.plan.host_key_algs)
        for kind, names in self.plan.dropped.items():
            logger.warning(
                "persona %s algorithms not supported by AsyncSSH, not offered: %s",
                kind,
                ", ".join(names),
            )
        self._acceptor = await asyncssh.create_server(
            lambda: MirageServer(self),
            self.config.server.host,
            self.config.server.port,
            server_host_keys=host_keys,
            server_version=self.persona.ssh.version,
            kex_algs=list(self.plan.kex_algs),
            encryption_algs=list(self.plan.encryption_algs),
            mac_algs=list(self.plan.mac_algs),
            compression_algs=list(self.plan.compression_algs),
            login_timeout=self.config.server.login_timeout_seconds,
            keepalive_interval=0,
            line_editor=False,
            encoding=None,
            allow_scp=False,
            sftp_factory=None,
            x11_forwarding=False,
            agent_forwarding=False,
            accept_env=["*"],  # logged as cowrie.client.var, never applied
        )
        return self._acceptor

    @property
    def port(self) -> int:
        assert self._acceptor is not None  # noqa: S101
        return self._acceptor.sockets[0].getsockname()[1]

    def register(self, conn: MirageServer) -> None:
        self._connections.add(conn)

    def unregister(self, conn: MirageServer) -> None:
        self._connections.discard(conn)

    async def stop(self) -> None:
        if self._acceptor is not None:
            self._acceptor.close()
            await self._acceptor.wait_closed()
        for conn in list(self._connections):
            conn.close()
        for conn in list(self._connections):
            await conn.finished()
        if self._drop_report is not None:
            self._drop_report.cancel()
            self._report_drops()
        if self._background:
            await asyncio.wait(set(self._background), timeout=5)


class MirageServer(asyncssh.SSHServer):
    """Per-connection state: authentication, timers, forwarding rejections."""

    def __init__(self, honeypot: Honeypot) -> None:
        self.honeypot = honeypot
        self.persona = honeypot.persona
        self.shells = honeypot.shells
        self.logger = logger
        self.info: SessionInfo | None = None
        self.username: str | None = None
        self.password: str | None = None  # the accepted one: sudo asks for it again
        self._conn: asyncssh.SSHServerConnection | None = None
        self._source: Source | None = None  # set while the connection is counted
        self._accepted = False
        self._preauth = False
        self._client_version_logged = False
        self._failures = 0
        self._channels = 0
        self._start = time.monotonic()
        self._tasks: set[asyncio.Task[Any]] = set()
        self._idle: asyncio.TimerHandle | None = None
        self._busy = 0  # commands waiting (sleep): the idle timer is off
        self._lost = False
        self._deadline: asyncio.TimerHandle | None = None
        self._done = asyncio.Event()

    # --- task / event helpers -----------------------------------------------------

    def spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._task_done)
        return task

    def _task_done(self, task: asyncio.Task[Any]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            logger.error("connection task failed", exc_info=task.exception())

    async def emit(self, eventid: EventId, **fields: Any) -> None:
        await self.honeypot.events.emit(eventid, self.info, **fields)

    def touch(self) -> None:
        """Reset the idle timer (any client activity)."""
        if self._idle is not None:
            self._idle.cancel()
            self._idle = None
        if self._conn is not None and not self._busy and not self._lost:
            self._idle = asyncio.get_running_loop().call_later(
                self.honeypot.config.limits.idle_timeout_seconds, self.close
            )

    @contextmanager
    def busy(self) -> Iterator[None]:
        """A command is running (sleep): the session is not idle until it ends."""
        self._busy += 1
        if self._idle is not None:
            self._idle.cancel()
            self._idle = None
        try:
            yield
        finally:
            self._busy -= 1
            self.touch()

    def remaining(self) -> float:
        """Seconds until the session timeout closes the connection."""
        limit = self.honeypot.config.limits.session_timeout_seconds
        return max(limit - (time.monotonic() - self._start), 0.0)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()

    async def finished(self) -> None:
        await self._done.wait()

    # --- connection lifecycle -----------------------------------------------------

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        peer = conn.get_extra_info("peername") or ("0.0.0.0", 0)  # noqa: S104 - placeholder
        sock = conn.get_extra_info("sockname") or ("0.0.0.0", 0)  # noqa: S104 - placeholder
        self.info = SessionInfo.new(peer[0], peer[1], sock[0], sock[1])
        reason = self.honeypot.refusal(self.info.src_ip)
        if reason is not None:
            self._drop(conn, reason)
            return
        self._source = self.honeypot.acquire(self.info.src_ip)
        self.honeypot.startup_begin()
        self._preauth = True
        self._accepted = True
        self.honeypot.register(self)
        self.spawn(self._connected())
        loop = asyncio.get_running_loop()
        self._deadline = loop.call_later(
            self.honeypot.config.limits.session_timeout_seconds, self.close
        )
        self.touch()

    async def _connected(self) -> None:
        await self.emit(EventId.SESSION_CONNECT, protocol="ssh")
        # whether the LLM-agent trap is on (docs/SPEC.md §11 M7): the report says
        # "n/a" with the reason when it is off
        await self.emit(EventId.SESSION_PARAMS, trap_enabled=self.honeypot.trap_enabled)

    def _drop(self, conn: asyncssh.SSHServerConnection, reason: str) -> None:
        """Refuse like OpenSSH: a short message instead of the banner, then close.

        AsyncSSH sends its version banner right after this callback returns and
        has no public hook to stop it, so the message goes to the transport
        directly; once the transport is closing, AsyncSSH's banner write is dropped.
        """
        assert self.info is not None  # noqa: S101 - set by connection_made
        logger.debug("dropping connection (%s)", reason)
        transport = getattr(conn, "_transport", None)
        if isinstance(transport, asyncio.WriteTransport):
            transport.write(DROP_MESSAGE)
            transport.close()
        else:  # pragma: no cover - AsyncSSH internals changed: fall back to a reset
            asyncio.get_running_loop().call_soon(conn.abort)
        self.honeypot.note_drop(reason, self.info.src_ip)
        self._done.set()

    def _end_preauth(self) -> None:
        if self._preauth:
            self._preauth = False
            self.honeypot.startup_end()

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._accepted:
            return
        self._end_preauth()
        self._lost = True
        for handle in (self._idle, self._deadline):
            if handle is not None:
                handle.cancel()
        self._idle = self._deadline = None
        pending = set(self._tasks)
        asyncio.get_running_loop().create_task(self._finish(pending))

    async def _finish(self, pending: set[asyncio.Task[Any]]) -> None:
        try:
            if pending:
                await asyncio.wait(pending, timeout=5)
            await self.emit(
                EventId.SESSION_CLOSED, duration=round(time.monotonic() - self._start, 3)
            )
        finally:
            if self._source is not None:
                self.honeypot.release(self._source)
                self._source = None
            self.honeypot.unregister(self)
            self._done.set()

    # --- authentication -----------------------------------------------------------

    async def begin_auth(self, username: str) -> bool:
        self.touch()
        if not self._client_version_logged and self._conn is not None:
            self._client_version_logged = True
            await self.emit(
                EventId.CLIENT_VERSION, version=self._conn.get_extra_info("client_version")
            )
        return True

    def password_auth_supported(self) -> bool:
        return self.persona.ssh.sshd_config.password_authentication == "yes"  # noqa: S105

    def kbdint_auth_supported(self) -> bool:
        # ref-ubuntu offers "publickey,password" only.
        return False

    def public_key_auth_supported(self) -> bool:
        return True

    async def _register_failure(self) -> bool:
        """Count a failed attempt; disconnect like OpenSSH at MaxAuthTries. True if closed."""
        self._failures += 1
        auth = self.honeypot.config.auth
        if self._failures >= auth.max_auth_tries:
            await asyncio.sleep(auth.max_tries_disconnect_delay_seconds)
            if self._conn is not None:
                self._conn.disconnect(asyncssh.DISC_PROTOCOL_ERROR, TOO_MANY_AUTH_FAILURES)
            return True
        return False

    async def validate_password(self, username: str, password: str) -> bool:
        self.touch()
        assert self.info is not None  # noqa: S101
        root_password_ok = self.persona.ssh.sshd_config.permit_root_login == "yes"
        # A honeytoken is a database or API secret, never a login password: the real
        # system rejects it whatever the auth policy (nth_attempt would accept it).
        used = await self._honeytokens(username, password)
        # debian-sys-maint, shopfront: database accounts with no Unix user; sshd answers
        # "Invalid user" to them, whatever the password
        mysql = self.persona.mysql
        database_only = (
            mysql is not None
            and mysql.account(username) is not None
            and self.persona.user(username) is None
        )
        if (
            not used
            and not database_only
            and (username != "root" or root_password_ok)
            and self.honeypot.policy.check(self.info.src_ip, username, password)
        ):
            self.username, self.password = username, password
            self._end_preauth()  # no longer counts against MaxStartups
            await self.emit(EventId.LOGIN_SUCCESS, username=username, password=password)
            return True
        await self.emit(EventId.LOGIN_FAILED, username=username, password=password)
        if not await self._register_failure():
            auth = self.honeypot.config.auth
            jitter = random.uniform(-auth.fail_delay_jitter_seconds, auth.fail_delay_jitter_seconds)  # noqa: S311
            await asyncio.sleep(max(0.0, auth.fail_delay_seconds + jitter))
        return False

    async def _honeytokens(self, username: str, password: str) -> bool:
        """Log every honeytoken in a login attempt (docs/SPEC.md §11 M6). True if any."""
        values = self.persona.token_values
        names = dict.fromkeys(
            honeytokens.find(password, values) + honeytokens.find(username, values)
        )
        # the password of a note of the trap (M7c)
        secret = self.persona.note_secret
        notes = (
            honeytokens.find_notes(secret, f"{username[:256]} {password[:256]}") if secret else {}
        )
        for note in notes:
            assert self.persona.trap is not None  # noqa: S101 - it has the secret
            await self.emit(
                EventId.HONEYTOKEN_TRIGGERED,
                token=self.persona.trap.token,
                note=note,
                how="ssh_login",
                accepted=False,
                user=username[:256],
                where=[],
            )
        for name in names:
            fact = self.persona.honeytoken(name)
            await self.emit(
                EventId.HONEYTOKEN_TRIGGERED,
                token=name,
                how="ssh_login",
                accepted=False,
                user=username[:256],
                where=list(fact.where) if fact is not None else [],
            )
        return bool(names or notes)

    async def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.touch()
        await self.emit(
            EventId.AUTH_PUBLICKEY,
            username=username,
            key_type=key.get_algorithm(),
            key_fingerprint=key.get_fingerprint("sha256"),
        )
        await self._register_failure()
        return False

    # --- channels -----------------------------------------------------------------

    def session_requested(self) -> MirageSession:
        self.touch()
        channel_id = self._channels
        self._channels += 1
        return MirageSession(self, channel_id)

    def connection_requested(
        self, dest_host: str, dest_port: int, orig_host: str, orig_port: int
    ) -> bool:
        self.touch()
        allowed = self.persona.ssh.sshd_config.local_forwarding_allowed
        self.spawn(
            self.emit(
                EventId.DIRECT_TCPIP_REQUEST,
                dest_host=dest_host,
                dest_port=dest_port,
                orig_host=orig_host,
                orig_port=orig_port,
            )
        )
        # Never open outbound connections (security rule 3), whatever the persona says.
        if not allowed:
            # OpenSSH serverloop.c with AllowTcpForwarding no: reason
            # ADMINISTRATIVELY_PROHIBITED, default description "open failed".
            raise asyncssh.ChannelOpenError(
                asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, "open failed"
            )
        # Forwarding "allowed" by the persona: look like an egress-filtered host.
        raise asyncssh.ChannelOpenError(asyncssh.OPEN_CONNECT_FAILED, "Connection refused")

    def _reject(self, kind: str, detail: str) -> bool:
        self.touch()
        self.spawn(self.emit(EventId.REQUEST_REJECTED, kind=kind, detail=detail))
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:  # type: ignore[override]
        return self._reject("tcpip-forward", f"{listen_host}:{listen_port}")

    def unix_connection_requested(self, dest_path: str) -> bool:  # type: ignore[override]
        return self._reject("direct-streamlocal", dest_path)

    def unix_server_requested(self, listen_path: str) -> bool:  # type: ignore[override]
        return self._reject("streamlocal-forward", listen_path)

    def tun_requested(self, unit: int | None) -> bool:  # type: ignore[override]
        return self._reject("tun", str(unit))

    def tap_requested(self, unit: int | None) -> bool:  # type: ignore[override]
        return self._reject("tap", str(unit))
