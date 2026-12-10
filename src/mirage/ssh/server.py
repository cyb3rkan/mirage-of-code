"""The SSH honeypot server (docs/SPEC.md §5.1).

:class:`Honeypot` owns the listener and shared state; :class:`MirageServer`
is created by AsyncSSH for every TCP connection (one session = one connection).
"""

from __future__ import annotations

import asyncio
import logging
import random
import time
from collections.abc import Coroutine
from typing import Any

import asyncssh

from mirage.config import MirageConfig
from mirage.models import EventId, SessionInfo
from mirage.persona.loader import Persona
from mirage.ssh.algorithms import AlgorithmPlan, plan_algorithms, restrict_host_keypairs
from mirage.ssh.auth import AuthPolicy
from mirage.ssh.commands import CommandHandler
from mirage.ssh.hostkeys import load_or_create_host_keys
from mirage.ssh.session import MirageSession
from mirage.storage.events import EventLog

logger = logging.getLogger(__name__)

TOO_MANY_AUTH_FAILURES = "Too many authentication failures"


class FingerprintError(RuntimeError):
    """The persona's SSH fingerprint cannot be reproduced on this host."""


class Honeypot:
    def __init__(
        self,
        config: MirageConfig,
        persona: Persona,
        events: EventLog,
        handler: CommandHandler,
    ) -> None:
        self.config = config
        self.persona = persona
        self.events = events
        self.handler = handler
        self.policy = AuthPolicy.from_config(config.auth)
        self.plan: AlgorithmPlan = plan_algorithms(persona.ssh)
        self._active = 0
        self._acceptor: asyncssh.SSHAcceptor | None = None
        self._connections: set[MirageServer] = set()

    @property
    def active_connections(self) -> int:
        return self._active

    def try_acquire(self) -> bool:
        if self._active >= self.config.limits.max_connections:
            return False
        self._active += 1
        return True

    def release(self) -> None:
        self._active = max(0, self._active - 1)

    async def start(self) -> asyncssh.SSHAcceptor:
        if self.plan.dropped and self.config.server.strict_fingerprint:
            missing = "; ".join(f"{k}: {', '.join(v)}" for k, v in self.plan.dropped.items())
            raise FingerprintError(
                f"persona algorithms not available ({missing}); install liboqs/libnettle "
                "(docs/deploy.md) or set server.strict_fingerprint: false"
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


class MirageServer(asyncssh.SSHServer):
    """Per-connection state: authentication, timers, forwarding rejections."""

    def __init__(self, honeypot: Honeypot) -> None:
        self.honeypot = honeypot
        self.persona = honeypot.persona
        self.handler = honeypot.handler
        self.logger = logger
        self.info: SessionInfo | None = None
        self.username: str | None = None
        self._conn: asyncssh.SSHServerConnection | None = None
        self._accepted = False
        self._client_version_logged = False
        self._failures = 0
        self._channels = 0
        self._start = time.monotonic()
        self._tasks: set[asyncio.Task[Any]] = set()
        self._idle: asyncio.TimerHandle | None = None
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
        if self._conn is not None:
            self._idle = asyncio.get_running_loop().call_later(
                self.honeypot.config.limits.idle_timeout_seconds, self.close
            )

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
        if not self.honeypot.try_acquire():
            logger.warning("connection limit reached, rejecting %s:%s", peer[0], peer[1])
            asyncio.get_running_loop().call_soon(conn.abort)
            self._done.set()
            return
        self._accepted = True
        self.honeypot.register(self)
        self.spawn(self.emit(EventId.SESSION_CONNECT, protocol="ssh"))
        loop = asyncio.get_running_loop()
        self._deadline = loop.call_later(
            self.honeypot.config.limits.session_timeout_seconds, self.close
        )
        self.touch()

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._accepted:
            return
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
            self.honeypot.release()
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
        if (username != "root" or root_password_ok) and self.honeypot.policy.check(
            self.info.src_ip, username, password
        ):
            self.username = username
            await self.emit(EventId.LOGIN_SUCCESS, username=username, password=password)
            return True
        await self.emit(EventId.LOGIN_FAILED, username=username, password=password)
        if not await self._register_failure():
            auth = self.honeypot.config.auth
            jitter = random.uniform(-auth.fail_delay_jitter_seconds, auth.fail_delay_jitter_seconds)  # noqa: S311
            await asyncio.sleep(max(0.0, auth.fail_delay_seconds + jitter))
        return False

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
