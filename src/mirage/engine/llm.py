"""The LLM fallback (docs/SPEC.md §5.3.4, §5.4): the last resort for a program that
exists in the persona but has no prepared output or handler for its arguments.

The model sits behind :class:`LLMBackend` (Ollama in production, ``FakeLLM`` in the
tests). Everything around it lives here and is backend independent: one call at a
time (a fair queue, :class:`ModelQueue`; waiting counts toward the timeout), a per-call
timeout, call and token budgets per session and per source address (mirage.sources), a
limit on the calls an input line causes, a per-session cache (same user, cwd and command -> same
answer), and the line filter (mirage.engine.llmfilter) that every line passes before
it reaches the attacker's terminal.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Coroutine, Mapping, Sequence
from contextlib import aclosing
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from mirage.engine import prompts
from mirage.engine.llmfilter import Blocked, LineFilter
from mirage.engine.state import Out
from mirage.models import STDERR, STDOUT, WATCH, EventId, Interrupted, Sink
from mirage.sources import LLMCharge, Source, SourceTable

if TYPE_CHECKING:
    from mirage.config import LLMConfig
    from mirage.engine.llmstate import Snapshot
    from mirage.engine.state import ShellState
    from mirage.persona.loader import Persona

Message = Mapping[str, str]  # {"role": "system" | "user" | "assistant", "content": ...}


class LLMError(Exception):
    """The backend failed (unreachable, HTTP error, malformed stream, model error)."""


@dataclass(slots=True)
class Usage:
    """Token counts of one call, filled in by the backend when the stream ends."""

    prompt_tokens: int = 0  # the whole prompt (Ollama prompt_eval_count)
    cached_tokens: int = 0  # of which came from the prompt cache, if reported
    completion_tokens: int = 0  # generated (Ollama eval_count)
    done_reason: str = ""  # "stop", "length", ...

    @property
    def evaluated_prompt_tokens(self) -> int:
        """Prompt tokens the model had to process (not served from its cache)."""
        return max(self.prompt_tokens - self.cached_tokens, 0)


class LLMBackend(Protocol):
    """A chat model that streams its answer."""

    model: str

    def stream(
        self, messages: Sequence[Message], *, max_tokens: int, usage: Usage | None = None
    ) -> AsyncIterator[str]:
        """Yield the answer's text as it is generated. ``usage`` (if given) is filled in
        when the stream ends normally. Raises :class:`LLMError` on failure. Closing the
        iterator early (``aclose``) must release the underlying request."""
        ...

    async def aclose(self) -> None:
        """Release connections."""
        ...


# --- the service: guardrails around the backend ------------------------------------------

_log = logging.getLogger(__name__)
MAX_NESTED_CALLS = 1  # model calls per input line made by the model's own text (L5)
TOKEN_CHARS = 4  # rough characters per token, for calls whose usage never arrived


async def until_interrupted(work: Coroutine[Any, Any, None], terminal: Sink | None) -> None:
    """Run ``work`` while the terminal watches for Ctrl+C (models.WATCH).

    On Ctrl+C the work is cancelled (an open stream closes through its ``aclosing``)
    and :class:`Interrupted` is raised once it has stopped. A watch that ends without
    Ctrl+C (no PTY, a sink that does not watch) leaves the work running to its end.
    """
    if terminal is None:
        await work
        return
    task = asyncio.ensure_future(work)
    watch: asyncio.Future[None] | None = None
    try:
        watch = asyncio.ensure_future(terminal(WATCH, ""))
        await asyncio.wait((task, watch), return_when=asyncio.FIRST_COMPLETED)
        if not task.done() and watch.exception() is None:
            await task
    finally:
        both = [task] if watch is None else [task, watch]
        for future in both:
            future.cancel()
        await _settle(both)  # the stream is closed before anything goes on
    error = None if watch.cancelled() else watch.exception()
    if error is not None:
        # the work's own error (a blocked answer) stays visible as the cause
        cause = None if task.cancelled() else task.exception()
        raise error from cause
    task.result()


async def _settle(futures: list[asyncio.Future[None]]) -> None:
    """Wait until every future is done, even if the caller is cancelled again
    meanwhile (a disconnect during shutdown): no task outlives the call."""
    cancelled = False
    while not all(f.done() for f in futures):
        try:
            await asyncio.wait(futures)
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError


class Ticket:
    """A place in the :class:`ModelQueue`: granted when ``turn`` has a result."""

    def __init__(self, queue: ModelQueue, source: Source, turn: asyncio.Future[None]) -> None:
        self._queue = queue
        self.source = source
        self.turn = turn
        self._closed = False

    @property
    def granted(self) -> bool:
        return self.turn.done() and not self.turn.cancelled()

    def close(self) -> None:
        """Leave the queue, or give the model to the next one. Safe to call twice."""
        if not self._closed:
            self._closed = True
            self._queue.leave(self)


class ModelQueue:
    """Who uses the model next. One source address cannot hold the others up: it may
    have few calls waiting, and the source served longest ago goes first, so a newcomer
    waits for the running call only, not for a flooder's next one (L6)."""

    def __init__(self, slots: int, max_waiting: int, max_waiting_per_source: int) -> None:
        self._free = slots
        self._max_waiting = max_waiting
        self._max_per_source = max_waiting_per_source
        self._waiting: list[Ticket] = []  # in order of arrival
        self._turn = 0

    def enter(self, source: Source) -> Ticket | None:
        """A ticket (already granted if the model is free), or None: too many wait."""
        if not source.llm_served:
            # just before the running call: ahead of its source's next one, but behind
            # everyone who already waits (or newcomers could starve a returning source)
            source.llm_served = self._turn - 0.5
        ticket = Ticket(self, source, asyncio.get_running_loop().create_future())
        if self._free > 0:
            self._free -= 1
            self._grant(ticket)
        else:
            mine = sum(t.source is source for t in self._waiting)
            if len(self._waiting) >= self._max_waiting or mine >= self._max_per_source:
                return None
            self._waiting.append(ticket)
        source.llm_queued += 1
        return ticket

    def _grant(self, ticket: Ticket) -> None:
        self._turn += 1
        ticket.source.llm_served = self._turn
        ticket.turn.set_result(None)

    def leave(self, ticket: Ticket) -> None:
        ticket.source.llm_queued -= 1
        if not ticket.granted:
            self._waiting.remove(ticket)
            return
        # a cancelled waiter (timeout, Ctrl+C) has not left yet: it gets no turn
        ready = [t for t in self._waiting if not t.turn.done()]
        if not ready:
            self._free += 1
            return
        following = min(ready, key=lambda t: t.source.llm_served)
        self._waiting.remove(following)
        self._grant(following)


@dataclass(frozen=True, slots=True)
class Answer:
    """A shown answer, replayed for the same command (docs/SPEC.md §5.3.2 step 6)."""

    chunks: tuple[tuple[int, str], ...]
    status: int


@dataclass
class LLMSession:
    """One connection's LLM state: budgets, cache, the answers so far (prompt history)."""

    history_turns: int
    address: str = ""  # the source address its calls are also charged to
    calls: int = 0
    tokens: int = 0
    cache: dict[tuple[str, str, str, str], Answer] = field(default_factory=dict)
    history: deque[tuple[str, str]] = field(init=False)
    refused: set[str] = field(default_factory=set)  # budget reasons already logged

    def __post_init__(self) -> None:
        self.history = deque(maxlen=self.history_turns)


@dataclass(frozen=True, slots=True)
class Request:
    """One command for the LLM, with what the prompt says about the session."""

    command: str  # the command line as the prompt shows it
    program: str  # the name it was run as (its error lines go to stderr)
    user: str
    uid: int
    cwd: str
    now: float
    stopped: tuple[str, ...] = ()  # units / daemons the session stopped
    changed: tuple[tuple[str, bool], ...] = ()  # (path, deleted)
    snapshot: Snapshot | None = None


class LLMService:
    """Process-wide: one backend, one queue; per-connection state in :class:`LLMSession`."""

    def __init__(
        self,
        backend: LLMBackend,
        config: LLMConfig,
        persona: Persona,
        *,
        sources: SourceTable | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if config.canary is None:
            raise ValueError("the LLM needs a canary (llm.canary)")
        self.backend = backend
        self.config = config
        self.canary = config.canary.get_secret_value()
        self.prefix = prompts.prefix_messages(persona, self.canary)
        # lines of the system prompt the model must not echo back (M3b review)
        self._prompt_lines = prompts.prompt_lines(self.prefix[0]["content"])
        self.sources = sources if sources is not None else SourceTable()
        self.queue = ModelQueue(
            config.max_concurrent_calls, config.max_queue, config.source_max_queue
        )
        self._monotonic = monotonic

    def new_session(self, address: str = "") -> LLMSession:
        return LLMSession(self.config.history_turns, address)

    async def warmup(self) -> bool:
        """Load the model and evaluate the fixed prefix once (on a CPU the first prefill
        takes seconds). Not queued: it runs before the server accepts connections.
        Errors are only logged."""
        messages = [*self.prefix, {"role": "user", "content": prompts.COMMAND_PREFIX + "true"}]
        try:
            async with (
                asyncio.timeout(max(self.config.timeout_seconds * 6, 120)),
                aclosing(self.backend.stream(messages, max_tokens=1)) as chunks,
            ):
                async for _ in chunks:
                    pass
        except Exception as exc:  # a failed warm-up only makes the first call slow
            _log.warning("LLM warm-up failed: %s", exc)
            return False
        return True

    def messages(self, session: LLMSession, request: Request) -> list[Message]:
        return [*self.prefix, *prompts.history_messages(session.history), self._last(request)]

    def _last(self, request: Request) -> Message:
        return prompts.command_message(
            now=request.now,
            user=request.user,
            uid=request.uid,
            cwd=request.cwd,
            command=request.command,
            stopped=request.stopped,
            changed=request.changed,
            snapshot=request.snapshot.text if request.snapshot else None,
        )

    async def answer(
        self,
        state: ShellState,
        session: LLMSession,
        request: Request,
        out: Out,
        *,
        nested: bool = False,
    ) -> int | None:
        """Answer ``request`` into ``out``, line by line. None: the LLM was not asked
        (a budget is used up, too many calls wait); the caller shows nothing.
        ``nested``: the command comes from the model's own text (``apt list | sh``)."""
        # the snapshot is part of the key: a STATE answer is replayed only while the
        # state it was checked against is unchanged (M3b review)
        key = (
            request.user,
            request.cwd,
            request.command,
            request.snapshot.text if request.snapshot else "",
        )
        cached = session.cache.get(key)
        if cached is not None:
            for fd, text in cached.chunks:
                out.write(fd, text)
            await out.flush()
            state.emit(
                EventId.LLM_CALL,
                model=self.backend.model,
                cached=True,
                outcome="cache",
                prompt_tokens=0,
                completion_tokens=0,
                latency_ms=0,
                ttft_ms=None,
            )
            return cached.status
        source = self.sources.get(session.address)
        now = self._monotonic()
        # line limits and a full queue are logged once per line, a budget once per session
        reason = self._line_refusal(state, nested)
        logged = state.llm_refused
        if reason is None:
            reason = self._budget_refusal(session, source, now)
            logged = session.refused
        ticket = self.queue.enter(source) if reason is None else None
        if ticket is None:
            if reason is None:
                reason, logged = "queue_full", state.llm_refused
            if reason not in logged:
                logged.add(reason)
                state.emit(EventId.LLM_BLOCKED, reason=reason)
            return None
        try:
            session.calls += 1
            state.llm_calls += 1
            state.llm_nested += nested
            charge = LLMCharge(now)
            source.llm_calls.append(charge)
            return await self._call(state, session, request, out, key, ticket, charge)
        finally:
            ticket.close()

    def _line_refusal(self, state: ShellState, nested: bool) -> str | None:
        if nested and state.llm_nested >= MAX_NESTED_CALLS:
            return "nested"
        return "line_calls" if state.llm_calls >= self.config.line_call_budget else None

    def _budget_refusal(self, session: LLMSession, source: Source, now: float) -> str | None:
        cfg = self.config
        if session.calls >= cfg.session_call_budget:
            return "budget_calls"
        if session.tokens >= cfg.session_token_budget:
            return "budget_tokens"
        calls, tokens = source.llm_usage(now, cfg.source_window_seconds)
        if calls >= cfg.source_call_budget:
            return "source_calls"
        return "source_tokens" if tokens >= cfg.source_token_budget else None

    async def _call(
        self,
        state: ShellState,
        session: LLMSession,
        request: Request,
        out: Out,
        key: tuple[str, str, str, str],
        ticket: Ticket,
        charge: LLMCharge,
    ) -> int:
        cfg = self.config
        usage = Usage()
        last = self._last(request)
        echo = prompts.echo_check(self._prompt_lines | prompts.prompt_lines(last["content"]))
        checks = [echo, *(request.snapshot.checks if request.snapshot else ())]
        line_filter = LineFilter(
            canary=self.canary,
            command=request.command,
            flush_chars=cfg.stream_flush_chars,
            checks=checks,
        )
        shown: list[tuple[int, str]] = []
        at_line_start = True
        stderr_line = False
        error_prefix = f"{request.program}: "
        start = self._monotonic()
        acquired: float | None = None  # the model: queued behind another session
        first: float | None = None
        received = 0  # characters generated (shown or not): the budget's fallback
        outcome = "ok"

        async def show(pieces: list[str]) -> None:
            nonlocal at_line_start, stderr_line
            for piece in pieces:
                if at_line_start:
                    stderr_line = piece.startswith(error_prefix)
                fd = STDERR if stderr_line else STDOUT
                out.write(fd, piece)
                shown.append((fd, piece))
                at_line_start = piece.endswith("\n")
            if pieces:
                await out.flush()

        messages = [*self.prefix, *prompts.history_messages(session.history), last]
        # what a stopped call still cost: the uncached part of the prompt was read
        prompt = -(-sum(len(m["content"]) for m in messages[len(self.prefix) :]) // TOKEN_CHARS)

        async def generate() -> None:
            nonlocal acquired, first, received
            async with asyncio.timeout(cfg.timeout_seconds):
                await ticket.turn
                acquired = self._monotonic()
                async with aclosing(
                    self.backend.stream(messages, max_tokens=cfg.num_predict, usage=usage)
                ) as chunks:
                    async for chunk in chunks:
                        received += len(chunk)
                        if first is None and chunk:
                            first = self._monotonic()
                        await show(line_filter.feed(chunk))
                        if line_filter.done:
                            break
                ticket.close()  # the next one may start
                if usage.done_reason == "length":
                    line_filter.discard()  # cut by num_predict: no half last line
                await show(line_filter.finish())

        try:
            await until_interrupted(generate(), state.terminal)
        except Interrupted as exc:
            # Ctrl+C: the stream is closed (aclosing) and the queue moves on. What
            # was shown stays on the screen, but a killed command is not an answer:
            # nothing is cached or kept in the prompt history.
            if isinstance(exc.__cause__, Blocked):  # blocked in the same moment
                state.emit(EventId.LLM_BLOCKED, reason=exc.__cause__.reason)
            self._record(
                state,
                session,
                usage,
                received,
                "interrupted",
                start,
                acquired,
                first,
                charge,
                prompt,
            )
            raise
        except TimeoutError:
            outcome = "timeout"
        except Blocked as exc:
            outcome = "blocked"
            state.emit(EventId.LLM_BLOCKED, reason=exc.reason)
        except LLMError as exc:
            outcome = "error"
            _log.warning("LLM call failed: %s", exc)
        except BaseException:
            # the client went away (cancelled) or the output failed: still count the
            # call and log it, then let the exception go on
            self._record(
                state, session, usage, received, "cancelled", start, acquired, first, charge, prompt
            )
            raise
        self._record(
            state, session, usage, received, outcome, start, acquired, first, charge, prompt
        )
        if outcome != "ok" and shown and not at_line_start:
            fd = shown[-1][0]
            out.write(fd, "\n")  # the cut line still ends (the prompt starts on a new line)
            shown.append((fd, "\n"))
            await out.flush()
        text = "".join(t for _, t in shown)
        status = 1 if shown and shown[0][0] == STDERR else 0
        if outcome == "ok" or (outcome == "timeout" and shown):
            # the same command shows the same answer again, a cut one included
            session.cache[key] = Answer(tuple(shown), status)
            session.history.append((request.command, text))
        return status

    def _record(
        self,
        state: ShellState,
        session: LLMSession,
        usage: Usage,
        received: int,
        outcome: str,
        start: float,
        acquired: float | None,
        first: float | None,
        charge: LLMCharge,
        prompt_estimate: int = 0,
    ) -> None:
        """Charge the session's and the source's budget; log the call (``mirage.llm.call``).

        A call stopped mid-stream (Ctrl+C, a disconnect, a blocked line) never gets the
        model's usage: once the model answered, it read the prompt, so its uncached part is charged
        from ``prompt_estimate`` (Ctrl+C after the first line is no free call)."""
        generated = usage.completion_tokens or -(-received // TOKEN_CHARS)
        if outcome == "ok":
            read = usage.evaluated_prompt_tokens
        elif first is not None:
            read = usage.evaluated_prompt_tokens or prompt_estimate
        else:
            read = 0
        session.tokens += generated + read
        charge.tokens += generated + read
        state.emit(
            EventId.LLM_CALL,
            model=self.backend.model,
            cached=False,
            outcome=outcome,
            prompt_tokens=usage.prompt_tokens,
            cached_prompt_tokens=usage.cached_tokens,
            completion_tokens=usage.completion_tokens,
            latency_ms=round((self._monotonic() - start) * 1000),
            # from the model's start (after the queue), as in docs/bench/
            ttft_ms=None if first is None or acquired is None else round((first - acquired) * 1000),
            wait_ms=None if acquired is None else round((acquired - start) * 1000),
        )
