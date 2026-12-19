"""The LLM fallback (docs/SPEC.md §5.3.4, §5.4): the last resort for a program that
exists in the persona but has no prepared output or handler for its arguments.

The model sits behind :class:`LLMBackend` (Ollama in production, ``FakeLLM`` in the
tests). Everything around it lives here and is backend independent: one call at a
time (a semaphore; waiting counts toward the timeout), a per-call timeout, per-session
call and token budgets, a per-session cache (same user, cwd and command -> same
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


@dataclass(frozen=True, slots=True)
class Answer:
    """A shown answer, replayed for the same command (docs/SPEC.md §5.3.2 step 6)."""

    chunks: tuple[tuple[int, str], ...]
    status: int


@dataclass
class LLMSession:
    """One shell's LLM state: budgets, cache, the answers so far (prompt history)."""

    history_turns: int
    calls: int = 0
    tokens: int = 0
    cache: dict[tuple[str, str, str, str], Answer] = field(default_factory=dict)
    history: deque[tuple[str, str]] = field(init=False)
    budget_logged: bool = False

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
    """Process-wide: one backend, one semaphore; per-shell state in :class:`LLMSession`."""

    def __init__(
        self,
        backend: LLMBackend,
        config: LLMConfig,
        persona: Persona,
        *,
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
        self._semaphore = asyncio.Semaphore(config.max_concurrent_calls)
        self._monotonic = monotonic

    def new_session(self) -> LLMSession:
        return LLMSession(self.config.history_turns)

    async def warmup(self) -> bool:
        """Load the model and evaluate the fixed prefix once, before any attacker waits
        for it (on a CPU the first prefill takes seconds). Errors are only logged."""
        messages = [*self.prefix, {"role": "user", "content": prompts.COMMAND_PREFIX + "true"}]
        try:
            async with asyncio.timeout(max(self.config.timeout_seconds * 6, 120)):
                async with (
                    self._semaphore,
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
        self, state: ShellState, session: LLMSession, request: Request, out: Out
    ) -> int | None:
        """Answer ``request`` into ``out``, line by line. None: the LLM was not asked
        (budget used up); the caller shows nothing (route pending)."""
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
        cfg = self.config
        reason = None
        if session.calls >= cfg.session_call_budget:
            reason = "budget_calls"
        elif session.tokens >= cfg.session_token_budget:
            reason = "budget_tokens"
        if reason is not None:
            if not session.budget_logged:
                session.budget_logged = True
                state.emit(EventId.LLM_BLOCKED, reason=reason)
            return None
        session.calls += 1
        return await self._call(state, session, request, out, key)

    async def _call(
        self,
        state: ShellState,
        session: LLMSession,
        request: Request,
        out: Out,
        key: tuple[str, str, str, str],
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
        acquired: float | None = None  # the semaphore: queued behind another session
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
                async with self._semaphore:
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
                    if usage.done_reason == "length":
                        line_filter.discard()  # cut by num_predict: no half last line
                    await show(line_filter.finish())

        try:
            await until_interrupted(generate(), state.terminal)
        except Interrupted as exc:
            # Ctrl+C: the stream is closed (aclosing) and the semaphore released. What
            # was shown stays on the screen, but a killed command is not an answer:
            # nothing is cached or kept in the prompt history.
            if isinstance(exc.__cause__, Blocked):  # blocked in the same moment
                state.emit(EventId.LLM_BLOCKED, reason=exc.__cause__.reason)
            self._record(
                state, session, usage, received, "interrupted", start, acquired, first, prompt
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
                state, session, usage, received, "cancelled", start, acquired, first, prompt
            )
            raise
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
        self._record(state, session, usage, received, outcome, start, acquired, first)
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
        prompt_estimate: int = 0,
    ) -> None:
        """Charge the session's token budget and log the call (``mirage.llm.call``).

        A call stopped mid-stream (Ctrl+C, a disconnect) never gets the model's usage:
        once the model answered, it read the prompt, so its uncached part is charged
        from ``prompt_estimate`` (Ctrl+C after the first line is no free call)."""
        generated = usage.completion_tokens or -(-received // TOKEN_CHARS)
        if outcome in ("ok", "timeout"):
            read = usage.evaluated_prompt_tokens
        elif first is not None:
            read = usage.evaluated_prompt_tokens or prompt_estimate
        else:
            read = 0
        session.tokens += generated + read
        state.emit(
            EventId.LLM_CALL,
            model=self.backend.model,
            cached=False,
            outcome=outcome,
            prompt_tokens=usage.prompt_tokens,
            cached_prompt_tokens=usage.cached_tokens,
            completion_tokens=usage.completion_tokens,
            latency_ms=round((self._monotonic() - start) * 1000),
            # from the model's start (after the semaphore), as in docs/bench/
            ttft_ms=None if first is None or acquired is None else round((first - acquired) * 1000),
            wait_ms=None if acquired is None else round((acquired - start) * 1000),
        )
