"""Test doubles: FakeLLM implements mirage.engine.llm.LLMBackend without Ollama."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Sequence

from mirage.engine.llm import LLMError, Message, Usage
from mirage.engine.prompts import COMMAND_PREFIX

Reply = str | list[str] | Exception


class FakeLLM:
    """Streams scripted replies.

    ``replies`` maps a command (the text after "Command: " in the last message) to a
    reply: a string (streamed in ``chunk``-sized pieces), a list of pieces, or an
    exception to raise. ``default`` answers everything else. ``delay`` sleeps before
    each piece; ``gate`` (an Event) is awaited before the first piece, so a test can
    hold a call open. ``hang_after`` pieces, the stream stops forever (timeouts).
    """

    model = "fake-llm"

    def __init__(
        self,
        replies: dict[str, Reply] | None = None,
        *,
        default: Reply = "",
        chunk: int = 7,
        delay: float = 0.0,
        gate: asyncio.Event | None = None,
        hang_after: int | None = None,
        usage: Callable[[list[Message]], Usage] | None = None,
    ) -> None:
        self.replies = replies or {}
        self.default = default
        self.chunk = chunk
        self.delay = delay
        self.gate = gate
        self.hang_after = hang_after
        self._usage = usage
        self.calls: list[list[Message]] = []
        self.active = 0
        self.max_active = 0
        self.closed = 0  # streams closed (normally or early)

    @staticmethod
    def command_of(messages: Sequence[Message]) -> str:
        last = messages[-1]["content"]
        return last.rsplit("\n", 1)[-1].removeprefix(COMMAND_PREFIX)

    async def stream(
        self, messages: Sequence[Message], *, max_tokens: int, usage: Usage | None = None
    ) -> AsyncIterator[str]:
        self.calls.append(list(messages))
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            reply = self.replies.get(self.command_of(messages), self.default)
            if isinstance(reply, Exception):
                raise reply
            pieces = (
                reply
                if isinstance(reply, list)
                else [reply[i : i + self.chunk] for i in range(0, len(reply), self.chunk)]
            )
            if self.gate is not None:
                await self.gate.wait()
            for index, piece in enumerate(pieces):
                if self.hang_after is not None and index >= self.hang_after:
                    await asyncio.Event().wait()
                if self.delay:
                    await asyncio.sleep(self.delay)
                yield piece
            if usage is not None:
                filled = self._usage(list(messages)) if self._usage else None
                if filled is None:
                    text = "".join(pieces)
                    filled = Usage(
                        prompt_tokens=100,
                        cached_tokens=60,
                        completion_tokens=max(1, len(text) // 4),
                        done_reason="stop",
                    )
                usage.prompt_tokens = filled.prompt_tokens
                usage.cached_tokens = filled.cached_tokens
                usage.completion_tokens = filled.completion_tokens
                usage.done_reason = filled.done_reason
        finally:
            self.active -= 1
            self.closed += 1

    async def aclose(self) -> None:
        pass


__all__ = ["FakeLLM", "LLMError"]
