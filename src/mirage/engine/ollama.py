"""The production :class:`~mirage.engine.llm.LLMBackend`: Ollama's native ``/api/chat``
(docs/SPEC.md §5.3.4).

Async only (``httpx2.AsyncClient``): a synchronous client would block the event loop and
freeze every SSH session while the model generates. One client per backend, reused
across calls. The response is NDJSON: one JSON object per line, the last one has
``"done": true`` and the token counts (https://docs.ollama.com/api/chat). An error after
the stream has started arrives as ``{"error": ...}`` with the status left at 200, and a
stream that ends without ``done`` is incomplete (https://docs.ollama.com/api/errors).

Prompts and answers contain attacker input: they are never logged here, only sizes and
timings at debug level.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import AsyncIterator, Sequence
from contextlib import aclosing
from typing import TYPE_CHECKING, Any

import httpx2

from mirage.engine.llm import LLMError, Message, Usage

if TYPE_CHECKING:
    from mirage.config import LLMConfig

log = logging.getLogger(__name__)

MAX_LINE_CHARS = 1024 * 1024  # one NDJSON object; Ollama's are a few hundred bytes
MAX_ERROR_BODY_BYTES = 2048  # read at most this much of a non-200 body
MAX_ERROR_TEXT = 200  # characters of an error text kept in LLMError
CONNECT_TIMEOUT = 5.0  # Ollama is local: a slow connect means it is down


class OllamaBackend:
    """LLMBackend over Ollama's native /api/chat (docs/SPEC.md §5.3.4)."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        num_ctx: int,
        temperature: float,
        keep_alive: str,
        think: bool,
        timeout: float,
        client: httpx2.AsyncClient | None = None,
    ) -> None:
        self.model = model
        self._url = f"{base_url.rstrip('/')}/api/chat"
        self._num_ctx = num_ctx
        self._temperature = temperature
        self._keep_alive = keep_alive
        self._think = think
        # Also passed per request, so it applies to an injected client too. The caller
        # wraps each call in asyncio.timeout; this is the second line of defence.
        self._timeout = httpx2.Timeout(timeout, connect=min(CONNECT_TIMEOUT, timeout))
        self._owns_client = client is None
        # trust_env=False: no proxy from the environment; the prompt (attacker input)
        # goes straight to the configured Ollama URL and nowhere else.
        self._client = client or httpx2.AsyncClient(timeout=self._timeout, trust_env=False)

    @classmethod
    def from_config(cls, cfg: LLMConfig) -> OllamaBackend:
        if cfg.model is None:
            raise ValueError("llm.model is not set; the LLM fallback is disabled")
        return cls(
            base_url=cfg.base_url,
            model=cfg.model,
            num_ctx=cfg.num_ctx,
            temperature=cfg.temperature,
            keep_alive=cfg.keep_alive,
            think=cfg.think,
            timeout=cfg.timeout_seconds,
        )

    def _payload(self, messages: Sequence[Message], max_tokens: int) -> dict[str, Any]:
        return {
            "model": self.model,
            "messages": [dict(m) for m in messages],
            "stream": True,
            # Always sent, as scripts/bench_llm.py does. Ollama rejects only think=true
            # (or a level) for a model without the thinking capability (HTTP 400
            # "... does not support thinking"); think=false is accepted by every model,
            # including qwen2.5-coder (docs/bench/results.csv). Without it, a thinking
            # model like qwen3 would use its default and think first.
            "think": self._think,
            "keep_alive": self._keep_alive,
            "options": {
                "num_ctx": self._num_ctx,
                "num_predict": max_tokens,
                "temperature": self._temperature,
            },
        }

    async def stream(
        self, messages: Sequence[Message], *, max_tokens: int, usage: Usage | None = None
    ) -> AsyncIterator[str]:
        """Yield the answer's content as Ollama streams it; ``thinking`` is never
        yielded. Fills ``usage`` from the final object. Closing the iterator early
        closes the HTTP response (the ``async with`` below exits)."""
        payload = self._payload(messages, max_tokens)
        start = time.perf_counter()
        chars = 0
        try:
            async with self._client.stream(
                "POST", self._url, json=payload, timeout=self._timeout
            ) as response:
                if response.status_code != 200:
                    raise LLMError(await _http_error(response))
                lines = response.aiter_lines(max_line_length=MAX_LINE_CHARS)
                async with aclosing(lines):
                    async for line in lines:
                        if not line.strip():
                            continue
                        chunk = _parse_line(line)
                        content = _content(chunk)
                        if content:
                            chars += len(content)
                            yield content
                        if chunk.get("done") is True:
                            if usage is not None:
                                _fill_usage(usage, chunk)
                            log.debug(
                                "ollama call done: %d chars in %.2fs, done_reason=%r",
                                chars,
                                time.perf_counter() - start,
                                chunk.get("done_reason"),
                            )
                            return
                raise LLMError("stream ended early")
        except TimeoutError:
            raise  # the caller's asyncio.timeout (TimeoutError is an OSError)
        except (httpx2.HTTPError, OSError) as exc:
            raise LLMError(f"ollama request failed: {type(exc).__name__}: {exc}") from exc

    async def aclose(self) -> None:
        """Close the HTTP client, but only if this backend created it."""
        if self._owns_client:
            await self._client.aclose()


def _parse_line(line: str) -> dict[str, Any]:
    if len(line) > MAX_LINE_CHARS:  # aiter_lines enforces it too
        raise LLMError("stream line too long")
    try:
        chunk = json.loads(line)
    except json.JSONDecodeError as exc:
        raise LLMError("malformed stream line (not JSON)") from exc
    if not isinstance(chunk, dict):
        raise LLMError("malformed stream line (not an object)")
    if "error" in chunk:
        raise LLMError(_error_text(chunk["error"]))
    return chunk


def _content(chunk: dict[str, Any]) -> str:
    """The content piece of one stream object (``message.thinking`` is ignored)."""
    message = chunk.get("message")
    if message is None:
        return ""
    if not isinstance(message, dict):
        raise LLMError("malformed stream line (message is not an object)")
    content = message.get("content")
    if content is None:
        return ""
    if not isinstance(content, str):
        raise LLMError("malformed stream line (content is not a string)")
    return content


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _fill_usage(usage: Usage, final: dict[str, Any]) -> None:
    usage.prompt_tokens = _count(final.get("prompt_eval_count"))
    # Not in the streaming schema of the docs, but sent by current Ollama (the bench
    # recorded it); 0 when absent.
    usage.cached_tokens = _count(final.get("prompt_eval_cached_count"))
    usage.completion_tokens = _count(final.get("eval_count"))
    reason = final.get("done_reason")
    usage.done_reason = reason if isinstance(reason, str) else ""


def _error_text(error: Any) -> str:
    """Ollama's ``error`` is a string; some proxies send ``{"message": ...}``."""
    if isinstance(error, dict):
        error = error.get("message", error)
    return str(error)[:MAX_ERROR_TEXT]


async def _http_error(response: httpx2.Response) -> str:
    body = bytearray()
    parts = response.aiter_bytes()
    async with aclosing(parts):
        async for part in parts:
            body += part
            if len(body) >= MAX_ERROR_BODY_BYTES:
                break
    text = bytes(body[:MAX_ERROR_BODY_BYTES]).decode("utf-8", "replace")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict) and "error" in parsed:
        text = _error_text(parsed["error"])
    return f"HTTP {response.status_code}: {text.strip()[:MAX_ERROR_TEXT]}"
