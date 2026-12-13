"""Tests for mirage.engine.ollama with a fake Ollama (httpx2.MockTransport, no network)."""

from __future__ import annotations

import json
from contextlib import aclosing

import httpx2
import pytest

from mirage.config import LLMConfig
from mirage.engine.llm import LLMError, Usage
from mirage.engine.ollama import OllamaBackend

BASE_URL = "http://ollama.test:11434"
MESSAGES = [
    {"role": "system", "content": "You are bash."},
    {"role": "user", "content": "lsblk"},
]
FINAL = {
    "done": True,
    "done_reason": "stop",
    "prompt_eval_count": 400,
    "prompt_eval_cached_count": 350,
    "eval_count": 20,
}


def line(obj) -> bytes:
    return json.dumps(obj).encode() + b"\n"


def piece(text: str, **extra) -> dict:
    return {"message": {"role": "assistant", "content": text, **extra}, "done": False}


class TrackedStream(httpx2.AsyncByteStream):
    """A streaming response body that records whether it was closed."""

    def __init__(self, parts: list[bytes]) -> None:
        self.parts = parts
        self.sent = 0
        self.closed = False

    async def __aiter__(self):
        for part in self.parts:
            self.sent += 1
            yield part

    async def aclose(self) -> None:
        self.closed = True


def make_backend(handler, **overrides) -> tuple[OllamaBackend, httpx2.AsyncClient]:
    client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    kwargs = {
        "base_url": BASE_URL,
        "model": "qwen3:4b",
        "num_ctx": 4096,
        "temperature": 0.2,
        "keep_alive": "30m",
        "think": False,
        "timeout": 30.0,
        "client": client,
    }
    kwargs.update(overrides)
    return OllamaBackend(**kwargs), client


def serve(*parts: bytes, status: int = 200, seen: list | None = None):
    def handler(request: httpx2.Request) -> httpx2.Response:
        if seen is not None:
            seen.append(request)
        return httpx2.Response(status, stream=TrackedStream(list(parts)))

    return handler


async def collect(backend: OllamaBackend, usage: Usage | None = None, max_tokens: int = 150):
    out = []
    async with aclosing(backend.stream(MESSAGES, max_tokens=max_tokens, usage=usage)) as it:
        async for chunk in it:
            out.append(chunk)
    return out


async def test_request_body_shape():
    seen: list[httpx2.Request] = []
    backend, _ = make_backend(serve(line(FINAL), seen=seen), model="qwen2.5-coder:3b")
    await collect(backend, max_tokens=77)

    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == f"{BASE_URL}/api/chat"
    body = json.loads(request.content)
    assert body == {
        "model": "qwen2.5-coder:3b",
        "messages": MESSAGES,
        "stream": True,
        "think": False,
        "keep_alive": "30m",
        "options": {"num_ctx": 4096, "num_predict": 77, "temperature": 0.2},
    }


async def test_base_url_trailing_slash_is_ignored():
    seen: list[httpx2.Request] = []
    backend, _ = make_backend(serve(line(FINAL), seen=seen), base_url=BASE_URL + "/")
    await collect(backend)
    assert str(seen[0].url) == f"{BASE_URL}/api/chat"


async def test_chunks_in_order_and_usage_from_final_object():
    backend, _ = make_backend(
        serve(
            line(piece("NAME ")),
            b"\n",  # empty lines are skipped
            line(piece("vda")) + line(piece("\n")),  # two objects in one body part
            line({"message": {"role": "assistant", "content": ""}, **FINAL}),
        )
    )
    usage = Usage()
    assert await collect(backend, usage) == ["NAME ", "vda", "\n"]
    assert usage == Usage(
        prompt_tokens=400, cached_tokens=350, completion_tokens=20, done_reason="stop"
    )
    assert usage.evaluated_prompt_tokens == 50


async def test_object_split_across_body_parts():
    raw = line(piece("hello")) + line(FINAL)
    backend, _ = make_backend(serve(raw[:7], raw[7:30], raw[30:]))
    assert await collect(backend) == ["hello"]


async def test_usage_defaults_when_counts_missing():
    backend, _ = make_backend(serve(line(piece("x")), line({"done": True})))
    usage = Usage()
    assert await collect(backend, usage) == ["x"]
    assert usage == Usage()


async def test_thinking_is_never_yielded():
    backend, _ = make_backend(
        serve(
            line(piece("", thinking="let me think")),
            line({"message": {"thinking": "more"}, "done": False}),
            line(piece("vda", thinking="still")),
            line(FINAL),
        )
    )
    assert await collect(backend) == ["vda"]


async def test_http_500_raises_with_status():
    backend, _ = make_backend(
        serve(json.dumps({"error": "llama runner process has terminated"}).encode(), status=500)
    )
    with pytest.raises(LLMError, match=r"HTTP 500: llama runner process has terminated"):
        await collect(backend)


async def test_http_error_body_is_read_only_partially():
    body = TrackedStream([b"x" * 1024] * 100)
    backend, _ = make_backend(lambda _req: httpx2.Response(502, stream=body))
    with pytest.raises(LLMError, match=r"^HTTP 502: x+$") as info:
        await collect(backend)
    assert body.sent <= 3  # stopped after ~2 KiB
    assert body.closed
    assert len(str(info.value)) < 300


async def test_error_object_in_stream_raises():
    backend, _ = make_backend(serve(line({"error": "model 'nope' not found"})))
    with pytest.raises(LLMError, match="model 'nope' not found"):
        await collect(backend)


async def test_error_after_content_raises_and_is_truncated():
    backend, _ = make_backend(serve(line(piece("ok")), line({"error": "E" * 1000})))
    got = []
    with pytest.raises(LLMError) as info:
        async with aclosing(backend.stream(MESSAGES, max_tokens=10)) as it:
            async for chunk in it:
                got.append(chunk)
    assert got == ["ok"]
    assert str(info.value) == "E" * 200


async def test_structured_error_object():
    backend, _ = make_backend(serve(line({"error": {"message": "quota", "type": "x"}})))
    with pytest.raises(LLMError, match=r"^quota$"):
        await collect(backend)


@pytest.mark.parametrize("bad", [b"{not json\n", b"[1, 2]\n", b'"text"\n'])
async def test_malformed_line_raises(bad):
    backend, _ = make_backend(serve(line(piece("a")), bad, line(FINAL)))
    with pytest.raises(LLMError, match="malformed"):
        await collect(backend)


@pytest.mark.parametrize(
    "obj", [{"message": "text", "done": False}, {"message": {"content": 5}, "done": False}]
)
async def test_wrong_field_types_raise(obj):
    backend, _ = make_backend(serve(line(obj), line(FINAL)))
    with pytest.raises(LLMError, match="malformed"):
        await collect(backend)


async def test_overlong_line_raises():
    backend, _ = make_backend(serve(b"x" * (1024 * 1024 + 10) + b"\n", line(FINAL)))
    with pytest.raises(LLMError):
        await collect(backend)


async def test_stream_without_done_raises():
    backend, _ = make_backend(serve(line(piece("a")), line(piece("b"))))
    usage = Usage()
    with pytest.raises(LLMError, match="stream ended early"):
        await collect(backend, usage)
    assert usage == Usage()  # only filled when the stream ends normally


async def test_empty_body_raises():
    backend, _ = make_backend(serve())
    with pytest.raises(LLMError, match="stream ended early"):
        await collect(backend)


async def test_transport_error_becomes_llm_error():
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused", request=request)

    backend, _ = make_backend(handler)
    with pytest.raises(LLMError, match="ConnectError") as info:
        await collect(backend)
    assert isinstance(info.value.__cause__, httpx2.ConnectError)


async def test_read_timeout_becomes_llm_error():
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("timed out", request=request)

    backend, _ = make_backend(handler)
    with pytest.raises(LLMError, match="ReadTimeout"):
        await collect(backend)


async def test_callers_timeout_error_is_not_converted():
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise TimeoutError

    backend, _ = make_backend(handler)
    with pytest.raises(TimeoutError):
        await collect(backend)


async def test_early_close_closes_the_response():
    body = TrackedStream([line(piece("first")), line(piece("second")), line(FINAL)])
    backend, _ = make_backend(lambda _req: httpx2.Response(200, stream=body))
    usage = Usage()
    got = []
    async with aclosing(backend.stream(MESSAGES, max_tokens=10, usage=usage)) as it:
        async for chunk in it:
            got.append(chunk)
            break
    assert got == ["first"]
    assert body.closed
    assert body.sent == 1
    assert usage == Usage()


async def test_stream_closes_response_after_done():
    body = TrackedStream([line(piece("a")), line(FINAL), line(piece("ignored"))])
    backend, _ = make_backend(lambda _req: httpx2.Response(200, stream=body))
    assert await collect(backend) == ["a"]
    assert body.closed


async def test_client_is_reused_across_calls():
    seen: list[httpx2.Request] = []
    backend, client = make_backend(serve(line(piece("x")), line(FINAL), seen=seen))
    assert await collect(backend) == ["x"]
    assert await collect(backend) == ["x"]
    assert len(seen) == 2
    assert backend._client is client


async def test_aclose_keeps_an_external_client_open():
    backend, client = make_backend(serve(line(FINAL)))
    await backend.aclose()
    assert not client.is_closed
    await collect(backend)  # still usable
    await client.aclose()


async def test_aclose_closes_an_own_client():
    backend = OllamaBackend(
        base_url=BASE_URL,
        model="qwen3:4b",
        num_ctx=4096,
        temperature=0.2,
        keep_alive="30m",
        think=False,
        timeout=30.0,
    )
    client = backend._client
    assert isinstance(client, httpx2.AsyncClient)
    assert not client.trust_env
    assert client.timeout.read == 30.0
    assert client.timeout.connect == 5.0
    await backend.aclose()
    assert client.is_closed


def test_connect_timeout_never_exceeds_total():
    backend = OllamaBackend(
        base_url=BASE_URL,
        model="m",
        num_ctx=4096,
        temperature=0.2,
        keep_alive="30m",
        think=False,
        timeout=2.0,
        client=httpx2.AsyncClient(),
    )
    assert backend._timeout.connect == 2.0
    assert backend._timeout.read == 2.0


async def test_from_config_maps_fields():
    cfg = LLMConfig(
        base_url="http://127.0.0.1:11434/",
        model="qwen2.5-coder:3b",
        canary="a-random-canary-value-1234",
        timeout_seconds=12,
        num_ctx=2048,
        temperature=0.5,
        keep_alive="1h",
        think=True,
    )
    backend = OllamaBackend.from_config(cfg)
    try:
        assert backend.model == "qwen2.5-coder:3b"
        assert backend._url == "http://127.0.0.1:11434/api/chat"
        body = backend._payload(MESSAGES, 99)
        assert body["think"] is True
        assert body["keep_alive"] == "1h"
        assert body["options"] == {"num_ctx": 2048, "num_predict": 99, "temperature": 0.5}
        assert backend._timeout.read == 12
        assert backend._timeout.connect == 5.0
    finally:
        await backend.aclose()


def test_from_config_without_model_is_rejected():
    with pytest.raises(ValueError, match=r"llm.model"):
        OllamaBackend.from_config(LLMConfig())
