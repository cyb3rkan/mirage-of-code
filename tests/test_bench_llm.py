"""Tests for scripts/bench_llm.py, using a fake Ollama (httpx2.MockTransport)."""

import importlib.util
import json
import sys
from pathlib import Path

import httpx2
import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "bench_llm.py"
_spec = importlib.util.spec_from_file_location("bench_llm", SCRIPT)
assert _spec is not None and _spec.loader is not None
bench = importlib.util.module_from_spec(_spec)
sys.modules["bench_llm"] = bench
_spec.loader.exec_module(bench)

FINAL = {
    "done": True,
    "done_reason": "stop",
    "load_duration": 2_000_000_000,
    "prompt_eval_count": 400,
    "prompt_eval_duration": 4_000_000_000,
    "eval_count": 20,
    "eval_duration": 2_000_000_000,
}


def ndjson(*chunks):
    return "".join(json.dumps(c) + "\n" for c in chunks).encode()


def fake_ollama(chat_chunks, *, reject_think=False, tags=("qwen3:4b",)):
    seen = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/tags":
            return httpx2.Response(200, json={"models": [{"name": n} for n in tags]})
        body = json.loads(request.content)
        seen.append(body)
        if not body["messages"]:  # unload request
            return httpx2.Response(200, json={"done": True, "done_reason": "unload"})
        if reject_think and "think" in body:
            return httpx2.Response(400, json={"error": "model does not support think"})
        return httpx2.Response(200, content=ndjson(*chat_chunks))

    return httpx2.Client(transport=httpx2.MockTransport(handler)), seen


def clock_from(values):
    it = iter(values)
    return lambda: next(it)


MESSAGES = [{"role": "user", "content": "lsblk"}]


def test_chat_collects_content_and_metrics():
    client, seen = fake_ollama(
        [
            {"message": {"role": "assistant", "content": "NAME "}, "done": False},
            {"message": {"role": "assistant", "content": "vda"}, "done": False},
            {"message": {"role": "assistant", "content": ""}, **FINAL},
        ]
    )
    result = bench.chat(
        client, "http://o", "qwen3:4b", MESSAGES, {}, "30m", clock=clock_from([0.0, 1.5, 3.0])
    )
    assert result.content == "NAME vda"
    assert result.ttft_s == 1.5
    assert result.wall_s == 3.0
    assert seen[0]["think"] is False
    assert seen[0]["stream"] is True

    row = bench.to_row("qwen3:4b", "lsblk", 1, True, result)
    assert row.think == "off"
    assert row.load_ms == 2000
    assert row.prefill_tps == 100
    assert row.gen_tps == 10
    assert row.ttft_ms == 1500


def test_thinking_field_is_detected():
    client, _ = fake_ollama(
        [
            {"message": {"content": "", "thinking": "let me think"}, "done": False},
            {"message": {"content": "vda"}, **FINAL},
        ]
    )
    result = bench.chat(client, "http://o", "qwen3:4b", MESSAGES, {}, "30m")
    assert bench.think_status(result) == "ON"


def test_think_tag_in_content_is_detected():
    client, _ = fake_ollama([{"message": {"content": "<think>hmm</think>vda"}, **FINAL}])
    result = bench.chat(client, "http://o", "qwen3:4b", MESSAGES, {}, "30m")
    assert bench.think_status(result) == "ON"


def test_retries_without_think_when_model_rejects_it():
    client, seen = fake_ollama([{"message": {"content": "vda"}, **FINAL}], reject_think=True)
    result = bench.chat(client, "http://o", "qwen2.5-coder:3b", MESSAGES, {}, "30m")
    assert result.content == "vda"
    assert "think" in seen[0]
    assert "think" not in seen[1]
    assert bench.think_status(result) == "off (think param unsupported)"


def test_error_chunk_raises():
    client, _ = fake_ollama([{"error": "out of memory"}])
    with pytest.raises(bench.BenchError, match="out of memory"):
        bench.chat(client, "http://o", "qwen3:4b", MESSAGES, {}, "30m")


def test_bench_model_marks_only_first_call_cold():
    client, seen = fake_ollama([{"message": {"content": "x"}, **FINAL}])
    rows = bench.bench_model(
        client, "http://o", "qwen3:4b", ["lsblk", "id"], runs=2, options={}, keep_alive="30m"
    )
    assert [r.cold for r in rows] == [True, False, False, False]
    assert seen[0]["keep_alive"] == 0  # unload first
    assert "web-prod-02" in seen[1]["messages"][0]["content"]
    assert "qwen3:4b" in bench.summarize(rows)


def test_main_skips_missing_models(tmp_path, monkeypatch, capsys):
    client, _ = fake_ollama([{"message": {"content": "x"}, **FINAL}], tags=("qwen3:4b",))
    monkeypatch.setattr(bench.httpx2, "Client", lambda **_kw: client)
    out = tmp_path / "r.csv"
    samples = tmp_path / "s.md"
    code = bench.main(
        [
            "--models",
            "qwen3:4b,missing:1b",
            "--runs",
            "1",
            "--out",
            str(out),
            "--samples",
            str(samples),
        ]
    )
    assert code == 0
    assert "ollama pull missing:1b" in capsys.readouterr().err
    assert out.read_text(encoding="utf-8").startswith("model,command,run,cold")
    assert "## qwen3:4b" in samples.read_text(encoding="utf-8")
