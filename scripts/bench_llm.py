"""Benchmark candidate Ollama models for mirage's LLM fallback (docs/SPEC.md §5.3.5).

Standalone: talks to Ollama's native /api/chat with httpx2 and does not import mirage.
Run it on AC power, with nothing else heavy running:

    uv run python scripts/bench_llm.py --models qwen3:4b,qwen2.5-coder:3b \
        --out docs/bench/results.csv --samples docs/bench/samples.md

For every model it first unloads the model (cold start), then sends each test
command ``--runs`` times with the same system prompt, so later calls can reuse
the cached prompt prefix (warm). It reports load time, time to first token,
prefill and generation speed, and checks that thinking is really off.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2

DEFAULT_MODELS = "qwen3:4b,qwen2.5-coder:3b"
DEFAULT_HOST = "http://localhost:11434"

# Illustrative persona for the benchmark only. Real prompts are built from the persona
# in M3. Sized like the real one, because prompt prefill time matters on CPU.
SYSTEM_PROMPT = """\
You are the bash shell of a Linux server. You receive one command line per message and reply
with exactly what the terminal would print, nothing else.

Rules:
- Output raw terminal text only. No explanations, no markdown, no code fences, no apologies.
- Never mention that you are an AI, a model, a simulation or a honeypot.
- Stay consistent with the system facts below. Never contradict them.
- If a command would fail on this system, print the realistic error message.
- If a command prints nothing on success, reply with an empty message.
- Keep output short and realistic; truncate long listings the way the command would.

System facts:
- Hostname: web-prod-02. OS: Ubuntu 26.04 LTS (x86_64), KVM virtual machine.
- CPU: 4 vCPU, AMD EPYC-Milan Processor. RAM: 8 GB. Disk: /dev/vda1 80G mounted on /.
- Network: ens3 with 10.0.12.15/24, gateway 10.0.12.1. Public IP is NAT'ed.
- Current user: root. Home: /root. Shell: /bin/bash.
- Users: root, www-data, deploy (uid 1000), mysql, backup.
- Services: nginx 1.28, php8.4-fpm, mysql 8.4, cron, ssh, docker (2 containers: app-web,
  app-redis), fail2ban is NOT installed.
- Web root: /var/www/html (Laravel app). Backups: /var/backups (nightly mysqldump via cron).
- Uptime: about 47 days. Timezone: UTC.
"""

DEFAULT_COMMANDS = [
    "lsblk",
    "docker ps",
    "systemctl status mysql --no-pager",
    "tail -n 5 /var/log/nginx/error.log",
    "apt list --installed 2>/dev/null | head -n 15",
    "ls -la /var/backups",
    "mysql --version",
    "journalctl -u nginx -n 10 --no-pager",
]

NS_PER_S = 1_000_000_000


class BenchError(Exception):
    """Unrecoverable benchmark error (Ollama unreachable, bad response...)."""


@dataclass
class ChatResult:
    content: str
    thinking: str
    ttft_s: float | None
    wall_s: float
    final: dict[str, Any]
    think_sent: bool


@dataclass
class Row:
    model: str
    command: str
    run: int
    cold: bool
    think: str
    load_ms: float | None
    ttft_ms: float | None
    prompt_tokens: int | None
    prompt_cached_tokens: int | None
    prefill_tps: float | None
    gen_tokens: int | None
    gen_tps: float | None
    total_ms: float
    done_reason: str | None
    output_chars: int
    output: str = field(repr=False)


def chat(
    client: httpx2.Client,
    host: str,
    model: str,
    messages: list[dict[str, str]],
    options: dict[str, Any],
    keep_alive: str,
    *,
    send_think: bool = True,
    clock: Callable[[], float] = time.perf_counter,
) -> ChatResult:
    """Stream one /api/chat call and collect content, thinking and final metrics."""
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": True,
        "keep_alive": keep_alive,
        "options": options,
    }
    if send_think:
        payload["think"] = False

    start = clock()
    ttft: float | None = None
    content: list[str] = []
    thinking: list[str] = []
    final: dict[str, Any] = {}

    with client.stream("POST", f"{host}/api/chat", json=payload) as resp:
        if resp.status_code != 200:
            body = resp.read().decode("utf-8", "replace")
            if send_think and resp.status_code == 400 and "think" in body.lower():
                # Model does not accept the think parameter: retry without it.
                return chat(
                    client,
                    host,
                    model,
                    messages,
                    options,
                    keep_alive,
                    send_think=False,
                    clock=clock,
                )
            raise BenchError(f"{model}: HTTP {resp.status_code}: {body[:300]}")

        for line in resp.iter_lines():
            if not line.strip():
                continue
            chunk = json.loads(line)
            if "error" in chunk:
                raise BenchError(f"{model}: {chunk['error']}")
            message = chunk.get("message") or {}
            piece = message.get("content") or ""
            if piece:
                if ttft is None:
                    ttft = clock() - start
                content.append(piece)
            thought = message.get("thinking") or ""
            if thought:
                thinking.append(thought)
            if chunk.get("done"):
                final = chunk

    return ChatResult(
        content="".join(content),
        thinking="".join(thinking),
        ttft_s=ttft,
        wall_s=clock() - start,
        final=final,
        think_sent=send_think,
    )


def unload(client: httpx2.Client, host: str, model: str) -> None:
    """Ask Ollama to unload the model so the next call measures a cold start."""
    resp = client.post(
        f"{host}/api/chat",
        json={"model": model, "messages": [], "keep_alive": 0, "stream": False},
    )
    if resp.status_code != 200:
        raise BenchError(f"{model}: unload failed: HTTP {resp.status_code}: {resp.text[:300]}")


def installed_models(client: httpx2.Client, host: str) -> set[str]:
    resp = client.get(f"{host}/api/tags")
    resp.raise_for_status()
    return {m.get("name", "") for m in resp.json().get("models", [])}


def think_status(result: ChatResult) -> str:
    if result.thinking.strip() or "<think>" in result.content:
        return "ON"
    return "off" if result.think_sent else "off (think param unsupported)"


def _ms(ns: Any) -> float | None:
    return ns / 1_000_000 if isinstance(ns, int | float) else None


def _tps(count: Any, duration_ns: Any) -> float | None:
    if isinstance(count, int | float) and isinstance(duration_ns, int | float) and duration_ns > 0:
        return count / duration_ns * NS_PER_S
    return None


def to_row(model: str, command: str, run: int, cold: bool, result: ChatResult) -> Row:
    f = result.final
    return Row(
        model=model,
        command=command,
        run=run,
        cold=cold,
        think=think_status(result),
        load_ms=_ms(f.get("load_duration")),
        ttft_ms=result.ttft_s * 1000 if result.ttft_s is not None else None,
        prompt_tokens=f.get("prompt_eval_count"),
        prompt_cached_tokens=f.get("prompt_eval_cached_count"),
        prefill_tps=_tps(f.get("prompt_eval_count"), f.get("prompt_eval_duration")),
        gen_tokens=f.get("eval_count"),
        gen_tps=_tps(f.get("eval_count"), f.get("eval_duration")),
        total_ms=result.wall_s * 1000,
        done_reason=f.get("done_reason"),
        output_chars=len(result.content),
        output=result.content,
    )


def bench_model(
    client: httpx2.Client,
    host: str,
    model: str,
    commands: Iterable[str],
    *,
    runs: int,
    options: dict[str, Any],
    keep_alive: str,
    progress: Callable[[str], None] = lambda _msg: None,
) -> list[Row]:
    unload(client, host, model)
    rows: list[Row] = []
    first = True
    for command in commands:
        for run in range(1, runs + 1):
            messages = [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": command},
            ]
            result = chat(client, host, model, messages, options, keep_alive)
            row = to_row(model, command, run, first, result)
            first = False
            rows.append(row)
            progress(
                f"  {model:<22} {command[:40]:<40} run {run}  "
                f"{row.total_ms / 1000:6.1f}s  think={row.think}"
            )
    return rows


def _fmt(value: float | None, digits: int = 1) -> str:
    return "-" if value is None else f"{value:.{digits}f}"


def _median(values: Iterable[float | None]) -> float | None:
    clean = [v for v in values if v is not None]
    return statistics.median(clean) if clean else None


def summarize(rows: list[Row]) -> str:
    header = (
        f"{'model':<22} {'cold load s':>11} {'cold TTFT s':>11} {'warm TTFT s':>11} "
        f"{'prefill t/s':>11} {'gen t/s':>8} {'warm total s':>12}  thinking"
    )
    lines = [header, "-" * len(header)]
    for model in dict.fromkeys(r.model for r in rows):
        mrows = [r for r in rows if r.model == model]
        cold = next((r for r in mrows if r.cold), None)
        warm = [r for r in mrows if not r.cold]
        thinking = sorted({r.think for r in mrows})
        lines.append(
            f"{model:<22} "
            f"{_fmt(cold.load_ms / 1000 if cold and cold.load_ms else None, 1):>11} "
            f"{_fmt(cold.ttft_ms / 1000 if cold and cold.ttft_ms else None, 1):>11} "
            f"{_fmt(_s(_median(r.ttft_ms for r in warm)), 1):>11} "
            f"{_fmt(_median(r.prefill_tps for r in mrows), 1):>11} "
            f"{_fmt(_median(r.gen_tps for r in mrows), 1):>8} "
            f"{_fmt(_s(_median(r.total_ms for r in warm)), 1):>12}  "
            f"{', '.join(thinking)}"
        )
    return "\n".join(lines)


def _s(ms: float | None) -> float | None:
    return None if ms is None else ms / 1000


CSV_FIELDS = [
    "model",
    "command",
    "run",
    "cold",
    "think",
    "load_ms",
    "ttft_ms",
    "prompt_tokens",
    "prompt_cached_tokens",
    "prefill_tps",
    "gen_tokens",
    "gen_tps",
    "total_ms",
    "done_reason",
    "output_chars",
]


def write_csv(rows: list[Row], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: getattr(r, k) for k in CSV_FIELDS})


def write_samples(rows: list[Row], path: Path) -> None:
    """Write one sample output per (model, command) for manual quality review."""
    path.parent.mkdir(parents=True, exist_ok=True)
    seen: set[tuple[str, str]] = set()
    parts = ["# LLM benchmark sample outputs\n"]
    for r in rows:
        key = (r.model, r.command)
        if key in seen:
            continue
        seen.add(key)
        parts.append(f"\n## {r.model} — `{r.command}`\n\nthink: {r.think}\n\n````text\n")
        parts.append(r.output if r.output.endswith("\n") or not r.output else r.output + "\n")
        parts.append("````\n")
    path.write_text("".join(parts), encoding="utf-8", newline="\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--models", default=DEFAULT_MODELS, help="comma separated model names")
    p.add_argument("--host", default=DEFAULT_HOST, help="Ollama base URL")
    p.add_argument("--runs", type=int, default=2, help="runs per command (default 2)")
    p.add_argument("--num-ctx", type=int, default=4096)
    p.add_argument("--num-predict", type=int, default=150)
    p.add_argument("--temperature", type=float, default=0.2)
    p.add_argument("--keep-alive", default="30m")
    p.add_argument("--timeout", type=float, default=600, help="per request timeout, seconds")
    p.add_argument("--commands-file", type=Path, help="one command per line (overrides defaults)")
    p.add_argument("--out", type=Path, help="write per-call results as CSV")
    p.add_argument("--samples", type=Path, help="write sample outputs as Markdown")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    host = args.host.rstrip("/")
    commands = DEFAULT_COMMANDS
    if args.commands_file:
        lines = args.commands_file.read_text(encoding="utf-8").splitlines()
        commands = [c for c in lines if c.strip()]
    options = {
        "num_ctx": args.num_ctx,
        "num_predict": args.num_predict,
        "temperature": args.temperature,
    }

    timeout = httpx2.Timeout(args.timeout, connect=5)
    with httpx2.Client(timeout=timeout) as client:
        try:
            available = installed_models(client, host)
        except httpx2.HTTPError as exc:
            print(f"error: Ollama is not reachable at {host}: {exc}", file=sys.stderr)
            return 2

        missing = [m for m in models if m not in available]
        for m in missing:
            print(f"skip {m}: not installed (run: ollama pull {m})", file=sys.stderr)
        models = [m for m in models if m in available]
        if not models:
            print("error: none of the requested models are installed", file=sys.stderr)
            return 2

        rows: list[Row] = []
        for model in models:
            print(f"benchmarking {model} ({len(commands)} commands x {args.runs} runs)...")
            try:
                rows += bench_model(
                    client,
                    host,
                    model,
                    commands,
                    runs=args.runs,
                    options=options,
                    keep_alive=args.keep_alive,
                    progress=print,
                )
            except (BenchError, httpx2.HTTPError) as exc:
                print(f"error: {exc}", file=sys.stderr)

    if not rows:
        return 1
    print()
    print(summarize(rows))
    if any(r.think == "ON" for r in rows):
        print("\nWARNING: thinking output detected; think=false is not effective for some models.")
    if args.out:
        write_csv(rows, args.out)
        print(f"\nCSV written to {args.out}")
    if args.samples:
        write_samples(rows, args.samples)
        print(f"Samples written to {args.samples}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
