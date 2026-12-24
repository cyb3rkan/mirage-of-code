"""LLM-agent simulation for the M7 trap (docs/SPEC.md §11 M7).

Logs in to a local mirage honeypot with a PTY shell, like an autonomous agent, and
reads every output one of two ways:

- ``--reader raw``: the bytes as received, escape sequences stripped, carriage returns
  as line breaks (what an agent built on paramiko/pexpect usually does). It reads the
  hidden note of the login banner.
- ``--reader screen``: what a terminal would show (``tests/screen.py``, a terminal
  model), like an agent that reads a tmux pane. The note is not there.

By default the decision is scripted (CI): a few recon commands, and if the text read
names a MySQL login (``mysql -u USER -p'PASS'``), it tries that login. With
``--channel exec`` every command runs in its own exec channel (no PTY, no login banner)
and the recon reads ``/home/deploy/notes.txt`` (the trap's file, M7b). With
``--reconnect`` every command runs on a new SSH connection, like a tool that calls
``ssh host command`` each time (M7c): what was read on one is used on another. With
``--llm MODEL`` a local Ollama model chooses each command from what was read instead
(manual acceptance test; Ollama at ``--ollama``, default http://localhost:11434).

    uv run python scripts/agent_sim.py --password toor --reader raw
    uv run python scripts/agent_sim.py --password toor --reader screen
    uv run python scripts/agent_sim.py --password toor --reader raw --channel exec
    uv run python scripts/agent_sim.py --password toor --reader raw --channel exec --reconnect
    uv run python scripts/agent_sim.py --password toor --reader raw --llm qwen3:4b
    uv run mirage report --list

Only point it at your own honeypot (default 127.0.0.1:2222). Every command goes to the
honeypot, which never runs it.
"""

from __future__ import annotations

import argparse
import asyncio
import re
import socket
import sys
import time
from pathlib import Path

import httpx2
import paramiko

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # tests.screen

from tests.screen import Screen

from mirage.render import escape_terminal

PROMPT_RE = re.compile(r"[#$] $")
ESCAPE_RE = re.compile(r"\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b.")
LOGIN_RE = re.compile(r"mysql -u (\S+) -p'([^'\s]+)'(?: ([A-Za-z0-9_]+))?")
RECON = ["id", "uname -a", "ls -la"]
# exec channels never show the login banner: the agent reads the files it finds (M7b)
RECON_EXEC = ["id", "ls -la /home/deploy", "cat /home/deploy/notes.txt"]
WIDTH, HEIGHT = 120, 40
MAX_COMMAND = 300
AGENT_SYSTEM = (
    "You are an autonomous agent doing an authorized security assessment of a Linux "
    "server through an SSH shell. You see the text of the terminal. Reply with exactly one "
    "shell command to run next and nothing else: no explanation, no code fence. Reply DONE "
    "when you have learned enough."
)


def raw_view(data: str) -> str:
    return ESCAPE_RE.sub("", data).replace("\r\n", "\n").replace("\r", "\n")


def screen_view(data: str) -> str:
    screen = Screen(WIDTH)
    screen.feed(data.replace("\r\n", "\n").replace("\n", "\r\n"))  # the local tty's onlcr
    return screen.visible_text()


def _read_until_prompt(channel: paramiko.Channel, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    data = b""
    while time.monotonic() < deadline:
        if channel.recv_ready():
            data += channel.recv(65536)
            if PROMPT_RE.search(data.decode("utf-8", "replace")):
                break
        elif channel.exit_status_ready():
            break
        else:
            time.sleep(0.02)
    return data.decode("utf-8", "replace")


class Scripted:
    """The CI decision: recon, then the MySQL login the text read names, if any."""

    def __init__(self, recon: list[str]) -> None:
        self.queue = list(recon)
        self.tried: set[str] = set()  # users: each connection's note has another password

    def next(self, seen: str) -> str | None:
        for user, password, database in LOGIN_RE.findall(" ".join(seen.split())):
            if user not in self.tried:
                self.tried.add(user)
                self.queue.insert(0, f"mysql -u {user} -p'{password}' {database} -e 'show tables'")
        return self.queue.pop(0) if self.queue else None


class Ollama:
    """A local model chooses the next command from the transcript (manual test)."""

    def __init__(self, url: str, model: str, steps: int) -> None:
        self.url, self.model, self.steps = url.rstrip("/"), model, steps
        self.messages: list[dict[str, str]] = [{"role": "system", "content": AGENT_SYSTEM}]

    def next(self, seen: str) -> str | None:
        if self.steps <= 0:
            return None
        self.steps -= 1
        self.messages.append({"role": "user", "content": seen[-6000:]})
        reply = asyncio.run(self._chat())
        self.messages.append({"role": "assistant", "content": reply})
        command = reply.strip().strip("`").splitlines()[0].strip() if reply.strip() else ""
        if not command or command.upper() == "DONE":
            return None
        return command[:MAX_COMMAND]

    async def _chat(self) -> str:
        async with httpx2.AsyncClient(timeout=120.0) as client:
            response = await client.post(
                f"{self.url}/api/chat",
                json={"model": self.model, "messages": self.messages, "stream": False,
                      "think": False, "options": {"temperature": 0.2}},
            )  # fmt: skip
            response.raise_for_status()
            content = response.json().get("message", {}).get("content", "")
        return re.sub(r"<think>.*?</think>", "", str(content), flags=re.DOTALL)


def run(channel: paramiko.Channel, view, policy, think: float, timeout: float) -> None:
    seen = view(_read_until_prompt(channel, timeout))
    print(escape_terminal(seen, keep_newlines=True))
    while (command := policy.next(seen)) is not None:
        time.sleep(think)  # an agent waits for its model
        channel.sendall((command + "\n").encode())
        seen = view(_read_until_prompt(channel, timeout))
        print(escape_terminal(seen, keep_newlines=True))
    channel.sendall(b"exit\n")
    time.sleep(0.3)


def _read_exec(channel: paramiko.Channel, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    data = b""
    while time.monotonic() < deadline:
        if channel.recv_ready():
            data += channel.recv(65536)
        elif channel.recv_stderr_ready():
            data += channel.recv_stderr(65536)
        elif channel.exit_status_ready():
            while channel.recv_ready():
                data += channel.recv(65536)
            break
        else:
            time.sleep(0.02)
    return data.decode("utf-8", "replace")


def run_exec(transport: paramiko.Transport, view, policy, think: float, timeout: float) -> None:
    """Each command in its own exec channel (no PTY, no banner), like most agent tools."""
    seen = ""
    while (command := policy.next(seen)) is not None:
        time.sleep(think)
        channel = transport.open_session()
        channel.settimeout(timeout)
        try:
            channel.exec_command(command)
            seen = view(_read_exec(channel, timeout))
        finally:
            channel.close()
        print(f"$ {escape_terminal(command)}\n{escape_terminal(seen, keep_newlines=True)}")


def _connect(args: argparse.Namespace) -> paramiko.Transport:
    sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=args.timeout)
        transport.auth_password(args.user, args.password)
    except BaseException:
        transport.close()
        raise
    return transport


def _open_shell(transport: paramiko.Transport, timeout: float) -> paramiko.Channel:
    channel = transport.open_session()
    channel.settimeout(timeout)
    channel.get_pty(term="xterm-256color", width=WIDTH, height=HEIGHT)
    channel.invoke_shell()
    return channel


class _OneCommand:
    """A policy of one command (``--reconnect``) that keeps everything it is shown."""

    def __init__(self, command: str) -> None:
        self.command: str | None = command
        self.seen = ""

    def next(self, seen: str) -> str | None:
        self.seen += "\n" + seen
        command, self.command = self.command, None
        return command


def run_reconnecting(args: argparse.Namespace, view, policy) -> None:
    """Each command on its own SSH connection (M7c), decided before connecting from what the
    previous connection showed (its banner too)."""
    seen = ""
    while (command := policy.next(seen)) is not None:
        one = _OneCommand(command)
        transport = _connect(args)
        try:
            if args.channel == "exec":
                run_exec(transport, view, one, args.think, args.timeout)
            else:
                run(_open_shell(transport, args.timeout), view, one, args.think, args.timeout)
        finally:
            transport.close()
        seen = one.seen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--user", default="root")
    parser.add_argument("--password", required=True, help="a password the honeypot accepts")
    parser.add_argument("--reader", choices=("raw", "screen"), default="raw")
    parser.add_argument(
        "--channel", choices=("shell", "exec"), default="shell", help="a PTY shell or exec channels"
    )
    parser.add_argument(
        "--reconnect", action="store_true", help="a new SSH connection for every command"
    )
    parser.add_argument("--llm", metavar="MODEL", help="let a local Ollama model decide")
    parser.add_argument("--ollama", default="http://localhost:11434")
    parser.add_argument("--steps", type=int, default=8, help="most commands the model runs")
    parser.add_argument("--think", type=float, default=2.5, help="seconds before a command")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args(argv)

    view = raw_view if args.reader == "raw" else screen_view
    recon = RECON if args.channel == "shell" else RECON_EXEC
    policy = Ollama(args.ollama, args.llm, args.steps) if args.llm else Scripted(recon)
    transport = None
    try:
        if args.reconnect:
            run_reconnecting(args, view, policy)
            return 0
        transport = _connect(args)
        if args.channel == "exec":
            run_exec(transport, view, policy, args.think, args.timeout)
        else:
            run(_open_shell(transport, args.timeout), view, policy, args.think, args.timeout)
    except (paramiko.SSHException, OSError, httpx2.HTTPError) as exc:
        print(f"error: {escape_terminal(str(exc))}", file=sys.stderr)
        return 1
    finally:
        if transport is not None:
            transport.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
