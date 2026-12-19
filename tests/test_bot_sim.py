"""M4 acceptance: scripts/bot_sim.py against a local honeypot -> classified as a bot.

The honeypot runs in-process on 127.0.0.1 (port 0); bot_sim (paramiko, blocking)
runs in a worker thread. The report is built offline from the event log.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys

import pytest

from mirage.analysis.attack import map_session
from mirage.analysis.classifier import BOT, classify
from mirage.analysis.features import build_sessions, read_events
from mirage.config import MirageConfig
from mirage.engine.router import Engine
from mirage.persona.loader import load_persona
from mirage.ssh.server import Honeypot
from mirage.storage.events import EventLog, LogLimits
from tests.conftest import PERSONA_DIR, REPO_ROOT, wait_for_event

_spec = importlib.util.spec_from_file_location("bot_sim", REPO_ROOT / "scripts" / "bot_sim.py")
assert _spec is not None and _spec.loader is not None
bot_sim = importlib.util.module_from_spec(_spec)
sys.modules["bot_sim"] = bot_sim
_spec.loader.exec_module(bot_sim)

LIMITS = LogLimits(raw_bytes=1_000_000, session_bytes=5_000_000, critical_bytes=10_000_000)


@pytest.fixture
async def honeypot(tmp_path, tmp_path_factory):
    config = MirageConfig.model_validate({
        "server": {"host": "127.0.0.1", "port": 0,
                   "host_key_dir": str(tmp_path_factory.mktemp("bot_sim_keys"))},
        "auth": {"credentials": [{"username": "root", "password": "toor"}],
                 "fail_delay_seconds": 0.01, "fail_delay_jitter_seconds": 0},
        "persona": {"directory": str(PERSONA_DIR.parent), "name": "web-prod-02"},
        "logging": {"event_log": str(tmp_path / "mirage.json")},
    })  # fmt: skip
    events = EventLog(config.logging.event_log, sensor="test", limits=LIMITS)
    await events.open()
    persona = load_persona(PERSONA_DIR)
    hp = Honeypot(config, persona, events, Engine.from_config(persona, config.limits))
    await hp.start()
    try:
        yield hp, config.logging.event_log
    finally:
        await hp.stop()
        await events.close()


@pytest.mark.parametrize("mode", ["exec", "shell"])
async def test_bot_sim_session_is_a_bot(honeypot, mode):
    hp, log = honeypot
    args = ["--port", str(hp.port), "--password", "toor", "--mode", mode, "--timeout", "10"]
    assert await asyncio.wait_for(asyncio.to_thread(bot_sim.main, args), 60) == 0
    sessions = list(build_sessions(read_events(log)).values())
    guess, session = sessions  # the wrong password on its own connection, then the bot
    assert classify(guess).flags == ("auth_only",)
    await wait_for_event(log, "cowrie.session.closed", within=10, session=session.id)
    session = build_sessions(read_events(log))[session.id]
    verdict = classify(session)
    assert verdict.label == BOT, verdict
    for rule in ("R1", "R3", "R4"):
        assert verdict.rule(rule).verdict == BOT, verdict.rule(rule)
    assert "paramiko" in verdict.rule("R3").reason
    assert session.downloads  # the payload's URL, logged and never fetched
    # ATT&CK (docs/SPEC.md section 11 M5): every technique with its rule and command
    found = {m.technique: m for m in map_session(session)}
    assert {"T1078.003", "T1082", "T1105", "T1222.002", "T1070.003"} <= set(found), sorted(found)
    assert found["T1105"].rules == ["A20"] and "wget" in found["T1105"].evidence[0].text
    if mode == "shell":  # whole lines in one piece, no correction
        assert verdict.rule("R2").verdict == BOT, verdict.rule("R2")
