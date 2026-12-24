import asyncio
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from mirage import __version__, cli
from mirage.cli import app
from mirage.config import MirageConfig
from mirage.persona.loader import load_persona
from mirage.ssh.server import FingerprintError
from tests.conftest import PERSONA_DIR

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parents[1]


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "serve" in result.output
    assert "report" in result.output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"mirage {__version__}"


def test_serve_check_validates_config_and_persona():
    result = runner.invoke(
        app, ["serve", "--check", "--config", str(REPO_ROOT / "config.example.yaml")]
    )
    assert result.exit_code == 0
    assert "config OK: listen 127.0.0.1:2222, persona web-prod-02" in result.output


def test_serve_reports_missing_persona(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("persona:\n  directory: nowhere\n", encoding="utf-8")
    result = runner.invoke(app, ["serve", "--check", "-c", str(cfg)])
    assert result.exit_code == 2
    assert "persona file not found" in result.output


def test_serve_reports_config_errors(tmp_path):
    bad = tmp_path / "config.yaml"
    bad.write_text("server:\n  host: 0.0.0.0\n", encoding="utf-8")
    result = runner.invoke(app, ["serve", "-c", str(bad)])
    assert result.exit_code == 2
    assert "allow_non_loopback" in result.output


def test_serve_missing_config(tmp_path):
    result = runner.invoke(app, ["serve", "-c", str(tmp_path / "missing.yaml")])
    assert result.exit_code == 2
    assert "not found" in result.output


def test_report_without_a_log(tmp_path):
    # the report itself is tested in test_analysis.py
    result = runner.invoke(app, ["report", "--list", "--log", str(tmp_path / "none.json")])
    assert result.exit_code == 2
    assert "no event log" in result.output


def test_logs_commands_need_the_named_config(tmp_path, monkeypatch):
    # a mistyped -c must not fall back to data/logs of the current directory
    monkeypatch.chdir(tmp_path)
    old = tmp_path / "data" / "logs" / "mirage-20200101T000000000000Z.json.gz"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"")
    for command in ("prune", "pseudonymize"):
        result = runner.invoke(app, ["logs", command, "-c", "typo.yaml"])
        assert result.exit_code == 2
    assert old.exists()


async def test_serve_warms_up_before_it_listens_and_shares_the_sources(tmp_path, monkeypatch):
    order = []
    made = {}

    class FakeHoneypot:
        port = 2222

        def __init__(self, cfg, persona, events, shells, sources):
            made.update(server=sources, llm=shells.llm.sources)

        async def start(self):
            order.append("listen")
            raise FingerprintError("stop here")

    async def warmup(self):
        order.append("warmup")
        return True

    monkeypatch.setattr(cli, "Honeypot", FakeHoneypot)
    monkeypatch.setattr(cli.LLMService, "warmup", warmup)
    cfg = MirageConfig.model_validate(
        {
            "llm": {"model": "m", "canary": "zq7-CANARY-x81bVt2"},
            "logging": {"event_log": str(tmp_path / "m.json")},
        }
    )
    with pytest.raises(FingerprintError):
        await cli._serve(cfg, load_persona(PERSONA_DIR))
    assert order == ["warmup", "listen"]
    assert made["server"] is made["llm"]


# --- the health check of a container (M8b) -------------------------------------------


async def test_the_heartbeat_makes_the_server_healthy(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("server:\n  heartbeat_file: beat\n", encoding="utf-8")
    assert runner.invoke(app, ["health", "-c", str(cfg)]).exit_code == 1  # not running
    task = asyncio.create_task(cli._run(tmp_path / "beat"))
    await asyncio.sleep(0.1)
    task.cancel()
    result = runner.invoke(app, ["health", "-c", str(cfg)])
    assert result.exit_code == 0 and "healthy" in result.output
    old = time.time() - 60
    os.utime(tmp_path / "beat", (old, old))
    result = runner.invoke(app, ["health", "-c", str(cfg)])
    assert result.exit_code == 1 and "last heartbeat 60 s ago" in result.output


async def test_an_unwritable_heartbeat_does_not_stop_the_server(tmp_path):
    task = asyncio.create_task(cli._run(tmp_path / "missing" / "beat"))
    await asyncio.sleep(0.1)
    assert not task.done()
    task.cancel()


def test_health_without_a_heartbeat_file(tmp_path):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("{}", encoding="utf-8")
    assert runner.invoke(app, ["health", "-c", str(cfg)]).exit_code == 2


def test_check_refuses_what_strict_fingerprint_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "fingerprint_problems", lambda *a: ["something is missing"])
    cfg = tmp_path / "config.yaml"
    persona = f"persona:\n  directory: {(REPO_ROOT / 'data' / 'personas').as_posix()}\n"
    cfg.write_text(persona, encoding="utf-8")
    result = runner.invoke(app, ["serve", "--check", "-c", str(cfg)])
    assert result.exit_code == 0 and "warning: something is missing" in result.output
    cfg.write_text(persona + "server:\n  strict_fingerprint: true\n", encoding="utf-8")
    result = runner.invoke(app, ["serve", "--check", "-c", str(cfg)])
    assert result.exit_code == 3 and "error: something is missing" in result.output


# --- mirage disk (deploy/guard.sh reads the exit code) -----------------------------------


@pytest.mark.parametrize(
    ("used", "free", "code", "text"),
    [
        (790, 210, 0, "79% full"),
        (791, 209, 10, "warning: the event log's disk is 80% full"),
        (890, 110, 10, "warning"),
        (891, 109, 11, "critical: the event log's disk is 90% full"),
        (1000, 0, 11, "100% full, 0 MB left (limit 90%)"),
        (0, 0, 0, "0% full"),
    ],
)
def test_disk_levels(tmp_path, monkeypatch, used, free, code, text):
    asked = []

    def disk_usage(folder):
        asked.append(folder)
        # total also has the blocks reserved for root: not counted, as in df
        return SimpleNamespace(total=used + free + 50, used=used, free=free)

    monkeypatch.setattr(cli.shutil, "disk_usage", disk_usage)
    cfg = tmp_path / "config.yaml"
    cfg.write_text("logging:\n  event_log: logs/new/mirage.json\n", encoding="utf-8")
    result = runner.invoke(app, ["disk", "-c", str(cfg)])
    assert result.exit_code == code and text in result.output
    assert asked == [tmp_path.resolve()]  # logs/new is not there yet


def test_disk_limits_come_from_the_config(tmp_path):
    cfg = tmp_path / "config.yaml"
    limits = "logging:\n  disk_warning_percent: {}\n  disk_critical_percent: {}\n"
    cfg.write_text(limits.format(90, 90), encoding="utf-8")
    result = runner.invoke(app, ["disk", "-c", str(cfg)])
    assert result.exit_code == 2 and "must be below" in result.output
    cfg.write_text(limits.format(0, 1), encoding="utf-8")
    assert runner.invoke(app, ["disk", "-c", str(cfg)]).exit_code == 11  # a real disk


def test_disk_that_cannot_be_checked(tmp_path, monkeypatch):
    def fail(folder):
        raise OSError("no such device")

    monkeypatch.setattr(cli.shutil, "disk_usage", fail)
    cfg = tmp_path / "config.yaml"
    cfg.write_text("{}\n", encoding="utf-8")
    assert runner.invoke(app, ["disk", "-c", str(cfg)]).exit_code == 1
