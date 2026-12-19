from pathlib import Path

from typer.testing import CliRunner

from mirage import __version__
from mirage.cli import app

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
