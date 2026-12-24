"""The deployment files agree with each other and with the code (docs/deploy.md). The
container itself is built and checked in CI (job ``container``)."""

from __future__ import annotations

import importlib.util
import re
import shutil
import socket
import subprocess
from pathlib import Path

import pytest
import yaml

from mirage.config import LoggingConfig, load_config

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def compose(name: str) -> dict:
    return yaml.safe_load(read(name))


def probe():
    spec = importlib.util.spec_from_file_location("egress_probe", DEPLOY / "egress_probe.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_container_has_no_privileges():
    service = compose("docker-compose.yml")["services"]["honeypot"]
    assert service["user"] == "10001:10001" and service["read_only"] is True
    assert service["cap_drop"] == ["ALL"] and "cap_add" not in service
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert not {"privileged", "network_mode", "pid", "devices", "extra_hosts"} & service.keys()
    assert all(m.endswith(":ro") or m == "data:/data" for m in service["volumes"])
    assert "docker.sock" not in read("docker-compose.yml") + read("docker-compose.llm.yml")
    assert re.search(r"^USER 10001:10001$", read("Dockerfile"), re.MULTILINE)


def test_it_is_published_on_loopback_unless_told_otherwise():
    (port,) = compose("docker-compose.yml")["services"]["honeypot"]["ports"]
    assert port == "${MIRAGE_PUBLISH:-127.0.0.1:2222}:2222"


def test_the_firewall_filters_the_bridges_compose_makes():
    networks = (
        compose("docker-compose.yml")["networks"] | compose("docker-compose.llm.yml")["networks"]
    )
    bridges = {n["driver_opts"]["com.docker.network.bridge.name"] for n in networks.values()}
    rules = read("deploy/nftables/mirage-egress.nft")
    (elements,) = re.findall(r"elements = \{(.*?)\}", rules)
    assert set(re.findall(r'"([^"]+)"', elements)) == bridges
    assert "flush ruleset" not in re.sub(r"#.*", "", rules)
    assert all(n["enable_ipv6"] is False for n in networks.values())
    assert compose("docker-compose.llm.yml")["networks"]["llm"]["internal"] is True


def test_no_container_has_a_dns_server():
    for name in ("docker-compose.yml", "docker-compose.llm.yml"):
        for service in compose(name)["services"].values():
            assert service.get("dns", ["192.0.2.1"]) == ["192.0.2.1"]  # TEST-NET-1


def test_the_build_context_is_an_allow_list():
    rules = [r for r in read(".dockerignore").splitlines() if r and not r.startswith("#")]
    assert rules[0] == "*" and rules.index("data/*") == rules.index("!data") + 1
    allowed = {r[1:] for r in rules if r.startswith("!")}
    assert allowed == {
        "pyproject.toml", "uv.lock", "README.md", "LICENSE", "src",
        "data", "data/personas", "data/providers",
    }  # fmt: skip


def test_ci_and_the_image_build_the_same_liboqs():
    commit = r"LIBOQS_COMMIT[=:] ?([0-9a-f]{40})"
    found = {re.search(commit, read(n))[1] for n in ("Dockerfile", ".github/workflows/ci.yml")}
    assert len(found) == 1
    images = re.findall(r"^FROM (\S+)|--from=(ghcr\S+)", read("Dockerfile"), re.MULTILINE)
    assert len(images) == 4 and all("@sha256:" in a + b for a, b in images)


def test_the_container_config_is_strict_and_writes_to_data_only():
    config = load_config(DEPLOY / "config.docker.example.yaml")
    assert config.server.strict_fingerprint and config.persona.provider is None
    written = (config.server.host_key_dir, config.logging.event_log, config.honeytokens.file,
               config.logging.pseudonym_secret)  # fmt: skip
    # as posix text: on Windows a drive letter goes before it
    assert all("/data/" in p.as_posix() and "/app/" not in p.as_posix() for p in written)
    assert config.server.heartbeat_file.as_posix().endswith("/run/mirage/heartbeat")


def test_the_probe_counts_every_answer_as_a_way_out(monkeypatch):
    module = probe()
    monkeypatch.setattr(module, "TIMEOUT", 5.0)
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        assert module.tcp("127.0.0.1", port) == "connected"
    assert module.tcp("127.0.0.1", port) == "ConnectionRefusedError"  # it came back
    monkeypatch.setattr(module, "TIMEOUT", 0.2)
    assert module.resolve("nothing.invalid") is None


@pytest.mark.parametrize("name", ["check.sh", "guard.sh"])
def test_shell_scripts_have_unix_line_ends(name):
    assert b"\r" not in (DEPLOY / name).read_bytes()


@pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(), reason="not a git checkout"
)
def test_the_scripts_are_committed_as_executable():
    # asked from git: Windows has no execute bit
    command = ["git", "ls-files", "-s", "deploy/check.sh", "deploy/guard.sh"]
    listed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)  # noqa: S603
    assert [line[:7] for line in listed.stdout.splitlines()] == ["100755 "] * 2, listed


def test_the_block_is_loaded_whenever_something_may_have_flushed_it():
    load = "/usr/sbin/nft -f /etc/mirage/mirage-egress.nft"
    drop_in = "deploy/systemd/{}.service.d/mirage-egress.conf"
    assert f"\nExecStartPre={load}\n" in read(drop_in.format("docker"))
    nftables = read(drop_in.format("nftables"))
    assert f"\nExecStartPost={load}\n" in nftables and f"\nExecReload={load}\n" in nftables


def test_retention_deletes_before_the_step_a_damaged_file_stops():
    unit = read("deploy/systemd/mirage-retention.service")
    assert re.findall(r"^ExecStart=.* mirage logs (\w+)", unit, re.M) == ["prune", "pseudonymize"]


def test_the_guard_agrees_with_compose_and_the_config():
    guard = read("deploy/guard.sh")
    user = compose("docker-compose.yml")["services"]["honeypot"]["user"].split(":")[0]
    assert f"\nuid={user} " in guard
    assert f"pkill -KILL -u {user};" in read("deploy/systemd/mirage-guard-failed.service")
    bridge = compose("docker-compose.yml")["networks"]["front"]["driver_opts"]
    assert f"\nbridge={bridge['com.docker.network.bridge.name']} " in guard
    # it reads the limits with sed: the same defaults, and plain numbers in the example
    fields = LoggingConfig.model_fields
    for key in ("disk_warning_percent", "disk_critical_percent"):
        assert f"limit {key} {fields[key].default} " in guard
        example = read("deploy/config.docker.example.yaml")
        assert re.search(rf"^\s+{key}:\s*[0-9]{{1,2}}\s*(#.*)?$", example, re.M)
    # nothing the container prints: it would end up in root's memory and in the journal
    assert "docker exec" not in re.sub(r"#.*", "", guard)
    assert "docker start" not in guard and "docker restart" not in guard
    # `docker stop` lasts with this policy only: `always` starts it again with Docker
    assert compose("docker-compose.yml")["services"]["honeypot"]["restart"] == "unless-stopped"
    assert "OnCalendar=minutely" in read("deploy/systemd/mirage-guard.timer")
