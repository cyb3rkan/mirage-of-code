from pathlib import Path

import pytest

from mirage.config import ConfigError, MirageConfig, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_CANARY = "q7Xv-2kLm9Pz0aRt5bWc"


def write(tmp_path: Path, text: str, name: str = "config.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_example_config_is_valid():
    cfg = load_config(REPO_ROOT / "config.example.yaml")
    assert cfg.server.host == "127.0.0.1"
    assert cfg.server.port == 2222
    assert cfg.llm.enabled is False
    assert cfg.auth.credentials[0].username == "root"


def test_empty_file_gives_safe_defaults(tmp_path):
    cfg = load_config(write(tmp_path, ""))
    assert cfg.server.host == "127.0.0.1"
    assert cfg.llm.num_predict == 150
    assert cfg.llm.stream_flush_chars == 512
    assert cfg.llm.max_concurrent_calls == 1
    assert cfg.auth.credentials == ()


def test_relative_paths_resolve_against_config_dir(tmp_path):
    cfg = load_config(write(tmp_path, "logging:\n  event_log: logs/x.json\n"))
    assert cfg.logging.event_log == tmp_path.resolve() / "logs" / "x.json"
    assert cfg.server.host_key_dir == tmp_path.resolve() / "data" / "host_keys"
    assert cfg.persona.path == tmp_path.resolve() / "data" / "personas" / "web-prod-02"


def test_unknown_key_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="prot"):
        load_config(write(tmp_path, "server:\n  prot: 22\n"))


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_invalid_yaml(tmp_path):
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(write(tmp_path, "server: [unclosed\n"))


def test_top_level_must_be_mapping(tmp_path):
    with pytest.raises(ConfigError, match="mapping"):
        load_config(write(tmp_path, "- a\n- b\n"))


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "::"])
def test_non_loopback_bind_requires_opt_in(tmp_path, host):
    with pytest.raises(ConfigError, match="allow_non_loopback"):
        load_config(write(tmp_path, f'server:\n  host: "{host}"\n'))
    cfg = load_config(write(tmp_path, f'server:\n  host: "{host}"\n  allow_non_loopback: true\n'))
    assert cfg.server.host == host


def test_host_must_be_ip(tmp_path):
    with pytest.raises(ConfigError, match="IP address"):
        load_config(write(tmp_path, "server:\n  host: localhost\n"))


def test_llm_model_requires_canary(tmp_path):
    with pytest.raises(ConfigError, match="canary is required"):
        load_config(write(tmp_path, "llm:\n  model: qwen3:4b\n"))


def test_placeholder_canary_rejected(tmp_path):
    with pytest.raises(ConfigError, match="placeholder"):
        load_config(write(tmp_path, "llm:\n  model: qwen3:4b\n  canary: CHANGE-ME-later-ok\n"))


def test_short_canary_rejected(tmp_path):
    with pytest.raises(ConfigError, match="at least"):
        load_config(write(tmp_path, "llm:\n  model: qwen3:4b\n  canary: short\n"))


def test_llm_enabled_with_valid_canary(tmp_path):
    cfg = load_config(write(tmp_path, f"llm:\n  model: qwen3:4b\n  canary: {VALID_CANARY}\n"))
    assert cfg.llm.enabled
    assert cfg.llm.canary is not None
    assert cfg.llm.canary.get_secret_value() == VALID_CANARY
    # The canary must never leak through repr / logging of the config.
    assert VALID_CANARY not in repr(cfg)


@pytest.mark.parametrize("name", ["../etc", "Web", "a/b", "", "web prod"])
def test_persona_name_must_be_slug(tmp_path, name):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, f'persona:\n  name: "{name}"\n'))


@pytest.mark.parametrize("value", ["30m", "1h30m", "0", "-1", "45s"])
def test_keep_alive_accepts_durations(value):
    MirageConfig.model_validate({"llm": {"keep_alive": value}})


def test_keep_alive_rejects_garbage(tmp_path):
    with pytest.raises(ConfigError, match="duration"):
        load_config(write(tmp_path, "llm:\n  keep_alive: forever\n"))


def test_config_is_immutable():
    cfg = MirageConfig()
    with pytest.raises(Exception, match="frozen"):
        cfg.server.port = 22  # type: ignore[misc]


def test_default_log_limits_are_tiered():
    limits = MirageConfig().limits
    assert (
        limits.log_raw_limit_bytes
        < limits.log_session_limit_bytes
        < limits.log_critical_limit_bytes
    )


def test_log_limits_must_be_ordered(tmp_path):
    text = "limits:\n  log_raw_limit_bytes: 6000000\n  log_session_limit_bytes: 5000000\n"
    with pytest.raises(ConfigError, match="log_raw_limit_bytes <= log_session_limit_bytes"):
        load_config(write(tmp_path, text))
