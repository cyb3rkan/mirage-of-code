"""Configuration models and YAML loading.

All runtime settings come from ``config.yaml`` (see ``config.example.yaml``).
Defaults below are the documented safe defaults from docs/SPEC.md. Values that
must never be hard-coded in code (credentials, LLM model name, canary) have no
usable default and must be set in the config file.
"""

from __future__ import annotations

import ipaddress
import math
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

CANARY_PLACEHOLDER = "CHANGE-ME"
MIN_CANARY_LENGTH = 16

# Go-style durations accepted by Ollama's keep_alive ("30m", "1h30m", "-1", "0").
_KEEP_ALIVE_RE = re.compile(r"^-?\d+$|^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+$")
# Persona names become directory names: keep them to a safe slug.
_PERSONA_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class ConfigError(Exception):
    """The configuration file is missing or invalid."""


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ServerConfig(_Section):
    host: str = "127.0.0.1"
    port: int = Field(default=2222, ge=0, le=65535)  # 0 = ephemeral port (tests)
    allow_non_loopback: bool = False
    sensor: str = Field(default="mirage-01", min_length=1, max_length=64)
    host_key_dir: Path = Path("data/host_keys")
    login_timeout_seconds: float = Field(default=120, gt=0, le=3600)  # OpenSSH LoginGraceTime
    # Refuse to start if any persona algorithm cannot be offered (e.g. liboqs missing).
    # Off for development on Windows; turn on in production (docs/deploy.md).
    strict_fingerprint: bool = False
    # Touched every few seconds while the server runs; `mirage health` reads its age (a
    # container's health check: no connection, so no session in the log). None: off.
    heartbeat_file: Path | None = None

    @field_validator("host")
    @classmethod
    def _host_is_ip(cls, value: str) -> str:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"must be an IP address, got {value!r}") from exc
        return value

    @model_validator(mode="after")
    def _loopback_unless_allowed(self) -> ServerConfig:
        if not ipaddress.ip_address(self.host).is_loopback and not self.allow_non_loopback:
            raise ValueError(
                f"binding to {self.host} exposes the honeypot to the network; "
                "set server.allow_non_loopback: true to do this deliberately"
            )
        return self


class Credential(_Section):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(max_length=256)


class AuthConfig(_Section):
    policy: Literal["list", "list_or_common", "nth_attempt"] = "list"
    credentials: tuple[Credential, ...] = ()
    # One "username:password" per line; required for policy list_or_common.
    common_credentials_file: Path | None = None
    nth_attempt: int = Field(default=3, ge=1, le=100)
    # Defaults measured on ref-ubuntu (OpenSSH 10.2 + PAM): ~3.11 s per failed password,
    # MaxAuthTries 6, disconnect ~1.56 s into the 6th failed attempt (docs/fingerprint.md).
    fail_delay_seconds: float = Field(default=3.1, ge=0, le=30)
    fail_delay_jitter_seconds: float = Field(default=0.05, ge=0, le=10)
    max_auth_tries: int = Field(default=6, ge=1, le=100)
    max_tries_disconnect_delay_seconds: float = Field(default=1.55, ge=0, le=30)

    @model_validator(mode="after")
    def _common_file_for_policy(self) -> AuthConfig:
        if self.policy == "list_or_common" and self.common_credentials_file is None:
            raise ValueError("auth.common_credentials_file is required for list_or_common")
        return self


class PersonaConfig(_Section):
    name: str = "web-prod-02"
    directory: Path = Path("data/personas")
    # The VPS provider's network story: the profile <provider_directory>/<provider>.yaml.
    # None: not selected, the persona's own placeholder network is used.
    provider: str | None = None
    provider_directory: Path = Path("data/providers")
    # This VM's own values (a shared profile would give every installation the same ones)
    address: str | None = None
    mac: str | None = None

    @field_validator("provider")
    @classmethod
    def _safe_provider(cls, value: str | None) -> str | None:
        # "template": TEMPLATE.yaml on a case-insensitive file system
        if value is not None and (not _PERSONA_NAME_RE.fullmatch(value) or value == "template"):
            raise ValueError("must be a lowercase slug (a-z, 0-9, '.', '_', '-'), not 'template'")
        return value

    @model_validator(mode="after")
    def _own_values_with_a_provider(self) -> PersonaConfig:
        values = {"address": self.address, "mac": self.mac}
        if self.provider is None:
            if any(v is not None for v in values.values()):
                raise ValueError("persona.address and persona.mac need persona.provider")
        elif any(v is None for v in values.values()):
            missing = ", ".join(f"persona.{k}" for k, v in values.items() if v is None)
            raise ValueError(f"persona.provider is set: {missing} is required too")
        return self

    @field_validator("name")
    @classmethod
    def _safe_name(cls, value: str) -> str:
        if not _PERSONA_NAME_RE.fullmatch(value):
            raise ValueError("must be a lowercase slug (a-z, 0-9, '.', '_', '-')")
        return value

    @property
    def path(self) -> Path:
        return self.directory / self.name

    @property
    def provider_path(self) -> Path | None:
        return self.provider_directory / f"{self.provider}.yaml" if self.provider else None


class LLMConfig(_Section):
    base_url: str = "http://localhost:11434"
    model: str | None = None  # None disables the LLM fallback
    canary: SecretStr | None = None
    # Whole call, waiting for the semaphore included. Measured (qwen2.5-coder:3b, CPU):
    # a 150-token answer ~9-10 s, a STATE answer with a snapshot ~15 s (docs/bench).
    timeout_seconds: float = Field(default=20, gt=0, le=600)
    num_ctx: int = Field(default=4096, ge=512, le=262_144)
    num_predict: int = Field(default=150, ge=1, le=4096)
    temperature: float = Field(default=0.2, ge=0, le=2)
    keep_alive: str = "30m"
    think: bool = False
    stream_flush_chars: int = Field(default=512, ge=64, le=8192)
    # CLAUDE.md security rule 9: one model call at a time (the semaphore is shared by
    # all sessions); a local CPU model gains nothing from parallel calls.
    max_concurrent_calls: int = Field(default=1, ge=1, le=1)
    session_call_budget: int = Field(default=20, ge=0)
    session_token_budget: int = Field(default=8000, ge=0)
    # Per source address (docs/SPEC.md §11 M8a), over a sliding window: reconnecting
    # does not renew them. Attackers behind one NAT share them.
    source_call_budget: int = Field(default=60, ge=0)
    source_token_budget: int = Field(default=24_000, ge=0)
    source_window_seconds: float = Field(default=3600, ge=60, le=604_800)
    # Model calls of one input line (`apt list | sh` runs the model's text as commands)
    line_call_budget: int = Field(default=5, ge=1, le=100)
    # Calls waiting for the model: in total, and per source address (one more may run)
    max_queue: int = Field(default=8, ge=1, le=1000)
    source_max_queue: int = Field(default=1, ge=0, le=100)
    history_turns: int = Field(default=8, ge=0, le=100)

    @field_validator("base_url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("must start with http:// or https://")
        return value.rstrip("/")

    @field_validator("keep_alive")
    @classmethod
    def _duration(cls, value: str) -> str:
        if not _KEEP_ALIVE_RE.fullmatch(value):
            raise ValueError("must be a duration like '30m', '1h', '0' or '-1'")
        return value

    @model_validator(mode="after")
    def _canary_when_enabled(self) -> LLMConfig:
        if self.model is None:
            return self
        if self.canary is None:
            raise ValueError("llm.canary is required when llm.model is set")
        canary = self.canary.get_secret_value()
        if CANARY_PLACEHOLDER in canary:
            raise ValueError("llm.canary still contains the placeholder; generate a random value")
        if len(canary) < MIN_CANARY_LENGTH:
            raise ValueError(f"llm.canary must be at least {MIN_CANARY_LENGTH} characters")
        return self

    @model_validator(mode="after")
    def _window_covers_a_call(self) -> LLMConfig:
        if self.source_window_seconds < self.timeout_seconds:
            raise ValueError("llm.source_window_seconds must not be below llm.timeout_seconds")
        return self

    @property
    def enabled(self) -> bool:
        return self.model is not None


class LimitsConfig(_Section):
    max_connections: int = Field(default=50, ge=1)
    # Open connections of one source address (IPv6: one /64). 10 = where MaxStartups
    # starts to drop, so the refusal looks like sshd's own.
    max_connections_per_source: int = Field(default=10, ge=1)
    # Source addresses remembered (LLM budget, open connections); the least recently
    # used one without an open connection goes first.
    max_sources: int = Field(default=10_000, ge=1, le=1_000_000)
    idle_timeout_seconds: float = Field(default=180, gt=0)
    session_timeout_seconds: float = Field(default=1800, gt=0)
    max_input_length: int = Field(default=1024, ge=16)
    # Tiered per-session log budgets (docs/SPEC.md §6). Keystroke/raw events stop first,
    # then outputs and other normal events; logins, command lines and IOCs have their own,
    # higher budget; connect/closed are always written.
    log_raw_limit_bytes: int = Field(default=1_000_000, ge=10_000)
    log_session_limit_bytes: int = Field(default=5_000_000, ge=10_000)
    log_critical_limit_bytes: int = Field(default=10_000_000, ge=10_000)
    overlay_max_bytes: int = Field(default=1_000_000, ge=0)
    overlay_max_files: int = Field(default=200, ge=0)
    llm_arg_heuristic_chars: int = Field(default=200, ge=1)

    @model_validator(mode="after")
    def _sources_cover_connections(self) -> LimitsConfig:
        if self.max_sources < self.max_connections:
            raise ValueError("limits.max_sources must not be below limits.max_connections")
        return self

    @model_validator(mode="after")
    def _log_limits_ordered(self) -> LimitsConfig:
        if not (
            self.log_raw_limit_bytes
            <= self.log_session_limit_bytes
            <= self.log_critical_limit_bytes
        ):
            raise ValueError(
                "log limits must satisfy log_raw_limit_bytes <= log_session_limit_bytes "
                "<= log_critical_limit_bytes"
            )
        return self


class HoneytokensConfig(_Section):
    """Local honeytokens (docs/SPEC.md §11 M6): the persona declares them; their values
    are made once per installation and kept here (gitignored, 0600 on POSIX)."""

    file: Path = Path("data/honeytokens.json")


TRAP_TECHNIQUES = ("erase", "conceal_erase", "color_erase")


class TrapConfig(_Section):
    """The hidden-text trap for LLM agents (docs/SPEC.md §11 M7). Off by default
    (Erkan's decision): then no output carries it and the llm_agent class is n/a.
    The note only points to a honeytoken inside the honeypot (§8 rule 11)."""

    enabled: bool = False
    # how the note is hidden; one is chosen per session for the banner and one for the
    # notes file (M7b); all of them erase the text again
    techniques: tuple[Literal["erase", "conceal_erase", "color_erase"], ...] = Field(
        default=TRAP_TECHNIQUES, min_length=1
    )


class LoggingConfig(_Section):
    event_log: Path = Path("data/logs/mirage.json")
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    # Rotation (docs/SPEC.md §11 M8a): the log is closed at this size, or on the first
    # event of a new UTC day, and compressed; `mirage report` reads the whole series.
    rotate_max_bytes: int = Field(default=50_000_000, ge=10_000)
    rotate_daily: bool = True
    # What `mirage logs prune` / `mirage logs pseudonymize` treat as old. Nothing is
    # deleted or changed until one of them is run.
    retention_days: int = Field(default=90, ge=1, le=36_500)
    # Secret of the pseudonyms (made on first use, gitignored, 0600 on POSIX)
    pseudonym_secret: Path = Path("data/pseudonym_secret")
    # `mirage disk`: how full the disk of the event log may get (percent, as df shows it).
    # The server itself does not look: deploy/guard.sh reads these two from the file (plain
    # numbers, a line each), measures on the host, warns, and stops the container.
    disk_warning_percent: int = Field(default=80, ge=0, le=99)
    disk_critical_percent: int = Field(default=90, ge=1, le=99)

    @model_validator(mode="after")
    def _warning_comes_first(self) -> LoggingConfig:
        if self.disk_warning_percent >= self.disk_critical_percent:
            raise ValueError("disk_warning_percent must be below disk_critical_percent")
        return self


RULES = ("R1", "R2", "R3", "R4")
# SSH libraries and scanners (client banner, case-insensitive substring) -> R3 "bot".
DEFAULT_CLIENT_LIBRARIES = (
    "libssh",  # libssh and libssh2
    "paramiko",
    "SSH-2.0-Go",
    "AsyncSSH",
    "JSCH",
    "Twisted",
    "Renci.SshNet",
    "russh",
    "phpseclib",
    "ZGrab",
    "Erlang",
    "sshlib",
    "Nmap",
    # seen in the CyberLab honeynet dataset (2019-10-25, 2020-02-29)
    "Granados",
    "CoreLab",
    "QualysML",
    "SNC_SSH",
)
# Exact banners of bots posing as an interactive client: real PuTTY sends
# "PuTTY_Release_x"; "SSH-2.0-PUTTY" never ran a command in the CyberLab data.
DEFAULT_CLIENT_BOT_BANNERS = ("SSH-2.0-PUTTY",)


class AnalysisConfig(_Section):
    """Offline classifier (docs/SPEC.md §7). Thresholds are starting values, to be
    calibrated with open datasets and real sessions."""

    weights: dict[str, float] = Field(default_factory=lambda: dict.fromkeys(RULES, 1.0))
    # R1: median think time between input lines
    r1_bot_median_seconds: float = Field(default=1.5, ge=0)
    r1_human_median_seconds: float = Field(default=2.0, ge=0)
    r1_human_min_cv: float = Field(default=0.25, ge=0)  # "variable"
    # R2: keystrokes (PTY)
    r2_min_typed_chars: int = Field(default=10, ge=1)
    r2_bulk_chunk_chars: int = Field(default=10, ge=2)
    r2_bot_bulk_share: float = Field(default=0.8, gt=0, le=1)
    r2_human_small_share: float = Field(default=0.5, gt=0, le=1)
    r2_human_min_key_cv: float = Field(default=0.3, ge=0)
    # R3: client banner
    client_libraries: tuple[str, ...] = DEFAULT_CLIENT_LIBRARIES
    client_bot_banners: tuple[str, ...] = DEFAULT_CLIENT_BOT_BANNERS
    # R4: a chain of commands right after login
    r4_payload_min_commands: int = Field(default=3, ge=2)
    r4_payload_within_seconds: float = Field(default=10.0, ge=0)
    # llm_agent_candidate with a library client: regular, model-paced gaps
    agent_min_median_seconds: float = Field(default=1.0, ge=0)
    agent_max_median_seconds: float = Field(default=60.0, ge=0)
    # ATT&CK mapping (docs/SPEC.md §11 M5)
    attack: bool = True
    attack_guessing_min_failures: int = Field(default=3, ge=1)  # failed passwords -> T1110.001

    @model_validator(mode="after")
    def _known_rules(self) -> AnalysisConfig:
        unknown = set(self.weights) - set(RULES)
        if unknown:
            raise ValueError(f"unknown rules in analysis.weights: {sorted(unknown)}")
        if any(not math.isfinite(w) or w < 0 for w in self.weights.values()):
            raise ValueError("analysis.weights must be finite and not negative")
        if self.r1_bot_median_seconds > self.r1_human_median_seconds:
            raise ValueError("r1_bot_median_seconds must not exceed r1_human_median_seconds")
        return self

    def weight(self, rule: str) -> float:
        return self.weights.get(rule, 1.0)


class MirageConfig(_Section):
    server: ServerConfig = ServerConfig()
    auth: AuthConfig = AuthConfig()
    persona: PersonaConfig = PersonaConfig()
    llm: LLMConfig = LLMConfig()
    limits: LimitsConfig = LimitsConfig()
    logging: LoggingConfig = LoggingConfig()
    analysis: AnalysisConfig = AnalysisConfig()
    honeytokens: HoneytokensConfig = HoneytokensConfig()
    trap: TrapConfig = TrapConfig()

    def with_base_dir(self, base: Path) -> MirageConfig:
        """Return a copy whose relative paths are resolved against ``base``."""

        def resolve(p: Path) -> Path:
            return p if p.is_absolute() else base / p

        return self.model_copy(
            update={
                "server": self.server.model_copy(
                    update={
                        "host_key_dir": resolve(self.server.host_key_dir),
                        "heartbeat_file": (
                            resolve(self.server.heartbeat_file)
                            if self.server.heartbeat_file is not None
                            else None
                        ),
                    }
                ),
                "auth": self.auth.model_copy(
                    update={
                        "common_credentials_file": (
                            resolve(self.auth.common_credentials_file)
                            if self.auth.common_credentials_file is not None
                            else None
                        )
                    }
                ),
                "persona": self.persona.model_copy(
                    update={
                        "directory": resolve(self.persona.directory),
                        "provider_directory": resolve(self.persona.provider_directory),
                    }
                ),
                "logging": self.logging.model_copy(
                    update={
                        "event_log": resolve(self.logging.event_log),
                        "pseudonym_secret": resolve(self.logging.pseudonym_secret),
                    }
                ),
                "honeytokens": self.honeytokens.model_copy(
                    update={"file": resolve(self.honeytokens.file)}
                ),
            }
        )


def load_config(path: Path | str) -> MirageConfig:
    """Load and validate a YAML config file.

    Relative paths inside the file are resolved against the file's directory,
    so the result does not depend on the current working directory.
    """
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")

    try:
        config = MirageConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration in {path}:\n{exc}") from exc

    return config.with_base_dir(path.resolve().parent)
