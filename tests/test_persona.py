import pytest
import yaml

from mirage.persona.loader import PersonaError, load_persona
from tests.conftest import PERSONA_DIR


def test_repo_persona_loads():
    persona = load_persona(PERSONA_DIR)
    assert persona.hostname == "web-prod-02"
    assert persona.ssh.version == "OpenSSH_10.2p1 Ubuntu-2ubuntu3.8"
    assert [k.type for k in persona.ssh.host_keys] == [
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ssh-ed25519",
    ]
    assert persona.home_of("root") == "/root"
    assert persona.home_of("deploy") == "/home/deploy"


def test_repo_persona_sshd_config():
    sshd = load_persona(PERSONA_DIR).ssh.sshd_config
    assert sshd.permit_root_login == "yes"
    assert sshd.password_authentication == "yes"
    assert sshd.allow_tcp_forwarding == "no"
    assert not sshd.local_forwarding_allowed
    assert not sshd.remote_forwarding_allowed


@pytest.mark.parametrize(
    ("setting", "local", "remote"),
    [("yes", True, True), ("all", True, True), ("local", True, False), ("remote", False, True)],
)
def test_forwarding_setting(tmp_path, setting, local, remote):
    data = base()
    data["ssh"]["sshd_config"]["AllowTcpForwarding"] = setting
    sshd = load_persona(write_persona(tmp_path, data)).ssh.sshd_config
    assert (sshd.local_forwarding_allowed, sshd.remote_forwarding_allowed) == (local, remote)


def test_sshd_config_rejects_unknown_value(tmp_path):
    data = base()
    data["ssh"]["sshd_config"]["AllowTcpForwarding"] = "maybe"
    with pytest.raises(PersonaError, match="AllowTcpForwarding"):
        load_persona(write_persona(tmp_path, data))


def test_persona_has_no_hyperv_or_asyncssh_traces():
    # Check the values (what an attacker can see), not the explanatory comments.
    data = yaml.safe_load((PERSONA_DIR / "persona.yaml").read_text(encoding="utf-8"))
    text = yaml.safe_dump(data).lower()
    for trace in ("asyncssh", "00:15:5d", "hyper-v", "microsoft", "10.40.40."):
        assert trace not in text


def write_persona(tmp_path, data):
    (tmp_path / "persona.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return tmp_path


def base():
    data = yaml.safe_load((PERSONA_DIR / "persona.yaml").read_text(encoding="utf-8"))
    data.pop("llm")  # its few-shot examples are prepared outputs (outputs/), not copied here
    data["trap"].pop("file")  # the trap's notes file is in files/ (M7b), not copied here
    return data


def test_llm_examples_must_be_plain_prepared_outputs(tmp_path):
    data = base()
    data["llm"] = {"examples": ["lsblk"]}  # no outputs/ here
    with pytest.raises(PersonaError, match=r"llm.examples"):
        load_persona(write_persona(tmp_path, data))


@pytest.mark.parametrize(
    "version",
    ["SSH-2.0-OpenSSH_10.2", "AsyncSSH_2.24", "OpenSSH\x1b[2J", "mirage 1.0", ""],
)
def test_bad_ssh_version_rejected(tmp_path, version):
    data = base()
    data["ssh"]["version"] = version
    with pytest.raises(PersonaError):
        load_persona(write_persona(tmp_path, data))


@pytest.mark.parametrize("hostname", ["Web-Prod", "web_prod", "-web", "a" * 64, "web.prod"])
def test_bad_hostname_rejected(tmp_path, hostname):
    data = base()
    data["hostname"] = hostname
    with pytest.raises(PersonaError, match="hostname"):
        load_persona(write_persona(tmp_path, data))


def test_unknown_key_rejected(tmp_path):
    data = base()
    data["kernal"] = "x"
    with pytest.raises(PersonaError):
        load_persona(write_persona(tmp_path, data))


def test_missing_persona(tmp_path):
    with pytest.raises(PersonaError, match="not found"):
        load_persona(tmp_path)
