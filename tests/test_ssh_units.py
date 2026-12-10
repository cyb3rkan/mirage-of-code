"""Unit tests for the pure SSH helpers: auth policy, host keys, algorithm plan."""

import os

import asyncssh
import pytest

from mirage.config import AuthConfig
from mirage.persona.loader import HostKeySpec, load_persona
from mirage.ssh.algorithms import plan_algorithms, restrict_host_keypairs
from mirage.ssh.auth import AuthPolicy, load_credentials_file
from mirage.ssh.hostkeys import HostKeyError, load_or_create_host_keys
from tests.conftest import PERSONA_DIR

# --- auth policy -------------------------------------------------------------------


def cfg(**kw):
    return AuthConfig.model_validate(
        {"credentials": [{"username": "root", "password": "toor"}], **kw}
    )


def test_list_policy():
    policy = AuthPolicy(cfg())
    assert policy.check("1.1.1.1", "root", "toor")
    assert not policy.check("1.1.1.1", "root", "123456")
    assert not policy.check("1.1.1.1", "admin", "toor")


def test_list_or_common_policy(tmp_path):
    common = tmp_path / "common.txt"
    common.write_text("# weak\nadmin:admin\n\npi:raspberry\nbroken-line\n", encoding="utf-8")
    assert load_credentials_file(common) == {("admin", "admin"), ("pi", "raspberry")}
    policy = AuthPolicy.from_config(cfg(policy="list_or_common", common_credentials_file=common))
    assert policy.check("1.1.1.1", "root", "toor")
    assert policy.check("1.1.1.1", "pi", "raspberry")
    assert not policy.check("1.1.1.1", "pi", "pi")


def test_list_or_common_requires_file():
    with pytest.raises(ValueError, match="common_credentials_file"):
        cfg(policy="list_or_common")


def test_nth_attempt_policy_per_source_ip():
    policy = AuthPolicy(cfg(policy="nth_attempt", nth_attempt=3))
    assert not policy.check("1.1.1.1", "root", "a")
    assert not policy.check("1.1.1.1", "root", "b")
    assert not policy.check("2.2.2.2", "root", "x")  # other source has its own counter
    assert policy.check("1.1.1.1", "root", "c")  # 3rd attempt from 1.1.1.1
    assert policy.check("1.1.1.1", "root", "c")  # accepted pair keeps working
    assert not policy.check("1.1.1.1", "root", "d")


def test_nth_attempt_state_is_bounded():
    policy = AuthPolicy(cfg(policy="nth_attempt", nth_attempt=5), max_sources=10)
    for i in range(1000):
        policy.check(f"10.0.{i // 256}.{i % 256}", "root", "x")
    assert len(policy._attempts) <= 10
    assert len(policy._accepted) <= 10


# --- host keys ---------------------------------------------------------------------

SPECS = [
    HostKeySpec(type="ssh-rsa", bits=2048),  # small key keeps the test fast
    HostKeySpec(type="ecdsa-sha2-nistp256"),
    HostKeySpec(type="ssh-ed25519"),
]


def test_host_keys_generated_once_and_reused(tmp_path):
    keys1 = load_or_create_host_keys(tmp_path / "keys", SPECS)
    keys2 = load_or_create_host_keys(tmp_path / "keys", SPECS)
    assert [k.get_algorithm() for k in keys1] == ["ssh-rsa", "ecdsa-sha2-nistp256", "ssh-ed25519"]
    assert [k.get_fingerprint() for k in keys1] == [k.get_fingerprint() for k in keys2]
    names = sorted(p.name for p in (tmp_path / "keys").iterdir())
    assert names == [
        "ssh_host_ecdsa_key",
        "ssh_host_ecdsa_key.pub",
        "ssh_host_ed25519_key",
        "ssh_host_ed25519_key.pub",
        "ssh_host_rsa_key",
        "ssh_host_rsa_key.pub",
    ]


def test_each_installation_gets_its_own_keys(tmp_path):
    a = load_or_create_host_keys(tmp_path / "a", SPECS[2:])
    b = load_or_create_host_keys(tmp_path / "b", SPECS[2:])
    assert a[0].get_fingerprint() != b[0].get_fingerprint()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_host_key_permissions(tmp_path):
    load_or_create_host_keys(tmp_path / "keys", SPECS[2:])
    assert (tmp_path / "keys").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "keys" / "ssh_host_ed25519_key").stat().st_mode & 0o777 == 0o600


def test_mismatched_key_file_rejected(tmp_path):
    keydir = tmp_path / "keys"
    keydir.mkdir()
    wrong = asyncssh.generate_private_key("ssh-ed25519")
    (keydir / "ssh_host_ecdsa_key").write_bytes(wrong.export_private_key())
    with pytest.raises(HostKeyError):
        load_or_create_host_keys(keydir, [HostKeySpec(type="ecdsa-sha2-nistp256")])


# --- algorithm plan ----------------------------------------------------------------


def test_plan_keeps_persona_order_and_reports_drops():
    fp = load_persona(PERSONA_DIR).ssh
    plan = plan_algorithms(fp)
    for kept, wanted, kind in (
        (plan.kex_algs, fp.kex_algs, "kex"),
        (plan.encryption_algs, fp.encryption_algs, "encryption"),
        (plan.mac_algs, fp.mac_algs, "mac"),
        (plan.compression_algs, fp.compression_algs, "compression"),
    ):
        assert list(kept) == [a for a in wanted if a in kept]  # order preserved
        assert set(kept) | set(plan.dropped.get(kind, ())) == set(wanted)
    assert plan.encryption_algs == fp.encryption_algs  # all ciphers are supported


def test_host_keypairs_restricted_to_persona_algorithms():
    keys = [
        asyncssh.generate_private_key("ssh-ed25519"),
        asyncssh.generate_private_key("ssh-rsa", key_size=2048),
        asyncssh.generate_private_key("ecdsa-sha2-nistp256"),
    ]
    wanted = ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]
    pairs = restrict_host_keypairs(keys, wanted)
    advertised = [a.decode() for p in pairs for a in p.host_key_algorithms]
    assert advertised == wanted  # no ssh.com variants, no SHA-1 ssh-rsa, persona order
