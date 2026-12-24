"""M8b: provider profiles (persona/provider.py): the network story as a parameter.

The profile here is made up (TEST-NET-3 and documentation values), not a real provider's.
"""

import dataclasses
import json
import re
from datetime import UTC, datetime

import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from mirage import cli, config
from mirage.engine.handlers import motd
from mirage.engine.prompts import system_prompt
from mirage.engine.router import Engine
from mirage.models import ShellContext
from mirage.persona.loader import PersonaError, load_persona
from mirage.persona.provider import Profile, load_provider
from mirage.ssh import server
from mirage.storage.events import EventLog, LogLimits
from tests.conftest import PERSONA_DIR, REPO_ROOT

NOW = 1_797_150_300.0  # 2026-12-13 08:25:00 UTC
TEMPLATE = REPO_ROOT / "data" / "providers" / "TEMPLATE.yaml"
ADDRESS, MAC = "203.0.113.70", "02:00:5e:11:22:33"
OLD_VALUES = re.compile(r"10\.114\.|ens3|enp0s3|52:?54:?00|5054:ff|fe3f:a71c")
NETPLAN = "/etc/netplan/50-cloud-init.yaml"
UPLINK = "/run/systemd/resolve/resolv.conf"


def netplan(**changes):
    file = {
        "path": NETPLAN,
        "content": 'network: {{version: 2}}\n# {address}/{prefix} {gateway} {interface} "{mac}"\n',
        "mode": "0600",
        "owner": "root",
        "group": "adm",
        "mtime": "2026-11-28T00:01:02Z",
    }
    return {**file, **changes}


def profile(**changes):
    data = {
        "name": "example",
        "measured": {"date": "2026-12-24", "how": "made up for this test"},
        "address_range": "203.0.113.0/24",
        "prefix": 26,
        "mac_oui": "02:00:5e",
        "interface": "enx9",
        "altname": "alt9",
        "mtu": 1400,
        "gateway": "first",
        "gateway_mac": "02:00:5e:00:00:01",
        "dns": ["192.0.2.53", "192.0.2.54"],
        "kernel_release": "7.0.0-48-generic",
        "files": [netplan()],
    }
    return {**data, **changes}


def write(tmp_path, data, name="example"):
    path = tmp_path / f"{name}.yaml"
    path.write_text(data if isinstance(data, str) else yaml.safe_dump(data), encoding="utf-8")
    return path


def load(tmp_path, address=ADDRESS, mac=MAC, **changes):
    provider = load_provider(write(tmp_path, profile(**changes)), address, mac)
    return load_persona(PERSONA_DIR, provider=provider)


def shell(persona, user="root", mode="exec"):
    term = "xterm-256color" if mode == "shell" else None
    engine = Engine(persona, clock=lambda: NOW)
    return engine.open_shell(ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1", term))


async def out(persona, line):
    return (await shell(persona).run(line)).stdout


# --- no provider: the placeholder network, unchanged ----------------------------------


async def test_without_a_provider_nothing_changes():
    persona = load_persona(PERSONA_DIR)
    assert persona.provider is None
    assert load_provider(None, None, None) is None
    assert await out(persona, "ip n") == (
        "10.114.0.1 dev ens3 lladdr 52:54:00:12:35:02 REACHABLE \n"
    )
    assert {s.local for s in persona.sockets if "ens3" in s.local} == {
        "[35020]:ens3", "*%ens3:58", "10.114.0.7%ens3:68",
    }  # fmt: skip
    assert UPLINK not in Engine(persona).base.nodes  # the uplink DNS servers are not known
    assert "MAC 52:54:00:3f:a7:1c; the provider NATs the public address." in system_prompt(
        persona, "c"
    )


# --- a selected provider --------------------------------------------------------------


async def test_every_output_follows_the_profile(tmp_path):
    p = load(tmp_path)
    assert p.provider == "example"
    ip_a = await out(p, "ip a")
    assert "2: enx9: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1400 qdisc" in ip_a
    assert f"link/ether {MAC} " in ip_a
    assert "    altname alt9\n    altname enx02005e112233\n" in ip_a
    assert f"inet {ADDRESS}/26 metric 100 brd 203.0.113.127 scope global dynamic enx9" in ip_a
    assert "inet6 fe80::5eff:fe11:2233/64" in ip_a
    assert await out(p, "ip r") == (
        f"default via 203.0.113.65 dev enx9 proto dhcp src {ADDRESS} metric 100 \n"
        f"203.0.113.64/26 dev enx9 proto kernel scope link src {ADDRESS} metric 100 \n"
        f"203.0.113.65 dev enx9 proto dhcp scope link src {ADDRESS} metric 100 \n"
    )
    assert await out(p, "ip neigh") == (
        "203.0.113.65 dev enx9 lladdr 02:00:5e:00:00:01 REACHABLE \n"
    )
    assert f"enx9             UP             {ADDRESS}/26" in await out(p, "ip -br a")
    assert await out(p, "hostname -I") == f"{ADDRESS} \n"
    sockets = await out(p, "ss -an")
    for local in (f"{ADDRESS}%enx9:68", "[35020]:enx9", "*%enx9:58", f"{ADDRESS}:22"):
        assert local in sockets
    assert f"IPv4 address for enx9: {ADDRESS}\n" in motd.motd(shell(p).state, pty=True)
    assert f"40000 {ADDRESS} 22\n" in await out(p, "env")
    servers = "nameserver 192.0.2.53\nnameserver 192.0.2.54\nsearch .\n"
    assert (await out(p, f"cat {UPLINK}")).endswith(servers)
    assert "nameserver 127.0.0.53\n" in await out(p, "cat /etc/resolv.conf")
    prompt = system_prompt(p, "c")
    assert f"enx9 (altname alt9) {ADDRESS}/26, gateway 203.0.113.65, MAC {MAC};" in prompt
    assert "DNS servers (uplink): 192.0.2.53, 192.0.2.54." in prompt


async def test_no_old_value_is_left_anywhere(tmp_path):
    p = load(tmp_path)
    assert OLD_VALUES.search(await out(load_persona(PERSONA_DIR), "ip a"))  # it does match
    lines = [
        "ip a", "ip -4 a", "ip -6 a", "ip l", "ip r", "ip n", "ip -br a", "ip a show enx9",
        "hostname -I", "hostnamectl", "env", "ss", "ss -anp", "ss -tulpn", "ss -0", "ps aux",
        "ifconfig", "netstat -tulpn", "route -n", "arp -a", "lscpu", "w", "mount",
        "grep -rE '10[.]114|ens3|52:54' /etc /run /proc /home /root /var", *p.outputs,
    ]  # fmt: skip
    for mode in ("exec", "shell"):
        for line in lines:
            result = await shell(p, mode=mode).run(line)
            text = "".join(t for _, t in result.chunks)
            shown = "\n".join(t for t in text.splitlines() if "grep -rE" not in t)
            assert not OLD_VALUES.search(shown), line
        for user in ("root", "deploy"):
            state = shell(p, user, mode).state
            assert not OLD_VALUES.search(motd.motd(state, pty=True))
            assert not OLD_VALUES.search(repr(state.env))
    for path, node in Engine(p).base.nodes.items():
        assert not OLD_VALUES.search(path + node.data.decode("utf-8", "replace")), path
    for output in p.outputs.values():
        assert not OLD_VALUES.search(output.text)
    assert not OLD_VALUES.search(repr(p.sockets) + repr(p.services) + repr(p.processes))
    assert not OLD_VALUES.search(system_prompt(p, "c"))


async def test_an_image_without_altnames(tmp_path):
    p = load(tmp_path, altname="none")
    assert p.network.altname is None
    assert "altname" not in await out(p, "ip a") + system_prompt(p, "c")


def test_a_public_address_is_not_called_nated(tmp_path):
    # 8.8.8.0/24 only because the check needs a globally routable address
    p = load(tmp_path, address="8.8.8.70", address_range="8.8.8.0/24")
    assert "this is the public address." in system_prompt(p, "c")


@pytest.mark.parametrize(
    ("gateway", "expected"),
    [("first", "203.0.113.65"), ("last", "203.0.113.126"), ("203.0.113.90", "203.0.113.90")],
)
def test_gateway(tmp_path, gateway, expected):
    assert load(tmp_path, gateway=gateway).network.gateway == expected


async def test_profile_files_are_files_of_the_persona(tmp_path):
    p = load(tmp_path)
    filled = f'network: {{{{version: 2}}}}\n# {ADDRESS}/26 203.0.113.65 enx9 "{MAC}"\n'
    assert await out(p, f"cat {NETPLAN}") == filled
    assert await out(p, f"stat -c '%a %U %G %s' {NETPLAN}") == f"600 root adm {len(filled)}\n"
    listing = await out(p, "ls -l /etc/netplan")
    assert listing.endswith("Nov 28 00:01 50-cloud-init.yaml\n") and "-rw-------" in listing
    denied = await shell(p, user="deploy", mode="shell").run(f"cat {NETPLAN}")
    assert ADDRESS not in denied.text and "Permission denied" in denied.text
    other = load(tmp_path, files=[netplan(owner="deploy", group="deploy", mode="0600")])
    assert (await shell(other, user="deploy").run(f"cat {NETPLAN}")).stdout == filled


# --- refused --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"name": "other"}, "must be the file's name"),
        ({"unknown": 1}, "Extra inputs"),
        ({"address_range": "198.51.100.0/24"}, "is not in address_range"),
        ({"address_range": "203.0.113.1/24"}, "host bits"),
        ({"prefix": 31}, "prefix"),
        ({"prefix": True}, "prefix"),
        ({"mac_oui": "02:00:5f"}, "does not start with mac_oui"),
        ({"mac_oui": 190440}, "mac_oui"),  # unquoted 52:54:00 in YAML
        ({"mac_oui": "02:00:5E"}, "mac_oui"),
        ({"interface": "eth0; id"}, "interface"),
        ({"interface": "lo"}, "loopback"),
        ({"altname": "a b"}, "altname"),
        ({"mtu": 100}, "mtu"),
        ({"gateway": "203.0.113.1"}, "not a host address of the subnet"),
        ({"gateway": "203.0.113.127"}, "not a host address of the subnet"),
        ({"gateway": ADDRESS}, "is the gateway's address"),
        ({"gateway": 1}, "gateway"),
        ({"gateway_mac": "03:00:5e:00:00:01"}, "unicast"),
        ({"gateway_mac": MAC}, "gateway's MAC"),
        ({"dns": []}, "dns"),
        ({"dns": "192.0.2.53"}, "dns"),
        ({"dns": ["127.0.0.53"]}, "not the address of an uplink"),
        ({"dns": ["192.0.2.53\nx"]}, "dns"),
        ({"kernel_release": "6.8.0-1-generic"}, "measured? .*again"),
        ({"measured": {"date": "2026-12-24", "how": None}}, r"not filled in yet: measured\.how"),
        ({"measured": "yes"}, "measured"),
        ({"mtu": None, "files": None}, "not filled in yet: mtu, files"),
        ({"files": {}}, "files"),
        ({"measured": {"date": "2130-01-01", "how": "x"}}, "in the future"),
        *(
            ({"address_range": net}, "not a range VMs get")
            for net in (
                "0.0.0.0/0",
                "0.0.0.0/8",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "224.0.0.0/8",
                "240.0.0.0/8",
            )
        ),
        ({"files": ["/etc/x"]}, "files"),
    ],
)
def test_bad_profiles_are_refused(tmp_path, changes, message):
    with pytest.raises(PersonaError, match=f"(?s){message}"):
        load(tmp_path, **changes)


@pytest.mark.parametrize(
    ("address", "mac", "message"),
    [
        ("203.0.113.64", MAC, "not a host address"),
        ("203.0.113.127", MAC, "not a host address"),
        ("203.0.113.65", MAC, "is the gateway's address"),
        ("203.0.113", MAC, "IPv4 address"),
        ("::1", MAC, "IPv4 address"),
        (ADDRESS, "02:00:5e:11:22", "MAC address"),
        (ADDRESS, "02:00:5e:11:22:3G", "MAC address"),
        (ADDRESS, "02:00:5e:11:22:33\n", "MAC address"),
        (None, MAC, "required"),
        (ADDRESS, None, "required"),
    ],
)
def test_bad_own_values_are_refused(tmp_path, address, mac, message):
    with pytest.raises(PersonaError, match=message):
        load(tmp_path, address=address, mac=mac)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"path": "etc/x"}, "normalized absolute path"),
        ({"path": "/etc/../../x"}, "normalized absolute path"),
        ({"path": "//etc/hosts"}, "normalized absolute path"),
        ({"path": "C:\\Windows\\x"}, "normalized absolute path"),
        ({"path": "/"}, "printable file path"),
        ({"path": "/etc/a\nb"}, "printable file path"),
        ({"path": "/etc/" + "a" * 1100}, "printable file path"),
        ({"path": "/proc/net/route"}, "belong to the kernel"),
        ({"path": "/etc/hosts"}, "already exists"),  # generated
        ({"path": "/etc/fstab"}, "already exists"),  # files/
        ({"path": "/etc/sudoers"}, "already exists"),
        ({"path": "/etc/ssh"}, "already exists"),  # a directory only its files imply
        ({"path": "/usr/bin/ls"}, "already exists"),
        ({"path": UPLINK}, "already exists"),  # made from dns
        ({"path": "/etc/hosts/x"}, "/etc/hosts is not a directory"),
        ({"path": "/var/run/x"}, "/var/run is not a directory"),  # a link
        ({"mode": "rw"}, "mode"),
        ({"owner": "nobody2"}, "unknown owner or group"),
        ({"group": "nobody2"}, "unknown owner or group"),
        ({"mtime": "yesterday"}, "mtime"),
        ({"mtime": "2130-01-01T00:00:00Z"}, "in the future"),
        ({"content": "...\n"}, "template's sample"),
        ({"content": "{adress}"}, r"unknown placeholder \{adress\}"),
        ({"content": 5}, "content"),
        ({"content": None}, "content"),
        ({"content": "{{honeytoken:db_shopfront}}"}, "honeytokens belong"),
        ({"size": 5}, "Extra inputs"),
    ],
)
def test_bad_files_are_refused(tmp_path, changes, message):
    with pytest.raises(PersonaError, match=message):
        load(tmp_path, files=[netplan(**changes)])


async def test_only_plain_braces_are_placeholders(tmp_path):
    text = '${mac} {{hostname}} {% if a %} {"a": 1} {} {address}\n'
    persona = load(tmp_path, files=[netplan(content=text)])
    assert await out(persona, f"cat {NETPLAN}") == text.replace("{address}", ADDRESS)


def test_a_time_as_stat_prints_it(tmp_path):
    write(tmp_path, profile(files=[netplan(mtime="2026-11-28 02:01:02.123456789 +0200")]))
    (file,) = load_provider(tmp_path / "example.yaml", ADDRESS, MAC).files
    assert file.mtime == datetime(2026, 11, 28, 0, 1, 2, 123456, tzinfo=UTC)


def test_files_may_not_clash_with_each_other(tmp_path):
    for second in (NETPLAN, NETPLAN + "/x", "/etc/netplan"):
        with pytest.raises(PersonaError, match=r"already exists|is not a directory"):
            load(tmp_path, files=[netplan(), netplan(path=second)])


def test_size_limits(tmp_path, monkeypatch):
    monkeypatch.setattr("mirage.persona.provider.MAX_PERSONA_TOTAL_BYTES", 1000)
    with pytest.raises(PersonaError, match="total size limit"):
        load(tmp_path)
    monkeypatch.setattr("mirage.persona.provider.MAX_PERSONA_FILE_BYTES", 10)
    with pytest.raises(PersonaError, match="too large"):
        load(tmp_path)
    monkeypatch.undo()
    with pytest.raises(PersonaError, match="files"):
        load(tmp_path, files=[netplan(path=f"/etc/x{i}", content="") for i in range(201)])


@pytest.mark.parametrize(
    "text",
    ["", "[]", "just text", "a: [", "!!python/object/apply:os.system [x]", "[" * 5000, "\x00"],
)
def test_hostile_yaml(tmp_path, text):
    with pytest.raises(PersonaError):
        load_provider(write(tmp_path, text), ADDRESS, MAC)


def test_unreadable_profiles(tmp_path):
    with pytest.raises(PersonaError, match="not found"):
        load_provider(tmp_path / "none.yaml", ADDRESS, MAC)
    (tmp_path / "dir.yaml").mkdir()
    with pytest.raises(PersonaError, match="not a regular file"):
        load_provider(tmp_path / "dir.yaml", ADDRESS, MAC)
    (tmp_path / "bytes.yaml").write_bytes(b"\xff\xfe\xff")
    with pytest.raises(PersonaError, match="cannot read"):
        load_provider(tmp_path / "bytes.yaml", ADDRESS, MAC)


def test_the_template_has_every_field_and_no_value():
    data = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    assert set(data) == set(Profile.model_fields)
    assert data.pop("measured") == {"date": None, "how": None}
    assert set(data.values()) == {None}
    with pytest.raises(PersonaError, match="not filled in yet: name, address_range, prefix"):
        load_provider(TEMPLATE, ADDRESS, MAC)


# --- the persona's own network --------------------------------------------------------


def persona_with(persona_dir, network):
    target = persona_dir / "p"
    target.mkdir(parents=True)
    data = yaml.safe_load((PERSONA_DIR / "persona.yaml").read_text(encoding="utf-8"))
    data = {k: v for k, v in data.items() if k not in ("trap", "llm", "mysql", "honeytokens")}
    data["network"] = {**data["network"], **network}
    (target / "persona.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return target


def test_other_hypervisors_macs_need_a_profile(tmp_path):
    for field in ("mac", "gateway_mac"):
        with pytest.raises(PersonaError, match="Hyper-V MAC"):
            load_persona(persona_with(tmp_path / field, {field: "00:15:5d:0a:0b:0c"}))
    # any other unicast MAC is fine
    mac = "fa:16:3e:0a:0b:0c"
    assert load_persona(persona_with(tmp_path / "ok", {"mac": mac})).network.mac == mac
    # the provider's own prefix was measured
    p = load(tmp_path, mac="00:16:3e:0a:0b:0c", mac_oui="00:16:3e")
    assert p.network.mac == "00:16:3e:0a:0b:0c"


def test_persona_yaml_cannot_name_a_provider(tmp_path):
    target = persona_with(tmp_path, {})
    path = target / "persona.yaml"
    path.write_text("provider: x\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(PersonaError, match="comes from config"):
        load_persona(target)


def test_unknown_socket_placeholder(tmp_path):
    target = persona_with(tmp_path, {})
    (target / "sockets.tsv").write_text(
        "netid\tstate\trecv_q\tsend_q\tlocal\tpeer\tholders\nudp\tUNCONN\t0\t0\t{adress}:68\t*\t\n",
        encoding="utf-8",
    )
    with pytest.raises(PersonaError, match=r"unknown placeholder \{adress\}"):
        load_persona(target)


# --- config, serve --check, strict_fingerprint ----------------------------------------


def test_config(tmp_path):
    persona = config.PersonaConfig()
    assert persona.provider is None and persona.provider_path is None
    chosen = {"provider": "example", "address": ADDRESS, "mac": MAC}
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"persona": chosen}), encoding="utf-8")
    resolved = config.load_config(path).persona.provider_path
    assert resolved == tmp_path.resolve() / "data" / "providers" / "example.yaml"
    for bad in (
        {**chosen, "address": None},
        {**chosen, "mac": None},
        {"address": ADDRESS},
        {"mac": MAC},
        *({**chosen, "provider": n} for n in ("TEMPLATE", "template", "../x", "a/b", "", "a\n", 5)),
        {**chosen, "mac": 41135472902},  # unquoted 52:54:00:12:35:02 in YAML
    ):
        with pytest.raises(ValidationError):
            config.PersonaConfig.model_validate(bad)


def serve_check(tmp_path, *, strict, provider, options=("--check",)):
    write(tmp_path, profile())
    data = {
        "server": {"strict_fingerprint": strict},
        "persona": {
            "directory": PERSONA_DIR.parent.as_posix(),
            "provider_directory": tmp_path.as_posix(),
        },
        "honeytokens": {"file": (tmp_path / "honeytokens.json").as_posix()},
    }
    if provider:
        data["persona"].update(provider=provider, address=ADDRESS, mac=MAC)
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return CliRunner().invoke(cli.app, ["serve", *options, "-c", str(path)])


@pytest.fixture
def all_algorithms(monkeypatch):
    """As on the production host (liboqs, libnettle)."""
    plan = server.plan_algorithms
    monkeypatch.setattr(
        server, "plan_algorithms", lambda ssh: dataclasses.replace(plan(ssh), dropped={})
    )


def test_serve_check(tmp_path, all_algorithms):
    result = serve_check(tmp_path, strict=False, provider=None)
    assert result.exit_code == 0 and "provider not selected" in result.output
    assert "warning: no provider profile selected (persona.provider)" in result.output
    result = serve_check(tmp_path, strict=True, provider=None)
    assert result.exit_code == 3 and "error: no provider profile selected" in result.output
    result = serve_check(tmp_path, strict=True, provider="example")
    assert result.exit_code == 0, result.output
    assert "provider example," in result.output and "error" not in result.output
    result = serve_check(tmp_path, strict=True, provider="missing")
    assert result.exit_code == 2 and "provider profile not found" in result.output


def test_a_refused_start_writes_nothing(tmp_path, all_algorithms, monkeypatch):
    served = []

    async def fake_serve(cfg, persona):
        served.append(persona)

    monkeypatch.setattr(cli, "_serve", fake_serve)
    monkeypatch.setattr(cli, "_setup_logging", lambda level: None)
    tokens = tmp_path / "honeytokens.json"
    assert serve_check(tmp_path, strict=True, provider=None, options=()).exit_code == 3
    assert not tokens.exists() and not served
    result = serve_check(tmp_path, strict=True, provider="example", options=())
    assert result.exit_code == 0, result.output
    # what is served has the kept tokens, not the throwaway ones of the check
    kept = json.loads(tokens.read_text(encoding="utf-8"))["tokens"]
    assert {t.name: t.value for t in served[0].honeytokens} == kept


def test_the_missing_algorithms_come_first(monkeypatch):
    plan = server.plan_algorithms
    missing = {"kex": ("x",)}
    monkeypatch.setattr(
        server, "plan_algorithms", lambda ssh: dataclasses.replace(plan(ssh), dropped=missing)
    )
    first, second = server.fingerprint_problems(load_persona(PERSONA_DIR))
    assert "algorithms not available" in first and "no provider profile" in second


async def test_strict_start_needs_a_provider(tmp_path, all_algorithms):
    cfg = config.MirageConfig.model_validate(
        {
            "server": {"port": 0, "strict_fingerprint": True, "host_key_dir": tmp_path / "keys"},
            "logging": {"event_log": tmp_path / "m.json"},
        }
    )
    limits = LogLimits(raw_bytes=1000, session_bytes=10_000, critical_bytes=10_000)
    events = EventLog(cfg.logging.event_log, sensor="test", limits=limits)
    await events.open()
    try:
        for persona, starts in ((load_persona(PERSONA_DIR), False), (load(tmp_path), True)):
            honeypot = server.Honeypot(cfg, persona, events, Engine(persona))
            if starts:
                await honeypot.start()
                await honeypot.stop()
            else:
                with pytest.raises(server.FingerprintError, match="no provider profile"):
                    await honeypot.start()
    finally:
        await events.close()
