"""M2b: persona consistency (docs/SPEC.md §5.2) and the Hyper-V trace checklist.

The same fact must look the same everywhere: in generated files, in handler output,
in prepared outputs and in the SSH layer. And nothing the attacker can see may
reveal the reference VM (Hyper-V, the lab network, the laptop, real user names).
"""

import io
import re
import tarfile
from pathlib import Path

import pytest
import yaml
from scripts.sanitize_ref import main as sanitize_main

from mirage.engine.router import Engine
from mirage.models import Route, ShellContext
from mirage.persona import facts
from mirage.persona.loader import PersonaError, load_persona
from mirage.persona.sanitize import find_traces, mask, sanitize_archive, scan_directory
from tests.conftest import PERSONA_DIR

NOW = 1_797_150_300.0  # 2026-12-13 08:25:00 UTC


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona, clock=lambda: NOW)


def shell(engine, user="root", mode="exec", term=None):
    return engine.open_shell(
        ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1", term=term)
    )


async def out(engine, line, user="root", mode="exec", term=None):
    return (await shell(engine, user, mode, term).run(line)).stdout


# --- Hyper-V trace checklist ----------------------------------------------------------


def test_persona_directory_has_no_traces():
    assert scan_directory(PERSONA_DIR) == []


# Everything a bot typically runs first, plus every generated file.
RECON = [
    "uname -a", "id", "whoami", "hostname", "hostname -I", "nproc", "uptime", "w", "who -a",
    "free -h", "free -m", "df -h", "df -T", "date", "ps aux", "ps -ef", "ip a", "ip r",
    "ip link", "ip -br a", "lscpu", "lsb_release -a", "systemd-detect-virt", "hostnamectl",
    "lsblk", "lsmod", "ss -tulpn", "systemctl list-units --type=service --no-pager",
    "ssh -V", "cat /proc/cpuinfo", "cat /proc/meminfo", "cat /proc/version",
    "cat /proc/uptime", "cat /proc/loadavg", "cat /etc/passwd", "cat /etc/group",
    "cat /etc/shadow", "cat /etc/hosts", "cat /etc/os-release", "cat /etc/issue",
    "cat /etc/fstab", "cat /etc/ssh/sshd_config", "cat /etc/resolv.conf", "env",
    "ls -la / /etc /root /home /var/www/html /usr/sbin",
]  # fmt: skip


@pytest.mark.parametrize("user", ["root", "deploy"])
async def test_command_outputs_have_no_traces(engine, user):
    for mode, term in (("exec", None), ("interactive", "xterm-256color")):
        sh = shell(engine, user, mode, term)
        for line in RECON:
            result = await sh.run(line)
            assert find_traces(result.text, line) == [], line


@pytest.mark.parametrize(
    ("sample", "trace"),
    [
        ("link/ether 00:15:5d:0a:0b:0c brd ff:ff:ff:ff:ff:ff", "hyper-v MAC prefix"),
        ("altname enx00155d0a0b0c", "hyper-v MAC prefix"),
        ("Hypervisor vendor:                       Microsoft", "microsoft"),
        ("Hardware Version: Hyper-V UEFI Release v4.1", "hyper-v"),
        ("hyperv_drm             28672  0", "hyper-v"),
        ("hv_netvsc             126976  0", "hyper-v modules"),
        ("Hardware Model: Virtual Machine", "hyper-v machine"),
        ("model name\t: Intel(R) Core(TM) Ultra 9 285H", "laptop CPU"),
        ("Linux version 5.15.0-microsoft-standard-WSL2", "WSL"),
        ("inet 10.40.40.10/24 brd 10.40.40.255 scope global eth1", "lab network"),
        ("default via 172.29.0.1 dev eth0", "hyper-v default switch"),
        ("ubuntu:x:1000:1000:ubuntu:/home/ubuntu:/bin/bash", "ref user 'ubuntu'"),
        ("uid=1000(ubuntu) gid=1000(ubuntu)", "ref user 'ubuntu'"),
        ("sudo:x:27:ubuntu", "ref user 'ubuntu'"),
        ("/dev/sda2      129407108 5403384", "hyper-v disk"),
        ("2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>", "hyper-v NIC name"),
        ("efivarfs          131072      37", "UEFI on Hyper-V"),
        ("Chassis Asset Tag: 1111-2222", "hyper-v asset tag"),
        ("C:\\Users\\sahin\\", "lab user names"),
    ],
)
def test_checklist_finds_each_trace(sample, trace):
    assert trace in {f.trace for f in find_traces(sample)}


@pytest.mark.parametrize(
    "clean",
    [
        "flags\t\t: fpu vme hypervisor lahf_lm",  # KVM guests have the flag too
        'PRETTY_NAME="Ubuntu 26.04.1 LTS"',
        "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8",
        "Hypervisor vendor:                       KVM",
    ],
)
def test_checklist_has_no_false_positives(clean):
    assert find_traces(clean) == []


HYPERV_SAMPLE = """\
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP
    link/ether 00:15:5d:0a:0b:0c brd ff:ff:ff:ff:ff:ff
    altname enx00155d0a0b0c
    inet 172.29.1.2/20 metric 100 brd 172.29.15.255 scope global dynamic eth0
3: eth1: inet 10.40.40.10/24
Model name:                              Intel(R) Core(TM) Ultra 9 285H
Flags:                                   fpu hypervisor lahf_lm
Hypervisor vendor:                       Microsoft
Chassis Asset Tag: 1111-2222-3333-4444-5555-6666-77
   Virtualization: microsoft
  Hardware Vendor: Microsoft Corporation
   Hardware Model: Virtual Machine
 Hardware Version: Hyper-V UEFI Release v4.1
hv_vmbus              188416  8 hv_balloon,hv_utils,hv_netvsc,hyperv_drm
root         276  0.0  0.0      0     0 ?        I<   14:46   0:00 [kworker/R-hv_vmbus_con]
/dev/sda2      129407108 5403384 117384028   5% /
efivarfs          131072      37    131031   1% /sys/firmware/efi/efivars
ubuntu:x:1000:1000:ubuntu:/home/ubuntu:/bin/bash
adm:x:4:syslog,ubuntu
uid=1000(ubuntu) gid=1000(ubuntu) groups=1000(ubuntu),27(sudo)
ubuntu   pts/0    10.40.40.1       18:17    0.00s  0.00s   ?    w
no crontab for ubuntu
"""


def test_mask_removes_every_trace_and_keeps_the_story():
    masked = mask(HYPERV_SAMPLE)
    assert find_traces(masked) == []
    assert (
        "52:54:00:0a:0b:0c" in masked and "Hypervisor vendor:                       KVM" in masked
    )
    assert "fpu hypervisor lahf_lm" in masked  # the CPU flag survives
    assert "virtio_pci" in masked and "/dev/vda2" in masked and "deploy:x:1000" in masked


def _tar(entries: list[tuple[str, bytes | None]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            if data is None:  # a symlink pointing out of the archive
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_sanitize_archive_masks_and_never_writes_outside(tmp_path):
    archive = tmp_path / "ref.tar.gz"
    archive.write_bytes(
        _tar([
            ("ref-collect/cmd/ip_a.out", HYPERV_SAMPLE.encode()),
            ("ref-collect/files/etc/machine-id", b"0123456789abcdef0123456789abcdef\n"),
            ("ref-collect/cmd/hostnamectl.out", b"Machine ID: 0123456789abcdef0123456789abcdef\n"),
            ("ref-collect/../evil.txt", b"x"),
            ("/abs/evil.txt", b"x"),
            ("other/evil.txt", b"x"),
            ("ref-collect/link", None),
        ])
    )  # fmt: skip
    out_dir = tmp_path / "out"
    assert sanitize_archive(archive, out_dir) == []
    written = sorted(p.relative_to(out_dir).as_posix() for p in out_dir.rglob("*") if p.is_file())
    assert written == ["cmd/hostnamectl.out", "cmd/ip_a.out", "files/etc/machine-id"]
    assert not (tmp_path / "evil.txt").exists()
    assert "01234567" not in (out_dir / "cmd" / "hostnamectl.out").read_text(encoding="utf-8")


def test_sanitize_script_check_mode(tmp_path, capsys):
    assert sanitize_main(["--check", str(PERSONA_DIR)]) == 0
    (tmp_path / "leak.txt").write_text("Hypervisor vendor: Microsoft\n", encoding="utf-8")
    assert sanitize_main(["--check", str(tmp_path)]) == 1
    assert "leak.txt:1: microsoft" in capsys.readouterr().out


# --- consistency ----------------------------------------------------------------------


async def test_hostname_is_the_same_everywhere(engine, persona):
    name = persona.hostname
    assert await out(engine, "hostname") == f"{name}\n"
    assert await out(engine, "uname -n") == f"{name}\n"
    assert await out(engine, "cat /etc/hostname") == f"{name}\n"
    assert f"127.0.1.1 {name}\n" in await out(engine, "cat /etc/hosts")
    assert f"Static hostname: {name}\n" in await out(engine, "hostnamectl")
    assert (await out(engine, "uname -a")).split()[1] == name
    sh = shell(engine, mode="interactive", term="xterm")
    assert f"root@{name}:" in sh.prompt()


async def test_kernel_is_the_same_everywhere(engine, persona):
    release = persona.kernel.release
    assert await out(engine, "uname -r") == f"{release}\n"
    assert await out(engine, "uname -v") == f"{persona.kernel.version}\n"
    assert f"Linux version {release} " in await out(engine, "cat /proc/version")
    assert f"Kernel: Linux {release}\n" in await out(engine, "hostnamectl")
    assert f" {release} {persona.kernel.version} x86_64 GNU/Linux\n" in await out(
        engine, "uname -a"
    )


async def test_os_release_is_the_same_everywhere(engine, persona):
    pretty = persona.os.pretty_name
    assert f'PRETTY_NAME="{pretty}"' in await out(engine, "cat /etc/os-release")
    assert f'DISTRIB_DESCRIPTION="{pretty}"' in await out(engine, "cat /etc/lsb-release")
    assert await out(engine, "lsb_release -sd") == f"{pretty}\n"
    assert await out(engine, "lsb_release -sr") == f"{persona.os.version_id}\n"
    assert (await out(engine, "cat /etc/issue")).startswith(f"{pretty} ")
    assert await out(engine, "cat /etc/issue.net") == f"{pretty}\n"
    assert f"Operating System: {pretty}\n" in await out(engine, "hostnamectl")


async def test_openssh_version_matches_the_banner(engine, persona):
    result = await shell(engine).run("ssh -V")
    assert result.stderr.startswith(persona.ssh.version + ", OpenSSL ")


async def test_network_is_the_same_everywhere(engine, persona):
    net = persona.network
    ip_a = await out(engine, "ip a")
    assert f"link/ether {net.mac} " in ip_a and f"inet {net.address}/{net.prefix} " in ip_a
    assert f"inet6 {facts.link_local(net.mac)}/64" in ip_a
    assert f": {net.interface}: " in ip_a and f"altname {net.altname}" in ip_a
    assert await out(engine, "hostname -I") == f"{net.address} \n"
    assert f"default via {net.gateway} dev {net.interface} " in await out(engine, "ip r")
    assert f"{net.address}%{net.interface}:68" in await out(engine, "ss -tulpn")
    env = await out(engine, "env")
    assert f"SSH_CONNECTION=198.51.100.7 40000 {net.address} 22\n" in env  # never the real IP


async def test_cpu_is_the_same_everywhere(engine, persona):
    hw = persona.hardware
    assert await out(engine, "nproc") == f"{hw.cpus}\n"
    cpuinfo = await out(engine, "cat /proc/cpuinfo")
    assert cpuinfo.count("processor\t: ") == hw.cpus
    assert cpuinfo.count(f"model name\t: {hw.cpu_model}\n") == hw.cpus
    assert await out(engine, "grep -c ^processor /proc/cpuinfo") == f"{hw.cpus}\n"
    lscpu = await out(engine, "lscpu")
    assert re.search(rf"^CPU\(s\): +{hw.cpus}$", lscpu, re.MULTILINE)
    assert re.search(rf"^Model name: +{re.escape(hw.cpu_model)}$", lscpu, re.MULTILINE)
    assert re.search(r"^Hypervisor vendor: +KVM$", lscpu, re.MULTILINE)
    flags = re.search(r"^Flags: +(.*)$", lscpu, re.MULTILINE)
    assert flags and f"flags\t\t: {flags.group(1)}\n" in cpuinfo
    assert await out(engine, "systemd-detect-virt") == "kvm\n"


async def test_memory_is_the_same_everywhere(engine, persona):
    total = persona.hardware.mem_total_kib
    meminfo = await out(engine, "cat /proc/meminfo")
    assert re.search(rf"^MemTotal: +{total} kB$", meminfo, re.MULTILINE)
    free_k = (await out(engine, "free")).splitlines()[1].split()
    assert free_k[1] == str(total)
    available = re.search(r"^MemAvailable: +(\d+) kB$", meminfo, re.MULTILINE)
    assert available and free_k[6] == available.group(1)
    assert (await out(engine, "free -m")).splitlines()[1].split()[1] == str(total // 1024)


async def test_disk_is_the_same_everywhere(engine, persona):
    device = persona.hardware.disk_device  # /dev/vda1
    df = await out(engine, "df /")
    assert df.splitlines()[1].split()[0] == device
    assert df.splitlines()[1].split()[1] == str(persona.hardware.disk_total_kib)
    assert re.search(rf"^├─{device.rsplit('/', 1)[1]} .* /$", await out(engine, "lsblk"), re.M)
    assert "jbd2/vda1-8" in await out(engine, "ps -e")
    assert "\t/\t" in await out(engine, "cat /etc/fstab")


async def test_users_and_groups_are_the_same_everywhere(engine, persona):
    passwd = await out(engine, "cat /etc/passwd")
    group = await out(engine, "cat /etc/group")
    for user in persona.users:
        assert f"{user.name}:x:{user.uid}:{user.gid}:" in passwd
    assert await out(engine, "id") == "uid=0(root) gid=0(root) groups=0(root)\n"
    deploy = await out(engine, "id deploy")
    for gid_name in re.findall(r"\d+\((\S+?)\)", deploy.split("groups=")[1]):
        line = next(g for g in group.splitlines() if g.startswith(f"{gid_name}:"))
        assert gid_name == "deploy" or "deploy" in line.split(":")[3].split(",")
    # the session's own view
    assert await out(engine, "whoami", user="deploy") == "deploy\n"
    assert await out(engine, "id -un", user="deploy") == "deploy\n"
    assert await out(engine, "groups", user="deploy") == (
        "deploy adm cdrom sudo dip plugdev users lxd\n"
    )
    assert "Permission denied" in (await shell(engine, "deploy").run("cat /etc/shadow")).stderr


async def test_sshd_config_matches_the_server_behaviour(engine, persona):
    config = await out(engine, "cat /etc/ssh/sshd_config")
    settings = persona.ssh.sshd_config
    for key, value in settings.model_dump(by_alias=True).items():
        # set explicitly, or left as the commented default when that is the value
        assert f"\n{key} {value}\n" in config or f"\n#{key} {value}\n" in config, key
    assert "\nPermitRootLogin yes\n" in config  # changed from the default by the admin
    assert "\nX11Forwarding no\n" in config  # Ubuntu ships "X11Forwarding yes"
    assert "\n#MaxStartups 10:30:100\n" in config  # the default stays commented
    assert "\nInclude /etc/ssh/sshd_config.d/*.conf\n" in config
    # the cloud image's drop-in is read first and must not contradict the persona
    dropin = await out(engine, "cat /etc/ssh/sshd_config.d/60-cloudimg-settings.conf")
    assert dropin == f"PasswordAuthentication {settings.password_authentication}\n"
    start, _, full = settings.max_startups_values
    assert f"[listener] 0 of {start}-{full} startups" in await out(engine, "ps aux")


async def test_time_facts_are_the_same_everywhere(engine, persona):
    boot = persona.boot_time.strftime("%Y-%m-%d %H:%M")
    assert await out(engine, "uptime -s") == f"{boot}:00\n"
    assert boot in await out(engine, "who -b")
    up = float((await out(engine, "cat /proc/uptime")).split()[0])
    assert up == NOW - facts.boot_timestamp(persona)
    assert "up 18:55," in await out(engine, "uptime")
    shown = persona.boot_time.strftime("%b %d %H:%M")
    for path in ("/proc", "/sys", "/dev", "/run"):
        assert shown in await out(engine, f"ls -ld {path}"), path


async def test_processes_exist_in_the_file_system(engine, persona):
    fs = shell(engine).state.fs
    for process in persona.processes:
        program = process.command.split()[0]
        if program.startswith("/"):
            _, node = fs.lookup(program)  # links followed
            assert node.kind == "file" and node.mode & 0o111, program
    for user in {p.user for p in persona.processes}:
        assert persona.user(user) is not None


def _bashrc_aliases(text: str) -> dict[str, str]:
    return dict(re.findall(r"^\s*alias (\w+)='([^']*)'", text, flags=re.MULTILINE))


async def test_login_files_match_the_shell_aliases(engine, persona):
    """The aliases the engine defines are the ones in the persona's .bashrc files (ref)."""
    from mirage.engine.state import ROOT_ALIASES, SKEL_ALIASES

    root = _bashrc_aliases(persona.files["/root/.bashrc"].decode())
    skel = _bashrc_aliases(persona.files["/etc/skel/.bashrc"].decode())
    assert root == ROOT_ALIASES
    assert {k: v for k, v in skel.items() if k != "alert"} == {
        k: v for k, v in SKEL_ALIASES.items() if k != "alert"
    }
    assert "alert" in skel and "alert" in SKEL_ALIASES  # quoting differs: compared by name
    for name in (".bashrc", ".profile", ".bash_logout"):
        assert persona.files[f"/home/deploy/{name}"] == persona.files[f"/etc/skel/{name}"]
    listing = await out(engine, "ls -la /home/deploy", user="deploy")
    for name in (".bashrc", ".profile", ".bash_logout"):
        assert re.search(rf"^-rw-r--r-- +1 deploy deploy .* {re.escape(name)}$", listing, re.M)
    root_listing = await out(engine, "ls -la /root")
    assert re.search(r"^-rw-r--r-- +1 root root +3106 .* \.bashrc$", root_listing, re.M)
    assert re.search(r"^-rw-r--r-- +1 root root +132 .* \.profile$", root_listing, re.M)


async def test_prepared_outputs_belong_to_installed_programs(engine, persona):
    sh = shell(engine)
    for command in persona.outputs:
        program = command.split()[0]
        assert (await sh.run(f"command -v {program}")).exit_status == 0, program


async def test_generated_files_yield_to_persona_files(persona):
    # files/etc/hostname exists in the persona; the generated one must agree with it
    assert (
        facts.generated_files(persona)["/etc/hostname"].encode() == persona.files["/etc/hostname"]
    )


# --- loader: prepared outputs ---------------------------------------------------------


def _copy_persona(tmp_path: Path, index: str) -> Path:
    target = tmp_path / "p"
    (target / "outputs").mkdir(parents=True)
    data = yaml.safe_load((PERSONA_DIR / "persona.yaml").read_text(encoding="utf-8"))
    data.pop("llm")  # its few-shot examples need the repo's outputs/
    data["trap"].pop("file")  # the trap's notes file needs the repo's files/ (M7b)
    (target / "persona.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    (target / "outputs" / "index.yaml").write_text(index, encoding="utf-8")
    (target / "outputs" / "ok.txt").write_text("hello {hostname}\n", encoding="utf-8")
    for status in (PERSONA_DIR / "outputs").glob("status_*.txt"):  # persona.yaml services
        (target / "outputs" / status.name).write_bytes(status.read_bytes())
    return target


def test_service_status_file_must_exist(tmp_path):
    target = _copy_persona(tmp_path, "")
    (target / "outputs" / "status_nginx.txt").unlink()
    with pytest.raises(PersonaError, match=r"status_nginx.txt"):
        load_persona(target)


def test_outputs_load_and_normalize_keys(tmp_path):
    persona = load_persona(_copy_persona(tmp_path, '"ls   -la  /x": {file: ok.txt, status: 2}\n'))
    assert persona.outputs["ls -la /x"].status == 2


@pytest.mark.parametrize("name", ["../persona.yaml", "/etc/passwd", "OK.TXT", "a/b.txt", "x.sh"])
def test_outputs_reject_unsafe_file_names(tmp_path, name):
    with pytest.raises(PersonaError):
        load_persona(_copy_persona(tmp_path, f'cmd: {{file: "{name}"}}\n'))


def test_outputs_cannot_come_from_persona_yaml(tmp_path):
    target = _copy_persona(tmp_path, "")
    text = (target / "persona.yaml").read_text(encoding="utf-8") + "\noutputs: {}\n"
    (target / "persona.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(PersonaError, match="outputs"):
        load_persona(target)


async def test_static_output_route_and_template(engine):
    result = await shell(engine, "deploy").run(
        "systemctl list-units --type=service --state=running --no-pager"
    )
    assert result.route == Route.STATIC
    assert re.search(r"^  user@1000\.service +loaded active running User Manager for UID 1000$",
                     result.stdout, re.MULTILINE)  # fmt: skip
    lines = result.stdout.splitlines()
    assert len({line.index(" loaded ") for line in lines if ".service " in line}) == 1
