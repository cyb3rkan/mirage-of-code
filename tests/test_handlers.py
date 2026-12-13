"""M2b persona handlers: output formats as measured on ref-ubuntu (data/raw/ref-collect,
probe of 2026-12-11), computed from the web-prod-02 facts."""

import re

import pytest

from mirage.engine.router import Engine
from mirage.models import Route, ShellContext
from mirage.persona.loader import load_persona
from mirage.persona.sanitize import find_traces
from tests.conftest import PERSONA_DIR

NOW = 1_797_150_300.0  # 2026-12-13 08:25:00 UTC (boot 2026-12-12 13:30 -> up 18:55)


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def clock():
    return {"now": NOW}


@pytest.fixture
def engine(persona, clock):
    return Engine(persona, clock=lambda: clock["now"])


def shell(engine, user="root", mode="exec", term=None):
    return engine.open_shell(
        ShellContext(user, mode, "198.51.100.7", 40000, "127.0.0.1", term=term, width=80)
    )


async def run(engine, line, **kwargs):
    return await shell(engine, **kwargs).run(line)


# --- identity -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("uname", "Linux\n"),
        ("uname -s", "Linux\n"),
        ("uname -snr", "Linux web-prod-02 7.0.0-48-generic\n"),
        ("uname -n -r -s", "Linux web-prod-02 7.0.0-48-generic\n"),
        ("uname -rs", "Linux 7.0.0-48-generic\n"),
        ("uname -m", "x86_64\n"),
        ("uname -p", "unknown\n"),
        ("uname -i", "unknown\n"),
        ("uname -o", "GNU/Linux\n"),
        ("uname --kernel-release", "7.0.0-48-generic\n"),
        ("uname -a", "Linux web-prod-02 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC "
                     "Wed Dec  2 13:12:37 UTC 2026 x86_64 GNU/Linux\n"),
        ("uname -an", "Linux web-prod-02 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC "
                      "Wed Dec  2 13:12:37 UTC 2026 x86_64 GNU/Linux\n"),
        ("uname --version", "uname (uutils coreutils) 0.10.0\n"),
    ],
)  # fmt: skip
async def test_uname(engine, line, expected):
    result = await run(engine, line)
    assert (result.stdout, result.exit_status, result.route) == (expected, 0, Route.HANDLER)


async def test_uname_bad_option_is_clap_error(engine):
    plain = await run(engine, "uname -x")
    assert plain.exit_status == 1
    assert plain.stderr == (
        "error: unexpected argument '-x' found\n\n"
        "Usage: uname [OPTION]...\n\nFor more information, try '--help'.\n"
    )
    colored = await run(engine, "uname -x", mode="interactive", term="xterm")
    assert colored.stderr.startswith(
        "\x1b[31merror\x1b[0m: unexpected argument '\x1b[33m-x\x1b[0m'"
    )


@pytest.mark.parametrize(
    ("line", "user", "out", "err", "status"),
    [
        ("id", "root", "uid=0(root) gid=0(root) groups=0(root)\n", "", 0),
        ("id", "deploy", "uid=1000(deploy) gid=1000(deploy) groups=1000(deploy),4(adm),"
                         "24(cdrom),27(sudo),30(dip),46(plugdev),100(users),101(lxd)\n", "", 0),
        ("id -u", "deploy", "1000\n", "", 0),
        ("id -g", "deploy", "1000\n", "", 0),
        ("id -G", "deploy", "1000 4 24 27 30 46 100 101\n", "", 0),
        ("id -un", "deploy", "deploy\n", "", 0),
        ("id -gn", "deploy", "deploy\n", "", 0),
        ("id -Gn", "deploy", "deploy adm cdrom sudo dip plugdev users lxd\n", "", 0),
        ("id -n", "deploy", "", "id: printing only names or real IDs requires -u, -g, or -G\n", 1),
        ("id root", "deploy", "uid=0(root) gid=0(root) groups=0(root)\n", "", 0),
        ("id www-data", "root", "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n", "", 0),
        ("id nope", "root", "", "id: 'nope': no such user\n", 1),
        ("whoami", "deploy", "deploy\n", "", 0),
        ("groups", "deploy", "deploy adm cdrom sudo dip plugdev users lxd\n", "", 0),
        ("groups root", "deploy", "root : root\n", "", 0),
    ],
)  # fmt: skip
async def test_id_whoami_groups(engine, line, user, out, err, status):
    result = await run(engine, line, user=user)
    assert (result.stdout, result.stderr, result.exit_status) == (out, err, status)


@pytest.mark.parametrize(
    ("line", "user", "out", "err", "status"),
    [
        ("hostname", "root", "web-prod-02\n", "", 0),
        ("hostname -f", "root", "web-prod-02\n", "", 0),
        ("hostname -s", "root", "web-prod-02\n", "", 0),
        ("hostname -i", "root", "127.0.1.1\n", "", 0),
        ("hostname -I", "root", "10.114.0.7 \n", "", 0),
        ("hostname newname", "deploy", "", "hostname: you must be root to change the host name\n",
         1),
        ("nproc", "root", "4\n", "", 0),
        ("nproc --all", "root", "4\n", "", 0),
        ("nproc --ignore=3", "root", "1\n", "", 0),
        ("nproc --ignore=9", "root", "1\n", "", 0),
        ("systemd-detect-virt", "root", "kvm\n", "", 0),
        ("systemd-detect-virt -c", "root", "none\n", "", 1),
        ("lsb_release -a", "root", "Distributor ID:\tUbuntu\nDescription:\tUbuntu 26.04.1 LTS\n"
                                   "Release:\t26.04\nCodename:\tresolute\n", "", 0),
        ("lsb_release -d", "root", "Description:\tUbuntu 26.04.1 LTS\n", "", 0),
        ("lsb_release -cs", "root", "resolute\n", "", 0),
        ("lsb_release", "root", "", "No LSB modules are available.\n", 0),
    ],
)  # fmt: skip
async def test_system_facts(engine, line, user, out, err, status):
    result = await run(engine, line, user=user)
    assert (result.stdout, result.stderr, result.exit_status) == (out, err, status)


# --- time -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("date", "Sun Dec 13 08:25:00 AM UTC 2026\n"),  # uutils + en_US.UTF-8 (ref)
        ("date -u", "Sun Dec 13 08:25:00 AM UTC 2026\n"),
        ("LANG=C date", "Sun Dec 13 08:25:00 UTC 2026\n"),
        ("date +%s", "1797150300\n"),
        ('date "+%Y-%m-%d %H:%M:%S"', "2026-12-13 08:25:00\n"),
        ("date -R", "Sun, 13 Dec 2026 08:25:00 +0000\n"),
        ("date -I", "2026-12-13\n"),
        ("date --rfc-3339=seconds", "2026-12-13 08:25:00+00:00\n"),
        ("date -d yesterday", "Sat Dec 12 08:25:00 AM UTC 2026\n"),
        ("date -d @0 +%F", "1970-01-01\n"),
        ("date +%Z%z", "UTC+0000\n"),
        ("date +%e:%-d:%j:%A:%B:%%", "13:13:347:Sunday:December:%\n"),
    ],
)
async def test_date(engine, line, expected):
    assert (await run(engine, line)).stdout == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("uptime", " 08:25:00 up 18:55,  1 user,  load average: 0.09, 0.05, 0.05\n"),
        ("uptime -p", "up 18 hours, 55 minutes\n"),
        ("uptime -s", "2026-12-12 13:30:00\n"),
        ("who", ""),  # no utmp on Ubuntu 26.04 (ref)
        ("who -b", "           system boot  2026-12-12 13:30\n"),
    ],
)
async def test_uptime_and_who(engine, line, expected):
    assert (await run(engine, line)).stdout == expected


async def test_uptime_grows_with_the_clock(engine, clock):
    clock["now"] = NOW + 2 * 86400 + 125
    assert (await run(engine, "uptime")).stdout.startswith(" 08:27:05 up 2 days, 18:57,  1 user,")
    first = (await run(engine, "cat /proc/uptime")).stdout
    clock["now"] += 10
    second = (await run(engine, "cat /proc/uptime")).stdout
    assert float(second.split()[0]) - float(first.split()[0]) == pytest.approx(10)


async def test_w_layouts(engine):
    exec_w = (await run(engine, "w")).stdout.splitlines()
    assert exec_w[1] == "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT"
    assert exec_w[2] == (
        "root              198.51.100.7     08:25           0.00s  0.01s sshd-session: r"
    )
    pty_w = (await run(engine, "w -h", mode="interactive", term="xterm")).stdout
    assert pty_w == "root     pts/0    198.51.100.7     08:25    0.00s  0.00s   ?    w -h\n"


# --- memory and disk -----------------------------------------------------------------

FREE_HEADER = "               total        used        free      shared  buff/cache   available\n"


def _row(label, *values):
    return f"{label:<8}" + "".join(f"{v:>12}" for v in values)


@pytest.mark.parametrize(
    ("line", "mem", "swap"),
    [
        ("free", _row("Mem:", 8131308, 1187432, 2979664, 41536, 3964212, 6547454),
         _row("Swap:", 0, 0, 0)),
        ("free -m", _row("Mem:", 7940, 1159, 2909, 40, 3871, 6393), _row("Swap:", 0, 0, 0)),
        ("free -g", _row("Mem:", 7, 1, 2, 0, 3, 6), _row("Swap:", 0, 0, 0)),
        ("free -h", _row("Mem:", "7.8Gi", "1.1Gi", "2.8Gi", "40Mi", "3.8Gi", "6.2Gi"),
         _row("Swap:", "0B", "0B", "0B")),
    ],
)  # fmt: skip
async def test_free(engine, line, mem, swap):
    assert (await run(engine, line)).stdout == FREE_HEADER + mem + "\n" + swap + "\n"


async def test_free_total_bytes_and_errors(engine):
    total = (await run(engine, "free -t -b")).stdout.splitlines()
    assert total[1].split()[1] == str(8131308 * 1024) and total[3].startswith("Total:")
    bad = await run(engine, "free -x")
    assert bad.exit_status == 1
    assert bad.stderr.startswith("free: invalid option -- 'x'\n\nUsage:\n free [options]\n")
    assert (await run(engine, "free --foo")).stderr.startswith("free: unrecognized option '--foo'")


async def test_df_layouts(engine):
    df = (await run(engine, "df")).stdout.splitlines()
    assert df[0] == "Filesystem     1K-blocks     Used Available Use% Mounted on"
    assert df[2] == "/dev/vda1      162466516 21843708 132499483  15% /"
    human = (await run(engine, "df -h /")).stdout
    assert human == (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/vda1       155G   21G  127G  15% /\n"
    )
    assert (await run(engine, "df -h /tmp")).stdout.splitlines()[1].split()[-1] == "/tmp"
    typed = (await run(engine, "df -T /boot/efi")).stdout.splitlines()
    assert typed[0].startswith("Filesystem     Type ") and " vfat " in typed[1]
    missing = await run(engine, "df /nope")
    assert (missing.stdout, missing.stderr, missing.exit_status) == (
        "",
        "df: /nope: No such file or directory\n",
        1,
    )


async def test_df_shows_the_sessions_runtime_dir(engine):
    assert "/run/user/1000\n" in (await run(engine, "df", user="deploy")).stdout


# --- processes ------------------------------------------------------------------------


async def test_ps_default_in_a_terminal_shows_the_shell_and_ps(engine):
    sh = shell(engine, mode="interactive", term="xterm")
    lines = (await sh.run("ps")).stdout.splitlines()
    assert lines[0] == "    PID TTY          TIME CMD"
    assert [line.split()[-1] for line in lines[1:]] == ["bash", "ps"]
    assert all(" pts/0    00:00:00 " in line for line in lines[1:])
    assert int(lines[1].split()[0]) == sh.state.pid


async def test_ps_aux_layout(engine):
    lines = (await run(engine, "ps aux")).stdout.splitlines()
    assert lines[0] == "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
    assert lines[1] == (
        "root           1  0.0  0.2  25312 16540 ?        Ss   13:30   0:07 "
        "/usr/lib/systemd/systemd --switched-root --system --deserialize=54"
    )
    assert "root           2  0.0  0.0      0     0 ?        S    13:30   0:00 [kthreadd]" in lines
    users = {line.split()[0] for line in lines[1:]}
    assert {"systemd+", "message+", "www-data", "mysql", "_chrony"} <= users  # 8-char cut
    assert lines[-1].endswith(" R    08:25   0:00 ps aux")


async def test_ps_ef_layout_and_pipeline_siblings(engine):
    lines = (await run(engine, "ps -ef | grep nginx")).stdout.splitlines()
    assert lines[0].startswith("root        1251       1  0 13:30 ?        00:00:00 nginx: master")
    assert lines[-1].endswith(" grep nginx")  # like the real thing, grep finds itself
    header = (await run(engine, "ps -ef | head -1")).stdout
    assert header == "UID          PID    PPID  C STIME TTY          TIME CMD\n"


async def test_ps_selects_by_pid_and_user(engine):
    assert (await run(engine, "ps -p 1")).stdout == (
        "    PID TTY          TIME CMD\n      1 ?        00:00:07 systemd\n"
    )
    missing = await run(engine, "ps -p 99999")
    assert missing.exit_status == 1 and missing.stdout == "    PID TTY          TIME CMD\n"
    mine = (await run(engine, "ps -u deploy", user="deploy")).stdout
    assert {line.split()[-1] for line in mine.splitlines()[1:]} == {
        "systemd", "(sd-pam)", "sshd-session", "bash", "ps"
    }  # fmt: skip


async def test_ps_truncates_to_the_terminal_width(engine):
    sh = shell(engine, mode="interactive", term="xterm")
    assert max(len(line) for line in (await sh.run("ps aux")).stdout.splitlines()) == 80
    piped = (await sh.run("ps aux | cat")).stdout
    assert max(len(line) for line in piped.splitlines()) > 80


# --- network --------------------------------------------------------------------------


async def test_ip_addr_plain_and_colored(engine):
    plain = (await run(engine, "ip a")).stdout
    assert plain.splitlines()[6] == (
        "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP "
        "group default qlen 1000"
    )
    assert (
        "    inet 10.114.0.7/20 metric 100 brd 10.114.15.255 scope global dynamic ens3\n" in plain
    )
    colored = (await run(engine, "ip a", mode="interactive", term="xterm")).stdout
    assert "2: \x1b[1;36mens3: \x1b[0m<BROADCAST" in colored
    assert "state \x1b[1;32mUP \x1b[0mgroup" in colored
    assert "link/ether \x1b[1;33m52:54:00:3f:a7:1c\x1b[0m brd" in colored
    assert re.sub(r"\x1b\[[0-9;]*m", "", colored) == plain


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("ip r", "default via 10.114.0.1 dev ens3 proto dhcp src 10.114.0.7 metric 100 \n"
                 "10.114.0.0/20 dev ens3 proto kernel scope link src 10.114.0.7 metric 100 \n"
                 "10.114.0.1 dev ens3 proto dhcp scope link src 10.114.0.7 metric 100 \n"),
        ("ip -br a", "lo               UNKNOWN        127.0.0.1/8 ::1/128 \n"
                     "ens3             UP             10.114.0.7/20 metric 100 "
                     "fe80::5054:ff:fe3f:a71c/64 \n"),
    ],
)  # fmt: skip
async def test_ip_route_and_brief(engine, line, expected):
    assert (await run(engine, line)).stdout == expected


async def test_ip_selects_devices_and_families(engine):
    lo = (await run(engine, "ip a show dev lo")).stdout
    assert lo.startswith("1: lo: ") and "ens3" not in lo
    ens3 = (await run(engine, "ip addr show ens3")).stdout
    assert ens3.startswith("2: ens3: ") and "127.0.0.1" not in ens3
    v4 = (await run(engine, "ip -4 a")).stdout
    assert "inet6" not in v4 and "link/ether" not in v4 and "inet 10.114.0.7/20" in v4
    missing = await run(engine, "ip a show eth0")
    assert (missing.stderr, missing.exit_status) == ('Device "eth0" does not exist.\n', 1)
    usage = await run(engine, "ip")
    assert usage.exit_status == 255 and usage.stderr.startswith("Usage: ip [ OPTIONS ] OBJECT")
    link = (await run(engine, "ip link")).stdout
    assert "state UP mode DEFAULT group default" in link and "inet" not in link


# --- CPU ------------------------------------------------------------------------------


async def test_lscpu_layout(engine):
    lines = (await run(engine, "lscpu")).stdout.splitlines()
    assert lines[0] == "Architecture:                            x86_64"  # values at column 41
    assert "Model name:                              Intel Xeon Processor (Icelake)" in lines
    assert "Hypervisor vendor:                       KVM" in lines
    assert "On-line CPU(s) list:                     0-3" in lines
    assert "L2 cache:                                16 MiB (4 instances)" in lines
    assert lines[-1].startswith("Vulnerability Vmscape:")


async def test_hostnamectl(engine, persona):
    text = (await run(engine, "hostnamectl")).stdout
    assert "  Virtualization: kvm\n" in text
    assert " Hardware Vendor: QEMU\n" in text
    assert f"      Machine ID: {persona.system.machine_id}\n" in text
    assert "    Firmware Age: 12y 8month 1w 5d\n" in text  # SeaBIOS date 2014-04-01


# --- not modelled -> pending (the LLM may answer, M3b) or unmodelled (never) ----------


@pytest.mark.parametrize(
    "line",
    ["ps -o pid,cmd", "ps --forest", "ps auxf", "free -s 1", "ip -j a", "ip xfrm state",
     "lscpu -e", "w -s", "uptime --help", "hostname -x", "hostnamectl set-hostname x"],
)  # fmt: skip
async def test_unmodelled_options_stay_pending(engine, line):
    result = await run(engine, line)
    assert (result.route, result.stdout, result.stderr) == (Route.PENDING, "", "")


@pytest.mark.parametrize("line", ["df --total", "uname --help", "id -Z", "date -s 12:00", "who -q"])
async def test_unmodelled_coreutils_never_go_to_the_llm(engine, line):
    result = await run(engine, line)
    assert (result.route, result.stdout, result.stderr) == (Route.UNMODELLED, "", "")


async def test_pending_handlers_never_print_half_an_output(engine):
    result = await run(engine, "uname -a; ps -o pid")
    assert result.route == Route.PENDING
    assert result.stdout.startswith("Linux web-prod-02 ") and result.stdout.count("\n") == 1


# --- login banner ---------------------------------------------------------------------


def test_motd_is_computed_from_the_persona(engine, persona):
    pty = shell(engine, mode="interactive", term="xterm").motd()
    assert pty.startswith("Welcome to Ubuntu 26.04.1 LTS (GNU/Linux 7.0.0-48-generic x86_64)\n")
    assert " System information as of Sun Dec 13 08:25:00 AM UTC 2026\n" in pty
    assert "  Usage of /:   13.4% of 154.94GB   Users logged in:       0\n" in pty
    assert "  Memory usage: 15%                 IPv4 address for ens3: 10.114.0.7\n" in pty
    assert "  Swap usage:   0%\n\n\nExpanded Security Maintenance" in pty
    assert pty.endswith("sudo pro status\n\n\nLast login: Sat Dec 12 14:53:52 2026 from 10.8.0.6\n")
    no_pty = shell(engine, mode="interactive").motd()
    assert no_pty.endswith("sudo pro status\n\n\n")  # sshd prints "Last login" only with a PTY
    assert find_traces(pty) == []
