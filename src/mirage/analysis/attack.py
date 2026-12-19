"""ATT&CK mapping of a recorded session (docs/SPEC.md §11 M5).

Rule based and explained: every technique names the rules that found it and its
evidence (the simple command, or the login, download or request). A command that is
not real evidence of a technique maps to nothing: few right mappings beat many
doubtful ones. Each rule also names the tactic the behaviour serves *here* (a
password login is Initial Access, although T1078.003 belongs to four tactics).

The ATT&CK data (ids, names, tactics) is ``attack_v20.1.json``, made by
``scripts/import_attack.py`` from the pinned Enterprise ATT&CK v20.1 bundle (its
version and sha256 are in the file); nothing is fetched at run time.
© 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation.
"""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from mirage.analysis.features import Session, split_pipeline, words
from mirage.config import AnalysisConfig

DATA_FILE = Path(__file__).with_name("attack_v20.1.json")
MAX_LINE = 2048  # characters of an input line the rules read (bounded CPU)
MAX_PARTS = 64  # simple commands read per line
MAX_SIMPLE = 256  # characters of one simple command the rules read (bounded CPU)
MAX_WORD = 64  # characters kept of each word of a longer simple command
# a word from its start (the lookbehind: one attempt per word, linear time); quotes and
# redirection characters end it, so they survive the cut
_WORD_CHAR = r"[^\s'\"<>;|&]"
_LONG_WORD = re.compile(rf"(?<!{_WORD_CHAR})({_WORD_CHAR}{{{MAX_WORD}}}){_WORD_CHAR}+")
MAX_SESSION_PARTS = 4000  # simple commands read per session (bounded CPU on hostile logs)
MAX_CACHED = 4096  # distinct (line, cwd) results kept per session (bots repeat lines)
MAX_EVIDENCE = 5  # evidence kept per technique (all of it is counted)
MAX_DECODED_LINES = 200
EVIDENCE_CHARS = 300

# Kill chain order (ATT&CK v20.1 Enterprise matrix) and short labels for --list.
TACTIC_ORDER = (
    ("reconnaissance", "REC"),
    ("resource-development", "RES"),
    ("initial-access", "INI"),
    ("execution", "EXE"),
    ("persistence", "PER"),
    ("privilege-escalation", "PRV"),
    ("stealth", "STL"),
    ("defense-impairment", "DEF"),
    ("credential-access", "CRD"),
    ("discovery", "DIS"),
    ("lateral-movement", "LAT"),
    ("collection", "COL"),
    ("command-and-control", "C2"),
    ("exfiltration", "EXF"),
    ("impact", "IMP"),
)
TACTIC_LABELS = dict(TACTIC_ORDER)
_TACTIC_RANK = {name: i for i, (name, _) in enumerate(TACTIC_ORDER)}


# --- ATT&CK data -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AttackData:
    version: str
    sha256: str
    tactics: dict[str, tuple[str, str]]  # shortname -> (TA id, name)
    techniques: dict[str, tuple[str, tuple[str, ...]]]  # T id -> (name, tactic shortnames)


@functools.cache
def load_data(path: Path = DATA_FILE) -> AttackData:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return AttackData(
        version=raw["source"]["version"],
        sha256=raw["source"]["sha256"],
        tactics={k: (v["id"], v["name"]) for k, v in raw["tactics"].items()},
        techniques={k: (v["name"], tuple(v["tactics"])) for k, v in raw["techniques"].items()},
    )


# --- the rules ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    technique: str
    tactics: tuple[str, ...]  # the tactic(s) this behaviour serves (a subset of the technique's)
    summary: str  # what the rule looks for


def _rules(*rules: Rule) -> dict[str, Rule]:
    return {rule.id: rule for rule in rules}


RULES = _rules(
    # discovery
    Rule(
        "A01",
        "T1082",
        ("discovery",),
        "system information: uname, lscpu, nproc, free, /proc/cpuinfo, os-release",
    ),
    Rule(
        "A02", "T1033", ("discovery",), "current user and logged-in users: whoami, id, w, who, last"
    ),
    Rule("A03", "T1057", ("discovery",), "process listing: ps, top, pgrep"),
    Rule(
        "A04",
        "T1016",
        ("discovery",),
        "network configuration: ifconfig, ip addr/route, resolv.conf",
    ),
    Rule(
        "A05",
        "T1016.001",
        ("discovery",),
        "internet connection check: fetch of a bare host or an IP echo service",
    ),
    Rule("A06", "T1049", ("discovery",), "network connections: netstat, ss, lsof -i"),
    Rule("A07", "T1087.001", ("discovery",), "local accounts: /etc/passwd, getent passwd"),
    Rule("A08", "T1069.001", ("discovery",), "local groups: groups, /etc/group"),
    Rule("A09", "T1018", ("discovery",), "remote systems: arp, ip neigh, /etc/hosts"),
    Rule("A10", "T1083", ("discovery",), "file and directory listing: ls, find, locate, tree"),
    Rule("A11", "T1046", ("discovery",), "network scanner run from the host: nmap, masscan, zmap"),
    Rule(
        "A12",
        "T1007",
        ("discovery",),
        "service listing: systemctl status/list-units, service --status-all",
    ),
    # credential access
    Rule("A13", "T1003.008", ("credential-access",), "reading /etc/shadow"),
    Rule(
        "A14",
        "T1552.001",
        ("credential-access",),
        "reading credential files (.env, wp-config.php, .my.cnf...) or grep -r for passwords",
    ),
    Rule("A15", "T1552.003", ("credential-access",), "reading shell history files"),
    Rule("A16", "T1552.004", ("credential-access",), "reading SSH private keys"),
    Rule(
        "A17", "T1110.001", ("credential-access",), "repeated failed password logins in the session"
    ),
    # initial access
    Rule("A18", "T1078.003", ("initial-access",), "login with a local account's password"),
    # execution
    Rule("A19", "T1059.004", ("execution",), "a shell running piped input, -c or a script file"),
    # command and control
    Rule(
        "A20",
        "T1105",
        ("command-and-control",),
        "tool download (wget/curl/tftp URL with a path, scp -t, echo of an ELF)",
    ),
    Rule("A21", "T1572", ("command-and-control",), "SSH port forwarding request (direct-tcpip)"),
    # stealth, defense impairment
    Rule("A22", "T1140", ("stealth",), "decoding: base64 -d, xxd -r, openssl enc -d"),
    Rule(
        "A23",
        "T1070.003",
        ("stealth",),
        "clearing shell history: history -c, removing .bash_history",
    ),
    Rule(
        "A24",
        "T1690",
        ("defense-impairment",),
        "stopping history logging: unset HISTFILE, HISTSIZE=0, set +o history",
    ),
    Rule("A25", "T1685.006", ("defense-impairment",), "removing or overwriting files in /var/log"),
    Rule(
        "A26",
        "T1686",
        ("defense-impairment",),
        "changing the firewall: iptables/nft rules, ufw disable, stopping firewalld",
    ),
    Rule(
        "A27",
        "T1685",
        ("defense-impairment",),
        "stopping security tools: setenforce 0, stopping apparmor/auditd/fail2ban",
    ),
    Rule(
        "A28",
        "T1222.002",
        ("defense-impairment",),
        "permission changes: chmod, chown, chgrp, chattr",
    ),
    # persistence
    Rule("A29", "T1098.004", ("persistence",), "writing authorized_keys"),
    Rule("A30", "T1053.003", ("persistence",), "installing a crontab or writing cron files"),
    Rule(
        "A31",
        "T1098",
        ("persistence",),
        "changing an account's password: passwd, chpasswd, usermod",
    ),
    Rule("A32", "T1136.001", ("persistence",), "creating a local account: useradd, adduser"),
    Rule("A33", "T1543.002", ("persistence",), "writing a systemd unit file"),
    Rule("A34", "T1037.004", ("persistence",), "writing rc.local or init scripts"),
    Rule(
        "A35",
        "T1546.004",
        ("persistence",),
        "writing shell startup files: .bashrc, .profile, /etc/profile",
    ),
    # impact
    Rule(
        "A36", "T1496.001", ("impact",), "running a cryptocurrency miner (xmrig, stratum pool URL)"
    ),
    Rule("A37", "T1529", ("impact",), "reboot or shutdown"),
)


def technique_ids() -> list[str]:
    """The techniques the rules use (``scripts/import_attack.py`` exports these)."""
    return sorted({rule.technique for rule in RULES.values()})


# --- simple commands ---------------------------------------------------------------------

_WRAPPERS = frozenset({"sudo", "nohup", "exec", "busybox", "env", "time", "nice", "timeout"})
_WRAPPER_VALUES = {"sudo": "ugUCDhprt", "nice": "n", "timeout": "sk", "env": "uCS"}  # -u root
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIRECT = re.compile(r"^(?:\d+|&)?(>>|>\||>&|>|<<<|<<|<)$")
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh"})


@dataclass(slots=True)
class Simple:
    """One simple command, without expansion (a small scanner, not a bash parser)."""

    text: str
    piped: bool  # its stdin is the previous command's output
    assignments: list[str]
    program: str  # base name ("" for an assignment-only command)
    args: list[str]
    redirects: list[tuple[str, str]] = field(default_factory=list)  # (">>", "/tmp/x")

    @property
    def operands(self) -> list[str]:
        """Arguments that are not options."""
        return [a for a in self.args if a and not a.startswith("-")]


def _spaced(text: str) -> str:
    """Put spaces around unquoted redirection operators (``echo x>>f`` -> ``echo x >> f``)."""
    if "<" not in text and ">" not in text:
        return text
    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            out.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "\\" and i + 1 < len(text):
            out.extend(text[i : i + 2])
            i += 2
            continue
        elif ch in "<>":
            j = i
            while j < len(text) and text[j] in "<>|&":
                j += 1
            start = len(out)
            while start > 0 and (out[start - 1].isdigit() or out[start - 1] == "&"):
                start -= 1  # 2>, &> belong to the operator
            if start == 0 or out[start - 1] == " ":
                out.insert(start, " ")
            else:
                out.append(" ")
            out.append(text[i:j] + " ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_simple(text: str, separator: str | None = None) -> Simple:
    tokens = words(_spaced(text))
    assignments: list[str] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if _ASSIGNMENT.match(token):
            assignments.append(token)
        elif (wrapper := PurePosixPath(token).name) in _WRAPPERS:  # /bin/busybox wget
            i += 1
            while i < len(tokens) and tokens[i].startswith("-") and tokens[i] != "--":
                takes = _WRAPPER_VALUES.get(wrapper, "")
                i += 2 if len(tokens[i]) == 2 and tokens[i][1] in takes else 1  # sudo -u root
            if i < len(tokens) and tokens[i] == "--":
                i += 1
            if wrapper == "timeout" and i < len(tokens):
                i += 1  # the duration
            continue
        else:
            break
        i += 1
    program = PurePosixPath(tokens[i]).name if i < len(tokens) else ""
    args: list[str] = []
    redirects: list[tuple[str, str]] = []
    rest = tokens[i + 1 :]
    j = 0
    while j < len(rest):
        operator = _REDIRECT.match(rest[j])
        if operator is not None:
            target = rest[j + 1] if j + 1 < len(rest) else ""
            redirects.append((operator.group(1), target))
            j += 2
            continue
        args.append(rest[j])
        j += 1
    return Simple(text, separator in ("|", "|&"), assignments, program, args, redirects)


# --- paths -------------------------------------------------------------------------------

_HOME = "/~"  # an unknown home directory


def _norm(path: str, cwd: str | None) -> str:
    if path == "~" or path.startswith("~/"):
        path = _HOME + path[1:]
    elif not path.startswith("/"):
        if cwd is None:
            return path  # relative to an unknown directory: only its name is known
        path = f"{cwd}/{path}"
    parts: list[str] = []
    for part in PurePosixPath(path).parts[1:]:
        if part == "..":
            if parts:
                parts.pop()
        elif part != ".":
            parts.append(part)
    return "/" + "/".join(parts)


_GLOB = re.compile(r"[*?\[]")


def _is(path: str, *patterns: str) -> bool:
    """``path`` names one of ``patterns`` (globs such as ``/etc/cron.d/*``). A glob in
    ``path`` counts only in its last component, in the same directory, and with a literal
    stem of 3+ characters (``/etc/*release`` names ``/etc/os-release``; ``/etc/*`` names
    every file there, so nothing in particular)."""
    if not path.startswith("/"):
        return False  # relative to an unknown directory
    head, _, last = path.rpartition("/")
    globbed = _GLOB.search(path) is not None
    if globbed and (
        _GLOB.search(head) or len(last) > 32 or len(_GLOB.sub("", last).replace("]", "")) < 3
    ):
        return False
    for pattern in patterns:
        if fnmatchcase(path, pattern):
            return True
        if (
            globbed
            and pattern.rpartition("/")[0] == head
            and fnmatchcase(pattern.rpartition("/")[2], last)
        ):
            return True
    return False


def _under(path: str, *directories: str) -> bool:
    return any(path.startswith(d + "/") and not _GLOB.search(d) for d in directories)


def _named(path: str, *names: str) -> bool:
    return PurePosixPath(path).name in names


_READERS = frozenset(
    {"cat", "head", "tail", "less", "more", "tac", "nl", "strings", "cut", "sort", "uniq",
     "grep", "egrep", "fgrep", "zgrep", "awk", "sed", "xxd", "od", "hexdump", "base64",
     "cp", "scp", "vi", "vim", "nano", "view", "dd", "wc", "diff", "md5sum", "sha256sum"}
)  # fmt: skip
_DELETERS = frozenset({"rm", "shred", "unlink", "truncate", "srm", "wipe"})


def _reads(s: Simple) -> list[str]:
    paths = [target for op, target in s.redirects if op == "<"]
    if s.program not in _READERS:
        return paths
    operands = s.operands
    if s.program in ("grep", "egrep", "fgrep", "zgrep") and not any(
        a.startswith("-e") or a.startswith("-f") for a in s.args
    ):
        operands = operands[1:]  # the pattern
    elif s.program == "awk" or (s.program == "sed" and not any(a.startswith("-i") for a in s.args)):
        operands = operands[1:]  # the program
    elif s.program == "sed":
        return paths  # sed -i writes
    elif s.program in ("cp", "scp"):
        operands = operands[:-1]
    elif s.program == "dd":
        operands = [a[3:] for a in s.args if a.startswith("if=")]
    return paths + operands


def _writes(s: Simple, appends: bool = True) -> list[str]:
    """Files the command writes, overwrites or removes (without ``appends``: only those
    whose old content it destroys, as clearing a log or a history file does)."""
    operators = (">", ">>", ">|") if appends else (">", ">|")
    paths = [t for op, t in s.redirects if op in operators and t and t != "/dev/null"]
    operands = s.operands
    if s.program == "tee":
        if appends or not any(a in ("-a", "--append") for a in s.args):
            paths += operands
    elif s.program in ("cp", "mv", "install", "ln", "scp", "rsync") and len(operands) >= 2:
        paths.append(operands[-1])
    elif s.program == "dd":
        paths += [a[3:] for a in s.args if a.startswith("of=")]
    elif s.program == "sed" and any(a.startswith("-i") for a in s.args):
        paths += operands[1:]
    elif s.program in _DELETERS:
        paths += operands
    return paths


# --- the command rules -------------------------------------------------------------------

_SYSINFO_PROGRAMS = frozenset(
    {"uname", "lscpu", "nproc", "hostnamectl", "dmidecode", "lsb_release", "free", "lshw", "arch"}
)
_SYSINFO_FILES = (
    "/proc/cpuinfo", "/proc/meminfo", "/proc/version", "/etc/os-release", "/etc/issue",
    "/etc/lsb-release", "/etc/debian_version", "/etc/redhat-release", "/usr/lib/os-release",
)  # fmt: skip
_CREDENTIAL_FILES = (
    ".env", "wp-config.php", "debian.cnf", ".my.cnf", ".pgpass", ".netrc", ".git-credentials",
    ".htpasswd", "credentials", ".s3cfg", ".boto",
)  # fmt: skip
_HISTORY_FILES = (".bash_history", ".zsh_history", ".sh_history", ".mysql_history", ".psql_history")
_PRIVATE_KEYS = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
_IP_ECHO_HOSTS = frozenset(
    {"ifconfig.me", "ifconfig.co", "ipinfo.io", "icanhazip.com", "api.ipify.org", "ipecho.net",
     "checkip.amazonaws.com", "ident.me", "myip.dnsomatic.com", "ip-api.com", "wtfismyip.com"}
)  # fmt: skip
_FETCHERS = frozenset({"wget", "curl", "tftp", "ftpget", "fetch", "lwp-download"})
_FIREWALLS = frozenset(
    {"ufw", "firewalld", "iptables", "ip6tables", "nftables", "netfilter-persistent"}
)
_SECURITY_TOOLS = frozenset(
    {"apparmor", "auditd", "fail2ban", "aegis", "aliyun", "AliYunDun", "cloudmonitor", "osqueryd",
     "falco", "wazuh-agent", "ossec", "clamav-daemon", "clamd", "rkhunter", "selinux"}
)  # fmt: skip
_MINERS = frozenset({"xmrig", "minerd", "cpuminer", "xmr-stak", "nbminer", "t-rex", "lolminer"})
_NOT_MINING = frozenset(
    {"kill", "pkill", "killall", "pgrep", "ps", "grep", "egrep", "fgrep", "echo", "printf"}
)
_ELF = re.compile(r"\\x7f\\x45\\x4c\\x46|\\x7fELF|\\177ELF", re.IGNORECASE)


def _url_target(arg: str) -> tuple[str, str] | None:
    """(host, path) of a URL or a bare host name given to a fetcher."""
    if "://" not in arg and not re.match(
        r"^[\w.-]+\.[a-z]{2,}(?::\d+)?(?:/|$)", arg, re.IGNORECASE
    ):
        return None
    try:
        parts = urlsplit(arg if "://" in arg else "http://" + arg)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    return (host, parts.path) if host else None


# Options of wget/curl that take a value (``-O file``): the value is not a URL.
_VALUE_LETTERS = {"wget": "OoPaiUtTeYwQlARDIX", "curl": "odHuAxemTFbcKrwXyYzEDCUQ"}
_VALUE_OPTIONS = frozenset(
    {"--output-document", "--directory-prefix", "--output-file", "--append-output", "--header",
     "--user", "--password", "--user-agent", "--output", "--output-dir", "--data",
     "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "--proxy", "--proxy-user",
     "--max-time", "--connect-timeout", "--retry", "--upload-file", "--form", "--cookie",
     "--cookie-jar", "--referer", "--cacert", "--capath", "--cert", "--key", "--config",
     "--dump-header", "--continue-at", "--limit-rate", "--resolve", "--interface", "--request",
     "--unix-socket", "--max-filesize", "--load-cookies", "--save-cookies", "--post-data",
     "--post-file", "--body-data", "--body-file", "--method", "--input-file", "--base",
     "--tries", "--timeout", "--wait", "--ca-certificate", "--certificate", "--private-key",
     "--http-user", "--http-password", "--ftp-user", "--ftp-password", "--execute"}
)  # fmt: skip


def _fetch_operands(s: Simple) -> list[str]:
    letters = _VALUE_LETTERS.get(s.program, "")
    operands: list[str] = []
    skip = False
    for arg in s.args:
        if skip:
            skip = False
        elif arg.startswith("--"):
            skip = arg in _VALUE_OPTIONS  # --output=file keeps its value
        elif arg.startswith("-") and len(arg) > 1:
            skip = arg[-1] in letters  # -qO file, -sSo file
        else:
            operands.append(arg)
    return operands


def _fetch_targets(s: Simple) -> list[tuple[str, str]]:
    if s.program not in _FETCHERS or s.program in ("tftp", "ftpget"):
        return []  # tftp/ftpget name a host, not a URL (see _tftp_download)
    return [t for t in map(_url_target, _fetch_operands(s)) if t is not None]


def _tftp_download(s: Simple) -> bool:
    """``tftp -g -r x 203.0.113.5`` / ``ftpget host file``: a download (Mirai-style)."""
    if s.program == "tftp":
        return any(a in ("-g", "-r") or a.startswith("-gr") for a in s.args)
    return s.program == "ftpget" and len(s.operands) >= 2


def _service_action(s: Simple) -> tuple[str, str] | None:
    """(action, unit) of ``systemctl stop x`` / ``service x stop``."""
    ops = s.operands
    if s.program == "systemctl" and len(ops) >= 2:
        return ops[0], ops[1].removesuffix(".service")
    if s.program == "service" and len(ops) >= 2:
        return ops[1], ops[0]
    return None


def _command_rules(s: Simple, cwd: str | None) -> Iterator[str]:
    """The rule ids one simple command is evidence for."""
    p, ops = s.program, s.operands
    reads = [_norm(x, cwd) for x in _reads(s)]
    writes = [_norm(x, cwd) for x in _writes(s)]
    clobbers = [_norm(x, cwd) for x in _writes(s, appends=False)]

    # discovery
    if p in _SYSINFO_PROGRAMS or any(_is(r, *_SYSINFO_FILES) for r in reads):
        yield "A01"
    if p in ("whoami", "id", "w", "who", "users", "last", "logname"):
        yield "A02"
    if p in ("ps", "top", "htop", "pgrep", "pstree"):
        yield "A03"
    if (
        p in ("ifconfig", "route", "iwconfig")
        or (p == "ip" and ops[:1] and ops[0] in ("a", "addr", "address", "r", "route", "l", "link"))
        or (p == "hostname" and any(a in ("-I", "-i", "--all-ip-addresses") for a in s.args))
        or any(
            _is(r, "/etc/resolv.conf", "/etc/network/interfaces", "/proc/net/route") for r in reads
        )
    ):
        yield "A04"
    targets = _fetch_targets(s)
    if any(host in _IP_ECHO_HOSTS or path in ("", "/") for host, path in targets):
        yield "A05"
    if p in ("netstat", "ss") or (p == "lsof" and "-i" in s.args):
        yield "A06"
    if any(_is(r, "/etc/passwd") for r in reads) or (p == "getent" and ops[:1] == ["passwd"]):
        yield "A07"
    if (
        p == "groups"
        or any(_is(r, "/etc/group") for r in reads)
        or (p == "getent" and ops[:1] == ["group"])
    ):
        yield "A08"
    if (
        p == "arp"
        or (p == "ip" and ops[:1] and ops[0] in ("n", "neigh", "neighbor", "neighbour"))
        or any(_is(r, "/etc/hosts") for r in reads)
    ):
        yield "A09"
    if p in ("ls", "find", "locate", "tree", "dir"):
        yield "A10"
    if p in ("nmap", "masscan", "zmap", "zgrab", "zgrab2"):
        yield "A11"
    service = _service_action(s)
    if (
        p == "systemctl"
        and ops[:1]
        and ops[0] in ("status", "list-units", "list-unit-files", "is-active")
    ) or (p == "service" and "--status-all" in s.args):
        yield "A12"

    # credential access
    if any(_is(r, "/etc/shadow", "/etc/gshadow") for r in reads) or p == "unshadow":
        yield "A13"
    if any(_named(r, *_CREDENTIAL_FILES) for r in reads) or (
        p in ("grep", "egrep", "fgrep")
        and any(
            a.startswith("-") and "r" in a.lstrip("-")[:4] for a in s.args if not a.startswith("--")
        )
        and ops[:1]
        and re.search(r"pass|secret|token|api[_-]?key", ops[0], re.IGNORECASE)
    ):
        yield "A14"
    if any(_named(r, *_HISTORY_FILES) for r in reads):
        yield "A15"
    if any(
        _named(r, *_PRIVATE_KEYS)
        or (_under(r, _HOME + "/.ssh", "/root/.ssh") and r.endswith(".pem"))
        for r in reads
    ):
        yield "A16"

    # execution
    if p in _SHELLS and (s.piped or "-c" in s.args or ops):
        yield "A19"

    # command and control
    if (
        any(host not in _IP_ECHO_HOSTS and path not in ("", "/") for host, path in targets)
        or (p == "scp" and "-t" in s.args)
        or _tftp_download(s)
        or (p in ("echo", "printf") and writes and _ELF.search(s.text))
    ):
        yield "A20"

    # stealth, defense impairment
    if (
        (p == "base64" and any(a in ("-d", "--decode", "-D") for a in s.args))
        or (p == "xxd" and "-r" in s.args)
        or (p == "openssl" and ops[:1] in (["enc"], ["base64"]) and "-d" in s.args)
        or p == "uudecode"
    ):
        yield "A22"
    if (p == "history" and any(a.startswith("-") and "c" in a for a in s.args)) or any(
        _named(w, *_HISTORY_FILES) for w in clobbers
    ):
        yield "A23"
    variables = s.assignments + (s.args if p in ("export", "declare", "typeset") else [])
    if (
        # unset HISTSIZE/HISTFILESIZE means no limit: only an unset HISTFILE stops saving
        (p == "unset" and "HISTFILE" in s.args)
        or any(
            re.match(r"^(HISTFILE=(/dev/null)?|HISTSIZE=0|HISTFILESIZE=0)$", v) for v in variables
        )
        or (p == "set" and s.args[:2] == ["+o", "history"])
    ):
        yield "A24"
    if any(_under(w, "/var/log") for w in clobbers) or (
        p == "journalctl" and any(a.startswith(("--vacuum", "--rotate")) for a in s.args)
    ):
        yield "A25"
    if (
        (
            p in ("iptables", "ip6tables")
            and any(
                re.match(r"^-[AIDRFXP]$|^--(append|insert|delete|flush|policy|delete-chain)", a)
                for a in s.args
            )
        )
        or (p == "nft" and ops[:1] and ops[0] in ("flush", "delete", "add", "insert"))
        or (
            p == "ufw"
            and ops[:1]
            and ops[0] in ("disable", "allow", "deny", "reset", "delete", "reject")
        )
        or (
            service is not None
            and service[0] in ("stop", "disable", "mask")
            and service[1] in _FIREWALLS
        )
    ):
        yield "A26"
    if (p == "setenforce" and ops[:1] == ["0"]) or (
        service is not None
        and service[0] in ("stop", "disable", "mask")
        and service[1] in _SECURITY_TOOLS
    ):
        yield "A27"
    if p in ("chmod", "chown", "chgrp", "chattr"):
        yield "A28"

    # persistence: written files (removing one installs nothing)
    stores = [] if p in _DELETERS else writes
    if any(_named(w, "authorized_keys", "authorized_keys2") for w in stores):
        yield "A29"
    if (p == "crontab" and not any(a in ("-l", "-r") for a in s.args)) or any(
        _is(w, "/etc/crontab", "/etc/cron.*/*", "/var/spool/cron/*", "/var/spool/cron/crontabs/*")
        for w in stores
    ):
        yield "A30"
    if p in ("passwd", "chpasswd", "usermod"):
        yield "A31"
    if p in ("useradd", "adduser"):
        yield "A32"
    if any(
        _under(
            w,
            "/etc/systemd/system",
            "/lib/systemd/system",
            "/usr/lib/systemd/system",
            _HOME + "/.config/systemd/user",
            "/root/.config/systemd/user",
        )
        for w in stores
    ):
        yield "A33"
    if any(_is(w, "/etc/rc.local", "/etc/rc.d/*", "/etc/init.d/*") for w in stores):
        yield "A34"
    if any(
        _named(w, ".bashrc", ".bash_profile", ".profile", ".bash_login", ".zshrc") for w in stores
    ) or any(
        _is(w, "/etc/profile", "/etc/bash.bashrc") or _under(w, "/etc/profile.d") for w in stores
    ):
        yield "A35"

    # impact
    if p in _MINERS or (
        # a pool URL given to a program (killing or grepping for a rival's miner is not
        # mining; sh -c is read inside)
        p not in _NOT_MINING
        and not (p in _SHELLS and "-c" in s.args)
        and any(re.search(r"stratum\d?\+(tcp|ssl|tls)://", a, re.IGNORECASE) for a in s.args)
    ):
        yield "A36"
    if (p in ("reboot", "shutdown", "poweroff", "halt") and "-c" not in s.args) or (
        p in ("init", "telinit") and ops[:1] in (["0"], ["6"])
    ):
        yield "A37"


# --- one session -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Evidence:
    rule: str
    source: str  # "command" | "decoded" | "login" | "download" | "transfer" | "forward"
    text: str  # attacker text: escape before showing it (render.escape_terminal)
    ts: float | None
    channel: int | None


@dataclass(slots=True)
class Match:
    technique: str
    name: str
    tactics: tuple[str, ...]  # tactic shortnames, kill chain order
    rules: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    count: int = 0
    first: float | None = None


def _lines(session: Session) -> Iterator[tuple[str, float | None, int | None, str]]:
    for command in session.commands:
        yield command.input[:MAX_LINE], command.ts, command.channel, "command"
    seen = 0
    for _, text, _ in session.decoded:
        for line in text.splitlines():
            if seen >= MAX_DECODED_LINES:
                return
            seen += 1
            yield line[:MAX_LINE], None, None, "decoded"


def _command_evidence(session: Session, hosts: set[str]) -> Iterator[Evidence]:
    """Evidence from command lines and decoded payload lines; ``hosts`` collects the
    hosts the commands fetch from (a cache hit means they are in it already)."""
    cwd: dict[int | None, str | None] = {}  # per channel: each exec channel is its own shell
    cache: dict[tuple[str, str | None, str | None], list[tuple[str, str, str | None]]] = {}
    budget = MAX_SESSION_PARTS
    for line, ts, channel, source in _lines(session):
        if budget <= 0:
            return
        key = (line, source, cwd.get(channel))
        found = cache.get(key)
        if found is None:
            found, budget = _line_rules(line, cwd.get(channel), budget, hosts=hosts)
            if len(cache) < MAX_CACHED:
                cache[key] = found
        for rule, text, after in found:
            if rule:
                yield Evidence(rule, source, text[:EVIDENCE_CHARS], ts, channel)
            else:
                cwd[channel] = after  # a cd


def _line_rules(
    line: str,
    cwd: str | None,
    budget: int,
    depth: int = 0,
    hosts: set[str] | None = None,
) -> tuple[list[tuple[str, str, str | None]], int]:
    """(rule, simple command, None) per evidence and ("", "cd ...", new cwd) per cd,
    in order; with the part budget left. ``sh -c '...'`` is read one level deep; a cd
    in it stays in its subshell."""
    found: list[tuple[str, str, str | None]] = []
    for text, separator in split_pipeline(line)[:MAX_PARTS]:
        if budget <= 0:
            break
        budget -= 1
        if len(text) > MAX_SIMPLE:
            # shorten long words (a key, a blob), not the end: a redirection is often last
            text = _LONG_WORD.sub(r"\1", text)[:MAX_SIMPLE]
        simple = parse_simple(text, separator)
        found.extend((rule, text, None) for rule in _command_rules(simple, cwd))
        if hosts is not None:
            hosts.update(host for host, _ in _fetch_targets(simple))
            if simple.program in ("tftp", "ftpget"):
                hosts.update(op.lower() for op in simple.operands)
        if simple.program in _SHELLS and "-c" in simple.args and depth == 0:
            script = simple.args[simple.args.index("-c") + 1 : simple.args.index("-c") + 2]
            if script:
                inner, budget = _line_rules(script[0], cwd, budget, depth + 1, hosts)
                found.extend(entry for entry in inner if entry[0])  # its cds stay inside
        if simple.program == "cd":
            target = simple.operands[:1]
            if simple.args[:1] == ["-"] or (target and target[0].startswith("$")):
                cwd = None  # cd -, cd $VAR: unknown
            else:
                new = _norm(target[0], cwd) if target else _HOME  # a bare cd goes home
                cwd = new if new.startswith("/") else None
            found.append(("", text, cwd))
    return found, budget


def _session_evidence(
    session: Session, cfg: AnalysisConfig, fetched: set[str]
) -> Iterator[Evidence]:
    failed = [login for login in session.logins if not login.success and login.password is not None]
    if session.login_attempts and len(failed) >= cfg.attack_guessing_min_failures:
        sample = ", ".join(f"{login.username}/{login.password}" for login in failed[:3])
        text = (
            f"{len(failed)} failed password logins ({sample}{', ...' if len(failed) > 3 else ''})"
        )
        yield Evidence("A17", "login", text, failed[0].ts, None)
    for login in session.logins:
        if login.success and login.password is not None:
            yield Evidence(
                "A18", "login", f"{login.username} / {login.password} accepted", login.ts, None
            )
            break
    for url, _ in session.downloads:
        # the engine logs every curl/wget URL: an IP-echo check or a bare host is not a tool
        # transfer, and a host a command already fetched from is that command's evidence
        target = _url_target(url)
        if (
            target is not None
            and target[0] not in fetched
            and target[0] not in _IP_ECHO_HOSTS
            and target[1] not in ("", "/")
        ):
            yield Evidence("A20", "download", url, None, None)
    for kind, detail in session.transfers:
        if kind == "scp" and " -t" in f" {detail}":
            yield Evidence("A20", "transfer", f"{kind}: {detail}", None, None)
    for forward in session.forwards[:MAX_EVIDENCE]:
        yield Evidence("A21", "forward", f"port forwarding request: {forward}", None, None)


def map_session(session: Session, cfg: AnalysisConfig | None = None) -> list[Match]:
    """The techniques of a session with their evidence, in order of first evidence."""
    cfg = cfg or AnalysisConfig()
    if not cfg.attack:
        return []
    data = load_data()
    matches: dict[str, Match] = {}
    fetched: set[str] = set()  # hosts the commands fetch from
    commands = list(_command_evidence(session, fetched))
    for evidence in [*commands, *_session_evidence(session, cfg, fetched)]:
        _add(matches, evidence, data)
    start = session.start if session.start is not None else 0.0
    # stable: techniques found in the same line keep the order of its commands
    return sorted(matches.values(), key=lambda m: m.first if m.first is not None else start)


def _add(matches: dict[str, Match], evidence: Evidence, data: AttackData) -> None:
    rule = RULES[evidence.rule]
    match = matches.get(rule.technique)
    if match is None:
        name, _ = data.techniques[rule.technique]
        match = matches[rule.technique] = Match(rule.technique, name, ())
    if evidence.rule not in match.rules:
        match.rules.append(evidence.rule)
    match.tactics = tuple(sorted({*match.tactics, *rule.tactics}, key=_TACTIC_RANK.__getitem__))
    match.count += 1
    if evidence.ts is not None and (match.first is None or evidence.ts < match.first):
        match.first = evidence.ts
    if len(match.evidence) < MAX_EVIDENCE and all(
        (e.rule, e.text) != (evidence.rule, evidence.text) for e in match.evidence
    ):
        match.evidence.append(evidence)


def tactics_of(matches: Iterable[Match]) -> tuple[str, ...]:
    """The tactics of a session (shortnames, kill chain order)."""
    names = {t for match in matches for t in match.tactics}
    return tuple(sorted(names, key=_TACTIC_RANK.__getitem__))


def tactic_name(shortname: str) -> str:
    return load_data().tactics[shortname][1]


def to_rows(matches: Iterable[Match]) -> list[dict[str, Any]]:
    """JSON-ready (the caller keeps ``ensure_ascii``)."""
    data = load_data()
    return [
        {
            "id": m.technique,
            "name": m.name,
            "tactics": [data.tactics[t][1] for t in m.tactics],
            "rules": [{"id": r, "summary": RULES[r].summary} for r in m.rules],
            "count": m.count,
            "evidence": [
                {
                    "rule": e.rule,
                    "source": e.source,
                    "text": e.text,
                    "ts": e.ts,
                    "channel": e.channel,
                }
                for e in m.evidence
            ],
        }
        for m in matches
    ]
