"""Masking of ref-ubuntu data and the Hyper-V trace checklist (docs/SPEC.md §5.2).

ref-ubuntu is a Hyper-V VM on the developer's laptop; the persona is a KVM VPS.
:func:`find_traces` lists everything that would give the real machine away
(Hyper-V names, Microsoft strings, the laptop CPU, the lab network, real user
names). ``scripts/sanitize_ref.py`` masks a collected archive and fails when a
trace survives; the test suite runs the same checklist over the persona and
over the honeypot's own command outputs.
"""

from __future__ import annotations

import re
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MAX_MEMBER_BYTES = 4 << 20
MAX_MEMBERS = 2000


@dataclass(frozen=True)
class Trace:
    name: str
    pattern: re.Pattern[str]
    hint: str  # what the persona shows instead


def _t(name: str, pattern: str, hint: str, flags: int = 0) -> Trace:
    return Trace(name, re.compile(pattern, flags), hint)


TRACES: tuple[Trace, ...] = (
    # also inside names: "altname enx00155d0a0b0c"
    _t("hyper-v MAC prefix", r"(?<![0-9a-f])00[:-]?15[:-]?5d", "52:54:00:xx", re.IGNORECASE),
    _t("microsoft", r"microsoft", "kvm / QEMU", re.IGNORECASE),
    # not "hypervisor" (a CPU flag and lscpu label that KVM guests show too)
    _t("hyper-v", r"hyper-?v(?![a-z])", "KVM / QEMU", re.IGNORECASE),
    _t("hyper-v modules", r"\bhv_\w+|\bhid_hyperv\b", "virtio_* modules", re.IGNORECASE),
    _t("hyper-v machine", r"Virtual Machine", "Standard PC (i440FX + PIIX, 1996)"),
    _t("laptop CPU", r"Core\(TM\) Ultra|Core Ultra", "Xeon/EPYC model", re.IGNORECASE),
    _t("WSL", r"\bWSL\b|microsoft-standard", "(none)"),
    _t("lab network", r"\b10\.40\.40\.\d{1,3}\b|REF-NET", "persona network", re.IGNORECASE),
    _t("hyper-v default switch", r"\b172\.29\.\d{1,3}\.\d{1,3}\b", "persona network"),
    _t("lab user names", r"\b(cyb3?rkan|sahin|kali)\b", "persona users", re.IGNORECASE),
    _t(
        "ref user 'ubuntu'",
        r"/home/ubuntu\b|\bubuntu@|^ubuntu[:\s]|\(ubuntu\)|[:,]ubuntu(,|$)|\bfor ubuntu\b"
        r"|\bubuntu : ",
        "deploy",
        re.MULTILINE,
    ),
    _t("hyper-v disk", r"/dev/sda\d*|\bsda\d+\b", "/dev/vda*"),
    _t("hyper-v NIC name", r"\beth[01]\b", "ens3"),
    _t("UEFI on Hyper-V", r"efivarfs", "(BIOS boot)"),
    _t("hyper-v asset tag", r"Chassis Asset Tag", "(not shown on KVM)"),
)


# Whole lines every Ubuntu ships that match a trace but say nothing about the host
# (netbase's /etc/services). Exact matches only: a trace anywhere else still counts.
BENIGN_LINES = frozenset(
    {
        "microsoft-ds\t445/tcp\t\t\t\t# Microsoft Naked CIFS",
        "ms-sql-s\t1433/tcp\t\t\t# Microsoft SQL Server",
        "ms-sql-m\t1434/udp\t\t\t# Microsoft SQL Monitor",
    }
)


@dataclass(frozen=True)
class Finding:
    where: str
    line: int
    trace: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.where}:{self.line}: {self.trace}: {self.excerpt}"


def find_traces(text: str, where: str = "<text>") -> list[Finding]:
    findings = []
    for trace in TRACES:
        for match in trace.pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            full = text[start : end if end != -1 else len(text)]
            if full.rstrip("\r") in BENIGN_LINES:
                continue
            excerpt = full.strip()[:120]
            findings.append(Finding(where, line, trace.name, excerpt))
    return findings


def scan_directory(root: Path) -> list[Finding]:
    """Check every text file under ``root`` (binary files are skipped)."""
    findings: list[Finding] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        data = path.read_bytes()
        if b"\x00" in data[:4096]:
            continue
        rel = path.relative_to(root).as_posix()
        findings += find_traces(data.decode("utf-8", errors="replace"), rel)
    return findings


# --- masking --------------------------------------------------------------------------

# Hyper-V module -> what a KVM guest loads instead.
_MODULES = {
    "hv_vmbus": "virtio_pci",
    "hv_netvsc": "virtio_net",
    "hv_storvsc": "virtio_scsi",
    "hv_balloon": "virtio_balloon",
    "hv_utils": "qemu_fw_cfg",
    "hv_sock": "vmw_vsock_virtio_transport",
    "hid_hyperv": "hid_generic",
    "hyperv_keyboard": "atkbd",
    "hyperv_drm": "bochs",
}

_MASKS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^.*Chassis Asset Tag:.*\n?", re.MULTILINE), ""),
    (
        re.compile(r"(?<![0-9a-f])00([:-]?)15\1?5d\1?", re.IGNORECASE),
        r"52\g<1>54\g<1>00\g<1>",
    ),
    (re.compile(r"Hypervisor vendor:(\s+)Microsoft"), r"Hypervisor vendor:\1KVM"),
    (re.compile(r"Microsoft Corporation"), "QEMU"),
    (re.compile(r"Hyper-V UEFI Release v[\d.]+"), "1.16.3-debian-1.16.3-2"),
    (re.compile(r"Virtual Machine"), "Standard PC (i440FX + PIIX, 1996)"),
    (re.compile(r"Intel\(R\) Core\(TM\) Ultra \d+ \w+"), "Intel Xeon Processor (Icelake)"),
    (re.compile(r"\b(" + "|".join(_MODULES) + r")\b"), lambda m: _MODULES[m.group(1)]),  # type: ignore[dict-item]
    (re.compile(r"\bhv_\w+"), "virtio"),
    (re.compile(r"microsoft", re.IGNORECASE), "kvm"),
    (re.compile(r"hyper-?v(?![a-z])", re.IGNORECASE), "kvm"),
    (re.compile(r"\befivarfs\b"), "tmpfs"),
    (re.compile(r"\b10\.40\.40\.(\d{1,3})\b"), r"10.200.0.\1"),
    (re.compile(r"\b172\.29\.(\d{1,3})\.(\d{1,3})\b"), r"10.114.\1.\2"),
    (re.compile(r"/dev/sda(\d*)"), r"/dev/vda\1"),
    (re.compile(r"\bsda(\d*)\b"), r"vda\1"),
    (re.compile(r"\beth0\b"), "ens3"),
    (re.compile(r"\beth1\b"), "ens4"),
    (re.compile(r"/home/ubuntu\b"), "/home/deploy"),
    (re.compile(r"\bubuntu@"), "deploy@"),
    (re.compile(r"^ubuntu(?=[:\s])", re.MULTILINE), "deploy"),
    (re.compile(r"\(ubuntu\)"), "(deploy)"),
    (re.compile(r"(?<=[:,])ubuntu(?=,|$)", re.MULTILINE), "deploy"),
    (re.compile(r"\bfor ubuntu\b"), "for deploy"),
    (re.compile(r"\bubuntu : "), "deploy : "),
    (re.compile(r"\b(cyb3?rkan|sahin|kali)\b", re.IGNORECASE), "deploy"),
)


def mask(text: str, secrets: dict[str, str] | None = None) -> str:
    """Replace the traces with KVM-story values. ``secrets`` are exact strings of the
    reference machine (machine-id, boot id) mapped to replacements."""
    for value, replacement in (secrets or {}).items():
        if value:
            text = text.replace(value, replacement)
    for pattern, replacement in _MASKS:
        text = pattern.sub(replacement, text)  # type: ignore[arg-type]
    return text


def _member_path(name: str, prefix: str) -> PurePosixPath | None:
    """Relative path of an archive member below ``prefix``; None if unsafe or outside."""
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != prefix:
        return None
    rel = PurePosixPath(*path.parts[1:])
    return rel if rel.parts else None


def sanitize_archive(archive: Path, out_dir: Path, prefix: str = "ref-collect") -> list[Finding]:
    """Mask a collect_ref.sh archive into ``out_dir``; return the traces that remain.

    Only regular files below ``prefix/`` are read (no links, no ``..``, size-limited);
    nothing is extracted with tarfile's own extraction.
    """
    contents: dict[PurePosixPath, str] = {}
    with tarfile.open(archive, "r:gz") as tar:
        for count, member in enumerate(tar):
            if count >= MAX_MEMBERS:
                raise ValueError("archive has too many members")
            rel = _member_path(member.name, prefix)
            if rel is None or not member.isfile() or member.size > MAX_MEMBER_BYTES:
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            contents[rel] = handle.read().decode("utf-8", errors="replace")
    secrets = {}
    for key in ("files/etc/machine-id", "files/proc/sys/kernel/random/boot_id"):
        value = contents.get(PurePosixPath(key), "").strip()
        if value:
            secrets[value] = "0" * len(value)
            secrets[value.replace("-", "")] = "0" * len(value.replace("-", ""))
    findings: list[Finding] = []
    for rel, text in sorted(contents.items()):
        masked = mask(text, secrets)
        target = out_dir.joinpath(*rel.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(masked.encode("utf-8"))
        findings += find_traces(masked, rel.as_posix())
    return findings
