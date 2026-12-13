"""Build a persona's programs.tsv from a ref collection (docs/SPEC.md §5.2).

Reads ``cmd/programs_stat.out``, ``cmd/programs_dpkg.out`` and
``cmd/alternatives_stat.out`` of an extracted ``scripts/collect_ref.sh`` archive and
writes one row per file in /usr/bin and /usr/sbin and per link in /etc/alternatives:
path, type, mode, owner, group, size, mtime, link target and the Debian package
that ships it (the engine decides from the package whether a program may
ever be answered by the LLM: mirage.engine.llmpolicy).

    uv run python scripts/import_programs.py data/raw/ref4/ref-collect \
        data/personas/web-prod-02/programs.tsv

Only names, sizes, modes and dates are copied: no file contents. Programs of
packages that do not fit the persona (EXCLUDED_PACKAGES) are left out.
"""

from __future__ import annotations

import argparse
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

HEADER = "path\ttype\tmode\towner\tgroup\tsize\tmtime\ttarget\tpackage"
# Not on a KVM VPS (Hyper-V guest tools) or not part of the persona's story.
EXCLUDED_PACKAGES = frozenset({"hyperv-daemons", "linux-cloud-tools-common"})
_LINK_RE = re.compile(r"^'(?P<name>.*)' -> '(?P<target>.*)'$")
_SAFE_PATH_RE = re.compile(r"^(/usr/s?bin|/etc/alternatives)/[A-Za-z0-9._+\[-]+$")


def _packages(dpkg: str) -> dict[str, str]:
    """Program name -> package ("/bin/x" and "/usr/bin/x" both name /usr/bin/x)."""
    owners: dict[str, str] = {}
    for line in dpkg.splitlines():
        package, _, path = line.partition(" ")
        if not path:
            continue
        package = package.split(":")[0]  # libc-bin:amd64 -> libc-bin
        if not path.startswith("/usr/"):
            path = "/usr" + path
        owners.setdefault(path, package)
    return owners


def convert(stat: str, dpkg: str) -> list[str]:
    owners = _packages(dpkg)
    rows = []
    for line in stat.splitlines():
        fields = line.split("|")
        if len(fields) != 8:
            continue
        path, size, mode, owner, group, mtime, kind, name = fields
        if not _SAFE_PATH_RE.fullmatch(path):
            continue
        package = owners.get(path, "-")
        if package in EXCLUDED_PACKAGES:
            continue
        target = ""
        if kind == "symbolic link":
            match = _LINK_RE.fullmatch(name)
            if match is None:
                continue
            target = match["target"]
            kind = "link"
        elif kind == "regular file" and not path.startswith("/etc/"):
            kind = "file"
        else:
            continue
        when = datetime.fromtimestamp(int(mtime), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        size_field = "" if kind == "link" else size
        rows.append(
            "\t".join([path, kind, mode.zfill(4), owner, group, size_field, when, target, package])
        )
    return sorted(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("collection", type=Path, help="extracted ref-collect directory")
    parser.add_argument("out", type=Path, help="programs.tsv to write")
    args = parser.parse_args(argv)
    cmd = args.collection / "cmd"
    stat = (cmd / "programs_stat.out").read_text(encoding="utf-8")
    dpkg = (cmd / "programs_dpkg.out").read_text(encoding="utf-8")
    alternatives = cmd / "alternatives_stat.out"
    if alternatives.exists():
        stat += "\n" + alternatives.read_text(encoding="utf-8")
    rows = convert(stat, dpkg)
    args.out.write_text(HEADER + "\n" + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(rows)} programs to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
