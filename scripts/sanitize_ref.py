"""Mask ref-ubuntu collection data and check it for Hyper-V traces (docs/SPEC.md §2.2, §5.2).

    uv run python scripts/sanitize_ref.py data/raw/ref-collect.tar.gz data/raw/ref-sanitized
    uv run python scripts/sanitize_ref.py --check data/personas/web-prod-02

The first form writes masked copies of the archive's files and fails (exit 1) when
a trace survives the masking; the masked files are reference material for building
the persona by hand. ``--check`` only scans a directory (the test suite does the
same for the persona).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mirage.persona.sanitize import sanitize_archive, scan_directory


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", metavar="DIR", type=Path, help="only scan DIR for traces")
    parser.add_argument("archive", nargs="?", type=Path, help="ref-collect.tar.gz")
    parser.add_argument("out_dir", nargs="?", type=Path, help="where masked files go")
    args = parser.parse_args(argv)
    if args.check is not None:
        findings = scan_directory(args.check)
    elif args.archive is not None and args.out_dir is not None:
        findings = sanitize_archive(args.archive, args.out_dir)
        print(f"masked files written to {args.out_dir}")
    else:
        parser.error("give ARCHIVE OUT_DIR or --check DIR")
    for finding in findings:
        print(f"TRACE {finding}")
    if findings:
        print(f"{len(findings)} Hyper-V/lab trace(s) found", file=sys.stderr)
        return 1
    print("no traces found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
