"""Build mirage's small ATT&CK mapping file from the pinned MITRE ATT&CK STIX bundle.

The bundle is downloaded once by hand (untrusted input) and checked against a pinned
SHA-256 before it is parsed. Only the techniques mirage maps to
(``mirage.analysis.attack.technique_ids()``) and all tactics are exported, so the
analysis code needs no network at run time:

    uv run python scripts/import_attack.py \
        --source data/raw/attack/enterprise-attack-20.1.json \
        --out src/mirage/analysis/attack_v20.1.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

VERSION = "20.1"
SOURCE_FILE = "enterprise-attack-20.1.json"
SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack-20.1.json"
)
SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
NOTICE = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
    "permission of The MITRE Corporation."
)
LICENSE = (
    "MITRE ATT&CK Terms of Use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/"
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE = REPO_ROOT / "data" / "raw" / "attack" / SOURCE_FILE
DEFAULT_OUT = REPO_ROOT / "src" / "mirage" / "analysis" / f"attack_v{VERSION}.json"
KILL_CHAIN = "mitre-attack"
_CHUNK = 1 << 20


def sha256_file(path: Path) -> str:
    """SHA-256 hex digest of a file, read in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _str(obj: dict[str, Any], key: str, what: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{what}: missing or invalid {key!r}")
    return value


def _attack_id(obj: dict[str, Any]) -> str | None:
    """The ``external_id`` of the ``mitre-attack`` external reference, if any."""
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None
    for ref in refs:
        if isinstance(ref, dict) and ref.get("source_name") == KILL_CHAIN:
            ext_id = ref.get("external_id")
            return ext_id if isinstance(ext_id, str) and ext_id else None
    return None


def _objects(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("not a STIX bundle")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("bundle has no 'objects' list")
    return [obj for obj in objects if isinstance(obj, dict)]


def _collection(objects: list[dict[str, Any]]) -> dict[str, Any]:
    collections = [obj for obj in objects if obj.get("type") == "x-mitre-collection"]
    if len(collections) != 1:
        raise ValueError(f"expected one x-mitre-collection, found {len(collections)}")
    collection = collections[0]
    version = collection.get("x_mitre_version")
    if version != VERSION:
        raise ValueError(f"collection version {version!r} is not the pinned {VERSION!r}")
    return collection


def _tactics(objects: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    tactics: dict[str, dict[str, str]] = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic":
            continue
        shortname = _str(obj, "x_mitre_shortname", "x-mitre-tactic")
        tactic_id = _attack_id(obj)
        if tactic_id is None:
            raise ValueError(f"tactic {shortname!r} has no mitre-attack external id")
        if shortname in tactics:
            raise ValueError(f"duplicate tactic {shortname!r}")
        tactics[shortname] = {"id": tactic_id, "name": _str(obj, "name", shortname)}
    return tactics


def _technique(
    candidates: list[dict[str, Any]], tech_id: str, tactics: dict[str, dict[str, str]]
) -> dict[str, Any]:
    if not candidates:
        raise ValueError(f"technique {tech_id} not found in the bundle")
    live = [obj for obj in candidates if obj.get("revoked") is not True]
    if not live:
        raise ValueError(f"technique {tech_id} is revoked")
    if len(live) > 1:
        raise ValueError(f"technique {tech_id} appears {len(live)} times (not revoked)")
    obj = live[0]
    if obj.get("x_mitre_deprecated") is True:
        raise ValueError(f"technique {tech_id} is deprecated")
    phases = obj.get("kill_chain_phases")
    names: list[str] = []
    if isinstance(phases, list):
        for phase in phases:
            if isinstance(phase, dict) and phase.get("kill_chain_name") == KILL_CHAIN:
                names.append(_str(phase, "phase_name", f"technique {tech_id} phase"))
    if not names:
        raise ValueError(f"technique {tech_id} has no tactic")
    for name in names:
        if name not in tactics:
            raise ValueError(f"technique {tech_id} has unknown tactic {name!r}")
    return {"name": _str(obj, "name", f"technique {tech_id}"), "tactics": names}


def build(bundle: dict[str, Any], ids: Iterable[str], sha256: str) -> dict[str, Any]:
    """The exported mapping for ``ids`` from a parsed ATT&CK STIX bundle (pure)."""
    objects = _objects(bundle)
    collection = _collection(objects)
    tactics = _tactics(objects)
    wanted = set(ids)
    by_id: dict[str, list[dict[str, Any]]] = {tech_id: [] for tech_id in wanted}
    for obj in objects:
        if obj.get("type") == "attack-pattern":
            tech_id = _attack_id(obj)
            if tech_id in by_id:
                by_id[tech_id].append(obj)
    techniques = {
        tech_id: _technique(by_id[tech_id], tech_id, tactics) for tech_id in sorted(wanted)
    }
    return {
        "notice": NOTICE,
        "license": LICENSE,
        "source": {
            "file": SOURCE_FILE,
            "url": SOURCE_URL,
            "version": VERSION,
            "modified": _str(collection, "modified", "x-mitre-collection"),
            "sha256": sha256,
        },
        "tactics": tactics,
        "techniques": techniques,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    if not args.source.is_file():
        print(f"error: source file not found: {args.source}", file=sys.stderr)
        return 1
    digest = sha256_file(args.source)
    if digest != SHA256:
        print(
            f"error: sha256 mismatch for {args.source}: got {digest}, expected {SHA256}",
            file=sys.stderr,
        )
        return 1
    with args.source.open(encoding="utf-8") as handle:
        bundle = json.load(handle)

    from mirage.analysis.attack import technique_ids

    try:
        data = build(bundle, technique_ids(), digest)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=1, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
    print(
        f"wrote {len(data['techniques'])} techniques, {len(data['tactics'])} tactics "
        f"(ATT&CK {VERSION}) to {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
