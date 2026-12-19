"""Tests for scripts/import_attack.py on a small synthetic STIX bundle."""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "import_attack", REPO_ROOT / "scripts" / "import_attack.py"
)
assert _spec is not None and _spec.loader is not None
import_attack = importlib.util.module_from_spec(_spec)
sys.modules["import_attack"] = import_attack
_spec.loader.exec_module(import_attack)

DIGEST = "0" * 64


def _ref(ext_id: str) -> list[dict[str, str]]:
    return [
        {"source_name": "mitre-attack", "external_id": ext_id, "url": "https://example.invalid"},
        {"source_name": "capec", "external_id": "CAPEC-1"},
    ]


def _tactic(shortname: str, name: str, ext_id: str) -> dict[str, Any]:
    return {
        "type": "x-mitre-tactic",
        "name": name,
        "x_mitre_shortname": shortname,
        "external_references": _ref(ext_id),
    }


def _technique(ext_id: str, name: str, *phases: str, **extra: Any) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "name": name,
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
        "external_references": _ref(ext_id),
        **extra,
    }


def _bundle(*extra: dict[str, Any], version: str = "20.1") -> dict[str, Any]:
    return {
        "type": "bundle",
        "id": "bundle--test",
        "objects": [
            {
                "type": "x-mitre-collection",
                "x_mitre_version": version,
                "modified": "2026-11-05T15:11:27.678Z",
            },
            _tactic("discovery", "Discovery", "TA0007"),
            _tactic("command-and-control", "Command and Control", "TA0011"),
            _tactic("execution", "Execution", "TA0002"),
            _technique("T1082", "System Information Discovery", "discovery"),
            _technique("T1105", "Ingress Tool Transfer", "command-and-control"),
            _technique(
                "T1059",
                "Command and Scripting Interpreter",
                "execution",
                "discovery",
            ),
            _technique("T1000", "Old Thing", "discovery", revoked=True),
            *extra,
        ],
    }


def test_build_normal() -> None:
    out = import_attack.build(_bundle(), ["T1105", "T1082", "T1059"], DIGEST)
    assert out["notice"] == import_attack.NOTICE
    assert out["license"] == import_attack.LICENSE
    assert out["source"] == {
        "file": "enterprise-attack-20.1.json",
        "url": import_attack.SOURCE_URL,
        "version": "20.1",
        "modified": "2026-11-05T15:11:27.678Z",
        "sha256": DIGEST,
    }
    assert out["tactics"] == {
        "discovery": {"id": "TA0007", "name": "Discovery"},
        "command-and-control": {"id": "TA0011", "name": "Command and Control"},
        "execution": {"id": "TA0002", "name": "Execution"},
    }
    assert out["techniques"] == {
        "T1082": {"name": "System Information Discovery", "tactics": ["discovery"]},
        "T1105": {"name": "Ingress Tool Transfer", "tactics": ["command-and-control"]},
        "T1059": {
            "name": "Command and Scripting Interpreter",
            "tactics": ["execution", "discovery"],
        },
    }


def test_build_ignores_other_kill_chains_and_revoked_duplicate() -> None:
    extra = _technique("T1082", "Old System Info", "discovery", revoked=True)
    bundle = _bundle(extra)
    tech = next(o for o in bundle["objects"] if o.get("name") == "Ingress Tool Transfer")
    tech["kill_chain_phases"].append({"kill_chain_name": "other", "phase_name": "nope"})
    out = import_attack.build(bundle, ["T1082", "T1105"], DIGEST)
    assert out["techniques"]["T1082"]["name"] == "System Information Discovery"
    assert out["techniques"]["T1105"]["tactics"] == ["command-and-control"]


def test_build_does_not_mutate_input() -> None:
    bundle = _bundle()
    before = copy.deepcopy(bundle)
    import_attack.build(bundle, ["T1082"], DIGEST)
    assert bundle == before


def test_missing_id() -> None:
    with pytest.raises(ValueError, match="T9999"):
        import_attack.build(_bundle(), ["T1082", "T9999"], DIGEST)


def test_revoked() -> None:
    with pytest.raises(ValueError, match=r"T1000.*revoked"):
        import_attack.build(_bundle(), ["T1000"], DIGEST)


def test_deprecated() -> None:
    extra = _technique("T1111", "Deprecated Thing", "discovery", x_mitre_deprecated=True)
    with pytest.raises(ValueError, match=r"T1111.*deprecated"):
        import_attack.build(_bundle(extra), ["T1111"], DIGEST)


def test_unknown_tactic() -> None:
    extra = _technique("T1222", "Weird", "discovery", "no-such-tactic")
    with pytest.raises(ValueError, match=r"T1222.*no-such-tactic"):
        import_attack.build(_bundle(extra), ["T1222"], DIGEST)


def test_no_tactic() -> None:
    extra = _technique("T1333", "Tacticless")
    with pytest.raises(ValueError, match=r"T1333.*no tactic"):
        import_attack.build(_bundle(extra), ["T1333"], DIGEST)


def test_wrong_collection_version() -> None:
    with pytest.raises(ValueError, match=r"'20\.0'"):
        import_attack.build(_bundle(version="20.0"), ["T1082"], DIGEST)


def test_duplicate_id() -> None:
    extra = _technique("T1082", "System Information Discovery (copy)", "discovery")
    with pytest.raises(ValueError, match="T1082"):
        import_attack.build(_bundle(extra), ["T1082"], DIGEST)


def test_main_refuses_wrong_sha256(tmp_path: Path) -> None:
    source = tmp_path / "enterprise-attack-20.1.json"
    source.write_text('{"type": "bundle", "objects": []}', encoding="utf-8")
    out = tmp_path / "attack.json"
    assert import_attack.main(["--source", str(source), "--out", str(out)]) == 1
    assert not out.exists()


def test_main_missing_source(tmp_path: Path) -> None:
    out = tmp_path / "attack.json"
    rc = import_attack.main(["--source", str(tmp_path / "nope.json"), "--out", str(out)])
    assert rc == 1
    assert not out.exists()
