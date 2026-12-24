"""Tests for the native NIST legacy-body contract and its reviewed v5 adaptations."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

TOOL_PATH = Path(__file__).resolve().parents[3] / "tools" / "legacy_native_nist.py"
SPEC = importlib.util.spec_from_file_location("legacy_native_nist", TOOL_PATH)
assert SPEC and SPEC.loader
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)

LEGACY = '''
class Suite:
    LIMIT = 3

    def kept(self):
        return 1

    def adapted(self, workers=1):
        """Legacy docstring."""
        return workers


def helper():
    return 2
'''
V5 = LEGACY.replace("workers=1", "*, max_workers=1").replace("return workers", "return max_workers")


def _repository(tmp_path, v5_source, adaptations):
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy/suite.py").write_text(LEGACY)
    (tmp_path / "legacy/data.txt").write_text("resource")
    (tmp_path / "tools/data").mkdir(parents=True)
    (tmp_path / "suite.py").write_text(v5_source)
    (tmp_path / "data.txt").write_text("resource")
    contract = {
        "additional_v5_definitions": {},
        "definitions": {},
        "legacy_module": "suite.py",
        "resources": [{"legacy_path": "data.txt", "sha256": "", "v5_path": "data.txt"}],
        "schema_version": 1,
        "source_commit": "old",
        "v5_adaptations": adaptations,
        "v5_module": "suite.py",
    }
    (tmp_path / "tools/data/legacy_native_nist_contract.json").write_text(json.dumps(contract))
    return tmp_path


def test_write_pins_legacy_members_and_reviewed_adaptations(tmp_path):
    root = _repository(tmp_path, V5, {"Suite.adapted": {"reason": "v5 option name"}})
    result = TOOL.write(root / "legacy", "new", root=root)
    contract = json.loads((root / "tools/data/legacy_native_nist_contract.json").read_text())
    assert sorted(contract["definitions"]) == [
        "Suite.<body>",
        "Suite.adapted",
        "Suite.kept",
        "helper",
    ]
    assert contract["source_commit"] == "new"
    assert result["reviewed_v5_adaptations"] == 1
    (root / "suite.py").write_text(V5.replace("return 1", "return 0"))
    with pytest.raises(ValueError, match=r"Suite\.kept"):
        TOOL.validate(root)


def test_write_rejects_unexplained_and_stale_adaptations(tmp_path):
    root = _repository(tmp_path, V5, {})
    with pytest.raises(ValueError, match="without a v5_adaptations reason"):
        TOOL.write(root / "legacy", "new", root=root)
    (root / "suite.py").write_text(LEGACY)
    contract_path = root / "tools/data/legacy_native_nist_contract.json"
    contract = json.loads(contract_path.read_text())
    contract["v5_adaptations"] = {"Suite.adapted": {"reason": "stale"}}
    contract_path.write_text(json.dumps(contract))
    with pytest.raises(ValueError, match="equals the legacy body"):
        TOOL.write(root / "legacy", "new", root=root)
