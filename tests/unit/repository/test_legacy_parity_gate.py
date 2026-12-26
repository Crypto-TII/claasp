"""The current snapshot augments rather than rewrites frozen provenance."""

import importlib.util
import json

import pytest

SPEC = importlib.util.spec_from_file_location("legacy_parity_gate", "tools/legacy_parity_gate.py")
assert SPEC and SPEC.loader
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def test_current_source_inventory_has_no_unmapped_added_modules():
    result = GATE.validate()
    assert result["core_inventory_files"] == 668
    assert result["delta_files"] == 91
    assert result["retired_files"] == 4
    assert result["resources"] == 1671


def _gate_root(tmp_path, python_files, frozen, retirements=(), deltas=None):
    """A minimal checkout with the files the inventory gate reads."""
    data = tmp_path / "tools/data"
    data.mkdir(parents=True)
    commit = "1" * 40
    snapshot = {"source_commit": commit, "python_files": python_files, "resources": []}
    (data / "legacy_current_snapshot.json").write_text(json.dumps(snapshot))
    (data / "legacy_inventory.json").write_text(json.dumps({"records": frozen}))
    retired = {"source_commit": commit, "records": list(retirements)}
    (data / "legacy_retirements.json").write_text(json.dumps(retired))
    if deltas is not None:
        delta = {"source_commit": commit, "records": deltas}
        (data / "example_inventory_delta.json").write_text(json.dumps(delta))
    return tmp_path


def test_new_legacy_modules_fail_the_inventory_gate(tmp_path):
    # An empty baseline exposes the missing-module failure without relying on
    # implementation-specific fixture metadata.
    root = _gate_root(tmp_path, [{"path": "claasp/new_analysis.py", "sha256": "0" * 64}], [])
    with pytest.raises(ValueError, match="missing=.*new_analysis"):
        GATE.validate(root=root)


def test_a_retirement_must_name_a_frozen_path_develop_removed(tmp_path):
    current = [{"path": "claasp/kept.py", "sha256": "0" * 64}]
    retirement = {
        "path": "claasp/kept.py",
        "renamed_to": "claasp/kept.py",
        "replacement_contract": "renamed",
        "evidence": [],
    }
    root = _gate_root(tmp_path, current, [{"path": "claasp/kept.py"}], [retirement])
    with pytest.raises(ValueError, match="retirement must name"):
        GATE.validate(root=root)


def test_only_unported_deltas_may_omit_a_destination(tmp_path):
    (tmp_path / "evidence.py").write_text("")
    current = [{"path": "claasp/new.py", "sha256": "0" * 64}]
    delta = {"path": "claasp/new.py", "evidence": ["evidence.py"], "replacement_contract": "c"}
    for disposition, accepted in (("deferred", True), ("not-applicable", True), ("ported", False)):
        root = tmp_path / disposition
        _gate_root(root, current, [], deltas=[dict(delta, disposition=disposition)])
        (root / "evidence.py").write_text("")
        if accepted:
            assert GATE.validate(root=root)["delta_files"] == 1
        else:
            with pytest.raises(ValueError, match="destination is missing"):
                GATE.validate(root=root)


def test_reviewed_replacement_evidence_resolves_to_current_files():
    spec = importlib.util.spec_from_file_location(
        "legacy_dispositions", "tools/legacy_dispositions.py"
    )
    assert spec and spec.loader
    dispositions = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dispositions)
    result = dispositions.validate()
    assert result["semantic_groups"] > 0
    assert result["assertion_bearing_test_files"] > 0
