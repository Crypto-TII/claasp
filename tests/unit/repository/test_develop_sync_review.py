"""Each develop change has a scoped disposition and current source evidence."""

import json
from pathlib import Path

DISPOSITIONS = {"ported", "already-covered", "deferred", "not-applicable"}


def test_review_accounts_for_changed_sources_and_evidence():
    data = Path("tools/data")
    snapshot = json.loads((data / "legacy_current_snapshot.json").read_text())
    review = json.loads((data / "develop_sync_review.json").read_text())
    retirements = json.loads((data / "legacy_retirements.json").read_text())
    hashes = {
        item["path"]: item["sha256"] for item in snapshot["python_files"] + snapshot["resources"]
    }
    retired = {item["path"] for item in retirements["records"]}
    assert review["source_commit"] == snapshot["source_commit"] == retirements["source_commit"]
    rows = review["records"]
    keys = [(item["path"], item["develop_pr"]) for item in rows]
    assert keys == sorted(set(keys))
    assert {item["develop_pr"] for item in rows} == set(review["develop_prs"])
    for item in rows:
        # A renamed-away path has no current hash; every other path is pinned.
        assert item["sha256"] == (None if item["path"] in retired else hashes[item["path"]])
        assert item["disposition"] in DISPOSITIONS
        assert item["replacement_contract"]
        assert item["evidence"] and all(Path(path).is_file() for path in item["evidence"])
        assert "v5_destination" not in item or Path(item["v5_destination"]).exists()
    reviewed = {item["path"] for item in rows}
    assert retired <= reviewed
    additions = json.loads((data / "develop_sync_inventory_delta.json").read_text())["records"]
    # Records added by this sync name their develop PRs; earlier ones predate it.
    current = [item for item in additions if "develop_prs" in item]
    assert len(current) == 68
    assert {item["path"] for item in current} <= reviewed


def test_retired_paths_are_renamed_to_reviewed_current_modules():
    data = Path("tools/data")
    retirements = json.loads((data / "legacy_retirements.json").read_text())["records"]
    additions = json.loads((data / "develop_sync_inventory_delta.json").read_text())["records"]
    added = {item["path"] for item in additions}
    assert len(retirements) == 4
    assert all(item["renamed_to"] in added for item in retirements)


def test_legacy_highs_cli_and_scipy_backend_are_both_present():
    dockerfile = Path("docker/v5/Dockerfile").read_text()
    lock = Path("docker/v5/requirements.lock").read_text()
    assert "COPY docker/v5/requirements.lock" in dockerfile
    assert "scipy==" in lock
    assert "HIGHS_SHA256=" in dockerfile
    assert "command -v highs" in dockerfile
