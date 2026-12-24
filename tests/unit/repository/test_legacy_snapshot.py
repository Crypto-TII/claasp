"""The legacy snapshot refresh keeps reviewed records and rebuilds changed paths."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path("tools").resolve()))

import legacy_snapshot

SOURCE = '''"""Module.

    sage: 1 + 1
"""


class Box:
    def __init__(self, size=1):
        """>>> Box(2)"""

    def _hidden(self):
        pass


def test_box():
    pass
'''


def _repository(root: Path) -> Path:
    (root / "claasp").mkdir()
    (root / "claasp/box.py").write_text(SOURCE)
    (root / "tests").mkdir()
    (root / "tests/box_test.py").write_text("def test_one():\n    pass\n")
    (root / "notes.txt").write_text("resource\n")
    (root / "guide.ipynb").write_text("{}\n")
    (root / "link").symlink_to("/opt/target")
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"],
        cwd=root,
        check=True,
    )
    return root


def test_build_describes_python_files_and_resources(tmp_path):
    snapshot = legacy_snapshot.build_snapshot(_repository(tmp_path))
    files = {item["path"]: item for item in snapshot["python_files"]}
    assert set(files) == {"claasp/box.py", "tests/box_test.py"}
    box = files["claasp/box.py"]
    assert box["kind"] == "source"
    assert [item["name"] for item in box["symbols"]] == [
        "Box",
        "Box.__init__",
        "Box._hidden",
        "test_box",
    ]
    assert box["symbols"][1]["signature"] == "self, size=1"
    assert [
        (item["owner"], item["python_prompts"], item["sage_prompts"]) for item in box["doctests"]
    ] == [
        ("<module>", 0, 1),
        ("Box.__init__", 1, 0),
    ]
    assert [item["name"] for item in box["tests"]] == ["test_box"]
    assert files["tests/box_test.py"]["kind"] == "test"
    resources = {item["path"]: item for item in snapshot["resources"]}
    assert set(resources) == {"notes.txt", "link"}
    assert resources["link"]["symlink"] == "/opt/target"
    assert resources["link"]["bytes"] == len(b"SYMLINK\0/opt/target")
    assert len(snapshot["source_commit"]) == 40


def test_refresh_retains_unchanged_records(tmp_path):
    root = _repository(tmp_path)
    previous = legacy_snapshot.build_snapshot(root)
    reviewed = previous["python_files"][0] | {"symbols": []}
    previous["python_files"][0] = reviewed
    refreshed = legacy_snapshot.build_snapshot(root, previous)
    assert refreshed["python_files"][0] is reviewed
    (root / "claasp/box.py").write_text(SOURCE + "\n\ndef added():\n    pass\n")
    rebuilt = legacy_snapshot.build_snapshot(root, previous)
    assert rebuilt["python_files"][0]["symbols"][-1]["name"] == "added"


def test_committed_snapshot_round_trips_through_serializer():
    text = Path("tools/data/legacy_current_snapshot.json").read_text()
    assert legacy_snapshot.serialize(json.loads(text)) == text
