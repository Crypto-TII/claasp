"""Regenerate the pinned current-legacy discovery snapshot from a develop checkout.

``tools/data/legacy_current_snapshot.json`` records every tracked legacy file
with its hash, plus discovered Python symbols, test callables and docstring
prompts. It is provenance and discovery data only; advancing it requires the
scoped review records checked by ``tools/legacy_parity_gate.py``.

Run ``python tools/legacy_snapshot.py --legacy-root PATH --check`` to compare
the committed snapshot with a checkout, or ``--write`` to refresh it.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "tools/data/legacy_current_snapshot.json"
SCHEMA_VERSION = 1
SCOPE = (
    "All tracked legacy Python files and non-Python resources; provenance and discovery "
    "only, not a semantic-parity claim. External tutorial notebooks excluded by user "
    "instruction."
)
TOOLING = frozenset(
    {
        "create_bash_script.py",
        "create_copyright.py",
        "docker/sitecustomize.py",
        "docs/conf.py",
        "docs/create_rst_structure.py",
        "extract_release_notes.py",
        "publish_documentation.py",
        "setup.py",
        "update_changelog.py",
    }
)
EXCLUDED_SUFFIXES = (".ipynb",)


def tracked_files(legacy_root: Path) -> list[str]:
    """Return the tracked paths of a legacy checkout, sorted."""

    output = subprocess.check_output(["git", "ls-files", "-z"], cwd=legacy_root)
    return sorted(name for name in output.decode().split("\0") if name)


def file_hash(path: Path) -> tuple[str, int, str | None]:
    """Return the SHA-256, byte length and symlink target of a tracked file."""

    if path.is_symlink():
        target = os.readlink(path)
        content = b"SYMLINK\0" + target.encode()
        return hashlib.sha256(content).hexdigest(), len(content), target
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data), None


def python_kind(path: str) -> str:
    """Classify a tracked Python path as source, test or tooling."""

    if path in TOOLING:
        return "tooling"
    if path.startswith("tests/") or path == "conftest.py":
        return "test"
    return "source"


def _prompts(docstring: str) -> tuple[int, int]:
    lines = [line.lstrip() for line in docstring.splitlines()]
    return (
        sum(line.startswith(">>>") for line in lines),
        sum(line.startswith("sage:") for line in lines),
    )


def _doctest(owner: str, line: int, docstring: str | None) -> dict | None:
    if not docstring:
        return None
    python_prompts, sage_prompts = _prompts(docstring)
    if not python_prompts and not sage_prompts:
        return None
    return {
        "line": line,
        "owner": owner,
        "python_prompts": python_prompts,
        "sage_prompts": sage_prompts,
    }


def describe_python(source: str) -> dict[str, list[dict]]:
    """Return discovered symbols, test callables and docstring prompts."""

    tree = ast.parse(source)
    symbols: list[dict] = []
    tests: list[dict] = []
    doctests: list[dict] = []
    module_doctest = _doctest("<module>", 1, ast.get_docstring(tree, clean=False))
    if module_doctest:
        doctests.append(module_doctest)

    def visit(nodes, prefix: str, in_class: bool) -> None:
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                name = prefix + node.name
                symbols.append(
                    {"kind": "class", "line": node.lineno, "name": name, "signature": ""}
                )
                entry = _doctest(name, node.lineno, ast.get_docstring(node, clean=False))
                if entry:
                    doctests.append(entry)
                visit(node.body, name + ".", True)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + node.name
                symbols.append(
                    {
                        "kind": "method" if in_class else "function",
                        "line": node.lineno,
                        "name": name,
                        "signature": ast.unparse(node.args),
                    }
                )
                entry = _doctest(name, node.lineno, ast.get_docstring(node, clean=False))
                if entry:
                    doctests.append(entry)
                if node.name.startswith("test"):
                    tests.append(
                        {
                            "decorators": [ast.unparse(item) for item in node.decorator_list],
                            "line": node.lineno,
                            "name": name,
                        }
                    )

    visit(tree.body, "", False)
    return {"doctests": doctests, "symbols": symbols, "tests": tests}


def build_snapshot(legacy_root: Path, previous: dict | None = None) -> dict:
    """Build the snapshot payload for a legacy checkout.

    Records of files whose hash is unchanged are retained from ``previous`` so
    that a refresh changes only reviewed paths.
    """

    legacy_root = Path(legacy_root)
    kept = {
        item["path"]: item
        for item in (previous or {}).get("python_files", []) + (previous or {}).get("resources", [])
    }
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=legacy_root).decode().strip()
    python_files: list[dict] = []
    resources: list[dict] = []
    for name in tracked_files(legacy_root):
        if name.endswith(EXCLUDED_SUFFIXES):
            continue
        path = legacy_root / name
        digest, size, target = file_hash(path)
        if kept.get(name, {}).get("sha256") == digest:
            (python_files if "kind" in kept[name] else resources).append(kept[name])
        elif name.endswith(".py") and target is None:
            python_files.append(
                {
                    **describe_python(path.read_text(encoding="utf-8")),
                    "kind": python_kind(name),
                    "path": name,
                    "sha256": digest,
                }
            )
        else:
            resources.append({"bytes": size, "path": name, "sha256": digest, "symlink": target})
    return {
        "python_files": python_files,
        "resources": resources,
        "schema_version": SCHEMA_VERSION,
        "scope": SCOPE,
        "source_commit": commit,
    }


def serialize(payload: dict) -> str:
    """Serialize a snapshot exactly as committed."""

    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy-root", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="compare with the committed snapshot")
    mode.add_argument("--write", action="store_true", help="refresh the committed snapshot")
    args = parser.parse_args(argv)
    text = serialize(build_snapshot(args.legacy_root, json.loads(SNAPSHOT.read_text())))
    if args.write:
        SNAPSHOT.write_text(text)
        return 0
    if SNAPSHOT.read_text() != text:
        print("legacy snapshot differs from the checkout; review and refresh it", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
