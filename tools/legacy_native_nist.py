"""Guard the preserved native NIST numerical implementation and runtime resources."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "tools/data/legacy_native_nist_contract.json"


class _NumericalBody(ast.NodeTransformer):
    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        node.returns = None
        for argument in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            argument.annotation = None
        for argument in (node.args.vararg, node.args.kwarg):
            if argument is not None:
                argument.annotation = None
        self._remove_docstring(node)
        return node

    def visit_ClassDef(self, node):
        self.generic_visit(node)
        self._remove_docstring(node)
        return node

    def visit_AnnAssign(self, node):
        if node.value is None:
            return None
        return ast.Assign(targets=[node.target], value=node.value)

    @staticmethod
    def _remove_docstring(node):
        if (
            node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            node.body.pop(0)


def _canonical(node):
    if isinstance(node, ast.AST):
        return {
            "kind": type(node).__name__,
            **{
                key: _canonical(value)
                for key, value in ast.iter_fields(node)
                if key != "type_params"
            },
        }
    if isinstance(node, list):
        return [_canonical(value) for value in node]
    return node


def _digest(node):
    return hashlib.sha256(
        json.dumps(_canonical(node), sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def numerical_definitions(path, split_classes=frozenset()):
    """Hash module-level definitions; classes in ``split_classes`` are hashed per member.

    A split class contributes ``Class.method`` for every method and ``Class.<body>``
    for its remaining statements, so one reviewed member can differ from the
    pinned legacy while every other member is still compared exactly.
    """
    tree = _NumericalBody().visit(ast.parse(path.read_text()))
    found = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            continue
        if node.name not in split_classes:
            found[node.name] = _digest(node)
            continue
        others = []
        for member in node.body:
            if isinstance(member, ast.FunctionDef):
                found[f"{node.name}.{member.name}"] = _digest(member)
            else:
                others.append(member)
        found[f"{node.name}.<body>"] = _digest(others)
    return found


def _split_classes(adaptations):
    return frozenset(name.split(".", 1)[0] for name in adaptations if "." in name)


def _differences(found, expected):
    return sorted(
        name for name in set(found) | set(expected) if found.get(name) != expected.get(name)
    )


def validate(root=ROOT):
    contract = json.loads((root / CONTRACT.relative_to(ROOT)).read_text())
    adaptations = contract.get("v5_adaptations", {})
    found = numerical_definitions(root / contract["v5_module"], _split_classes(adaptations))
    stale = sorted(
        name
        for name, row in adaptations.items()
        if contract["definitions"].get(name) == row["sha256"]
    )
    if stale:
        raise ValueError(f"native NIST adaptations equal the pinned legacy: {stale}")
    expected = {
        **contract["definitions"],
        **{name: row["sha256"] for name, row in adaptations.items()},
        **contract["additional_v5_definitions"],
    }
    changed = _differences(found, expected)
    if changed:
        raise ValueError(f"native NIST numerical/API bodies differ from pinned legacy: {changed}")
    for row in contract["resources"]:
        if hashlib.sha256((root / row["v5_path"]).read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError(f"preserved native NIST resource changed: {row['v5_path']}")
    return {
        "preserved_definitions": len(contract["definitions"]) - len(adaptations),
        "reviewed_v5_adaptations": len(adaptations),
        "preserved_resources": len(contract["resources"]),
        "scope": "original numerical/API AST except docstrings and annotations, templates and retained KAT input files; reviewed v5 adaptations are pinned to their v5 bodies; statistical interpretation is tested separately",
    }


def write(legacy_root, source_commit, root=ROOT):
    """Re-pin the contract to the legacy checkout at ``legacy_root``.

    Every v5 definition must equal the legacy one, be listed in
    ``additional_v5_definitions``, or carry a ``reason`` in ``v5_adaptations``;
    the hashes of all three groups and of the preserved resources are refreshed.
    """
    path = root / CONTRACT.relative_to(ROOT)
    contract = json.loads(path.read_text())
    adaptations = contract.get("v5_adaptations", {})
    split = _split_classes(adaptations)
    legacy = numerical_definitions(Path(legacy_root) / contract["legacy_module"], split)
    found = numerical_definitions(root / contract["v5_module"], split)
    additional = set(contract["additional_v5_definitions"])
    unexplained = [
        name for name in _differences(found, legacy) if name not in additional | set(adaptations)
    ]
    if unexplained:
        raise ValueError(f"v5 differs from legacy without a v5_adaptations reason: {unexplained}")
    for name, row in adaptations.items():
        if found.get(name) is None or found[name] == legacy.get(name):
            raise ValueError(f"v5 adaptation {name} is missing or equals the legacy body")
        row["sha256"] = found[name]
    for row in contract["resources"]:
        digest = hashlib.sha256((Path(legacy_root) / row["legacy_path"]).read_bytes()).hexdigest()
        if hashlib.sha256((root / row["v5_path"]).read_bytes()).hexdigest() != digest:
            raise ValueError(f"v5 resource differs from legacy: {row['v5_path']}")
        row["sha256"] = digest
    contract["additional_v5_definitions"] = {name: found[name] for name in sorted(additional)}
    contract["definitions"] = {name: legacy[name] for name in sorted(legacy)}
    contract["source_commit"] = source_commit
    contract["v5_adaptations"] = adaptations
    path.write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n")
    return validate(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true", help="re-pin hashes to --legacy-root")
    parser.add_argument("--legacy-root", help="checkout of the legacy develop branch")
    parser.add_argument("--source-commit", help="full SHA of the --legacy-root checkout")
    arguments = parser.parse_args()
    if arguments.write:
        if not arguments.legacy_root or not arguments.source_commit:
            parser.error("--write needs --legacy-root and --source-commit")
        print(json.dumps(write(arguments.legacy_root, arguments.source_commit), indent=2))
        return
    print(json.dumps(validate(), indent=2))


if __name__ == "__main__":
    main()
