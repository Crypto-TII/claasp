#!/usr/bin/env python3
"""Compare exact and opt-in n-window generic CP formulations on Speck."""

import argparse
import json
import platform
import sys
from pathlib import Path
from statistics import median
from time import monotonic

from claasp.drivers.solvers import CPStatus, MiniZincSolver
from claasp.primitives import Speck
from claasp.representations.constraints.cp import WordXorDifferentialCPModel
from claasp.representations.constraints.sat import NWindowSATStrategy


def _benchmark(name, factory, repeats):
    builds = []
    model = query = None
    for _ in range(repeats):
        started = monotonic()
        model = factory()
        query = model.cp_model()
        builds.append(monotonic() - started)
    assert model is not None and query is not None
    results = [
        MiniZincSolver(solver="chuffed", timeout_seconds=30).solve(query) for _ in range(repeats)
    ]
    if any(result.status is not CPStatus.SATISFIED for result in results):
        raise RuntimeError(f"Chuffed did not solve {name}")
    trails = [model.decode_characteristic(result.assignment) for result in results]
    return {
        "strategy": name,
        "solver": "MiniZincSolver/chuffed",
        "repeats": repeats,
        "variables": len(query.declarations),
        "constraints": len(query.constraints),
        "construction_seconds_median": median(builds),
        "solver_seconds_median": median(result.runtime_seconds for result in results),
        "solver_status": CPStatus.SATISFIED.value,
        "assignment_valid": all(trail.total_weight <= 45 for trail in trails),
        "peak_memory_bytes_median": None,
        "peak_memory_status": "not_reported_by_minizinc_driver",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=10)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")

    def model(n_window=None):
        return WordXorDifferentialCPModel(
            Speck(number_of_rounds=3),
            maximum_weight=45,
            nonzero_input="plaintext",
            fixed_input_differences={"key": 0},
            n_window=n_window,
        )

    payload = {
        "schema_version": 1,
        "environment": {"platform": platform.platform(), "python": sys.version.split()[0]},
        "workload": {
            "description": "Speck32/64-3 exact and n-window CP feasibility",
            "timeout_seconds": 30,
        },
        "results": [
            _benchmark("exact", model, args.repeats),
            _benchmark(
                "window_3",
                lambda: model(NWindowSATStrategy(by_round=(3, 3, 3))),
                args.repeats,
            ),
        ],
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
