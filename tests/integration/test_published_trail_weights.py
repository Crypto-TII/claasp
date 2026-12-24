"""Check optimal trail searches against published best characteristic weights.

The published weights live in ``tests/fixtures/analysis/published_trail_weights.json``
with their citations, so that every backend is checked on the same data. Only
instances that each backend proves within seconds are run here; the tables keep
every published round count for heavier backends and longer audits.

``CLAASP_PUBLISHED_BACKENDS`` selects the solver backends (``milp`` uses GLPK,
``cp`` uses MiniZinc with Gecode). CI sets it in each solver job, where a
selected but missing solver fails instead of skipping.
"""

import json
import os
import shutil
import subprocess
from functools import cache
from pathlib import Path

import pytest

import claasp.primitives
from claasp.drivers.solvers import GLPKSolver, MiniZincSolver
from claasp.primitives import Permutation

FIXTURE = Path(__file__).parents[1] / "fixtures" / "analysis" / "published_trail_weights.json"
PUBLISHED = json.loads(FIXTURE.read_text(encoding="utf-8"))
_SELECTED = os.environ.get("CLAASP_PUBLISHED_BACKENDS")
_BACKENDS = (_SELECTED or "milp,cp").split(",")

SPECK32 = ("Speck", 32)
SPECK48 = ("Speck", 48)
SIMON32 = ("Simon", 32)
PRESENT = ("Present", None)
DIFFERENTIAL = "xor_differential"
LINEAR = "xor_linear"

# (primitive, kind, rounds) each backend proves within a few seconds. Larger
# round counts (e.g. 3-round Speck32 differential with CP) take tens of seconds
# and stay out of the routine solver jobs.
SOLVER_CASES = {
    "milp": (
        (SPECK32, DIFFERENTIAL, 2),
        (SPECK32, LINEAR, 2),
        (SIMON32, DIFFERENTIAL, 2),
        (SIMON32, LINEAR, 3),
    ),
    "cp": (
        (SPECK32, DIFFERENTIAL, 2),
        (SPECK32, LINEAR, 3),
        (SIMON32, DIFFERENTIAL, 4),
        (SIMON32, LINEAR, 4),
    ),
}
# Cases served by the reviewed dependency-free searches.
DEPENDENCY_FREE_CASES = (
    (SPECK32, DIFFERENTIAL, 2),
    (SPECK32, LINEAR, 4),
    (PRESENT, DIFFERENTIAL, 2),
    (PRESENT, LINEAR, 3),
)


def published_bound(primitive, kind):
    """Return the fixture entry of one primitive variant and trail kind."""

    family, block_bit_size = primitive
    for bound in PUBLISHED["bounds"]:
        if (
            bound["primitive"] == family
            and bound["kind"] == kind
            and bound["parameters"].get("block_bit_size") == block_bit_size
        ):
            return bound
    raise LookupError(f"no published {kind} weights for {primitive}")


def published_instance(primitive, kind, rounds):
    """Build the published variant and return it with its published weight."""

    bound = published_bound(primitive, kind)
    instance = getattr(claasp.primitives, bound["primitive"])(
        **bound["parameters"], number_of_rounds=rounds
    )
    return instance, bound["weights"][rounds - 1]


@cache
def _available(backend):
    if backend == "milp":
        return shutil.which("glpsol") is not None
    if shutil.which("minizinc") is None:
        return False
    listing = subprocess.run(["minizinc", "--solvers"], capture_output=True, text=True, check=True)
    return "gecode" in listing.stdout.lower()


@pytest.fixture(params=_BACKENDS)
def backend(request):
    name = request.param
    assert name in ("milp", "cp"), f"unknown published-result backend {name}"
    if not _available(name):
        if _SELECTED:
            pytest.fail(f"CI explicitly selected unavailable backend {name}")
        pytest.skip(f"requires the {name} solver")
    return name


def _solver(backend):
    if backend == "milp":
        return GLPKSolver(timeout_seconds=60)
    return MiniZincSolver(solver="gecode", timeout_seconds=60)


def _case_id(case):
    (family, block_bit_size), kind, rounds = case
    variant = family.lower() + (str(block_bit_size) if block_bit_size else "")
    return f"{variant}-{kind}-{rounds}r"


_SOLVER_PARAMETERS = [
    pytest.param(name, case, id=f"{name}-{_case_id(case)}")
    for name in _BACKENDS
    for case in SOLVER_CASES.get(name, ())
]


@pytest.mark.external
@pytest.mark.parametrize(("backend", "case"), _SOLVER_PARAMETERS, indirect=["backend"])
def test_solver_backends_prove_the_published_best_weight(backend, case):
    instance, expected = published_instance(*case)

    result = instance.analysis.find_optimal_trail(case[1], backend=backend, solver=_solver(backend))

    assert result.is_optimal
    assert result.trail.total_weight == result.lower_bound == expected


@pytest.mark.external
def test_linear_masks_cross_bit_permutations(backend):
    # A permutation must carry each mask bit to its permuted position; a mask
    # entering the permutation can never vanish (zero output mask).
    permutation = Permutation(mapping=[1, 3, 2, 0])
    analysis = permutation.analysis
    solver = _solver(backend)

    trail = analysis.find_one_xor_linear_trail(
        0, solver=solver, fixed_input_masks={"input": 0b1000}
    )
    vanished = analysis.find_one_xor_linear_trail(
        0, solver=solver, fixed_input_masks={"input": 0b1000}, output_mask=0
    )

    assert trail.output_mask == 0b0001
    assert vanished is None


@pytest.mark.parametrize("case", DEPENDENCY_FREE_CASES, ids=_case_id)
def test_dependency_free_searches_prove_the_published_best_weight(case):
    instance, expected = published_instance(*case)
    kind = case[1]

    result = instance.analysis.find_optimal_trail(kind, backend="dependency_free")

    assert result.is_optimal
    assert result.trail.total_weight == expected


def test_every_published_bound_cites_a_listed_reference():
    references = PUBLISHED["references"]
    assert all(entry["citation"] for entry in references.values())
    for bound in PUBLISHED["bounds"]:
        assert bound["kind"] in (DIFFERENTIAL, LINEAR)
        assert bound["sources"]
        assert {source["reference"] for source in bound["sources"]} <= set(references)
        weights = bound["weights"]
        assert weights == sorted(weights)
        getattr(claasp.primitives, bound["primitive"])(**bound["parameters"], number_of_rounds=1)
