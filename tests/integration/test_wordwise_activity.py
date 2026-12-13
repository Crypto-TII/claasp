import os
from functools import lru_cache

import pytest

from claasp.analysis.component_properties import (
    ComponentProperty,
    PropertyClaim,
    PropertyDomain,
    PropertyRequest,
)
from claasp.analysis.wordwise_activity import WordwiseActivityAnalysis
from claasp.components import LinearMap
from claasp.drivers.analysis import MiniZincBranchNumberDriver
from claasp.primitives import ToyAES, Ublock, UblockSingleLinearLayer

pytestmark = pytest.mark.external


@lru_cache(maxsize=1)
def _branch_driver():
    return MiniZincBranchNumberDriver(
        solver=os.environ.get("CLAASP_PARITY_CP_SOLVER", "gecode"), timeout_seconds=60
    )


def test_binary_word_branch_number_restores_the_legacy_ublock_eight_fixture():
    primitive = UblockSingleLinearLayer(number_of_rounds=1, use_mix_column=False)
    component = next(c for c in primitive.graph.components if isinstance(c, LinearMap))
    result = _branch_driver().analyze(
        component,
        PropertyRequest(
            ComponentProperty.DIFFERENTIAL_BRANCH_NUMBER,
            PropertyDomain.WORD_LINEAR,
            (("word_size", 4),),
        ),
    )
    assert result.claim is PropertyClaim.EXACT and result.complete
    assert result.value == 8


@pytest.mark.parametrize("rounds,expected", [(1, 1), (2, 6)])
def test_decomposed_ublock_preserves_legacy_relaxation_bounds(rounds, expected):
    result = Ublock(number_of_rounds=rounds).analysis.find_lowest_number_of_active_sboxes()
    assert result.complete and result.lower_bound == expected


@pytest.mark.parametrize("rounds,expected", [(1, 1), (2, 8), (3, 9)])
def test_consolidated_ublock_preserves_legacy_relaxation_bounds_and_branch_cache(rounds, expected):
    analysis = WordwiseActivityAnalysis(
        UblockSingleLinearLayer(number_of_rounds=rounds, use_mix_column=False)
    )
    result = analysis.find_lowest_number_of_active_sboxes(branch_driver=_branch_driver())
    assert result.complete and result.lower_bound == expected
    assert len(analysis._branches) == 1
    # The published three-round exact count is 13; nine remains a model lower bound.
    if rounds == 3:
        assert result.lower_bound < 13


def test_existing_field_wordwise_aes_still_has_the_same_public_workflow():
    result = ToyAES(number_of_rounds=2).analysis.find_lowest_number_of_active_sboxes()
    assert result.complete and result.lower_bound == 5


@pytest.mark.parametrize("family", ("Craft", "Midori"))
@pytest.mark.parametrize("backend", ("kissat", "z3", "gecode", "chuffed", "cp-sat"))
def test_one_round_activity_threshold_matches_concrete_reference(family, backend):
    from shutil import which
    from subprocess import run

    from claasp import primitives
    from claasp.drivers.solvers import CPStatus, KissatSolver, MiniZincSolver, Z3Solver

    executable = backend if backend in ("kissat", "z3") else "minizinc"
    if not which(executable):
        pytest.skip(f"{executable} is not installed")
    primitive = getattr(primitives, family)(number_of_rounds=1)
    model = WordwiseActivityAnalysis(primitive).model()
    if executable == "minizinc":
        minizinc = run(["minizinc", "--solvers"], capture_output=True, text=True, check=True)
        if backend not in minizinc.stdout:
            pytest.skip(f"MiniZinc solver {backend} is not installed")
        cp_driver = MiniZincSolver(backend, timeout_seconds=30)
        optimum = cp_driver.solve(model.minizinc_model())
        assert optimum.status is CPStatus.SATISFIED
        assert "==========" in optimum.stdout
        milp = model.milp_model()
        assert optimum.assignment is not None
        assert milp.is_feasible(optimum.assignment)
        assert milp.objective.evaluate(optimum.assignment) == 1
    # In one round, the bijective S-box layer cannot have zero active cells
    # on a nonzero plaintext difference. The highest input nibble can attain one.
    inputs = {name: 0 for name in primitive.graph.input_arrays}
    original = primitive.evaluate(inputs)
    assert isinstance(original, int)
    inputs["plaintext"] = 1 << 60
    modified = primitive.evaluate(inputs)
    assert isinstance(modified, int)
    difference = original ^ modified
    assert sum(bool(difference & (15 << shift)) for shift in range(0, 64, 4)) == 1
    # Ubuntu's packaged Gecode can crash on this satisfiability-only query.
    # Gecode is used here for the minimization check above.
    if backend == "gecode":
        return
    for bound in (0, 1):
        if backend == "kissat":
            status = KissatSolver().solve(model.cnf_formula(maximum_activity=bound)).status.value
        elif backend == "z3":
            status = Z3Solver().solve(model.smt_formula(maximum_activity=bound)).status.value
        else:
            status = (
                MiniZincSolver(backend, timeout_seconds=30)
                .solve(model.minizinc_model(maximum_activity=bound))
                .status.value
            )
        assert status in ({"satisfied", "satisfiable"} if bound else {"unsatisfiable"})
