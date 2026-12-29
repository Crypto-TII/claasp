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
    assert result.complete
    assert result.lower_bound == expected


# The legacy model gives 9 at three rounds. The consolidated layer splits into two
# independent halves, each bounded by the certified branch number 8, which gives 10.
@pytest.mark.parametrize("rounds,expected", [(1, 1), (2, 8), (3, 10)])
def test_consolidated_ublock_preserves_legacy_relaxation_bounds_and_branch_cache(rounds, expected):
    analysis = WordwiseActivityAnalysis(
        UblockSingleLinearLayer(number_of_rounds=rounds, use_mix_column=False)
    )
    result = analysis.find_lowest_number_of_active_sboxes(branch_driver=_branch_driver())
    assert result.complete
    assert result.lower_bound == expected
    assert len(analysis._branches) == 1
    # The published three-round exact count is 13; ten remains a model lower bound.
    if rounds == 3:
        assert result.lower_bound < 13


def test_existing_field_wordwise_aes_still_has_the_same_public_workflow():
    result = ToyAES(number_of_rounds=2).analysis.find_lowest_number_of_active_sboxes()
    assert result.complete
    assert result.lower_bound == 5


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


def test_generic_spn_model_proves_the_two_round_aes_bound():
    from claasp.primitives import AES

    result = AES(number_of_rounds=2).analysis.find_lowest_number_of_active_sboxes()
    # Five active S-boxes: the MixColumns branch number, now derived from AES itself.
    assert result.complete
    assert result.lower_bound == 5


@pytest.mark.parametrize(
    ("family", "rounds", "expected"),
    (
        ("Present", 2, 2),
        ("Rectangle", 2, 2),
        ("Prince", 2, 4),
        ("Skinny", 3, 5),
        ("Midori", 3, 7),
    ),
)
def test_generic_spn_model_reaches_known_small_optima(family, rounds, expected):
    from claasp import primitives

    primitive = getattr(primitives, family)(number_of_rounds=rounds)
    result = primitive.analysis.find_lowest_number_of_active_sboxes()
    assert result.complete
    assert result.lower_bound == expected


def test_generic_spn_bound_never_exceeds_the_exact_three_round_minimum():
    from claasp.drivers.solvers import GLPKSolver, MILPStatus
    from claasp.primitives import Present, ToySPN1
    from claasp.representations.constraints.milp import WordActiveSBoxesMILPModel

    for primitive, relaxed in ((ToySPN1(number_of_rounds=3), 3), (Present(number_of_rounds=3), 3)):
        result = primitive.analysis.find_lowest_number_of_active_sboxes()
        assert result.complete
        assert result.lower_bound == relaxed
        others = {name: 0 for name in primitive.graph.input_arrays if name != "plaintext"}
        exact = WordActiveSBoxesMILPModel(
            primitive, nonzero_input="plaintext", fixed_input_differences=others
        )
        formulation = exact.milp_model()
        solved = GLPKSolver(timeout_seconds=60).solve(formulation)
        assert solved.status is MILPStatus.OPTIMAL
        assert relaxed <= formulation.objective_value(solved.assignment)
