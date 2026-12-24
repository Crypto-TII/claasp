"""Portable generic Word-trail MILP solving through GLPK."""

import pytest

from claasp.drivers.solvers import GLPKSolver, MILPStatus
from claasp.primitives import Speck, ToyAES, ToySpeck
from claasp.representations.constraints.milp import (
    SpeckImpossibleMILPModel,
    SpeckWindowedProbabilisticTruncatedMILPModel,
    WordDeterministicTruncatedMILPModel,
    WordDeterministicXorDifferentialLinearMILPModel,
    WordImpossibleMILPModel,
    WordWindowedProbabilisticXorDifferentialLinearMILPModel,
    WordwiseBranchNumberActiveSBoxesMILPModel,
    WordwiseDeterministicTruncatedMILPModel,
    WordwiseImpossibleBoundaryMILPModel,
    WordwiseImpossibleMILPModel,
    WordXorDifferentialMILPModel,
    WordXorLinearMILPModel,
)
from claasp.semantics.cryptanalysis import (
    WordwiseDifferenceKind,
    WordwiseXorDifference,
    legacy_wordwise_impossible_fixture,
)

pytestmark = pytest.mark.external


def test_glpk_recovers_toyaes_wordwise_active_sbox_sequence():
    for rounds, expected in enumerate((1, 5, 9, 25), start=1):
        model = WordwiseBranchNumberActiveSBoxesMILPModel(
            ToyAES(number_of_rounds=rounds),
            active_input="plaintext",
            zero_difference_inputs=("key",),
        )
        solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
        assert solved.status is MILPStatus.OPTIMAL
        assert model.decode_activity(solved.assignment).active_sboxes == expected


def test_glpk_solves_complete_four_state_wordwise_graph():
    zero = WordwiseXorDifference(4, WordwiseDifferenceKind.ZERO)
    model = WordwiseDeterministicTruncatedMILPModel(
        ToyAES(number_of_rounds=1, word_size=4, state_size=2),
        fixed_input_differences={
            "plaintext": (WordwiseXorDifference.known(4, 1), zero, zero, zero)
        },
        zero_difference_inputs=("key",),
    )

    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    trail = model.decode_characteristic(solved.assignment)

    assert solved.status is MILPStatus.OPTIMAL
    assert tuple(item.kind for item in trail.output_differences) == (
        WordwiseDifferenceKind.NONZERO,
        WordwiseDifferenceKind.ZERO,
        WordwiseDifferenceKind.ZERO,
        WordwiseDifferenceKind.ZERO,
    )
    assert model.check_characteristic(trail)


@pytest.mark.parametrize(
    "model",
    (
        WordXorDifferentialMILPModel(
            ToySpeck(2),
            fixed_weight=1,
            fixed_input_differences={"key": 0},
            nonzero_input="plaintext",
        ),
        WordXorLinearMILPModel(
            ToySpeck(3),
            maximum_weight=1,
            fixed_inputs={"key": 0},
            nonzero_input="plaintext",
        ),
    ),
)
def test_glpk_solves_and_independently_checks_word_trails(model):
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    trail = model.decode_characteristic(solved.assignment)
    assert 0 <= trail.total_weight <= 1
    assert model.check_characteristic(trail)


def test_glpk_solves_and_independently_checks_deterministic_truncated_trail():
    model = WordDeterministicTruncatedMILPModel(
        ToySpeck(2),
        fixed_input_patterns={"plaintext": "00000001", "key": "0" * 16},
        output_pattern="???0????",
    )
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    trail = model.decode_characteristic(solved.assignment)
    assert str(trail.output_pattern) == "???0????"
    assert model.check_characteristic(trail)


def test_glpk_solves_and_decodes_speck_impossible_split():
    model = SpeckImpossibleMILPModel(Speck(number_of_rounds=3), middle_round=1)
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    trail = model.decode_trail(solved.assignment)
    assert trail.boundary.is_impossible
    assert trail.boundary.contradictory_positions


def test_glpk_solves_generic_word_impossible_split():
    model = WordImpossibleMILPModel(
        Speck(number_of_rounds=3),
        middle_round=1,
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    assert model.decode_trail(solved.assignment).boundary.is_impossible


def test_glpk_selects_one_legacy_wordwise_middle_contradiction():
    fixture = legacy_wordwise_impossible_fixture()
    model = WordwiseImpossibleBoundaryMILPModel(fixture.forward_middle, fixture.backward_middle)
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    boundary = model.decode_boundary(solved.assignment)
    assert len(boundary.contradictory_positions) == 1
    position = boundary.contradictory_positions[0]
    assert (boundary.forward[position], boundary.backward[position]) in model._INCOMPATIBLE


def test_glpk_solves_complete_wordwise_impossible_graphs():
    model = WordwiseImpossibleMILPModel(
        ToyAES(number_of_rounds=2, word_size=4, state_size=2),
        middle_round=1,
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    trail = model.decode_trail(solved.assignment)

    assert solved.status is MILPStatus.OPTIMAL
    assert len(trail.middle.contradictory_positions) == 1
    position = trail.middle.contradictory_positions[0]
    assert (
        trail.middle.forward_states[position],
        trail.middle.backward_states[position],
    ) in model._sat_model._INCOMPATIBLE


def test_glpk_solves_and_independently_checks_windowed_probabilistic_truncated_trail():
    output_pattern = "???????????????1???????????????1"
    model = SpeckWindowedProbabilisticTruncatedMILPModel(
        Speck(number_of_rounds=2),
        "00000000011111001110000000000000",
        output_pattern,
    )
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    trail = model.decode_trail(solved.assignment)
    assert str(trail.output_pattern) == output_pattern
    assert len(trail.transitions) == 2


def test_glpk_solves_and_independently_checks_differential_linear_trail():
    model = WordDeterministicXorDifferentialLinearMILPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        linear_maximum_weight=16,
    )
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    trail = model.decode_trail(solved.assignment)
    assert trail.linear.output_mask != 0


def test_glpk_solves_and_independently_checks_semi_differential_linear_trail():
    model = WordWindowedProbabilisticXorDifferentialLinearMILPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        middle_maximum_scaled_weight=None,
        linear_maximum_weight=16,
    )
    solved = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    assert solved.status is MILPStatus.OPTIMAL
    trail = model.decode_trail(solved.assignment)
    assert trail.linear.output_mask != 0
    assert trail.middle_weight >= 0


def test_glpk_direct_linear_wrapper_enforces_output_mask():
    from claasp.primitives import BitVectorSBox

    p = BitVectorSBox(2, (0, 1, 2, 3))
    for mask, possible in ((0b01, True), (0b10, False)):
        model = WordXorLinearMILPModel(
            p, maximum_weight=0, fixed_input_masks={"input": 0b01}, output_mask=mask
        )
        solved = GLPKSolver(timeout_seconds=10).solve(model.milp_model())
        assert (solved.status is MILPStatus.OPTIMAL) == possible
        if possible:
            trail = model.decode_characteristic(solved.assignment)
            assert trail.output_mask == mask and model.check_characteristic(trail)
        else:
            assert solved.status is MILPStatus.INFEASIBLE
