import pytest

from claasp.drivers.solvers import GLPKSolver, MILPStatus
from claasp.primitives import Present
from claasp.representations.constraints.milp import (
    WordActiveSBoxesMILPModel,
    WordFixedActiveSBoxesMILPModel,
    WordXorDifferentialMILPModel,
)

pytestmark = pytest.mark.external

_OPTIONS = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}


def _active_sboxes(characteristic):
    return sum(
        step.component_id.startswith("sbox") and step.transition.input_pattern.value != 0
        for step in characteristic.steps
    )


def test_glpk_proves_and_extracts_present_two_round_optimum():
    model = WordXorDifferentialMILPModel(Present(number_of_rounds=2), **_OPTIONS)
    result = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    characteristic = model.decode_characteristic(result.assignment)

    assert result.status is MILPStatus.OPTIMAL
    assert result.objective_value == 4
    assert characteristic.total_weight == 4
    assert model.check_characteristic(characteristic)


def test_glpk_proves_present_two_round_active_sbox_optimum():
    model = WordActiveSBoxesMILPModel(Present(number_of_rounds=2), **_OPTIONS)
    result = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    characteristic = model.decode_characteristic(result.assignment)

    assert result.status is MILPStatus.OPTIMAL
    assert result.objective_value == 2
    assert _active_sboxes(characteristic) == 2
    assert model.check_characteristic(characteristic)


def test_glpk_minimizes_weight_at_fixed_present_activity():
    model = WordFixedActiveSBoxesMILPModel(Present(number_of_rounds=2), active_sboxes=2, **_OPTIONS)
    result = GLPKSolver(timeout_seconds=30).solve(model.milp_model())
    characteristic = model.decode_characteristic(result.assignment)

    assert result.status is MILPStatus.OPTIMAL
    assert result.objective_value == 4
    assert _active_sboxes(characteristic) == 2
    assert characteristic.total_weight == 4
    assert model.check_characteristic(characteristic)
