import pytest

from claasp.primitives import Present, Speck, ToyAES, ToySpeck
from claasp.representations.constraints.milp import (
    SpeckWindowedProbabilisticTruncatedMILPModel,
    WordActiveSBoxesMILPModel,
    WordDeterministicTruncatedMILPModel,
    WordDeterministicXorDifferentialLinearMILPModel,
    WordFixedActiveSBoxesMILPModel,
    WordImpossibleMILPModel,
    WordWindowedProbabilisticXorDifferentialLinearMILPModel,
    WordwiseBranchNumberActiveSBoxesMILPModel,
    WordXorDifferentialMILPModel,
    WordXorLinearMILPModel,
)

_PRESENT_OPTIONS = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}


def test_generic_milp_states_lookup_relations_by_row_selectors():
    model = WordXorDifferentialMILPModel(Present(number_of_rounds=2), **_PRESENT_OPTIONS)
    formulation = model.milp_model()
    tables = model._sat_model._shared._lookup_tables

    names = {variable.name for variable in formulation.variables}
    selectors = [name for name in names if name.startswith("lookup_")]
    # 32 round S-boxes and the two key-schedule S-boxes.
    assert len(tables) == 34
    assert len(selectors) == sum(len(table.rows) for table in tables)
    # The relations' witness helpers are left to decoding, not to the solver.
    assert not names & {name for table in tables for name in table.auxiliary}
    assert (len(formulation.variables), len(formulation.constraints)) == (4146, 1849)


def test_generic_milp_decoding_restores_lookup_helpers():
    model = WordXorDifferentialMILPModel(Present(number_of_rounds=1))
    formulation = model.milp_model()
    tables = model._sat_model._shared._lookup_tables
    zero_rows = {
        f"lookup_{number}_row_{table.rows.index((0,) * len(table.names))}"
        for number, table in enumerate(tables)
    }
    assignment = {
        variable.name: float(variable.name in zero_rows) for variable in formulation.variables
    }

    assert formulation.is_feasible(assignment)
    characteristic = model.decode_characteristic(assignment)
    assert characteristic.total_weight == 0
    assert model.check_characteristic(characteristic)


def test_lookup_helper_completion_rejects_inconsistent_columns():
    from claasp.representations.constraints.smt._sbox_encoding import (
        _complete_lookup_auxiliaries,
        _LookupTable,
    )

    plain = _LookupTable(("x",), ((0,), (1,)), 1)
    contradictory = _LookupTable(
        ("x",), ((1,),), 1, ((("x", True), ("h", True)), (("x", True), ("h", False))), ("h",)
    )
    assert _complete_lookup_auxiliaries((plain,), {"x": 0}) == {"x": 0}
    with pytest.raises(ValueError, match="no consistent helper"):
        _complete_lookup_auxiliaries((contradictory,), {"x": 0})


def test_generic_active_sbox_milp_adds_one_indicator_per_sbox():
    primitive = Present(number_of_rounds=2)
    weighted = WordXorDifferentialMILPModel(primitive, **_PRESENT_OPTIONS).milp_model()
    model = WordActiveSBoxesMILPModel(primitive, **_PRESENT_OPTIONS)
    active = model.milp_model()

    indicators = {name for name, _ in active.objective.terms}
    assert len(indicators) == 34
    assert all(name.startswith("active_sbox_") for name in indicators)
    assert set(coefficient for _, coefficient in active.objective.terms) == {1.0}
    # Each indicator is at least every input bit of its S-box and at most their sum.
    assert len(active.constraints) == len(weighted.constraints) + 34 * 5
    assert active.constraint_models[0].model == WordActiveSBoxesMILPModel.model_provenance


def test_generic_fixed_activity_milp_minimizes_weight():
    model = WordFixedActiveSBoxesMILPModel(
        Present(number_of_rounds=2), active_sboxes=2, **_PRESENT_OPTIONS
    )
    formulation = model.milp_model()
    weights = set(model._differential._sat_model._shared._weight_names)
    assert formulation.constraints[-1].rhs == 2
    assert {name for name, _ in formulation.objective.terms} == weights
    assert formulation.constraint_models[0].model == model.model_provenance


@pytest.mark.parametrize("active_sboxes", [-1, True, 1.5])
def test_generic_fixed_activity_milp_rejects_invalid_counts(active_sboxes):
    with pytest.raises(ValueError, match="nonnegative integer"):
        WordFixedActiveSBoxesMILPModel(Present(number_of_rounds=2), active_sboxes=active_sboxes)


def test_generic_active_sbox_milp_requires_building_before_decoding():
    model = WordActiveSBoxesMILPModel(Present(number_of_rounds=1))
    with pytest.raises(ValueError, match="build the MILP model"):
        model.decode_characteristic({})
    with pytest.raises(ValueError, match="build the MILP model"):
        model.check_characteristic(None)


def test_wordwise_branch_activity_builds_typed_toyaes_relaxation():
    model = WordwiseBranchNumberActiveSBoxesMILPModel(
        ToyAES(number_of_rounds=2),
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    formulation = model.milp_model()
    # The key schedule never carries a difference, so its S-boxes are left out.
    assert (len(formulation.variables), len(formulation.constraints)) == (148, 191)
    assert len(formulation.objective.terms) == 32
    assert formulation.constraint_models[0].model == model.model_provenance


def test_portable_word_milp_trails_preserve_formula_sizes_and_objectives():
    differential = WordXorDifferentialMILPModel(
        ToySpeck(2),
        fixed_weight=1,
        fixed_input_differences={"key": 0},
        nonzero_input="plaintext",
    ).milp_model()
    linear = WordXorLinearMILPModel(
        ToySpeck(3), maximum_weight=1, fixed_inputs={"key": 0}, nonzero_input="plaintext"
    ).milp_model()
    assert (len(differential.variables), len(differential.constraints)) == (187, 501)
    assert (len(linear.variables), len(linear.constraints)) == (296, 706)
    assert len(differential.objective.terms) == 9
    assert len(linear.objective.terms) == 12


def test_portable_deterministic_truncated_milp_preserves_formula_size():
    model = WordDeterministicTruncatedMILPModel(
        ToySpeck(2),
        fixed_input_patterns={"plaintext": "00000001", "key": "0" * 16},
        output_pattern="???0????",
    )
    formulation = model.milp_model()
    assert (len(formulation.variables), len(formulation.constraints)) == (200, 829)
    assert formulation.constraint_models[0].model == model.model_provenance


def test_generic_word_impossible_milp_preserves_complete_split_formula():
    model = WordImpossibleMILPModel(
        Speck(number_of_rounds=3),
        middle_round=1,
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    formulation = model.milp_model()
    assert (len(formulation.variables), len(formulation.constraints)) == (1568, 5674)
    assert formulation.constraint_models[0].model == model.model_provenance


def test_windowed_probabilistic_truncated_milp_preserves_formula_size_and_objective():
    model = SpeckWindowedProbabilisticTruncatedMILPModel(
        Speck(number_of_rounds=2),
        "00000000011111001110000000000000",
        "???????????????1???????????????1",
    )
    formulation = model.milp_model()
    assert (len(formulation.variables), len(formulation.constraints)) == (672, 3483)
    assert len(formulation.objective.terms) == 160
    assert formulation.constraint_models[-1].model == model.model_provenance
    assert any(
        item.model.component_model == "ModularAddWindowedProbabilisticTruncatedSATModel"
        and item.model.reference_status.value == "TBD"
        for item in formulation.constraint_models
    )


def test_differential_linear_milp_preserves_formula_size_and_objective():
    model = WordDeterministicXorDifferentialLinearMILPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        linear_maximum_weight=16,
    )
    formulation = model.milp_model()
    assert (len(formulation.variables), len(formulation.constraints)) == (2543, 7151)
    assert len(formulation.objective.terms) == 63
    assert set(coefficient for _, coefficient in formulation.objective.terms) == {1.0, 2.0}
    assert formulation.constraint_models[0].model == model.model_provenance


def test_semi_differential_linear_milp_preserves_formula_size_and_objective():
    model = WordWindowedProbabilisticXorDifferentialLinearMILPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        middle_maximum_scaled_weight=None,
        linear_maximum_weight=16,
    )
    formulation = model.milp_model()
    assert (len(formulation.variables), len(formulation.constraints)) == (2303, 6599)
    assert len(formulation.objective.terms) == 63
    assert set(coefficient for _, coefficient in formulation.objective.terms) == {1.0, 2.0}
    assert formulation.constraint_models[-1].model == model.model_provenance
    assert any(
        item.model.component_model == "ModularAddWindowedProbabilisticTruncatedSATModel"
        and item.model.reference_status.value == "TBD"
        for item in formulation.constraint_models
    )
