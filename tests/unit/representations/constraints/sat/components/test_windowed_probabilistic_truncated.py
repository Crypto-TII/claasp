"""Parity checks for recovered windowed probabilistic truncated SAT windows."""

import pytest

from claasp.representations.constraints.sat import (
    ModularAddWindowedProbabilisticTruncatedSATModel,
    ProbabilisticTruncatedModularAddSATModel,
)
from claasp.representations.constraints.sat.components._windowed_probabilistic_truncated_templates import (
    SOURCE_SHA256,
    WINDOW_TEMPLATES,
)
from claasp.representations.constraints.sat.model import CNFFormula


def test_generated_templates_match_the_reviewed_legacy_utility():
    assert SOURCE_SHA256 == "817ce0f3404f3b03a1d88769bdb88f7403f6991d1049af438395d78533784ce5"
    assert {window: len(clauses) for window, clauses in WINDOW_TEMPLATES.items()} == {
        0: 100,
        1: 134,
        2: 49,
        3: 54,
    }


def test_windowed_probabilistic_truncated_formula_preserves_window_selection_and_clause_order():
    formula = ModularAddWindowedProbabilisticTruncatedSATModel(6).cnf_formula()
    assert (formula.variable_count, formula.clause_count, formula.literal_count) == (
        54,
        401,
        2665,
    )
    assert formula.provenance[7:61] == ("windowed_probabilistic_truncated_window_3",) * 54
    assert formula.provenance[61:115] == ("windowed_probabilistic_truncated_window_3",) * 54
    assert formula.provenance[115:164] == ("windowed_probabilistic_truncated_window_2",) * 49
    assert formula.clauses[:7] == (
        (-11,),
        (-23,),
        (-35,),
        (12, 24, -36),
        (12, -24, 36),
        (-12, 24, 36),
        (-12, -24, -36),
    )


def test_windowed_probabilistic_truncated_relation_is_compact_on_a_shared_weight_fixture():
    options = {
        "left_pattern": "0001",
        "right_pattern": "0000",
        "output_pattern": "0001",
    }
    exact = ProbabilisticTruncatedModularAddSATModel(4, **options).cnf_formula()
    recovered = ModularAddWindowedProbabilisticTruncatedSATModel(4, **options).cnf_formula()
    assert (recovered.variable_count, recovered.clause_count) == (36, 317)
    assert recovered.variable_count < exact.variable_count
    assert recovered.clause_count < exact.clause_count


def test_windowed_probabilistic_truncated_model_validates_width_and_patterns():
    with pytest.raises(ValueError, match="at least two"):
        ModularAddWindowedProbabilisticTruncatedSATModel(1)
    with pytest.raises(ValueError, match="contain 4 bits"):
        ModularAddWindowedProbabilisticTruncatedSATModel(4, left_pattern="0")


def test_windowed_probabilistic_truncated_model_rejects_non_pattern_boundaries():
    with pytest.raises(TypeError, match="TruncatedXorDifference"):
        ModularAddWindowedProbabilisticTruncatedSATModel(4, left_pattern=0)


def test_windowed_probabilistic_truncated_boundaries_fix_unknown_positions():
    formula = ModularAddWindowedProbabilisticTruncatedSATModel(
        3, left_pattern="0?0", output_pattern="010"
    ).cnf_formula()
    fixed = [
        clause
        for clause, label in zip(formula.clauses, formula.provenance)
        if label.startswith("fixed_")
    ]
    assert fixed[:4] == [(-1,), (-2,), (3,), (-5,)]
    assert len(fixed) == 11


def test_windowed_probabilistic_truncated_decodes_the_zero_transition():
    model = ModularAddWindowedProbabilisticTruncatedSATModel(
        3, left_pattern="000", right_pattern="000", output_pattern="000"
    )
    with pytest.raises(ValueError, match="build the formula"):
        model.decode_transition({})
    formula = model.cnf_formula()
    zero = dict.fromkeys(formula.variables, False)
    left, right, output, scaled_weight = model.decode_transition(zero)
    assert (str(left), str(right), str(output), scaled_weight) == ("000", "000", "000", 0)
    with pytest.raises(ValueError, match="invalid windowed probabilistic truncated"):
        model.decode_transition({**zero, "output_2_value": True})


def test_windowed_probabilistic_truncated_rejects_unused_weight_codes():
    model = ModularAddWindowedProbabilisticTruncatedSATModel(2)
    variables = model.cnf_formula().variables
    model._formula = CNFFormula(variables, (), (), ())
    witness = dict.fromkeys(variables, False)
    witness.update({"weight_p_0": True, "weight_q_0": True})
    with pytest.raises(ValueError, match="invalid weight code"):
        model.decode_transition(witness)
