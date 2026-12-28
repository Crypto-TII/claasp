from claasp.primitives import Present, ToySpeck
from claasp.representations.constraints.smt import (
    WordDeterministicTruncatedSMTModel,
    WordXorDifferentialSMTModel,
    WordXorLinearSMTModel,
)


def test_present_differential_smt_formula_is_deterministic_and_bounded():
    def formula():
        return WordXorDifferentialSMTModel(
            Present(number_of_rounds=2),
            maximum_weight=4,
            nonzero_input="plaintext",
            fixed_input_differences={"key": 0},
        ).smt_formula()

    first = formula()
    assert first == formula()
    assert len(first.variables) < 3000
    assert first.assertion_count < 20000
    assert "nonzero_external_difference" in first.provenance
    assert "weight_bound" in first.provenance


def test_present_linear_smt_formula_is_bounded():
    formula = WordXorLinearSMTModel(
        Present(number_of_rounds=3),
        maximum_weight=4,
        nonzero_input="plaintext",
        fixed_inputs={"key": 0},
    ).smt_formula()

    assert len(formula.variables) < 3000
    assert formula.assertion_count < 25000
    assert "nonzero_external_mask" in formula.provenance


def test_deterministic_truncated_smt_assembles_complete_word_graph():
    model = WordDeterministicTruncatedSMTModel(
        ToySpeck(2),
        fixed_input_patterns={"plaintext": "00000001", "key": "0" * 16},
        output_pattern="???0????",
    )
    formula = model.smt_formula()
    assert formula.assertion_count > 0
    assert formula.constraint_models[0].model == model.model_provenance
