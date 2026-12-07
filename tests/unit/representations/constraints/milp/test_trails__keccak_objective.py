"""The direct MILP counts every unary Keccak chi weight threshold."""

from claasp.primitives import KeccakSbox
from claasp.representations.constraints.milp.trails import (
    WordXorDifferentialMILPModel,
    WordXorLinearMILPModel,
)


def test_keccak_800_objectives_include_chi_weights_with_multiplicity():
    primitive = KeccakSbox(number_of_rounds=1, word_size=32)
    linear = WordXorLinearMILPModel(primitive, maximum_weight=None).milp_model()
    differential = WordXorDifferentialMILPModel(primitive, maximum_weight=None).milp_model()

    # Chi acts on 5-bit rows, 5 per slice with 32 slices. Its nonzero LAT
    # magnitudes are 32, 16 and 8, giving two distinct unary weight bits.
    assert len(linear.objective.terms) == 5 * 32 * 2
    assert {coefficient for _, coefficient in linear.objective.terms} == {1}
    # Nonzero DDT counts are 32, 8, 4 and 2. Weights 0, 2, 3 and 4
    # cause the first two thresholds to share a bit in every row.
    assert len(differential.objective.terms) == 5 * 32 * 3
    assert sum(coefficient == 2 for _, coefficient in differential.objective.terms) == 5 * 32
