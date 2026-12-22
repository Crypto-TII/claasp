from fractions import Fraction

import pytest

from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
from claasp.cipher_modules.models.smt.solvers import YICES_EXT, Z3_EXT
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from published_results import (
    ARADI_5_ROUNDS_QUASIDIFFERENTIAL,
    RECTANGLE_14_ROUNDS_QUASIDIFFERENTIAL,
    SPECK64_15_ROUNDS_QUASIDIFFERENTIAL,
    fixed_state_differences,
    rectangle_paper_round_key_mask,
    rectangle_paper_state,
)

# Z3, the default SMT solver, and Yices, the fastest of the others on these models.
SOLVERS = (Z3_EXT, YICES_EXT)


@pytest.mark.parametrize("solver_name", SOLVERS)
def test_aradi_trail_basis_reproduces_the_weak_key_class_of_beyne_neyt_sajjad(benchmark, solver_name):
    """
    Goal: the SMT quasidifferential model, through ``find_deterministic_xor_quasidifferential_trail_basis``, reproduces
    [BNS2026]_, Example 1: the 5-round ARADI characteristic of weight 50 has a basis of 8 deterministic trails, and
    its probability is 2^-42 for 1/256 of the keys and zero for the others.

    Method: the differences of the characteristic are fixed, with the real ARADI key schedule and a zero key
    difference, and the basis is searched at the weight of the characteristic, as in Section 3.1 of the paper. The
    dimension checks that the model admits every deterministic trail and no other; the key rank, from the masks and
    signs of the basis trails, checks the mask propagation through the key schedule and the trail signs. A basis is
    not unique, so its trails and key equations are not compared, only what does not depend on the choice.

    How to reproduce: from the root of the repository, with Z3 (``z3``) and Yices (``yices-smt2``) on the ``PATH``, run
    ``pytest -v tests/benchmark/smt_xor_quasidifferential_model_test.py -k aradi``. It takes minutes and gigabytes of
    memory, so it is a benchmark and not a unit test;
    ``test_aradi_weak_key_classes_of_a_differential_match_beyne_neyt_sajjad`` in
    ``tests/unit/cipher_modules/models/smt/smt_models/smt_xor_quasidifferential_model_test.py`` tests the basis on
    Example 2 of the same paper, over 2 rounds.
    """
    published = ARADI_5_ROUNDS_QUASIDIFFERENTIAL
    aradi = AradiBlockCipherSBox(number_of_rounds=len(published["states"]) - 1)
    smt = SmtXorQuasidifferentialModel(aradi)

    basis = benchmark.pedantic(
        smt.find_deterministic_xor_quasidifferential_trail_basis,
        args=(published["weight"],),
        kwargs=dict(fixed_values=fixed_state_differences(aradi, published["states"]), solver_name=solver_name),
        rounds=1,
        iterations=1,
    )

    assert basis["dimension"] == published["basis_dimension"]
    assert basis["key_rank"] == published["basis_dimension"]
    assert basis["weak_key_fraction"] == Fraction(*published["weak_key_fraction"])
    assert basis["probability_in_class"] == published["probability_in_class"]


def _span(equations):
    """Every sum of the key equations ``(mask, value)``: the equations they imply, the same for any basis of them."""
    span = {(0, 0)}
    for mask, value in equations:
        span |= {(other ^ mask, other_value ^ value) for other, other_value in span}

    return span


@pytest.mark.parametrize("solver_name", SOLVERS)
def test_rectangle_trail_basis_reproduces_the_weak_key_conditions_of_beyne_rijmen(benchmark, solver_name):
    """
    Goal: the SMT quasidifferential model reproduces Beyne and Rijmen, CRYPTO 2022, Appendix B.4: the first
    characteristic of weight 65 of the 14-round differential iii of RECTANGLE (Table 13) has a basis of 5 deterministic
    trails, whose key equations are the 5 conditions of Appendix B.4, so its probability is 2^-60 for 1/32 of the keys
    and zero for the others.

    Method: every difference of the characteristic is fixed, with independent round keys as in the paper, and the basis
    is searched at the weight of the characteristic. The key equations depend on the choice of the basis, so the
    equations they imply are compared with those the paper's conditions imply.

    How to reproduce: from the root of the repository, with Z3 (``z3``) and Yices (``yices-smt2``) on the ``PATH``, run
    ``pytest -v tests/benchmark/smt_xor_quasidifferential_model_test.py -k rectangle``.
    """
    published = RECTANGLE_14_ROUNDS_QUASIDIFFERENTIAL
    rectangle = RectangleBlockCipher(number_of_rounds=len(published["rows"]) - 1).remove_key_schedule()
    fixed_values = fixed_state_differences(rectangle, [rectangle_paper_state(row) for row in published["rows"]])
    smt = SmtXorQuasidifferentialModel(rectangle)

    basis = benchmark.pedantic(
        smt.find_deterministic_xor_quasidifferential_trail_basis,
        args=(published["weight"],),
        kwargs=dict(fixed_values=fixed_values, solver_name=solver_name),
        rounds=1,
        iterations=1,
    )

    conditions = [
        (rectangle_paper_round_key_mask(rectangle, bits), value) for bits, value in published["weak_key_conditions"]
    ]
    assert basis["dimension"] == basis["key_rank"] == len(conditions)
    assert basis["weak_key_fraction"] == Fraction(1, 2 ** len(conditions))
    assert basis["probability_in_class"] == published["probability_in_class"]
    assert _span(basis["key_equations"]) == _span(conditions)


@pytest.mark.parametrize("solver_name", SOLVERS)
def test_speck64_trail_basis_reproduces_the_weak_key_class_of_beyne_rijmen(benchmark, solver_name):
    """
    Goal: the SMT quasidifferential model reproduces Beyne and Rijmen, CRYPTO 2022, Appendix D.3: the
    characteristic of weight 62 of the 15-round differential ii of Speck64 (Table 22) has 8 deterministic trails, spanned
    by 3, so its probability is 2^-59 for 1/8 of the keys and zero for the others.

    Method: every difference of the characteristic is fixed, with independent round keys as in the paper, and the basis
    is searched at the weight of the characteristic. The paper does not print the conditions, so only what does not
    depend on the choice of the basis is compared.

    How to reproduce: from the root of the repository, with Z3 (``z3``) and Yices (``yices-smt2``) on the ``PATH``, run
    ``pytest -v tests/benchmark/smt_xor_quasidifferential_model_test.py -k speck64``.
    """
    published = SPECK64_15_ROUNDS_QUASIDIFFERENTIAL
    speck = SpeckBlockCipher(
        block_bit_size=64, key_bit_size=96, number_of_rounds=len(published["states"]) - 1
    ).remove_key_schedule()
    smt = SmtXorQuasidifferentialModel(speck)

    basis = benchmark.pedantic(
        smt.find_deterministic_xor_quasidifferential_trail_basis,
        args=(published["weight"],),
        kwargs=dict(fixed_values=fixed_state_differences(speck, published["states"]), solver_name=solver_name),
        rounds=1,
        iterations=1,
    )

    assert basis["dimension"] == basis["key_rank"] == published["basis_dimension"]
    assert basis["weak_key_fraction"] == Fraction(*published["weak_key_fraction"])
    assert basis["probability_in_class"] == published["probability_in_class"]
