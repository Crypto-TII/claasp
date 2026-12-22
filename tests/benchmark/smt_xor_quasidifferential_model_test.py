from fractions import Fraction

from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT

# Beyne, Neyt, Sajjad, "Differential Cryptanalysis of ARADI", ToSC 2026(3) ([BNS2026]_), Example 1: a 5-round
# characteristic of ARADI with key-averaged probability 2^-50, given as the differences a_0 before the first round and
# a_i after round i. The w word is the most significant one, as in CLAASP.
ARADI_5_ROUNDS_CHARACTERISTIC = (0x432800C5, 0x41000080, 0x40000000, 0x40800004, 0xC2C00485, 0x85F7EC63)
ARADI_5_ROUNDS_CHARACTERISTIC_WEIGHT = 50
# It has 2^8 deterministic quasidifferential trails, spanned by 8 linearly independent ones, and its probability is
# 2^-42 for 1/256 of the keys and 0 for the others.
ARADI_5_ROUNDS_BASIS_DIMENSION = 8
ARADI_5_ROUNDS_WEAK_KEY_FRACTION = Fraction(1, 256)
ARADI_5_ROUNDS_PROBABILITY_IN_CLASS = 2.0**-42


def _aradi_fixed_differences(aradi, states):
    """
    Fix the plaintext to ``states[0]``, each state output of round r to ``states[r + 1]`` and the key difference to 0.
    """
    block_bit_size = aradi.output_bit_size
    fixed_values = [
        set_fixed_variables(
            INPUT_PLAINTEXT, "equal", range(block_bit_size), integer_to_bit_list(states[0], block_bit_size, "big")
        ),
        set_fixed_variables(INPUT_KEY, "equal", range(aradi.key_bit_size), (0,) * aradi.key_bit_size),
    ]
    for component in aradi.all_components():
        # The cipher output adds the whitening key after the last round output, so both carry the last difference.
        if (
            component.description[0] in ("round_output", "cipher_output")
            and component.output_bit_size == block_bit_size
        ):
            round_number = int(component.id.split("_")[-2])
            fixed_values.append(
                set_fixed_variables(
                    component.id,
                    "equal",
                    range(block_bit_size),
                    integer_to_bit_list(states[round_number + 1], block_bit_size, "big"),
                )
            )

    return fixed_values


def test_aradi_trail_basis_reproduces_the_weak_key_class_of_beyne_neyt_sajjad(benchmark):
    """
    Goal: the SMT quasidifferential model, through ``find_deterministic_xor_quasidifferential_trail_basis``, reproduces
    [BNS2026]_, Example 1: the 5-round ARADI characteristic of weight 50 has a basis of 8 deterministic trails, and
    its probability is 2^-42 for 1/256 of the keys and zero for the others.

    Method: the differences of the characteristic are fixed, with the real ARADI key schedule and a zero key
    difference, and the basis is searched at the weight of the characteristic, as in Section 3.1 of the paper. The
    dimension checks that the model admits every deterministic trail and no other; the key rank, from the masks and
    signs of the basis trails, checks the mask propagation through the key schedule and the trail signs. A basis is
    not unique, so its trails and key equations are not compared, only what does not depend on the choice.

    How to reproduce: from the root of the repository, with Z3 (``z3``) on the ``PATH``, run
    ``pytest -v tests/benchmark/smt_xor_quasidifferential_model_test.py``. It takes about 12 minutes (10 solver calls
    of about 70 s each with Z3 4.8.12) and about 3 GB of memory, so it is a benchmark and not a unit test;
    ``test_aradi_weak_key_classes_of_a_differential_match_beyne_neyt_sajjad`` in
    ``tests/unit/cipher_modules/models/smt/smt_models/smt_xor_quasidifferential_model_test.py`` tests the basis on
    Example 2 of the same paper, over 2 rounds, in about 20 s.
    """
    aradi = AradiBlockCipherSBox(number_of_rounds=len(ARADI_5_ROUNDS_CHARACTERISTIC) - 1)
    fixed_values = _aradi_fixed_differences(aradi, ARADI_5_ROUNDS_CHARACTERISTIC)
    smt = SmtXorQuasidifferentialModel(aradi)

    basis = benchmark.pedantic(
        smt.find_deterministic_xor_quasidifferential_trail_basis,
        args=(ARADI_5_ROUNDS_CHARACTERISTIC_WEIGHT,),
        kwargs=dict(fixed_values=fixed_values),
        rounds=1,
        iterations=1,
    )

    assert basis["dimension"] == ARADI_5_ROUNDS_BASIS_DIMENSION
    assert basis["key_rank"] == ARADI_5_ROUNDS_BASIS_DIMENSION
    assert basis["weak_key_fraction"] == ARADI_5_ROUNDS_WEAK_KEY_FRACTION
    assert basis["probability_in_class"] == ARADI_5_ROUNDS_PROBABILITY_IN_CLASS
