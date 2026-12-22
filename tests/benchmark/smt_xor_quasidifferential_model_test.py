from fractions import Fraction

from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from published_results import ARADI_5_ROUNDS_QUASIDIFFERENTIAL, fixed_state_differences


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
    published = ARADI_5_ROUNDS_QUASIDIFFERENTIAL
    aradi = AradiBlockCipherSBox(number_of_rounds=len(published["states"]) - 1)
    smt = SmtXorQuasidifferentialModel(aradi)

    basis = benchmark.pedantic(
        smt.find_deterministic_xor_quasidifferential_trail_basis,
        args=(published["weight"],),
        kwargs=dict(fixed_values=fixed_state_differences(aradi, published["states"])),
        rounds=1,
        iterations=1,
    )

    assert basis["dimension"] == published["basis_dimension"]
    assert basis["key_rank"] == published["basis_dimension"]
    assert basis["weak_key_fraction"] == Fraction(*published["weak_key_fraction"])
    assert basis["probability_in_class"] == published["probability_in_class"]
