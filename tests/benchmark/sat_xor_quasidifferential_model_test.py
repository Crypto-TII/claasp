from fractions import Fraction

from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
from claasp.cipher_modules.models.sat.solvers import KISSAT_EXT
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from published_results import ARADI_5_ROUNDS_QUASIDIFFERENTIAL, fixed_state_differences


def test_aradi_trail_basis_reproduces_the_weak_key_class_of_beyne_neyt_sajjad(benchmark):
    """
    Goal: the SAT quasidifferential model, through ``find_deterministic_xor_quasidifferential_trail_basis``, reproduces
    [BNS2026]_, Example 1: the 5-round ARADI characteristic of weight 50 has a basis of 8 deterministic trails, and
    its probability is 2^-42 for 1/256 of the keys and zero for the others.

    Method: as in ``tests/benchmark/smt_xor_quasidifferential_model_test.py``, on the same characteristic: its
    differences are fixed, with the real ARADI key schedule and a zero key difference, and the basis is searched at the
    weight of the characteristic. The dimension checks that the model admits every deterministic trail and no other;
    the key rank, from the masks and signs of the basis trails, checks the mask propagation through the key schedule
    and the trail signs. A basis is not unique, so only what does not depend on the choice is compared.

    How to reproduce: from the root of the repository, with Kissat (``kissat``) on the ``PATH``, run
    ``pytest -v tests/benchmark/sat_xor_quasidifferential_model_test.py``. It takes about 2.5 minutes (Kissat 4.0.4)
    and about 1.1 GB of memory, so it is a benchmark and not a unit test;
    ``test_aradi_weak_key_classes_of_a_differential_match_beyne_neyt_sajjad`` in
    ``tests/unit/cipher_modules/models/sat/sat_models/sat_xor_quasidifferential_model_test.py`` tests the basis on
    Example 2 of the same paper, over 2 rounds, in about 30 s.
    """
    published = ARADI_5_ROUNDS_QUASIDIFFERENTIAL
    aradi = AradiBlockCipherSBox(number_of_rounds=len(published["states"]) - 1)
    sat = SatXorQuasidifferentialModel(aradi)

    basis = benchmark.pedantic(
        sat.find_deterministic_xor_quasidifferential_trail_basis,
        args=(published["weight"],),
        kwargs=dict(fixed_values=fixed_state_differences(aradi, published["states"]), solver_name=KISSAT_EXT),
        rounds=1,
        iterations=1,
    )

    assert basis["dimension"] == published["basis_dimension"]
    assert basis["key_rank"] == published["basis_dimension"]
    assert basis["weak_key_fraction"] == Fraction(*published["weak_key_fraction"])
    assert basis["probability_in_class"] == published["probability_in_class"]
