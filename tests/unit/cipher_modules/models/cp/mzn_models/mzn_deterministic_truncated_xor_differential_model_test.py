from claasp.cipher_modules.models.cp.mzn_models.mzn_deterministic_truncated_xor_differential_model import (
    MznDeterministicTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.cp.solvers import CHUFFED
from claasp.cipher_modules.models.utils import set_fixed_variables
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT

PRESENT_SBOX = [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2]


def test_build_deterministic_truncated_xor_differential_trail_model_sbox_cache():
    # A cipher made of a single S-box component exercises the SBOX branch of
    # propagate_deterministically(), which threads self.sbox_cache through
    # component.cp_deterministic_truncated_xor_differential_trail_constraints(...).
    cipher = SboxCipher(bit_size=4, lookup_table=PRESENT_SBOX)
    mzn = MznDeterministicTruncatedXorDifferentialModel(cipher)
    mzn.build_deterministic_truncated_xor_differential_trail_model()

    assert mzn.sbox_cache
    assert mzn.sbox_cache[0][1] == "sbox_0_0"
    assert any("table_sbox_0_0" in declaration for declaration in mzn.model_variables)


def test_build_deterministic_truncated_xor_differential_trail_model():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    mzn = MznDeterministicTruncatedXorDifferentialModel(speck)
    fixed_variables = [set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64)]
    mzn.build_deterministic_truncated_xor_differential_trail_model(fixed_variables)

    assert len(mzn.model_constraints)+len(mzn.model_variables) == 436
    assert "array[0..31] of var 0..2: plaintext;" in mzn.model_variables
    assert "array[0..63] of var 0..2: key;" in mzn.model_variables
    assert "array[0..15] of var 0..2: rot_0_0;" in mzn.model_variables


def test_find_all_deterministic_truncated_xor_differential_trails():
    speck = SpeckBlockCipher(number_of_rounds=3)
    mzn = MznDeterministicTruncatedXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    trails = mzn.find_all_deterministic_truncated_xor_differential_trails(
        3, [plaintext, key], CHUFFED, solve_external=True
    )

    assert len(trails) == 4
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)
    for trail in trails:
        assert str(trail["cipher"]) == "speck_p32_k64_o32_r3"
        assert trail["model_type"] == "deterministic_truncated_xor_differential"
        assert trail["solver_name"] == CHUFFED

    trails = mzn.find_all_deterministic_truncated_xor_differential_trails(
        3, [plaintext, key], CHUFFED, solve_external=False
    )

    assert len(trails) == 4
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)
    for trail in trails:
        assert str(trail["cipher"]) == "speck_p32_k64_o32_r3"
        assert trail["model_type"] == "deterministic_truncated_xor_differential"
        assert trail["solver_name"] == CHUFFED


def test_find_one_deterministic_truncated_xor_differential_trail():
    speck = SpeckBlockCipher(number_of_rounds=1)
    mzn = MznDeterministicTruncatedXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    trail = mzn.find_one_deterministic_truncated_xor_differential_trail(
        1, [plaintext, key], CHUFFED, solve_external=True
    )

    assert str(trail[0]["cipher"]) == "speck_p32_k64_o32_r1"

    assert (
        trail[0]["components_values"][INPUT_KEY]["value"]
        == "0000000000000000000000000000000000000000000000000000000000000000"
    )
    assert trail[0]["model_type"] == "deterministic_truncated_xor_differential_one_solution"
    assert trail[0]["solver_name"] == CHUFFED

    trail = mzn.find_one_deterministic_truncated_xor_differential_trail(
        1, [plaintext, key], CHUFFED, solve_external=False
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r1"

    assert trail["model_type"] == "deterministic_truncated_xor_differential_one_solution"
    assert trail["solver_name"] == CHUFFED
