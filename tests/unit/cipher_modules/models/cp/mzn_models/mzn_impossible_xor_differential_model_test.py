from claasp.cipher_modules.models.cp.mzn_models.mzn_impossible_xor_differential_model import (
    MznImpossibleXorDifferentialModel,
)
from claasp.cipher_modules.models.cp.solvers import CHUFFED
from claasp.cipher_modules.models.utils import set_fixed_variables
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, UNSATISFIABLE


def test_build_impossible_xor_differential_trail_with_extensions_model():
    speck = SpeckBlockCipher(number_of_rounds=6)
    mzn = MznImpossibleXorDifferentialModel(speck)
    fixed_variables = [set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64)]
    mzn.build_impossible_xor_differential_trail_with_extensions_model(
        number_of_rounds=6,
        fixed_variables=fixed_variables,
        initial_round=2,
        middle_round=3,
        final_round=5,
        intermediate_components=False,
    )

    assert len(mzn.model_constraints) + len(mzn.model_variables) == 1762
    assert "array[0..31] of var 0..2: inverse_plaintext;" in mzn.model_variables
    assert "array[0..63] of var 0..2: key;" in mzn.model_variables
    assert "array[0..31] of var 0..2: cipher_output_5_12;" in mzn.model_variables


def test_build_impossible_xor_differential_trail_model():
    speck = SpeckBlockCipher(number_of_rounds=5)
    mzn = MznImpossibleXorDifferentialModel(speck)
    fixed_variables = [set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64)]
    mzn.build_impossible_xor_differential_trail_model(
        number_of_rounds=5, fixed_variables=fixed_variables, middle_round=3
    )

    assert len(mzn.model_constraints) + len(mzn.model_variables) == 1659
    assert "array[0..31] of var 0..2: plaintext;" in mzn.model_variables
    assert "array[0..63] of var 0..2: key;" in mzn.model_variables
    assert "array[0..31] of var 0..2: inverse_cipher_output_4_12;" in mzn.model_variables


def test_find_all_impossible_xor_differential_trails():
    speck = SpeckBlockCipher(number_of_rounds=7)
    mzn = MznImpossibleXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    ciphertext_id = "inverse_" + speck.all_components_ids()[-1]
    ciphertext = set_fixed_variables(
        component_id=ciphertext_id, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_all_impossible_xor_differential_trails(
        7, [plaintext, ciphertext, key], CHUFFED, 1, 3, 7, False, solve_external=True
    )

    assert trail[0]["status"] == UNSATISFIABLE
    assert trail[0]["solver_status"] == "UNSATISFIABLE"


def test_find_lowest_complexity_impossible_xor_differential_trail():
    speck = SpeckBlockCipher(number_of_rounds=6)
    mzn = MznImpossibleXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    ciphertext_id = "inverse_" + speck.all_components_ids()[-1]
    ciphertext = set_fixed_variables(
        component_id=ciphertext_id, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_lowest_complexity_impossible_xor_differential_trail(
        6, [plaintext, ciphertext, key], CHUFFED, 1, 3, 6, True, solve_external=True
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r6"
    assert trail["model_type"] == "impossible_xor_differential_one_solution"
    assert trail["solver_name"] == CHUFFED

    assert trail["components_values"][INPUT_PLAINTEXT]["value"] != "0" * 32
    assert trail["components_values"][INPUT_KEY]["value"] == "0" * 64
    assert trail["components_values"]["inverse_cipher_output_5_12"]["value"] != "0" * 32


def test_find_one_impossible_xor_differential_trail():
    speck = SpeckBlockCipher(number_of_rounds=6)
    mzn = MznImpossibleXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    ciphertext_id = "inverse_" + speck.all_components_ids()[-1]
    ciphertext = set_fixed_variables(
        component_id=ciphertext_id, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_one_impossible_xor_differential_trail(
        fixed_values=[plaintext, ciphertext, key],
        solver_name=CHUFFED,
        middle_round=3,
        intermediate_components=True,
        solve_external=True,
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r6"
    assert trail["model_type"] == "impossible_xor_differential_one_solution"
    assert trail["solver_name"] == CHUFFED

    assert trail["components_values"][INPUT_PLAINTEXT]["value"] != "0" * 32
    assert trail["components_values"][INPUT_KEY]["value"] == "0" * 64
    assert trail["components_values"]["inverse_cipher_output_5_12"]["value"] != "0" * 32


def test_find_one_impossible_xor_differential_trail_with_fully_automatic_model():
    simon = SimonBlockCipher(block_bit_size=32, number_of_rounds=11)
    mzn = MznImpossibleXorDifferentialModel(simon)
    plaintext = set_fixed_variables(
        component_id="plaintext", constraint_type="equal", bit_positions=range(32), bit_values=[0] * 31 + [1]
    )
    key = set_fixed_variables(component_id="key", constraint_type="equal", bit_positions=range(64), bit_values=[0] * 64)
    ciphertext = set_fixed_variables(
        component_id="inverse_cipher_output_10_13",
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=[0] * 6 + [2, 0, 2] + [0] * 23,
    )
    trail = mzn.find_one_impossible_xor_differential_trail_with_fully_automatic_model(
        fixed_values=[plaintext, key, ciphertext], solver_name=CHUFFED, intermediate_components=False
    )

    assert trail["status"] == "SATISFIABLE"

    assert trail["components_values"]["plaintext"]["value"] == "00000000000000000000000000000001"
    assert trail["components_values"]["inverse_cipher_output_10_13"]["value"] == "00000020200000000000000000000000"

    assert trail["components_values"]["intermediate_output_5_12"]["value"] == "22222222222222220222222122222202"
    assert trail["components_values"]["inverse_intermediate_output_5_12"]["value"] == "22222222002222202222222022222222"


def test_find_one_impossible_xor_differential_trail_with_initial_and_final_round():
    speck = SpeckBlockCipher(number_of_rounds=6)
    mzn = MznImpossibleXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    ciphertext_id = "inverse_" + speck.all_components_ids()[-1]
    ciphertext = set_fixed_variables(
        component_id=ciphertext_id, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_one_impossible_xor_differential_trail(
        fixed_values=[plaintext, ciphertext, key],
        solver_name=CHUFFED,
        initial_round=1,
        final_round=6,
        intermediate_components=True,
        solve_external=True,
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r6"
    assert trail["model_type"] == "impossible_xor_differential_one_solution"
    assert trail["solver_name"] == CHUFFED

    assert trail["components_values"][INPUT_PLAINTEXT]["value"] != "0" * 32
    assert trail["components_values"][INPUT_KEY]["value"] == "0" * 64
    assert trail["components_values"]["inverse_cipher_output_5_12"]["value"] != "0" * 32


def test_find_one_impossible_xor_differential_trail_with_extensions():
    speck = SpeckBlockCipher(number_of_rounds=6)
    mzn = MznImpossibleXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id="inverse_plaintext", constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    ciphertext_id = speck.all_components_ids()[-1]
    ciphertext = set_fixed_variables(
        component_id=ciphertext_id, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_one_impossible_xor_differential_trail_with_extensions(
        6, [plaintext, ciphertext, key], CHUFFED, 2, 3, 5, True, solve_external=True
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r6"
    assert trail["model_type"] == "impossible_xor_differential_one_solution"
    assert trail["solver_name"] == CHUFFED

    assert trail["components_values"]["inverse_plaintext"]["value"] != "0" * 32
    assert trail["components_values"]["inverse_cipher_output_5_12"]["value"] != "0" * 32


def test_find_one_impossible_xor_differential_cluster():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznImpossibleXorDifferentialModel(speck)
    fixed_variables = [
        set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64),
        set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(32), (0,) * 32),
        set_fixed_variables("inverse_cipher_output_3_12", "not_equal", range(32), (0,) * 32),
    ]
    trail = mzn.find_one_impossible_xor_differential_cluster(
        4, fixed_variables, CHUFFED, 1, 3, 4, intermediate_components=False
    )
    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["model_type"] == "impossible_xor_differential_one_solution"
    assert trail["solver_name"] == CHUFFED
    assert trail["components_values"][INPUT_KEY]["value"] == "0" * 64
    assert trail["status"] == "SATISFIABLE"
