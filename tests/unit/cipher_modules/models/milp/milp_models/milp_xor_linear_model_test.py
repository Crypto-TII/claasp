import pytest
from sage.numerical.mip import MIPSolverException

from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import INPUT_PLAINTEXT


def test_build_xor_linear_trail_model():
    speck = SpeckBlockCipher(number_of_rounds=22)
    milp = MilpXorLinearModel(speck)
    milp.init_model_in_sage_milp_class()
    milp.build_xor_linear_trail_model()

    assert str(milp.model_constraints[0]) == "x_0 == x_1"
    assert str(milp.model_constraints[1]) == "x_2 == x_3"
    assert str(milp.model_constraints[2]) == "x_4 == x_5"
    assert str(milp.model_constraints[12369]) == "x_6400 == x_6432"
    assert str(milp.model_constraints[12370]) == "x_6401 == x_6433"


def test_find_all_xor_linear_trails_with_fixed_weight():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3)
    milp = MilpXorLinearModel(speck)
    trails = milp.find_all_xor_linear_trails_with_fixed_weight(1)

    assert len(trails) == 12
    for trail in trails:
        assert str(trail["cipher"]) == "speck_p8_k16_o8_r3"
        assert trail["total_weight"] == 1.0
        assert int(trail["components_values"][INPUT_PLAINTEXT]["value"], base=16) > 0
        assert int(trail["components_values"]["key_0_2"]["value"], base=16) >= 0
        assert trail["components_values"]["key_0_2"]["weight"] == 0
        assert trail["components_values"]["key_0_2"]["sign"] == 1
        assert int(trail["components_values"]["rot_0_0_i"]["value"], base=16) >= 0
        assert trail["components_values"]["rot_0_0_i"]["weight"] == 0
        assert trail["components_values"]["rot_0_0_i"]["sign"] == 1


def test_find_all_xor_linear_trails_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3)
    milp = MilpXorLinearModel(speck)
    trails = milp.find_all_xor_linear_trails_with_weight_at_most(0, 1)

    assert len(trails) == 13
    for trail in trails:
        assert str(trail["cipher"]) == "speck_p8_k16_o8_r3"
        assert trail["total_weight"] <= 1.0
        assert trail["total_weight"] >= 0.0
        assert int(trail["components_values"][INPUT_PLAINTEXT]["value"], base=16) > 0
        assert int(trail["components_values"]["key_0_2"]["value"], base=16) >= 0
        assert trail["components_values"]["key_0_2"]["weight"] == 0
        assert trail["components_values"]["key_0_2"]["sign"] == 1
        assert int(trail["components_values"]["rot_0_0_i"]["value"], base=16) >= 0
        assert trail["components_values"]["rot_0_0_i"]["weight"] == 0
        assert trail["components_values"]["rot_0_0_i"]["sign"] == 1


def test_find_lowest_weight_xor_linear_trail():
    # speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=9)
    # milp = MilpXorLinearModel(speck)
    # plaintext = set_fixed_variables(component_id='plaintext', constraint_type='equal', bit_positions=range(32),
    #                                 bit_values=integer_to_bit_list(0x03805224, 32, 'big'))
    # trail = milp.find_lowest_weight_xor_linear_trail(fixed_values=[plaintext])
    # assert trail["total_weight"] == 14.0

    # simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=13)
    # milp = MilpXorLinearModel(simon)
    # plaintext = set_fixed_variables(component_id='plaintext', constraint_type='equal', bit_positions=range(32),
    #                                 bit_values=integer_to_bit_list(0x00200000, 32, 'big'))
    # trail = milp.find_lowest_weight_xor_linear_trail(fixed_values=[plaintext])
    # assert trail["total_weight"] == 18.0
    #
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    milp = MilpXorLinearModel(speck)
    trail = milp.find_lowest_weight_xor_linear_trail()
    assert trail["total_weight"] == 3.0
    #
    # present = PresentBlockCipher(number_of_rounds=3)
    # milp = MilpXorLinearModel(present)
    # plaintext = set_fixed_variables(component_id='plaintext', constraint_type='equal', bit_positions=range(64),
    #                                 bit_values=integer_to_bit_list(0x0d00000000000000, 64, 'big'))
    # trail = milp.find_lowest_weight_xor_linear_trail(fixed_values=[plaintext])
    # assert trail["total_weight"] == 4.0


def test_find_one_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x03805224, 32, "big"),
    )
    trail = milp.find_one_xor_linear_trail(fixed_values=[plaintext])
    assert trail["total_weight"] >= 3.0


def test_find_one_xor_linear_trail_with_fixed_weight():
    # speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    # milp = MilpXorLinearModel(speck)
    # trail = milp.find_one_xor_linear_trail(lower_bound=6, upper_bound=6)
    # assert len(trail) == 9
    # assert trail["total_weight"] == 6.0

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    trail = milp.find_one_xor_linear_trail(lower_bound=1, upper_bound=1)
    assert len(trail) == 10
    assert trail["total_weight"] == 1.0
    #
    # speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    # milp = MilpXorLinearModel(speck)
    # trail = milp.find_one_xor_linear_trail(lower_bound=10, upper_bound=10)
    # assert len(trail) == 9
    # assert trail["total_weight"] == 10.0


def test_find_one_xor_linear_trail_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    trail = MilpXorLinearModel(speck).find_one_xor_linear_trail(upper_bound=6)
    assert 0.0 <= trail["total_weight"] <= 6.0

    trail = MilpXorLinearModel(speck).find_one_xor_linear_trail(lower_bound=1, upper_bound=6)
    assert 1.0 <= trail["total_weight"] <= 6.0


def test_find_one_xor_linear_trail_with_weight_at_least():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    trail = MilpXorLinearModel(speck).find_one_xor_linear_trail(lower_bound=1)
    assert trail["total_weight"] >= 1.0


def test_find_one_xor_linear_trail_rejects_invalid_bounds():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    with pytest.raises(ValueError, match="lower_bound must be <= upper_bound"):
        milp.find_one_xor_linear_trail(lower_bound=7, upper_bound=6)


def test_find_one_xor_linear_trail_with_fixed_weight_with_external_solver():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    trail = milp.find_one_xor_linear_trail(lower_bound=1, upper_bound=1, external_solver_name="glpk_ext")
    assert len(trail) == 10
    assert trail["total_weight"] == 1.0


def test_find_one_xor_linear_trail_with_fixed_weight_with_supported_but_not_installed_external_solver():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    # the shell cannot find the solver: exit code 127
    with pytest.raises(MIPSolverException, match=r"CPLEX_EXT failed \(exit code 127\)"):
        milp.find_one_xor_linear_trail(lower_bound=1, upper_bound=1, external_solver_name="cplex_ext")


def test_find_one_xor_linear_trail_with_fixed_weight_with_installed_external_solver_but_missing_license(
    monkeypatch, tmp_path
):
    # gurobi_cl writes gurobi.log in the working directory
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    with pytest.raises(MIPSolverException, match=r"(?s)GUROBI_EXT failed \(exit code 1\).*No Gurobi license found"):
        milp.find_one_xor_linear_trail(lower_bound=1, upper_bound=1, external_solver_name="Gurobi_ext")


def test_find_one_xor_linear_trail_with_fixed_weight_with_unsupported_external_solver():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(speck)
    with pytest.raises(ValueError):
        milp.find_one_xor_linear_trail(lower_bound=1, upper_bound=1, external_solver_name="unsupported_solver")


def test_fix_variables_value_xor_linear_constraints():
    simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorLinearModel(simon)
    milp.init_model_in_sage_milp_class()
    fixed_variables = [
        {
            "component_id": INPUT_PLAINTEXT,
            "constraint_type": "equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 0, 1, 1],
        },
        {
            "component_id": "cipher_output_1_8",
            "constraint_type": "not_equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 1, 1, 0],
        },
    ]
    constraints = milp.fix_variables_value_xor_linear_constraints(fixed_variables)

    assert str(constraints[0]) == "x_0 == 1"
    assert str(constraints[1]) == "x_1 == 0"
    assert str(constraints[7]) == "x_10 == x_11"
    assert str(constraints[8]) == "1 <= x_4 + x_6 + x_8 + x_10"
