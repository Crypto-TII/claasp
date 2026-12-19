import pytest
from sage.numerical.mip import MIPSolverException

from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import INPUT_PLAINTEXT, SATISFIABLE, UNSATISFIABLE
from published_results import (
    PRESENT_18_ROUNDS_LINEAR_TRAIL,
    PRESENT_BEST_LINEAR_TRAIL_WEIGHTS,
    RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS,
    SIMON32_BEST_LINEAR_TRAIL_WEIGHTS,
    SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
    SPECK32_9_ROUNDS_HULL_MASKS,
    SPECK32_BEST_LINEAR_TRAIL_WEIGHTS,
    SPECK48_10_ROUNDS_LINEAR_TRAIL,
    SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
    fixed_round_inputs,
    speck_fixed_masks,
)

SOLVERS = ["HIGHS_EXT", "SCIP_EXT"]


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


# The tests below validate the model against published results, as the tests of the SAT model do, with the solvers
# HiGHS and SCIP. MILP is much slower than SAT on these searches: when a solver takes more than about a minute on the
# case of the SAT tests, it gets a smaller case of the same paper (fewer rounds). The search between the ends of a
# published trail has no smaller published counterpart and is kept as it is.


def _speck48_10_rounds_trail():
    speck = SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=10)
    return speck, speck_fixed_masks(48, 10, dict(enumerate(SPECK48_10_ROUNDS_LINEAR_TRAIL)))


def _present_8_rounds_trail():
    present = PresentBlockCipher(number_of_rounds=8)
    return present, fixed_round_inputs(present, PRESENT_18_ROUNDS_LINEAR_TRAIL[:9])


# Goal: the model gives published trails, fixed round by round, the correlation reported by the paper, and no trail
# with the same masks has a higher correlation.
# Data sources: Liu, Wang, Rijmen, ACNS 2016, Tables 2 and 3 (SPECK48_10_ROUNDS_LINEAR_TRAIL); Zhou, Zhang, Ding,
# Xiang, ToSC 2019(4), Table 9 (PRESENT_18_ROUNDS_LINEAR_TRAIL, its first 8 rounds).
@pytest.mark.parametrize("solver_name", SOLVERS)
@pytest.mark.parametrize(
    "published_trail, weight",
    [
        pytest.param(_speck48_10_rounds_trail, 22, id="speck48-10-rounds"),
        pytest.param(_present_8_rounds_trail, 15, id="present-8-rounds"),
    ],
)
def test_xor_linear_model_gives_the_weight_of_a_published_trail(published_trail, weight, solver_name):
    cipher, fixed_values = published_trail()
    trail = MilpXorLinearModel(cipher).find_one_xor_linear_trail(
        fixed_values, lower_bound=weight, upper_bound=weight, solver_name=solver_name
    )
    assert trail["status"] == SATISFIABLE
    trail = MilpXorLinearModel(cipher).find_one_xor_linear_trail(
        fixed_values, upper_bound=weight - 1, solver_name=solver_name
    )
    assert trail["status"] == UNSATISFIABLE


# Goal: the search finds the correlation of the best published trail between two given masks.
# Data source: Liu, Wang, Rijmen, ACNS 2016, Table 6 (SPECK32_9_ROUNDS_HULL_MASKS). No shorter published hull gives its
# masks: HiGHS takes about two minutes.
@pytest.mark.parametrize("solver_name", SOLVERS)
def test_find_lowest_weight_xor_linear_trail_between_the_ends_of_a_published_trail(solver_name):
    input_mask, output_mask = SPECK32_9_ROUNDS_HULL_MASKS
    milp = MilpXorLinearModel(SpeckBlockCipher(number_of_rounds=9))
    trail = milp.find_lowest_weight_xor_linear_trail(
        fixed_values=speck_fixed_masks(32, 9, {0: input_mask, 9: output_mask}), solver_name=solver_name
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 15
    assert int(trail["components_values"]["plaintext"]["value"], 16) == input_mask
    assert int(trail["components_values"]["cipher_output_8_12_o"]["value"], 16) == output_mask


# Goal: with nothing fixed by the user, the search finds the published correlation weight of the best trail, for Speck
# with two block sizes (ARX), Simon (AND-rotation-XOR), PRESENT and RECTANGLE (SPN with a bit permutation) and SKINNY
# (AES-like SPN). Each solver gets the most rounds it searches within about a minute.
# PRESENT checks the masks through a permutation component: they used to vanish there, so that the best trail of
# PRESENT was found with weight 1, after a single active S-box, whatever the number of rounds.
# Data sources: Speck32, Speck48: Liu, Wang, Rijmen, ACNS 2016, Table 2, and Sun, Wang, Wang, ToSC 2021(1), Table 10;
# Simon32, PRESENT, RECTANGLE: Sun, Wang, Wang, ToSC 2021(1), Tables 9, 3 and 6; SKINNY-64: Beierle et al.,
# CRYPTO 2016, Table 7 (see published_results).
@pytest.mark.parametrize(
    "cipher, best_trail_weights, solver_name",
    [
        pytest.param(
            SpeckBlockCipher(number_of_rounds=4), SPECK32_BEST_LINEAR_TRAIL_WEIGHTS, "HIGHS_EXT", id="speck32-4-highs"
        ),
        pytest.param(
            SpeckBlockCipher(number_of_rounds=4), SPECK32_BEST_LINEAR_TRAIL_WEIGHTS, "SCIP_EXT", id="speck32-4-scip"
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=4),
            SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="speck48-4-highs",
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=3),
            SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="speck48-3-scip",
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=7), SIMON32_BEST_LINEAR_TRAIL_WEIGHTS, "HIGHS_EXT", id="simon32-7-highs"
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=7), SIMON32_BEST_LINEAR_TRAIL_WEIGHTS, "SCIP_EXT", id="simon32-7-scip"
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=3), PRESENT_BEST_LINEAR_TRAIL_WEIGHTS, "HIGHS_EXT", id="present-3-highs"
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4), PRESENT_BEST_LINEAR_TRAIL_WEIGHTS, "SCIP_EXT", id="present-4-scip"
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=3),
            RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="rectangle-3-highs",
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=5),
            RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="rectangle-5-scip",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=3),
            SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="skinny64-3-highs",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=3),
            SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="skinny64-3-scip",
        ),
    ],
)
def test_find_lowest_weight_xor_linear_trail_gives_the_published_best_weight(
    cipher, best_trail_weights, solver_name
):
    trail = MilpXorLinearModel(cipher).find_lowest_weight_xor_linear_trail(solver_name=solver_name)
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == best_trail_weights[cipher.number_of_rounds - 1]
