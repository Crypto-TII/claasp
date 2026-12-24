import pytest

from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_linear_model import MznXorLinearModel
from claasp.cipher_modules.models.cp.solvers import CHUFFED, CPSAT
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher
from claasp.name_mappings import SATISFIABLE, UNSATISFIABLE
from published_results import (
    PRESENT_18_ROUNDS_LINEAR_TRAIL,
    PRESENT_BEST_LINEAR_TRAIL_WEIGHTS,
    RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS,
    SIMON32_BEST_LINEAR_TRAIL_WEIGHTS,
    SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
    SPECK32_BEST_LINEAR_TRAIL_WEIGHTS,
    SPECK48_10_ROUNDS_LINEAR_TRAIL,
    SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
    fixed_round_inputs,
    speck_fixed_masks,
)

SOLVERS = [CHUFFED, CPSAT]


def test_and_xor_linear_probability_lat():
    simon = SimonBlockCipher()
    mzn = MznXorLinearModel(simon)

    assert mzn.and_xor_linear_probability_lat(2) == [2, 1, 0, 1, 0, 1, 0, -1]


def test_final_xor_linear_constraints():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    mzn.build_xor_linear_trail_model(-1)

    assert mzn.final_xor_linear_constraints(-1)[:-1] == [
        "solve:: int_search(p, smallest, indomain_min, complete) minimize sum(p);"
    ]


def test_find_all_xor_linear_trails_with_fixed_weight():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3)
    mzn = MznXorLinearModel(speck)
    trails = mzn.find_all_xor_linear_trails_with_fixed_weight(1, solve_external=False)

    assert len(trails) == 12
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)

    trails = mzn.find_all_xor_linear_trails_with_fixed_weight(1, solver_name=CHUFFED, solve_external=False)

    assert len(trails) == 12
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)


def test_find_all_xor_linear_trails_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3)
    mzn = MznXorLinearModel(speck)
    trails = mzn.find_all_xor_linear_trails_with_weight_at_most(0, 1, solve_external=False)

    assert len(trails) == 13
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)

    trails = mzn.find_all_xor_linear_trails_with_weight_at_most(0, 1, solver_name=CHUFFED, solve_external=False)

    assert len(trails) == 13
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)


def test_find_lowest_weight_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    trail = mzn.find_lowest_weight_xor_linear_trail(solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert eval(trail["components_values"]["cipher_output_3_12_o"]["value"]) >= 0
    assert trail["components_values"]["cipher_output_3_12_o"]["weight"] == 0
    assert trail["total_weight"] == "3.0"

    trail = mzn.find_lowest_weight_xor_linear_trail(solver_name=CHUFFED, solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["total_weight"] == "3.0"


def test_find_one_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    trail = mzn.find_one_xor_linear_trail(solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["components_values"]["plaintext"]["weight"] == 0
    assert eval(trail["components_values"]["plaintext"]["value"]) > 0
    assert trail["components_values"]["cipher_output_3_12_o"]["weight"] == 0
    assert eval(trail["components_values"]["cipher_output_3_12_o"]["value"]) >= 0
    assert eval(trail["total_weight"]) >= 0

    trail = mzn.find_one_xor_linear_trail(solver_name=CHUFFED, solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["components_values"]["plaintext"]["weight"] == 0
    assert eval(trail["components_values"]["plaintext"]["value"]) > 0
    assert eval(trail["total_weight"]) >= 0


def test_find_one_xor_linear_trail_with_fixed_weight():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    trail = mzn.find_one_xor_linear_trail(lower_bound=3, upper_bound=3, solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["model_type"] == "xor_linear_one_solution"
    assert trail["total_weight"] == "3.0"

    trail = mzn.find_one_xor_linear_trail(lower_bound=3, upper_bound=3, solver_name=CHUFFED, solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["model_type"] == "xor_linear_one_solution"
    assert trail["total_weight"] == "3.0"


def test_find_one_xor_linear_trail_with_fixed_weight_solve_with_api():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    trail = mzn.find_one_xor_linear_trail(lower_bound=3, upper_bound=3, solve_external=False, solve_with_API=True)

    assert isinstance(trail.statistics, dict)


def test_fix_variables_value_xor_linear_constraints():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    assert mzn.fix_variables_value_xor_linear_constraints(
        [set_fixed_variables("plaintext", "equal", list(range(4)), integer_to_bit_list(5, 4, "big"))]
    ) == ["constraint plaintext_o[0] = 0 /\\ plaintext_o[1] = 1 /\\ plaintext_o[2] = 0 /\\ plaintext_o[3] = 1;"]
    assert mzn.fix_variables_value_xor_linear_constraints(
        [set_fixed_variables("plaintext", "not_equal", list(range(4)), integer_to_bit_list(5, 4, "big"))]
    ) == ["constraint plaintext_o[0] != 0 \\/ plaintext_o[1] != 1 \\/ plaintext_o[2] != 0 \\/ plaintext_o[3] != 1;"]


def test_input_xor_linear_constraints():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    mzn = MznXorLinearModel(speck)
    declarations, constraints = mzn.input_xor_linear_constraints()

    assert declarations[0] == "array[0..31] of var 0..1: plaintext_o;"
    assert declarations[1] == "array[0..63] of var 0..1: key_o;"
    assert (
        declarations[2] == "array[0..6] of var "
        "{0, 1600, 900, 200, 1100, 400, 1300, 600, 1500, 800, 100, 1000, 300, 1200, 500, 1400, 700}: p;"
    )
    assert declarations[3] == "var int: weight = sum(p);"
    assert constraints == []

    fancy = FancyBlockCipher(number_of_rounds=4)
    mzn = MznXorLinearModel(fancy)
    declarations, constraints = mzn.input_xor_linear_constraints()

    assert declarations[0] == "array[0..23] of var 0..1: plaintext_o;"
    assert declarations[1] == "array[0..23] of var 0..1: key_o;"
    assert (
        declarations[2]
        == "array [1..5, 1..4] of int: and2inputs_LAT = array2d(1..5, 1..4, [0,0,0,0,0,0,1,100,0,1,1,100,1,0,1,100,1,1,1,100]);"
    )
    assert declarations[3] == "array[0..127] of var {0, 100, 200, 300, 400, 500, 600}: p;"
    assert constraints == []


# The tests below validate the model against published results, as the tests of the SAT model do, with the default
# solver Chuffed and with OR-Tools CP-SAT. CP is slower than SAT on some of these searches: when a solver does not end
# the case of the SAT tests within a minute, it gets a smaller case of the same paper (fewer rounds).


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
    trail = MznXorLinearModel(cipher).find_one_xor_linear_trail(
        fixed_values, lower_bound=weight, upper_bound=weight, solver_name=solver_name
    )
    assert trail["status"] == SATISFIABLE
    assert float(trail["total_weight"]) == weight
    trail = MznXorLinearModel(cipher).find_one_xor_linear_trail(
        fixed_values, upper_bound=weight - 1, solver_name=solver_name
    )
    assert trail["status"] == UNSATISFIABLE


# Goal: with nothing fixed by the user, the search finds the published correlation weight of the best trail, for Speck
# with two block sizes (ARX), Simon (AND-rotation-XOR), PRESENT and RECTANGLE (SPN with a bit permutation) and SKINNY
# (AES-like SPN). Each solver gets the most rounds it searches within about half a minute.
# Data sources: Speck32, Speck48: Liu, Wang, Rijmen, ACNS 2016, Table 2, and Sun, Wang, Wang, ToSC 2021(1), Table 10;
# Simon32, PRESENT, RECTANGLE: Sun, Wang, Wang, ToSC 2021(1), Tables 9, 3 and 6; SKINNY-64: Beierle et al.,
# CRYPTO 2016, Table 7 (see published_results).
@pytest.mark.parametrize(
    "cipher, best_trail_weights, solver_name",
    [
        pytest.param(
            SpeckBlockCipher(number_of_rounds=5), SPECK32_BEST_LINEAR_TRAIL_WEIGHTS, CHUFFED, id="speck32-5-chuffed"
        ),
        pytest.param(
            SpeckBlockCipher(number_of_rounds=5), SPECK32_BEST_LINEAR_TRAIL_WEIGHTS, CPSAT, id="speck32-5-cpsat"
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=4),
            SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
            CHUFFED,
            id="speck48-4-chuffed",
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=4),
            SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
            CPSAT,
            id="speck48-4-cpsat",
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=6), SIMON32_BEST_LINEAR_TRAIL_WEIGHTS, CHUFFED, id="simon32-6-chuffed"
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=6), SIMON32_BEST_LINEAR_TRAIL_WEIGHTS, CPSAT, id="simon32-6-cpsat"
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4), PRESENT_BEST_LINEAR_TRAIL_WEIGHTS, CHUFFED, id="present-4-chuffed"
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4), PRESENT_BEST_LINEAR_TRAIL_WEIGHTS, CPSAT, id="present-4-cpsat"
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=4),
            RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS,
            CHUFFED,
            id="rectangle-4-chuffed",
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=4), RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS, CPSAT, id="rectangle-4-cpsat"
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=5),
            SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
            CHUFFED,
            id="skinny64-5-chuffed",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=5),
            SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
            CPSAT,
            id="skinny64-5-cpsat",
        ),
    ],
)
def test_find_lowest_weight_xor_linear_trail_gives_the_published_best_weight(cipher, best_trail_weights, solver_name):
    trail = MznXorLinearModel(cipher).find_lowest_weight_xor_linear_trail(solver_name=solver_name)
    assert trail["status"] == SATISFIABLE
    assert float(trail["total_weight"]) == best_trail_weights[cipher.number_of_rounds - 1]
