import pytest

from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import (
    MznXorDifferentialModel,
    and_xor_differential_probability_ddt,
)
from claasp.cipher_modules.models.cp.solvers import CHUFFED, CPSAT
from claasp.cipher_modules.models.utils import set_fixed_variables
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, SATISFIABLE, UNSATISFIABLE
from published_results import (
    PRESENT_18_ROUNDS_DIFFERENTIAL_TRAIL,
    PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    SIMON32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    SKINNY64_7_ROUNDS_TRAIL,
    SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    SPECK32_10_ROUNDS_RELATED_KEY_TRAIL,
    SPECK32_13_ROUNDS_RELATED_KEY_TRAIL,
    SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014,
    SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    fixed_round_inputs,
    speck32_fixed_differences,
    speck32_related_key_fixed_values,
)

SOLVERS = [CHUFFED, CPSAT]


def test_and_xor_differential_probability_ddt():
    assert and_xor_differential_probability_ddt(2) == [4, 0, 2, 2, 2, 2, 2, 2]


def test_find_all_xor_differential_trails_with_fixed_weight():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=2)
    mzn = MznXorDifferentialModel(speck)
    trails = mzn.find_all_xor_differential_trails_with_fixed_weight(1, solver_name=CHUFFED, solve_external=True)

    assert len(trails) == 6
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)

    trails = mzn.find_all_xor_differential_trails_with_fixed_weight(1, solver_name=CHUFFED, solve_external=False)

    assert len(trails) == 6
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)


def test_solving_unsatisfiability():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
    mzn = MznXorDifferentialModel(speck)
    trails = mzn.find_one_xor_differential_trail(lower_bound=1, upper_bound=1, solver_name=CHUFFED, solve_external=True)

    assert trails["status"] == UNSATISFIABLE

    trails = mzn.find_one_xor_differential_trail(
        lower_bound=1, upper_bound=1, solver_name=CHUFFED, solve_external=False
    )

    assert trails["status"] == UNSATISFIABLE


def test_find_all_xor_differential_trails_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=2)
    mzn = MznXorDifferentialModel(speck)
    trails = mzn.find_all_xor_differential_trails_with_weight_at_most(1, 0, solver_name=CHUFFED, solve_external=True)

    assert len(trails) == 7
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)

    trails = mzn.find_all_xor_differential_trails_with_weight_at_most(1, 0, solver_name=CHUFFED, solve_external=False)

    assert len(trails) == 7
    assert all(trail["solver_status"] == "ALL_SOLUTIONS" for trail in trails)


def test_find_all_xor_differential_trails_with_weight_at_most_unsat_returns_empty_list():
    cipher = SboxCipher(bit_size=3, lookup_table=[0, 1, 2, 3, 4, 5, 6, 7])
    mzn = MznXorDifferentialModel(cipher)

    zero_weight_trails = mzn.find_all_xor_differential_trails_with_weight_at_most(
        0, 0, solver_name=CHUFFED, solve_external=False
    )
    assert len(zero_weight_trails) > 0
    assert all(t["total_weight"] == "0.0" for t in zero_weight_trails)

    trails = mzn.find_all_xor_differential_trails_with_weight_at_most(1, 1, solver_name=CHUFFED, solve_external=False)

    assert trails == []


def test_find_lowest_weight_xor_differential_trail():
    speck = SpeckBlockCipher(number_of_rounds=5)
    mzn = MznXorDifferentialModel(speck)
    trail = mzn.find_lowest_weight_xor_differential_trail(solver_name=CHUFFED, solve_external=True)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["total_weight"] == "9.0"
    assert int(trail["components_values"]["cipher_output_4_12"]["value"], base=16) >= 0
    assert trail["components_values"]["cipher_output_4_12"]["weight"] == 0

    trail = mzn.find_lowest_weight_xor_differential_trail(solver_name=CHUFFED, solve_external=True)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["total_weight"] == "9.0"
    assert int(trail["components_values"]["cipher_output_4_12"]["value"], base=16) >= 0
    assert trail["components_values"]["cipher_output_4_12"]["weight"] == 0

    trail = mzn.find_lowest_weight_xor_differential_trail(solver_name=CHUFFED, solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["total_weight"] == "9.0"
    assert int(trail["components_values"]["cipher_output_4_12"]["value"], base=16) >= 0
    assert trail["components_values"]["cipher_output_4_12"]["weight"] == 0


def test_find_one_xor_differential_trail():
    speck = SpeckBlockCipher(number_of_rounds=2)
    mzn = MznXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_one_xor_differential_trail([plaintext], solver_name=CHUFFED, solve_external=True)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r2"
    assert trail["model_type"] == "xor_differential_one_solution"
    assert int(trail["components_values"]["cipher_output_1_12"]["value"], base=16) >= 0
    assert trail["components_values"]["cipher_output_1_12"]["weight"] == 0
    assert float(trail["total_weight"]) >= 0

    trail = mzn.find_one_xor_differential_trail([plaintext], solver_name=CHUFFED, solve_external=False)

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r2"
    assert trail["model_type"] == "xor_differential_one_solution"
    assert int(trail["components_values"]["cipher_output_1_12"]["value"], base=16) >= 0
    assert trail["components_values"]["cipher_output_1_12"]["weight"] == 0
    assert float(trail["total_weight"]) >= 0


def test_find_one_xor_differential_trail_with_fixed_weight():
    speck = SpeckBlockCipher(number_of_rounds=5)
    mzn = MznXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    trail = mzn.find_one_xor_differential_trail(
        [plaintext], lower_bound=9, upper_bound=9, solver_name=CHUFFED, solve_external=True
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["model_type"] == "xor_differential_one_solution"
    assert int(trail["components_values"]["intermediate_output_0_5"]["value"], base=16) >= 0
    assert trail["components_values"]["intermediate_output_0_5"]["weight"] == 0
    assert int(trail["components_values"]["intermediate_output_1_11"]["value"], base=16) >= 0
    assert trail["components_values"]["intermediate_output_1_11"]["weight"] == 0
    assert int(trail["components_values"]["xor_3_8"]["value"], base=16) >= 0
    assert trail["components_values"]["xor_3_8"]["weight"] == 0
    assert trail["total_weight"] == "9.0"

    trail = mzn.find_one_xor_differential_trail(
        [plaintext], lower_bound=9, upper_bound=9, solver_name=CHUFFED, solve_external=False
    )

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["model_type"] == "xor_differential_one_solution"
    assert int(trail["components_values"]["intermediate_output_0_5"]["value"], base=16) >= 0
    assert trail["components_values"]["intermediate_output_0_5"]["weight"] == 0
    assert int(trail["components_values"]["intermediate_output_1_11"]["value"], base=16) >= 0
    assert trail["components_values"]["intermediate_output_1_11"]["weight"] == 0
    assert int(trail["components_values"]["xor_3_8"]["value"], base=16) >= 0
    assert trail["components_values"]["xor_3_8"]["weight"] == 0
    assert trail["total_weight"] == "9.0"


# The tests below validate the model against published results, as the tests of the SAT model do, with the default
# solver Chuffed and with OR-Tools CP-SAT. CP is slower than SAT on some of these searches: when a solver does not end
# the case of the SAT tests within a minute, it gets a smaller case of the same paper (fewer rounds).


def _zero_key(cipher):
    key_bit_size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_KEY)]
    return set_fixed_variables(INPUT_KEY, "equal", range(key_bit_size), (0,) * key_bit_size)


def _speck32_9_rounds_trail():
    return SpeckBlockCipher(number_of_rounds=9), speck32_fixed_differences(
        SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014, range(len(SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014))
    )


def _present_8_rounds_trail():
    present = PresentBlockCipher(number_of_rounds=8)
    return present, fixed_round_inputs(present, PRESENT_18_ROUNDS_DIFFERENTIAL_TRAIL[:9]) + [_zero_key(present)]


def _skinny64_7_rounds_trail():
    # the output of the last round is not fixed: its 4 active S-boxes still have weight 2 each at best
    skinny = SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=7)
    return skinny, fixed_round_inputs(skinny, SKINNY64_7_ROUNDS_TRAIL) + [_zero_key(skinny)]


# Goal: the model gives published trails, fixed round by round, the weight reported by the paper, and no lighter
# trail exists with the same differences.
# Data sources: Biryukov, Velichkov, CT-RSA 2014, extended version, Table 5 (SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014);
# Zhou, Zhang, Ding, Xiang, ToSC 2019(4), Table 8 (PRESENT_18_ROUNDS_DIFFERENTIAL_TRAIL, its first 8 rounds);
# Delaune et al., "SKINNY with Scalpel", ePrint 2020/1402, Table 5 (SKINNY64_7_ROUNDS_TRAIL).
@pytest.mark.parametrize("solver_name", SOLVERS)
@pytest.mark.parametrize(
    "published_trail, weight",
    [
        pytest.param(_speck32_9_rounds_trail, 31, id="speck32-9-rounds"),
        pytest.param(_present_8_rounds_trail, 36, id="present-8-rounds"),
        pytest.param(_skinny64_7_rounds_trail, 52, id="skinny64-7-rounds"),
    ],
)
def test_xor_differential_model_gives_the_weight_of_a_published_trail(published_trail, weight, solver_name):
    cipher, fixed_values = published_trail()
    trail = MznXorDifferentialModel(cipher).find_one_xor_differential_trail(
        fixed_values, lower_bound=weight, upper_bound=weight, solver_name=solver_name
    )
    assert trail["status"] == SATISFIABLE
    assert float(trail["total_weight"]) == weight
    trail = MznXorDifferentialModel(cipher).find_one_xor_differential_trail(
        fixed_values, upper_bound=weight - 1, solver_name=solver_name
    )
    assert trail["status"] == UNSATISFIABLE


# Goal: with nothing fixed by the user, the search finds the published weight of the best trail, for Speck with two
# block sizes (ARX), Simon (AND-rotation-XOR), PRESENT and RECTANGLE (SPN with a bit permutation) and SKINNY (AES-like
# SPN). Each solver gets the most rounds it searches within about half a minute. Simon is searched with CP-SAT only:
# Chuffed crashes (segmentation fault) on this Simon model on the x86_64 CI runner.
# Data sources: Speck32, Speck48: Biryukov, Velichkov, Le Corre, FSE 2016, through yaarx, and Sun, Wang, Wang,
# ToSC 2021(1), Table 10; Simon32, PRESENT, RECTANGLE: Sun, Wang, Wang, ToSC 2021(1), Tables 9, 3 and 6; SKINNY-64:
# Beierle et al., CRYPTO 2016, Table 7, and Delaune et al., ePrint 2020/1402, Tables 2 and 3 (see published_results).
@pytest.mark.parametrize(
    "cipher, best_trail_weights, solver_name",
    [
        pytest.param(
            SpeckBlockCipher(number_of_rounds=4),
            SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CHUFFED,
            id="speck32-4-chuffed",
        ),
        pytest.param(
            SpeckBlockCipher(number_of_rounds=5), SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS, CPSAT, id="speck32-5-cpsat"
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=3),
            SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CHUFFED,
            id="speck48-3-chuffed",
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=4),
            SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CPSAT,
            id="speck48-4-cpsat",
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=6), SIMON32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS, CPSAT, id="simon32-6-cpsat"
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4),
            PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CHUFFED,
            id="present-4-chuffed",
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4), PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS, CPSAT, id="present-4-cpsat"
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=4),
            RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CHUFFED,
            id="rectangle-4-chuffed",
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=5),
            RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CPSAT,
            id="rectangle-5-cpsat",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=5),
            SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CHUFFED,
            id="skinny64-5-chuffed",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=5),
            SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            CPSAT,
            id="skinny64-5-cpsat",
        ),
    ],
)
def test_find_lowest_weight_xor_differential_trail_gives_the_published_best_weight(
    cipher, best_trail_weights, solver_name
):
    trail = MznXorDifferentialModel(cipher).find_lowest_weight_xor_differential_trail(solver_name=solver_name)
    assert trail["status"] == SATISFIABLE
    assert float(trail["total_weight"]) == best_trail_weights[cipher.number_of_rounds - 1]


# Goal: the model accepts published related-key trails and gives them the weights reported by the paper, for the key
# schedule and for the rounds after the first one (see the SAT test of the same name for what is fixed and searched).
# Data source: Sadeghi, Rijmen, Bagheri, Designs, Codes and Cryptography 2021, Tables 9 and 12
# (SPECK32_10_ROUNDS_RELATED_KEY_TRAIL and SPECK32_13_ROUNDS_RELATED_KEY_TRAIL).
@pytest.mark.parametrize("solver_name", SOLVERS)
@pytest.mark.parametrize(
    "trail, first_round_weight",
    [
        pytest.param(SPECK32_10_ROUNDS_RELATED_KEY_TRAIL, 4, id="table-9-10-rounds"),
        pytest.param(SPECK32_13_ROUNDS_RELATED_KEY_TRAIL, 8, id="table-12-13-rounds"),
    ],
)
def test_xor_differential_model_gives_the_weights_of_a_published_speck32_related_key_trail(
    trail, first_round_weight, solver_name
):
    number_of_rounds = len(trail["round_keys"])
    mzn = MznXorDifferentialModel(SpeckBlockCipher(number_of_rounds=number_of_rounds))
    solution = mzn.find_lowest_weight_xor_differential_trail(
        fixed_values=speck32_related_key_fixed_values(trail, fix_every_round=True), solver_name=solver_name
    )
    assert solution["status"] == SATISFIABLE
    components_values = solution["components_values"]
    # in round r >= 1, modadd_r_2 gives the round key and modadd_r_7 the left word of the state
    key_weight = sum(float(components_values[f"modadd_{r}_2"]["weight"]) for r in range(1, number_of_rounds))
    data_weight = sum(float(components_values[f"modadd_{r}_7"]["weight"]) for r in range(1, number_of_rounds))
    assert key_weight == trail["key_weight"]
    assert data_weight == trail["data_weight"]
    assert float(components_values["modadd_0_1"]["weight"]) == first_round_weight


# Goal: the search finds the weight of a published related-key trail between its ends: no lighter trail joins them.
# Expected: the weight of the trail of the paper plus the lowest weight of its first round (see the test above).
# Data source: Sadeghi, Rijmen, Bagheri, Designs, Codes and Cryptography 2021, Table 9. The 13-round trail of Table 12
# is left out: neither solver ends its search within a minute.
@pytest.mark.parametrize("solver_name", SOLVERS)
def test_find_lowest_weight_xor_differential_trail_between_the_ends_of_a_published_speck32_related_key_trail(
    solver_name,
):
    trail = SPECK32_10_ROUNDS_RELATED_KEY_TRAIL
    mzn = MznXorDifferentialModel(SpeckBlockCipher(number_of_rounds=len(trail["round_keys"])))
    solution = mzn.find_lowest_weight_xor_differential_trail(
        fixed_values=speck32_related_key_fixed_values(trail, fix_every_round=False), solver_name=solver_name
    )
    assert solution["status"] == SATISFIABLE
    assert float(solution["total_weight"]) == trail["key_weight"] + trail["data_weight"] + 4
