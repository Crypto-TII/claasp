import pytest

from claasp.cipher_modules.models.milp.milp_models.milp_xor_differential_model import MilpXorDifferentialModel
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.tea_block_cipher import TeaBlockCipher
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
    SPECK32_9_ROUNDS_BEST_TRAIL,
    SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014,
    SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
    fixed_round_inputs,
    speck32_fixed_differences,
    speck32_related_key_fixed_values,
)

SOLVERS = ["HIGHS_EXT", "SCIP_EXT"]


def test_find_all_xor_differential_trails_with_fixed_weight():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trails = milp.find_all_xor_differential_trails_with_fixed_weight(1)

    assert len(trails) == 6
    for trail in trails:
        assert str(trail["cipher"]) == "speck_p8_k16_o8_r2"
        assert trail["total_weight"] == 1.0
        assert int(trail["components_values"][INPUT_PLAINTEXT]["value"], base=16) > 0
        assert int(trail["components_values"][INPUT_KEY]["value"], base=16) == 0
        assert int(trail["components_values"]["modadd_0_1"]["value"], base=16) >= 0
        assert trail["components_values"]["modadd_0_1"]["weight"] >= 0.0
        assert int(trail["components_values"]["intermediate_output_0_6"]["value"], base=16) >= 0
        assert trail["components_values"]["intermediate_output_0_6"]["weight"] == 0


def test_find_all_xor_differential_trails_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trails = milp.find_all_xor_differential_trails_with_weight_at_most(1, 0)
    assert len(trails) == 7
    for trail in trails:
        assert 0.0 <= trail["total_weight"] <= 1.0


def test_find_lowest_weight_xor_differential_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trail = milp.find_lowest_weight_xor_differential_trail()
    assert trail["total_weight"] == 1.0

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck, n_window_heuristic=3)
    trail = milp.find_lowest_weight_xor_differential_trail()
    assert trail["total_weight"] == 1.0

    present = PresentBlockCipher(number_of_rounds=2)
    milp = MilpXorDifferentialModel(present)
    trail = milp.find_lowest_weight_xor_differential_trail()
    assert trail["total_weight"] == 4.0


def test_find_one_xor_differential_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trail = milp.find_one_xor_differential_trail()
    assert trail["total_weight"] >= 1.0

    tea = TeaBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
    milp = MilpXorDifferentialModel(tea)
    trail = milp.find_one_xor_differential_trail()
    assert trail["total_weight"] >= 0.0

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trail = milp.find_one_xor_differential_trail()
    assert trail["total_weight"] >= 0.0


def test_find_one_xor_differential_trail_with_fixed_weight():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trail = milp.find_one_xor_differential_trail(lower_bound=5, upper_bound=5)
    assert trail["total_weight"] == 5.0

    tea = TeaBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
    milp = MilpXorDifferentialModel(tea)
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(32), bit_values=[0] * 32
    )
    round_0_output = set_fixed_variables(
        "intermediate_output_0_15", "equal", list(range(16)), integer_to_bit_list(0x0084, 16, "big")
    )
    cipher_output = set_fixed_variables(
        "cipher_output_1_16", "equal", list(range(16)), integer_to_bit_list(0x404A, 16, "big")
    )
    trail = milp.find_one_xor_differential_trail(
        fixed_values=[key, round_0_output, cipher_output], lower_bound=15, upper_bound=15
    )
    assert trail["total_weight"] == 15.0
    #
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    round_0_output = set_fixed_variables(
        "intermediate_output_0_6", "equal", list(range(16)), integer_to_bit_list(0x10001000, 16, "big")
    )
    cipher_output = set_fixed_variables(
        "cipher_output_1_12", "equal", list(range(16)), integer_to_bit_list(0x70203020, 16, "big")
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="not_equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    trail = milp.find_one_xor_differential_trail(
        fixed_values=[key, round_0_output, cipher_output], lower_bound=5, upper_bound=5
    )
    assert trail["total_weight"] == 5.0


def test_find_one_xor_differential_trail_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    trail = MilpXorDifferentialModel(speck).find_one_xor_differential_trail(upper_bound=5)
    assert 0.0 <= trail["total_weight"] <= 5.0

    trail = MilpXorDifferentialModel(speck).find_one_xor_differential_trail(lower_bound=3, upper_bound=5)
    assert 3.0 <= trail["total_weight"] <= 5.0


def test_find_one_xor_differential_trail_with_weight_at_least():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    trail = MilpXorDifferentialModel(speck).find_one_xor_differential_trail(lower_bound=3)
    assert trail["total_weight"] >= 3.0


def test_find_one_xor_differential_trail_rejects_invalid_bounds():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    with pytest.raises(ValueError, match="lower_bound must be <= upper_bound"):
        milp.find_one_xor_differential_trail(lower_bound=6, upper_bound=5)


# The tests below validate the model against published results, as the tests of the SAT model do, with the solvers
# HiGHS and SCIP. MILP is much slower than SAT on these searches: when a solver takes more than about a minute on the
# case of the SAT tests, it gets a smaller case of the same paper (fewer rounds). The cases with no smaller published
# counterpart (the searches between the ends of a published trail) are kept as they are.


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
    trail = MilpXorDifferentialModel(cipher).find_one_xor_differential_trail(
        fixed_values, lower_bound=weight, upper_bound=weight, solver_name=solver_name
    )
    assert trail["status"] == SATISFIABLE
    trail = MilpXorDifferentialModel(cipher).find_one_xor_differential_trail(
        fixed_values, upper_bound=weight - 1, solver_name=solver_name
    )
    assert trail["status"] == UNSATISFIABLE


# Goal: the search finds the weight of the best published trail between its input and output differences.
# Data source: Biryukov, Velichkov, Le Corre, FSE 2016, through the authors' tool yaarx (SPECK32_9_ROUNDS_BEST_TRAIL).
# No shorter published trail gives its differences: HiGHS takes about a minute.
@pytest.mark.parametrize("solver_name", SOLVERS)
def test_find_lowest_weight_xor_differential_trail_between_the_ends_of_a_published_trail(solver_name):
    states = SPECK32_9_ROUNDS_BEST_TRAIL
    milp = MilpXorDifferentialModel(SpeckBlockCipher(number_of_rounds=9))
    trail = milp.find_lowest_weight_xor_differential_trail(
        fixed_values=speck32_fixed_differences(states, (0, len(states) - 1)), solver_name=solver_name
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 30
    assert int(trail["components_values"]["plaintext"]["value"], 16) == states[0]
    assert int(trail["components_values"]["cipher_output_8_12"]["value"], 16) == states[-1]


# Goal: with nothing fixed by the user, the search finds the published weight of the best trail, for Speck with two
# block sizes (ARX), Simon (AND-rotation-XOR), PRESENT and RECTANGLE (SPN with a bit permutation) and SKINNY (AES-like
# SPN). Each solver gets the most rounds it searches within about a minute.
# Data sources: Speck32, Speck48: Biryukov, Velichkov, Le Corre, FSE 2016, through yaarx, and Sun, Wang, Wang,
# ToSC 2021(1), Table 10; Simon32, PRESENT, RECTANGLE: Sun, Wang, Wang, ToSC 2021(1), Tables 9, 3 and 6; SKINNY-64:
# Beierle et al., CRYPTO 2016, Table 7, and Delaune et al., ePrint 2020/1402, Tables 2 and 3 (see published_results).
@pytest.mark.parametrize(
    "cipher, best_trail_weights, solver_name",
    [
        pytest.param(
            SpeckBlockCipher(number_of_rounds=4),
            SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="speck32-4-highs",
        ),
        pytest.param(
            SpeckBlockCipher(number_of_rounds=4),
            SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="speck32-4-scip",
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=3),
            SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="speck48-3-highs",
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=4),
            SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="speck48-4-scip",
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=7),
            SIMON32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="simon32-7-highs",
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=7),
            SIMON32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="simon32-7-scip",
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=3),
            PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="present-3-highs",
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4),
            PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="present-4-scip",
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=5),
            RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="rectangle-5-highs",
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=5),
            RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="rectangle-5-scip",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=4),
            SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "HIGHS_EXT",
            id="skinny64-4-highs",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=4),
            SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            "SCIP_EXT",
            id="skinny64-4-scip",
        ),
    ],
)
def test_find_lowest_weight_xor_differential_trail_gives_the_published_best_weight(
    cipher, best_trail_weights, solver_name
):
    trail = MilpXorDifferentialModel(cipher).find_lowest_weight_xor_differential_trail(solver_name=solver_name)
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == best_trail_weights[cipher.number_of_rounds - 1]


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
    milp = MilpXorDifferentialModel(SpeckBlockCipher(number_of_rounds=number_of_rounds))
    solution = milp.find_lowest_weight_xor_differential_trail(
        fixed_values=speck32_related_key_fixed_values(trail, fix_every_round=True), solver_name=solver_name
    )
    assert solution["status"] == SATISFIABLE
    components_values = solution["components_values"]
    # in round r >= 1, modadd_r_2 gives the round key and modadd_r_7 the left word of the state
    key_weight = sum(components_values[f"modadd_{r}_2"]["weight"] for r in range(1, number_of_rounds))
    data_weight = sum(components_values[f"modadd_{r}_7"]["weight"] for r in range(1, number_of_rounds))
    assert key_weight == trail["key_weight"]
    assert data_weight == trail["data_weight"]
    assert components_values["modadd_0_1"]["weight"] == first_round_weight


# Goal: the search finds the weight of a published related-key trail between its ends: no lighter trail joins them.
# Expected: the weight of the trail of the paper plus the lowest weight of its first round (see the test above).
# Data source: Sadeghi, Rijmen, Bagheri, Designs, Codes and Cryptography 2021, Table 9, the shortest of the trails of
# the paper: SCIP takes about two minutes. The 13-round trail of Table 12 is left out: neither solver finds its weight
# within five minutes.
@pytest.mark.parametrize("solver_name", SOLVERS)
def test_find_lowest_weight_xor_differential_trail_between_the_ends_of_a_published_speck32_related_key_trail(
    solver_name,
):
    trail = SPECK32_10_ROUNDS_RELATED_KEY_TRAIL
    milp = MilpXorDifferentialModel(SpeckBlockCipher(number_of_rounds=len(trail["round_keys"])))
    solution = milp.find_lowest_weight_xor_differential_trail(
        fixed_values=speck32_related_key_fixed_values(trail, fix_every_round=False), solver_name=solver_name
    )
    assert solution["status"] == SATISFIABLE
    assert solution["total_weight"] == trail["key_weight"] + trail["data_weight"] + 4
