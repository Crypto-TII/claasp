import json
import math
import os
from os import path, remove

import pytest

from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
from claasp.cipher_modules.models.sat.solvers import CADICAL_EXT, CRYPTOMINISAT_EXT, KISSAT_EXT
from claasp.cipher_modules.models.utils import (
    all_trails_file_name,
    best_trail_file_name,
    forecast_file_name,
    linear_checker_for_block_cipher_single_key,
    set_fixed_variables,
)
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import OPTIMAL_SOLUTION, SATISFIABLE, SATISFIED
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


def test_branch_xor_linear_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorLinearModel(speck)

    constraints = SatXorLinearModel.branch_xor_linear_constraints(sat.bit_bindings)

    assert constraints[0] == "-plaintext_0_o rot_0_0_0_i"
    assert constraints[1] == "plaintext_0_o -rot_0_0_0_i"
    assert constraints[2] == "-plaintext_1_o rot_0_0_1_i"
    assert constraints[-3] == "xor_2_10_14_o -cipher_output_2_12_30_i"
    assert constraints[-2] == "-xor_2_10_15_o cipher_output_2_12_31_i"
    assert constraints[-1] == "xor_2_10_15_o -cipher_output_2_12_31_i"


def test_find_all_xor_linear_trails_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
    sat = SatXorLinearModel(speck)
    key = set_fixed_variables("key", "not_equal", list(range(16)), [0] * 16)
    trails = sat.find_all_xor_linear_trails_with_weight_at_most(0, 3, fixed_values=[key])

    assert len(trails) == 73


def _read_all_trails_search_files(log_file_name):
    """Return the lines of the log of a search for all the trails, without timestamps, and the trails it saved."""
    try:
        with open(log_file_name) as f:
            log_lines = [line.split(" | ", 2)[2] for line in f.read().splitlines()]
        with open(all_trails_file_name(log_file_name)) as f:
            saved_trails = [json.loads(line) for line in f]
    finally:
        for file_name in (log_file_name, all_trails_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    return log_lines, saved_trails


# Goal: with log=True, each trail is written as soon as it is found: one line per run of the solver in the log and the
# whole trail on its own line of the .jsonl file. Without log, no file is written. The trails are the same.
def test_find_all_xor_linear_trails_with_fixed_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=3)
    log_file_name = f"{speck.id}__sat_find_all_xor_linear_trails_with_fixed_weight_1__{CRYPTOMINISAT_EXT}solver.log"
    trails_without_log = SatXorLinearModel(speck).find_all_xor_linear_trails_with_fixed_weight(1)
    assert os.listdir(tmp_path) == []
    try:
        trails = SatXorLinearModel(speck).find_all_xor_linear_trails_with_fixed_weight(1, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [trail["components_values"] for trail in trails] == [
        trail["components_values"] for trail in trails_without_log
    ]
    assert log_lines[0] == f"{speck.id} xor_linear search all trails s {CRYPTOMINISAT_EXT} o none f default wc =1"
    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == ["SAT wc =1 wg 1.00"] * 4 + ["UNSAT wc =1"]
    plaintext = trails[0]["components_values"]["plaintext"]["value"]
    ciphertext = trails[0]["components_values"]["cipher_output_2_12_o"]["value"]
    assert f" pt {plaintext} " in log_lines[1]
    assert log_lines[1].endswith(f" ct {ciphertext}")
    assert log_lines[-1] == "ALL (4 trails)"
    assert [trail["components_values"] for trail in saved_trails] == [trail["components_values"] for trail in trails]
    assert os.listdir(tmp_path) == []


def test_find_all_xor_linear_trails_with_weight_at_most_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
    key = set_fixed_variables("key", "not_equal", list(range(16)), [0] * 16)
    log_file_name = (
        f"{speck.id}__sat_find_all_xor_linear_trails_with_weight_at_most_3_min_weight_0__{CRYPTOMINISAT_EXT}solver.log"
    )
    try:
        trails = SatXorLinearModel(speck).find_all_xor_linear_trails_with_weight_at_most(
            0, 3, fixed_values=[key], log=True
        )
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert len(trails) == 73
    assert log_lines[0].endswith(" o none f key[0:16]!=0 wc >=0 <=3")
    # one log for all the weights, each followed by the run finding no other trail of that weight
    expected_runs = []
    for weight in range(4):
        number_of_trails = sum(1 for trail in trails if trail["total_weight"] == weight)
        expected_runs += [f"SAT wc ={weight} wg {weight}.00"] * number_of_trails + [f"UNSAT wc ={weight}"]
    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == expected_runs
    assert log_lines[-1] == "ALL (73 trails)"
    assert [trail["components_values"] for trail in saved_trails] == [trail["components_values"] for trail in trails]


def test_find_lowest_weight_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    sat = SatXorLinearModel(speck)
    trail = sat.find_lowest_weight_xor_linear_trail()

    # the best 4-round trail of Speck32 has correlation 2^-3 (see SPECK32_BEST_LINEAR_TRAIL_WEIGHTS)
    assert trail["total_weight"] == 3.0
    input_mask = bin(int(trail["components_values"]["plaintext"]["value"], 16))[2:].zfill(32)
    output_mask = bin(int(trail["components_values"]["cipher_output_3_12_o"]["value"], 16))[2:].zfill(32)

    corr = linear_checker_for_block_cipher_single_key(
        speck,
        input_mask,
        output_mask,
        number_of_samples=2**14,
        block_size=32,
        key_size=64,
        fixed_key=0,
        seed=None,
    )
    empirical_weight = abs(math.log(abs(corr), 2)) if corr != 0 else float("inf")
    theoretical_weight = float(trail["total_weight"])
    assert math.isfinite(empirical_weight)
    # With only 4096 samples this is noisy; enforce a soft upper bound vs. theory.
    assert empirical_weight <= theoretical_weight + 2.0


# Goal: the model gives a trail of the literature, fixed round by round, the correlation reported by the paper.
# Data source: Liu, Wang, Rijmen, "Automatic Search of Linear Trails in ARX with Applications to SPECK and Chaskey",
# ACNS 2016, Tables 2 and 3 (SPECK48_10_ROUNDS_LINEAR_TRAIL).
def test_xor_linear_model_gives_the_weight_of_a_speck48_trail_of_the_literature():
    speck = SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=10)
    fixed_values = speck_fixed_masks(48, 10, dict(enumerate(SPECK48_10_ROUNDS_LINEAR_TRAIL)))

    trail = SatXorLinearModel(speck).find_one_xor_linear_trail(
        fixed_values, lower_bound=22, upper_bound=22, solver_name=CADICAL_EXT
    )
    assert trail["status"] == SATISFIABLE
    trail = SatXorLinearModel(speck).find_one_xor_linear_trail(fixed_values, upper_bound=21, solver_name=CADICAL_EXT)
    assert trail["status"] == "UNSATISFIABLE"


# Goal: the model gives a trail of the literature of an SPN cipher, fixed round by round, the correlation reported by
# the paper.
# Data source: Zhou, Zhang, Ding, Xiang, ToSC 2019(4), Table 9 (PRESENT_18_ROUNDS_LINEAR_TRAIL, its first 8 rounds).
def test_xor_linear_model_gives_the_weight_of_a_present_trail_of_the_literature():
    present = PresentBlockCipher(number_of_rounds=8)
    fixed_values = fixed_round_inputs(present, PRESENT_18_ROUNDS_LINEAR_TRAIL[:9])

    trail = SatXorLinearModel(present).find_one_xor_linear_trail(
        fixed_values, lower_bound=15, upper_bound=15, solver_name=CADICAL_EXT
    )
    assert trail["status"] == SATISFIABLE
    trail = SatXorLinearModel(present).find_one_xor_linear_trail(fixed_values, upper_bound=14, solver_name=CADICAL_EXT)
    assert trail["status"] == "UNSATISFIABLE"


# Goal: the searches from below, from above and with Matsui bounds find the correlation of the best trail of the
# literature between two given masks.
# Data source: Liu, Wang, Rijmen, ACNS 2016, Table 6 (SPECK32_9_ROUNDS_HULL_MASKS) and, for the Matsui bounds, Table 2
# (SPECK32_BEST_LINEAR_TRAIL_WEIGHTS).
@pytest.mark.parametrize("search", ["below", "above", "matsui"])
def test_find_lowest_weight_xor_linear_trail_between_the_ends_of_a_trail_of_the_literature(search):
    input_mask, output_mask = SPECK32_9_ROUNDS_HULL_MASKS
    fixed_values = speck_fixed_masks(32, 9, {0: input_mask, 9: output_mask})
    sat = SatXorLinearModel(SpeckBlockCipher(number_of_rounds=9))

    if search == "matsui":
        trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds(
            SPECK32_BEST_LINEAR_TRAIL_WEIGHTS, fixed_values=fixed_values, solver_name=KISSAT_EXT
        )
    else:
        trail = sat.find_lowest_weight_xor_linear_trail(
            fixed_values=fixed_values, solver_name=KISSAT_EXT, search_from=search
        )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 15
    assert int(trail["components_values"]["plaintext"]["value"], 16) == input_mask
    assert int(trail["components_values"]["cipher_output_8_12_o"]["value"], 16) == output_mask


# Goal: with nothing fixed by the user, the searches from below, from above and with Matsui bounds find the correlation
# of the best trail of the literature, for Speck with two block sizes (ARX), Simon (AND-rotation-XOR), PRESENT and
# RECTANGLE (SPN with a bit permutation) and SKINNY (AES-like SPN).
# Data sources (expected correlation weights and Matsui bounds):
# - Speck32, Speck48: Liu, Wang, Rijmen, ACNS 2016, Table 2 (SPECK32_BEST_LINEAR_TRAIL_WEIGHTS and
#   SPECK48_BEST_LINEAR_TRAIL_WEIGHTS);
# - Simon32, PRESENT, RECTANGLE: Sun, Wang, Wang, ToSC 2021(1), Tables 9, 3 and 6; Simon32 also in Kolbl, Leander,
#   Tiessen, CRYPTO 2015, Table 1 (as squared correlations);
# - SKINNY-64: Beierle et al., CRYPTO 2016, Table 7 (the lowest number of linear active S-boxes, see
#   SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS).
@pytest.mark.parametrize("search", ["below", "above", "matsui"])
@pytest.mark.parametrize(
    "cipher, best_trail_weights",
    [
        pytest.param(SpeckBlockCipher(number_of_rounds=6), SPECK32_BEST_LINEAR_TRAIL_WEIGHTS, id="speck32-6-rounds"),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=5),
            SPECK48_BEST_LINEAR_TRAIL_WEIGHTS,
            id="speck48-5-rounds",
        ),
        pytest.param(SimonBlockCipher(number_of_rounds=7), SIMON32_BEST_LINEAR_TRAIL_WEIGHTS, id="simon32-7-rounds"),
        pytest.param(PresentBlockCipher(number_of_rounds=4), PRESENT_BEST_LINEAR_TRAIL_WEIGHTS, id="present-4-rounds"),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=5),
            RECTANGLE_BEST_LINEAR_TRAIL_WEIGHTS,
            id="rectangle-5-rounds",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=5),
            SKINNY64_BEST_LINEAR_TRAIL_WEIGHTS,
            id="skinny64-5-rounds",
        ),
    ],
)
def test_find_lowest_weight_xor_linear_trail_gives_the_best_weight_of_the_literature(
    cipher, best_trail_weights, search
):
    sat = SatXorLinearModel(cipher)

    if search == "matsui":
        trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds(
            best_trail_weights[: cipher.number_of_rounds - 1], solver_name=KISSAT_EXT
        )
    else:
        trail = sat.find_lowest_weight_xor_linear_trail(solver_name=KISSAT_EXT, search_from=search)
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == best_trail_weights[cipher.number_of_rounds - 1]


def test_find_lowest_weight_xor_linear_trail_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    sat = SatXorLinearModel(speck)
    start_weight = 1
    lowest_weight = 3
    log_file_name = f"{speck.id}__sat_find_lowest_weight_xor_linear_trail_from_below__{CRYPTOMINISAT_EXT}solver.log"
    try:
        trail = sat.find_lowest_weight_xor_linear_trail(start_weight=start_weight, log=True)
        with open(log_file_name) as f:
            log_content = f.read()
        forecast_left = path.exists(forecast_file_name(log_file_name))
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name), best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()

    # a line describing the search, one line per searched weight, then the conclusion
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} xor_linear search from below s {CRYPTOMINISAT_EXT} o none f default "
        f"start {start_weight}"
    )
    steps = [line.split(" | ")[2] for line in log_lines[1:-1]]
    # every weight from start_weight to lowest_weight - 1, and only those, is reported as UNSATISFIABLE, in order
    assert [step.split(" ")[:3] for step in steps] == [
        ["UNSAT", "wc", f"<={weight}"] for weight in range(start_weight, lowest_weight)
    ] + [["SAT", "wc", f"<={lowest_weight}"]]
    # the expected time of the next weight follows every UNSATISFIABLE step except the first one
    assert [" next <=" in step for step in steps] == [False] + [True] * (lowest_weight - start_weight - 1) + [False]
    assert f" wg {lowest_weight}.00 t " in steps[-1]

    # the conclusion proves the lowest weight and gives the returned trail
    plaintext = trail["components_values"]["plaintext"]["value"]
    assert log_lines[-1].split(" | ")[2].startswith(
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} "
    )
    # the estimates of the next weights are removed when the search ends
    assert not forecast_left


def test_find_lowest_weight_xor_linear_trail_from_above():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    sat = SatXorLinearModel(speck)
    trail = sat.find_lowest_weight_xor_linear_trail(search_from="above")

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 3.0
    assert trail["test_name"] == "find_lowest_weight_xor_linear_trail"
    # start_weight is an upper bound for the lowest weight
    trail = sat.find_lowest_weight_xor_linear_trail(search_from="above", start_weight=6)
    assert trail["total_weight"] == 3.0
    trail = sat.find_lowest_weight_xor_linear_trail(search_from="above", start_weight=2)
    assert trail["status"] == "UNSATISFIABLE"


def test_find_lowest_weight_xor_linear_trail_with_wrong_search_from():
    sat = SatXorLinearModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="search_from"):
        sat.find_lowest_weight_xor_linear_trail(search_from="middle")


def test_find_lowest_weight_xor_linear_trail_from_above_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    sat = SatXorLinearModel(speck)
    lowest_weight = 3
    log_file_name = f"{speck.id}__sat_find_lowest_weight_xor_linear_trail_from_above__{CRYPTOMINISAT_EXT}solver.log"
    try:
        trail = sat.find_lowest_weight_xor_linear_trail(search_from="above", log=True)
        with open(log_file_name) as f:
            log_content = f.read()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} xor_linear search from above s {CRYPTOMINISAT_EXT} o none f default"
    )
    unsat_lines = [line for line in log_lines if " | UNSAT " in line]
    assert len(unsat_lines) == 1
    assert f" | UNSAT wc <={lowest_weight - 1} t " in unsat_lines[0]
    assert log_lines[-2] == unsat_lines[0]
    assert " | SAT wc " in log_lines[-3]
    assert f" wg {lowest_weight}.00 t " in log_lines[-3]
    plaintext = trail["components_values"]["plaintext"]["value"]
    ciphertext = trail["components_values"]["cipher_output_3_12_o"]["value"]
    # the input, the key masks and the output mask of the trail come last
    assert f" pt {plaintext} " in log_lines[-3]
    assert log_lines[-3].endswith(f" ct {ciphertext}")
    conclusion = log_lines[-1].split(" | ")[2]
    assert conclusion.startswith(f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} ")
    assert conclusion.endswith(f" ct {ciphertext}")


# Goal: the search stops as soon as it finds a trail of weight at most end_weight. With end_weight 0, it is the search
# from above of find_lowest_weight_xor_linear_trail, tested with it.
def test_find_xor_linear_trail_down_to_weight():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    sat = SatXorLinearModel(speck)

    trail = sat.find_xor_linear_trail_down_to_weight(6)
    assert trail["status"] == SATISFIABLE
    assert 3 <= trail["total_weight"] <= 6
    assert trail["test_name"] == "find_xor_linear_trail_down_to_weight"


def test_find_one_xor_linear_trail():
    speck = SpeckBlockCipher(number_of_rounds=4)
    sat = SatXorLinearModel(speck)
    trail = sat.find_one_xor_linear_trail()

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["model_type"] == "xor_linear"
    assert trail["status"] == "SATISFIABLE"


def test_find_one_xor_linear_trail_with_fixed_weight():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorLinearModel(speck)
    result = sat.find_one_xor_linear_trail(lower_bound=7, upper_bound=7)

    assert result["total_weight"] == 7.0


def test_fix_variables_value_xor_linear_constraints():
    fixed_variables = [
        {
            "component_id": "plaintext",
            "constraint_type": "equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 0, 1, 1],
        },
        {
            "component_id": "ciphertext",
            "constraint_type": "not_equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 1, 1, 0],
        },
    ]
    constraints = SatXorLinearModel.fix_variables_value_xor_linear_constraints(fixed_variables)

    assert constraints == [
        "plaintext_0_o",
        "-plaintext_1_o",
        "plaintext_2_o",
        "plaintext_3_o",
        "-ciphertext_0_o -ciphertext_1_o -ciphertext_2_o ciphertext_3_o",
    ]


# Goal: the search with Matsui bounds finds the same optimum as the plain search and only adds weight constraints
# to the unchanged propagation model.
@pytest.mark.parametrize(
    "cipher, matsui_bounds, lowest_weight",
    [
        (PresentBlockCipher(number_of_rounds=4), [1, 2, 4], 6),
        (SpeckBlockCipher(number_of_rounds=7), [0, 0, 1, 3, 5, 7], 9),
        (SimonBlockCipher(number_of_rounds=6), [0, 1, 2, 3, 4], 6),
    ],
)
def test_find_lowest_weight_xor_linear_trail_with_matsui_bounds(cipher, matsui_bounds, lowest_weight):
    plain = SatXorLinearModel(cipher).find_lowest_weight_xor_linear_trail(solver_name=KISSAT_EXT)
    sat = SatXorLinearModel(cipher)
    trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds(matsui_bounds, solver_name=KISSAT_EXT)
    assert plain["total_weight"] == trail["total_weight"] == lowest_weight
    assert trail["status"] == SATISFIABLE
    assert trail["test_name"] == "find_lowest_weight_xor_linear_trail_with_matsui_bounds"

    # the model is the unchanged propagation model plus the new weight constraints only
    reference = SatXorLinearModel(cipher)
    reference.build_xor_linear_trail_model()
    number_of_propagation_constraints = len(reference.model_constraints)
    assert sat.model_constraints[:number_of_propagation_constraints] == reference.model_constraints
    new_variables = sat._variables_list[len(reference._variables_list) :]
    assert sat._variables_list[: len(reference._variables_list)] == reference._variables_list
    assert new_variables
    assert all(variable.startswith("matsui_") for variable in new_variables)


# Goal: the search starting from a given weight still finds the optimum and writes the solver log file.
def test_find_lowest_weight_xor_linear_trail_with_matsui_bounds_start_weight_and_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=7)
    sat = SatXorLinearModel(speck)
    log_file_name = f"{speck.id}__sat_find_lowest_weight_xor_linear_trail_with_matsui_bounds__{KISSAT_EXT}solver.log"
    try:
        trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds(
            [0, 0, 1, 3, 5, 7], solver_name=KISSAT_EXT, start_weight=8, log=True
        )
        assert trail["total_weight"] == 9
        assert path.exists(log_file_name)
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)


# Goal: the weight variables of the linear model are correctly grouped by round, also when the key schedule is
# removed, and a mismatch with the model raises an error.
def test_hw_variables_by_round_xor_linear():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorLinearModel(speck)
    sat.build_xor_linear_trail_model()
    hw_variables_by_round = sat._hw_variables_by_round()
    assert [len(round_variables) for round_variables in hw_variables_by_round] == [16, 16, 16]
    assert all(variable.startswith("hw_modadd_0_") for variable in hw_variables_by_round[0])
    assert all(variable.startswith("hw_modadd_2_") for variable in hw_variables_by_round[2])
    # the model must contain the weight variables of its components
    sat._variables_list.append("hw_extra")
    with pytest.raises(ValueError, match="do not match"):
        sat._hw_variables_by_round()


# Goal: the documented round-by-round loop, feeding each optimum as the next Matsui bound, gives the lowest weights
# found by the classical search.
@pytest.mark.parametrize(
    "cipher_class, lowest_weights",
    [
        (PresentBlockCipher, [1, 2, 4, 6, 8, 10]),
        (SpeckBlockCipher, [0, 0, 1, 3, 5, 7, 9]),
    ],
)
def test_find_lowest_weight_xor_linear_trail_with_matsui_bounds_round_by_round(cipher_class, lowest_weights):
    matsui_bounds = []
    for number_of_rounds in range(1, len(lowest_weights) + 1):
        sat = SatXorLinearModel(cipher_class(number_of_rounds=number_of_rounds))
        trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds(matsui_bounds, solver_name=KISSAT_EXT)
        matsui_bounds.append(int(trail["total_weight"]))
    assert matsui_bounds == lowest_weights


def test_get_xor_linear_trail_checker_has_no_key_mask():
    pytest.importorskip("pycryptosat")
    # the round keys are independent, so the key is not an input of the model
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
    has_trail = SatXorLinearModel(speck).get_xor_linear_trail_checker()
    with pytest.raises(ValueError, match="unknown component"):
        has_trail({"key": 1})


def _cut_off_at_call(monkeypatch, model, call):
    """Make the ``call``-th call of ``model.solve`` (counted from 1) give a run cut off: UNKNOWN, with no trail."""
    solve = model.solve
    calls = []

    def solve_cut_off(*args, **kwargs):
        calls.append(kwargs)
        solution = solve(*args, **kwargs)
        if len(calls) == call:
            solution.update(status="UNKNOWN", unknown_reason="timeout", components_values={}, total_weight=None)
        return solution

    monkeypatch.setattr(model, "solve", solve_cut_off)
    return calls


# Goal: with a cut-off time long enough, the search is the exact search from above and proves the lowest weight; when
# a run is cut off, it returns the best trail found, not proved to have the lowest weight.
def test_search_xor_linear_trail_down_to_weight(monkeypatch):
    sat = SatXorLinearModel(SpeckBlockCipher(number_of_rounds=4))
    trail = sat.search_xor_linear_trail_down_to_weight(0, 60, solver_name=KISSAT_EXT)
    assert (trail["status"], trail["solver_status"], trail["total_weight"]) == (SATISFIABLE, OPTIMAL_SOLUTION, 3.0)
    assert trail["test_name"] == "search_xor_linear_trail_down_to_weight"

    calls = _cut_off_at_call(monkeypatch, sat, 2)
    trail = sat.search_xor_linear_trail_down_to_weight(0, 60, solver_name=KISSAT_EXT, start_weight=10)
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert 3 <= trail["total_weight"] <= 10
    assert len(calls) == 2
    assert all(kwargs["timeout_in_seconds"] == 60 and kwargs["allow_unknown"] for kwargs in calls)
