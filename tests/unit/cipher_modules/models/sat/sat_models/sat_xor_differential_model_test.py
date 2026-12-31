import json
import os
import shutil
from os import path, remove

import numpy as np
import pytest

from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.sat.solvers import (
    CADICAL_EXT,
    CRYPTOMINISAT,
    CRYPTOMINISAT_EXT,
    KISSAT_EXT,
    MALLOB_EXT,
    PARKISSAT_EXT,
)
from claasp.cipher_modules.models.solver_errors import SolverCrashedError, SolverInconclusiveError
from claasp.cipher_modules.models.utils import (
    all_trails_file_name,
    best_trail_file_name,
    forecast_file_name,
    set_fixed_variables,
)
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
from claasp.components.modadd_component import ModAdd
from claasp.name_mappings import (
    INPUT_KEY,
    INPUT_PLAINTEXT,
    OPTIMAL_SOLUTION,
    SATISFIABLE,
    SATISFIED,
    UNKNOWN,
    UNSATISFIABLE,
    XOR_DIFFERENTIAL,
)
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

requires_mallob = pytest.mark.skipif(shutil.which("mallob") is None, reason="Mallob not available in PATH")


def count_sequences_of_ones(data, full_window_size):
    count = 0
    for entry in data:
        for binary_str in entry.values():
            binary_str = binary_str[2:]  # Remove the '0b' prefix
            sequences = binary_str.split("0")
            for seq in sequences:
                if len(seq) >= full_window_size:
                    count += len(seq) - full_window_size + 1  # Count overlapping sequences
    return count


def binary_list_to_int(binary_list):
    result = 0
    for bit in binary_list:
        result = (result << 1) | bit
    return result


def extract_bits_from_hex(hex_value, bit_positions):
    hex_value = int(f"{hex_value}", 16)
    bin_values = []

    last_bit_position = bit_positions[-1]
    for bit_position in bit_positions:
        bit_value = 1 & (hex_value >> (last_bit_position - bit_position))
        bin_values.append(bit_value)
    extracted_value = binary_list_to_int(bin_values)

    return extracted_value


def compute_modadd_xor(modadd_objects, component_values):
    result = []
    for modadd in modadd_objects:
        modadd_id = modadd.id
        input_id_links = modadd.input_id_links
        input_bit_positions = modadd.input_bit_positions

        # Get the output value of the MODADD component
        output_value = component_values[modadd_id]["value"]

        # Initialize the XOR result with the output value
        xor_result = int(f"{output_value}", 16)

        # XOR all input values based on bit positions
        for input_id, bit_positions in zip(input_id_links, input_bit_positions):
            input_value = component_values[input_id]["value"]

            extracted_bits_number = extract_bits_from_hex(input_value, bit_positions)
            xor_result ^= extracted_bits_number

        result.append({f"{modadd_id}": bin(xor_result)})
    return result


speck_5rounds = SpeckBlockCipher(number_of_rounds=5)
speck_4rounds = SpeckBlockCipher(number_of_rounds=4)


def test_find_all_xor_differential_trails_with_fixed_weight():
    sat = SatXorDifferentialModel(speck_5rounds)
    sat.window_size_weight_pr_vars = 1

    assert int(sat.find_all_xor_differential_trails_with_fixed_weight(9)[0]["total_weight"]) == 9


def test_find_all_xor_differential_trails_with_weight_at_most():
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck)
    trails = sat.find_all_xor_differential_trails_with_weight_at_most(10, 9)

    assert len(trails) == 28


def test_find_all_xor_differential_trails_with_weight_at_most_accepts_default_min_weight_and_no_crash():
    """Test that single-argument call finds all trails 'at most' that weight (min_weight=0 by default)."""
    cipher = SboxCipher(bit_size=3, lookup_table=[0, 1, 2, 3, 4, 5, 6, 7])
    sat = SatXorDifferentialModel(cipher)

    # Single-arg call: find all trails "at most 1 weight" → [0, 1]
    trails_default_range = sat.find_all_xor_differential_trails_with_weight_at_most(1)
    assert len(trails_default_range) == 7
    assert all(float(t["total_weight"]) == 0.0 for t in trails_default_range)

    # Two-arg call: find all trails with weight in [0, 17]
    trails = sat.find_all_xor_differential_trails_with_weight_at_most(17, 0)
    assert len(trails) == 7
    assert all(float(t["total_weight"]) == 0.0 for t in trails)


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
def test_find_all_xor_differential_trails_with_fixed_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    log_file_name = (
        f"{speck.id}__sat_find_all_xor_differential_trails_with_fixed_weight_9__{CRYPTOMINISAT_EXT}solver.log"
    )
    trails_without_log = SatXorDifferentialModel(speck).find_all_xor_differential_trails_with_fixed_weight(9)
    assert os.listdir(tmp_path) == []
    try:
        trails = SatXorDifferentialModel(speck).find_all_xor_differential_trails_with_fixed_weight(9, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [trail["components_values"] for trail in trails] == [
        trail["components_values"] for trail in trails_without_log
    ]
    assert log_lines[0] == f"{speck.id} xor_differential search all trails s {CRYPTOMINISAT_EXT} o none f default wc =9"
    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == ["SAT wc =9 wg 9.00"] * 2 + ["UNSAT wc =9"]
    plaintext = trails[0]["components_values"]["plaintext"]["value"]
    ciphertext = trails[0]["components_values"]["cipher_output_4_12"]["value"]
    assert log_lines[1].endswith(f" pt {plaintext} ct {ciphertext}")
    assert log_lines[-1] == "ALL (2 trails)"
    assert [trail["components_values"] for trail in saved_trails] == [trail["components_values"] for trail in trails]
    assert os.listdir(tmp_path) == []


# Goal: with the sequential counter, all the trails are searched in a single model, so each run of the solver searches
# the whole interval and only the last one is UNSAT; with the parallel counter, the weights are searched in turn. The
# trails are returned sorted by weight, while the .jsonl file holds them in the order they were found.
@pytest.mark.parametrize(
    "counter, expected_steps",
    [
        ("sequential", ["SAT wc >=9 <=10"] * 28 + ["UNSAT wc >=9 <=10"]),
        ("parallel", ["SAT wc =9"] * 2 + ["UNSAT wc =9"] + ["SAT wc =10"] * 26 + ["UNSAT wc =10"]),
    ],
)
def test_find_all_xor_differential_trails_with_weight_at_most_with_log(tmp_path, monkeypatch, counter, expected_steps):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    log_file_name = (
        f"{speck.id}__sat_find_all_xor_differential_trails_with_weight_at_most_10_min_weight_9"
        f"__{CRYPTOMINISAT_EXT}solver.log"
    )
    sat = SatXorDifferentialModel(speck, counter=counter)
    try:
        trails = sat.find_all_xor_differential_trails_with_weight_at_most(10, 9, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [trail["total_weight"] for trail in trails] == [9.0] * 2 + [10.0] * 26
    assert log_lines[0].endswith(" o none f default wc >=9 <=10")
    assert [line.split(" wg ")[0].split(" t ")[0] for line in log_lines[1:-1]] == expected_steps
    assert log_lines[-1] == "ALL (28 trails)"
    assert _sorted_trails(saved_trails) == _sorted_trails(trails)


def _sorted_trails(trails):
    """Return the values of the components of ``trails``, as JSON, sorted: the trails regardless of their order."""
    return sorted(json.dumps(trail["components_values"], sort_keys=True) for trail in trails)


# Goal: both counters find the same trails, also from the default min_weight=0, where the sequential counter needs a
# single model and the parallel counter one model per weight, the first ones having no trail.
def test_find_all_xor_differential_trails_with_weight_at_most_finds_the_same_trails_with_both_counters():
    trails_by_counter = {}
    for counter in ("sequential", "parallel"):
        sat = SatXorDifferentialModel(speck_5rounds, counter=counter)
        trails_by_counter[counter] = sat.find_all_xor_differential_trails_with_weight_at_most(10)

    for trails in trails_by_counter.values():
        assert [trail["total_weight"] for trail in trails] == [9.0] * 2 + [10.0] * 26
        assert all(trail["test_name"] == "find_all_xor_differential_trails_with_weight_at_most" for trail in trails)
    assert _sorted_trails(trails_by_counter["sequential"]) == _sorted_trails(trails_by_counter["parallel"])


# Goal: when a search for all the trails is interrupted by Ctrl+C, the trails found are saved and the log says how many.
def test_find_all_xor_differential_trails_with_fixed_weight_interrupted(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__sat_find_all_xor_differential_trails_with_fixed_weight_9__{CRYPTOMINISAT_EXT}solver.log"
    )
    _interrupt_solve_at_call(sat, monkeypatch, 3, KeyboardInterrupt())
    try:
        with pytest.raises(KeyboardInterrupt):
            sat.find_all_xor_differential_trails_with_fixed_weight(9, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == ["SAT wc =9 wg 9.00"] * 2
    assert log_lines[-1].startswith("INTERRUPTED wc =9 t ")
    assert log_lines[-1].endswith(" by SIGINT found 2 trails")
    assert [trail["total_weight"] for trail in saved_trails] == [9.0, 9.0]


def test_find_lowest_weight_xor_differential_trail():
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck, counter="parallel")
    trail = sat.find_lowest_weight_xor_differential_trail()

    # the best 5-round trail of Speck32 has weight 9 (see SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS)
    assert int(trail["total_weight"]) == 9


# Goal: the model gives a trail of the literature, fixed round by round, the weight reported by the paper.
# Data source: Biryukov, Velichkov, "Automatic Search for Differential Trails in ARX Ciphers", CT-RSA 2014, extended
# version, Table 5 (SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014).
def test_xor_differential_model_gives_the_weight_of_a_speck32_trail_of_the_literature():
    states = SPECK32_9_ROUNDS_TRAIL_CT_RSA_2014
    fixed_values = speck32_fixed_differences(states, range(len(states)))
    speck = SpeckBlockCipher(number_of_rounds=9)

    trail = SatXorDifferentialModel(speck).find_one_xor_differential_trail(
        fixed_values, lower_bound=31, upper_bound=31, solver_name=CADICAL_EXT
    )
    assert trail["status"] == SATISFIABLE
    trail = SatXorDifferentialModel(speck).find_one_xor_differential_trail(
        fixed_values, upper_bound=30, solver_name=CADICAL_EXT
    )
    assert trail["status"] == "UNSATISFIABLE"


# Goal: the model gives trails of the literature of SPN ciphers, fixed round by round, the weight reported by the paper.
# Data sources: Zhou, Zhang, Ding, Xiang, ToSC 2019(4), Table 8 (PRESENT_18_ROUNDS_DIFFERENTIAL_TRAIL, its first 8
# rounds) and Delaune et al., "SKINNY with Scalpel", ePrint 2020/1402, Table 5 (SKINNY64_7_ROUNDS_TRAIL, the whole
# trail).
# For SKINNY the output of the last round is not fixed: its 4 active S-boxes still have weight 2 each at best.
@pytest.mark.parametrize(
    "cipher, round_inputs, weight",
    [
        pytest.param(
            PresentBlockCipher(number_of_rounds=8), PRESENT_18_ROUNDS_DIFFERENTIAL_TRAIL[:9], 36, id="present-8-rounds"
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=7),
            SKINNY64_7_ROUNDS_TRAIL,
            52,
            id="skinny64-7-rounds",
        ),
    ],
)
def test_xor_differential_model_gives_the_weight_of_an_spn_trail_of_the_literature(cipher, round_inputs, weight):
    key_bit_size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_KEY)]
    fixed_values = fixed_round_inputs(cipher, round_inputs)
    fixed_values.append(set_fixed_variables(INPUT_KEY, "equal", range(key_bit_size), (0,) * key_bit_size))

    trail = SatXorDifferentialModel(cipher).find_one_xor_differential_trail(
        fixed_values, lower_bound=weight, upper_bound=weight, solver_name=CADICAL_EXT
    )
    assert trail["status"] == SATISFIABLE
    trail = SatXorDifferentialModel(cipher).find_one_xor_differential_trail(
        fixed_values, upper_bound=weight - 1, solver_name=CADICAL_EXT
    )
    assert trail["status"] == "UNSATISFIABLE"


# Goal: the searches from below, from above and with Matsui bounds find the best trail of the literature between its
# input and output differences.
# Data source: Biryukov, Velichkov, Le Corre, "Automatic Search for the Best Trails in ARX: Application to Block Cipher
# Speck", FSE 2016, through the authors' tool yaarx (SPECK32_9_ROUNDS_BEST_TRAIL and, for the Matsui bounds,
# SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS).
@pytest.mark.parametrize("search", ["below", "above", "matsui"])
def test_find_lowest_weight_xor_differential_trail_between_the_ends_of_a_trail_of_the_literature(search):
    states = SPECK32_9_ROUNDS_BEST_TRAIL
    fixed_values = speck32_fixed_differences(states, (0, len(states) - 1))
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=9))

    if search == "matsui":
        trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(
            SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS, fixed_values=fixed_values, solver_name=CADICAL_EXT
        )
    else:
        trail = sat.find_lowest_weight_xor_differential_trail(
            fixed_values=fixed_values, solver_name=CADICAL_EXT, search_from=search
        )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 30
    assert int(trail["components_values"]["plaintext"]["value"], 16) == states[0]
    assert int(trail["components_values"]["cipher_output_8_12"]["value"], 16) == states[-1]


# Goal: with nothing fixed by the user, the searches from below, from above and with Matsui bounds find the weight
# of the best trail of the literature, for Speck with two block sizes (ARX), Simon (AND-rotation-XOR), PRESENT and
# RECTANGLE (SPN with a bit permutation) and SKINNY (AES-like SPN).
# Data sources (expected weights and Matsui bounds):
# - Speck32, Speck48: Biryukov, Velichkov, Le Corre, FSE 2016, through yaarx
#   (SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS and SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS);
# - Simon32, PRESENT, RECTANGLE: Sun, Wang, Wang, ToSC 2021(1), Tables 9, 3 and 6; Simon32 also in Kolbl, Leander,
#   Tiessen, CRYPTO 2015, Table 1;
# - SKINNY-64: Delaune, Derbez, Huynh, Minier, Mollimard, Prud'homme, "SKINNY with Scalpel", ePrint 2020/1402,
#   Tables 2 and 3, and Beierle et al., CRYPTO 2016, Table 7 (twice the lowest number of active S-boxes, see
#   SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS).
@pytest.mark.parametrize("search", ["below", "above", "matsui"])
@pytest.mark.parametrize(
    "cipher, best_trail_weights",
    [
        pytest.param(
            SpeckBlockCipher(number_of_rounds=6),
            SPECK32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            id="speck32-6-rounds",
        ),
        pytest.param(
            SpeckBlockCipher(block_bit_size=48, key_bit_size=72, number_of_rounds=5),
            SPECK48_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            id="speck48-5-rounds",
        ),
        pytest.param(
            SimonBlockCipher(number_of_rounds=7),
            SIMON32_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            id="simon32-7-rounds",
        ),
        pytest.param(
            PresentBlockCipher(number_of_rounds=4),
            PRESENT_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            id="present-4-rounds",
        ),
        pytest.param(
            RectangleBlockCipher(number_of_rounds=5),
            RECTANGLE_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            id="rectangle-5-rounds",
        ),
        pytest.param(
            SkinnyBlockCipher(block_bit_size=64, key_bit_size=64, number_of_rounds=5),
            SKINNY64_BEST_DIFFERENTIAL_TRAIL_WEIGHTS,
            id="skinny64-5-rounds",
        ),
    ],
)
def test_find_lowest_weight_xor_differential_trail_gives_the_best_weight_of_the_literature(
    cipher, best_trail_weights, search
):
    sat = SatXorDifferentialModel(cipher)

    if search == "matsui":
        trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(
            best_trail_weights[: cipher.number_of_rounds - 1], solver_name=KISSAT_EXT
        )
    else:
        trail = sat.find_lowest_weight_xor_differential_trail(solver_name=KISSAT_EXT, search_from=search)
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == best_trail_weights[cipher.number_of_rounds - 1]


# The lowest related-key weights of 1 to 7 rounds of Speck32/64 (see
# test_find_lowest_weight_xor_differential_trail_with_matsui_bounds_related_key). Any window of more rounds contains a
# window of 7 rounds, so 8 is a lower bound for its weight too.
SPECK32_RELATED_KEY_LOWEST_WEIGHTS = (0, 0, 0, 0, 1, 4, 8)


# Goal: the model accepts related-key trails of the literature and gives them the weights reported by the paper, for
# the key schedule and for the rounds after the first one. It tests the model, not the searches.
# Fixed: the whole trail (key difference, every round key and every state after the first modular addition).
# Searched: only the left difference of the plaintext, not given by the paper, that is the weight of the first round,
# not counted by the paper. With nothing else free, any search gives the same trail; the lowest weight of the first
# round found here (4 and 8) is used by the next test.
# Data source: Sadeghi, Rijmen, Bagheri, Designs, Codes and Cryptography 2021, Tables 9 and 12
# (SPECK32_10_ROUNDS_RELATED_KEY_TRAIL and SPECK32_13_ROUNDS_RELATED_KEY_TRAIL).
@pytest.mark.parametrize(
    "trail, first_round_weight",
    [
        pytest.param(SPECK32_10_ROUNDS_RELATED_KEY_TRAIL, 4, id="table-9-10-rounds"),
        pytest.param(SPECK32_13_ROUNDS_RELATED_KEY_TRAIL, 8, id="table-12-13-rounds"),
    ],
)
def test_xor_differential_model_gives_the_weights_of_a_speck32_related_key_trail_of_the_literature(
    trail, first_round_weight
):
    number_of_rounds = len(trail["round_keys"])
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=number_of_rounds))
    solution = sat.find_lowest_weight_xor_differential_trail(
        fixed_values=speck32_related_key_fixed_values(trail, fix_every_round=True), solver_name=CADICAL_EXT
    )

    assert solution["status"] == SATISFIABLE
    components_values = solution["components_values"]
    # in round r >= 1, modadd_r_2 gives the round key and modadd_r_7 the left word of the state
    key_weight = sum(components_values[f"modadd_{r}_2"]["weight"] for r in range(1, number_of_rounds))
    data_weight = sum(components_values[f"modadd_{r}_7"]["weight"] for r in range(1, number_of_rounds))
    assert key_weight == trail["key_weight"]
    assert data_weight == trail["data_weight"]
    assert components_values["modadd_0_1"]["weight"] == first_round_weight


# Goal: the searches from below, from above and with Matsui bounds find the weight of related-key trails of the
# literature between their ends. It shows that no lighter trail joins the ends of the trails of the paper, and tests
# the searches, the trail itself being checked by the test above.
# Fixed: the ends of the trail only (key difference, start of the trail as in the test above, ciphertext difference).
# Searched: every difference in between, the round keys included.
# Expected: the weight of the trail of the paper plus the lowest weight of its first round (see the test above).
# Data source: Sadeghi, Rijmen, Bagheri, Designs, Codes and Cryptography 2021, Tables 9 and 12; Matsui bounds:
# SPECK32_RELATED_KEY_LOWEST_WEIGHTS.
# For 13 rounds, the searches start close to the weight 55 of the trail, to take seconds instead of minutes: from
# below and with Matsui bounds at 52, from above at 60. Without start weights they find 55 too.
@pytest.mark.parametrize("search", ["below", "above", "matsui"])
@pytest.mark.parametrize(
    "trail, first_round_weight, start_weights",
    [
        pytest.param(SPECK32_10_ROUNDS_RELATED_KEY_TRAIL, 4, {}, id="table-9-10-rounds"),
        pytest.param(
            SPECK32_13_ROUNDS_RELATED_KEY_TRAIL,
            8,
            {"below": 52, "above": 60, "matsui": 52},
            id="table-12-13-rounds",
        ),
    ],
)
def test_find_lowest_weight_xor_differential_trail_between_the_ends_of_a_speck32_related_key_trail_of_the_literature(
    trail, first_round_weight, start_weights, search
):
    number_of_rounds = len(trail["round_keys"])
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=number_of_rounds))
    fixed_values = speck32_related_key_fixed_values(trail, fix_every_round=False)

    if search == "matsui":
        matsui_bounds = list(SPECK32_RELATED_KEY_LOWEST_WEIGHTS)
        matsui_bounds += [matsui_bounds[-1]] * (number_of_rounds - 1 - len(matsui_bounds))
        solution = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(
            matsui_bounds, fixed_values=fixed_values, solver_name=KISSAT_EXT, start_weight=start_weights.get(search, 0)
        )
    else:
        solution = sat.find_lowest_weight_xor_differential_trail(
            fixed_values=fixed_values,
            solver_name=KISSAT_EXT,
            search_from=search,
            start_weight=start_weights.get(search),
        )
    assert solution["status"] == SATISFIABLE
    assert solution["total_weight"] == trail["key_weight"] + trail["data_weight"] + first_round_weight


def test_find_lowest_weight_xor_differential_trail_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    sat = SatXorDifferentialModel(speck)
    lowest_weight = 5
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_trail_from_below__{CRYPTOMINISAT_EXT}solver.log"
    )
    try:
        trail = sat.find_lowest_weight_xor_differential_trail(log=True)
        with open(log_file_name) as f:
            log_content = f.read()
        forecast_left = path.exists(forecast_file_name(log_file_name))
        with open(best_trail_file_name(log_file_name)) as f:
            best_trail = json.load(f)
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name), best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
    # the trail found is also written to the best trail file
    assert best_trail["total_weight"] == lowest_weight
    assert best_trail["components_values"] == trail["components_values"]
    log_lines = log_content.splitlines()

    # a line describing the search, one line per searched weight, then the conclusion
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} xor_differential search from below s {CRYPTOMINISAT_EXT} o none f default"
    )
    steps = [line.split(" | ")[2] for line in log_lines[1:-1]]
    # every weight from 0 to lowest_weight - 1, and only those, is reported as UNSATISFIABLE, in order
    assert [step.split(" ")[:3] for step in steps] == [
        ["UNSAT", "wc", f"<={weight}"] for weight in range(0, lowest_weight)
    ] + [["SAT", "wc", f"<={lowest_weight}"]]
    # the expected time of the next weight follows every UNSATISFIABLE step except the first one
    assert [" next <=" in step for step in steps] == [False] + [True] * (lowest_weight - 0 - 1) + [False]
    assert f" wg {lowest_weight}.00 t " in steps[-1]

    # the conclusion proves the lowest weight and gives the returned trail
    plaintext = trail["components_values"]["plaintext"]["value"]
    assert log_lines[-1].split(" | ")[2].startswith(
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} "
    )
    # the estimates of the next weights are removed when the search ends
    assert not forecast_left


def test_find_lowest_weight_xor_differential_trail_with_start_weight(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_trail_from_below__{CRYPTOMINISAT_EXT}solver.log"
    )
    try:
        trail = sat.find_lowest_weight_xor_differential_trail(start_weight=3, log=True)
        with open(log_file_name) as f:
            log_content = f.read()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["total_weight"] == 5.0
    assert log_content.splitlines()[0].endswith(" o none f default start 3")
    assert " wc <=2 " not in log_content
    assert " | UNSAT wc <=3 t " in log_content
    assert " | UNSAT wc <=4 t " in log_content
    assert " | SAT wc <=5 wg 5.00 t " in log_content
    assert " | OPTIMAL wg 5.00 (no trail <=4) pt " in log_content


def test_find_lowest_weight_xor_differential_trail_from_above():
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck)
    trail = sat.find_lowest_weight_xor_differential_trail(search_from="above")

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 9.0
    assert trail["test_name"] == "find_lowest_weight_xor_differential_trail"

    # start_weight is an upper bound for the lowest weight
    trail = sat.find_lowest_weight_xor_differential_trail(search_from="above", start_weight=12)
    assert trail["total_weight"] == 9.0
    trail = sat.find_lowest_weight_xor_differential_trail(search_from="above", start_weight=9)
    assert trail["total_weight"] == 9.0
    trail = sat.find_lowest_weight_xor_differential_trail(search_from="above", start_weight=8)
    assert trail["status"] == "UNSATISFIABLE"
    assert trail["total_weight"] is None


def test_find_lowest_weight_xor_differential_trail_with_wrong_search_from():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="search_from"):
        sat.find_lowest_weight_xor_differential_trail(search_from="middle")


def test_find_lowest_weight_xor_differential_trail_from_above_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    sat = SatXorDifferentialModel(speck)
    lowest_weight = 5
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_trail_from_above__{CRYPTOMINISAT_EXT}solver.log"
    )
    try:
        trail = sat.find_lowest_weight_xor_differential_trail(search_from="above", log=True)
        with open(log_file_name) as f:
            log_content = f.read()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()

    # a line describing the search, then one line per searched weight bound, then the conclusion
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} xor_differential search from above s {CRYPTOMINISAT_EXT} o none f default"
    )
    steps = [line.split(" | ")[2].split(" ") for line in log_lines[1:-1]]

    # only the last search is UNSATISFIABLE, and it proves the lower bound
    assert [step[0] for step in steps] == ["SAT"] * (len(steps) - 1) + ["UNSAT"]

    # the first search has no weight bound, then the bound decreases strictly, down to lowest_weight - 1
    assert steps[0][1:3] == ["wc", "none"]
    searched_weights = [int(step[2].removeprefix("<=")) for step in steps[1:]]
    assert searched_weights == sorted(searched_weights, reverse=True)
    assert len(set(searched_weights)) == len(searched_weights)
    assert searched_weights[-1] == lowest_weight - 1

    # every SATISFIABLE search logs a trail lighter than the previous one, the last one being the returned trail
    weights = [float(step[step.index("wg") + 1]) for step in steps[:-1]]
    assert weights == sorted(weights, reverse=True)
    assert weights[-1] == trail["total_weight"]
    plaintext = trail["components_values"]["plaintext"]["value"]
    ciphertext = trail["components_values"]["cipher_output_3_12"]["value"]
    # the input and output of the trail come last; single-key setting: the key is not written
    assert log_lines[-3].endswith(f" pt {plaintext} ct {ciphertext}")
    assert log_lines[-1].split(" | ")[2] == (
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} ct {ciphertext}"
    )


# Goal: the search stops as soon as it finds a trail of weight at most end_weight. With end_weight 0, it is the search
# from above of find_lowest_weight_xor_differential_trail, tested with it.
def test_find_xor_differential_trail_down_to_weight():
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)

    trail = sat.find_xor_differential_trail_down_to_weight(12)
    assert trail["status"] == SATISFIABLE
    assert 9 <= trail["total_weight"] <= 12
    assert trail["test_name"] == "find_xor_differential_trail_down_to_weight"

    # the first trail, of weight at most start_weight, is enough
    trail = sat.find_xor_differential_trail_down_to_weight(9, start_weight=9)
    assert trail["total_weight"] == 9.0


def test_find_xor_differential_trail_down_to_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)
    log_file_names = [
        f"{speck.id}__sat_find_xor_differential_trail_down_to_weight_{end_weight}__{CRYPTOMINISAT_EXT}solver.log"
        for end_weight in (12, 5)
    ]
    try:
        # the search stops at a trail of weight at most the end weight
        trail = sat.find_xor_differential_trail_down_to_weight(12, start_weight=20, log=True)
        # no trail of weight at most start_weight
        unsat_trail = sat.find_xor_differential_trail_down_to_weight(5, start_weight=8, log=True)
        log_contents = []
        for log_file_name in log_file_names:
            with open(log_file_name) as f:
                log_contents.append(f.read().splitlines())
    finally:
        for log_file_name in log_file_names:
            for file_name in (log_file_name, best_trail_file_name(log_file_name)):
                if path.exists(file_name):
                    remove(file_name)

    end_lines, unsat_lines = log_contents
    assert end_lines[0].endswith(" o none f default start 20 end 12")
    assert end_lines[-1].split(" | ")[2].startswith(f"END wg {trail['total_weight']:.2f} (<= end 12) pt ")
    assert unsat_trail["total_weight"] is None
    assert unsat_lines[0].endswith(" o none f default start 8 end 5")
    assert unsat_lines[1].split(" | ")[2].startswith("UNSAT wc <=8 t ")
    assert unsat_lines[2].split(" | ")[2] == "UNSAT (no trail <=8)"
    assert len(unsat_lines) == 3


def _interrupt_solve_at_call(sat, monkeypatch, call_to_interrupt, exception):
    """Make the ``call_to_interrupt``-th call of ``sat.solve`` raise ``exception``, e.g. KeyboardInterrupt as Ctrl+C."""
    solve = sat.solve
    calls = []

    def interrupted_solve(*args, **kwargs):
        calls.append(None)
        if len(calls) == call_to_interrupt:
            raise exception
        return solve(*args, **kwargs)

    monkeypatch.setattr(sat, "solve", interrupted_solve)


# Goal: when a search is interrupted by Ctrl+C or fails by an exception (e.g. from a solver that crashed), the log keeps
# the steps completed and ends with a line saying so, with what the search had established.
@pytest.mark.parametrize(
    "error, outcome, cause, message_end",
    [
        pytest.param(KeyboardInterrupt(), "INTERRUPTED", "SIGINT", "", id="ctrl-c"),
        pytest.param(
            RuntimeError("the solver crashed"), "FAILED", "RuntimeError", " | the solver crashed", id="solver-crash"
        ),
    ],
)
@pytest.mark.parametrize("search_from", ["below", "above"])
def test_find_lowest_weight_xor_differential_trail_interrupted_or_failing(
    tmp_path, monkeypatch, search_from, error, outcome, cause, message_end
):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_trail_from_{search_from}__{CRYPTOMINISAT_EXT}solver.log"
    )
    _interrupt_solve_at_call(sat, monkeypatch, 3, error)
    try:
        with pytest.raises(type(error)):
            sat.find_lowest_weight_xor_differential_trail(log=True, search_from=search_from)
        with open(log_file_name) as f:
            log_lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name), best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    # the header, the two steps completed, then the step that was interrupted with what the search established
    assert len(log_lines) == 4
    last_line = log_lines[-1].split(" | ", 2)[2]
    if search_from == "below":
        assert last_line.startswith(f"{outcome} wc <=2 t ")
        assert last_line.endswith(f" by {cause} no trail <=1{message_end}")
    else:
        best_weight = float(log_lines[2].split(" wg ")[1].split(" ")[0])
        best_trail = log_lines[2].split(" pt ")[1]
        assert last_line.startswith(f"{outcome} wc <={int(best_weight) - 1} t ")
        assert last_line.endswith(f" by {cause} best wg {best_weight:.2f} pt {best_trail}{message_end}")


def test_find_xor_differential_trail_down_to_weight_with_wrong_weights():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="end_weight"):
        sat.find_xor_differential_trail_down_to_weight(-1)
    with pytest.raises(ValueError, match="start_weight"):
        sat.find_xor_differential_trail_down_to_weight(5, start_weight=4)


def test_find_xor_differential_trail_down_to_weight_related_key():
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="not_equal", bit_positions=range(64), bit_values=[0] * 64
    )
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="equal", bit_positions=range(32), bit_values=[0] * 32
    )
    trail = sat.find_xor_differential_trail_down_to_weight(0, fixed_values=[key, plaintext])
    from_below = sat.find_lowest_weight_xor_differential_trail(fixed_values=[key, plaintext])

    assert trail["total_weight"] == from_below["total_weight"]


@requires_mallob
def test_find_lowest_weight_xor_differential_trail_with_mallob():
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck)
    trail = sat.find_lowest_weight_xor_differential_trail(solver_name=MALLOB_EXT, options=["-t=2"])

    assert int(trail["total_weight"]) == 9


def test_find_one_xor_differential_trail():
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="not_equal",
        bit_positions=range(32),
        bit_values=(0,) * 32,
    )
    trail = sat.find_one_xor_differential_trail(fixed_values=[plaintext])

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["model_type"] == XOR_DIFFERENTIAL
    assert trail["status"] == SATISFIABLE

    trail = sat.find_one_xor_differential_trail(fixed_values=[plaintext], solver_name=KISSAT_EXT)

    assert trail["status"] == SATISFIABLE


def test_find_one_xor_differential_trail_with_fixed_weight():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(speck)
    sat.set_window_size_heuristic_by_round([0, 0, 0])
    result = sat.find_one_xor_differential_trail(lower_bound=3, upper_bound=3)

    assert int(result["total_weight"]) == 3


def test_find_one_xor_differential_trail_with_fixed_weight_with_at_least_one_full_2_window():
    speck = SpeckBlockCipher(number_of_rounds=9)
    sat = SatXorDifferentialModel(speck)
    sat.set_window_size_heuristic_by_round([2 for _ in range(9)], number_of_full_windows=1)
    result = sat.find_one_xor_differential_trail(lower_bound=30, upper_bound=30, solver_name=CADICAL_EXT)

    assert int(result["total_weight"]) == 30


def test_find_one_xor_differential_trail_with_fixed_weight_and_with_exactly_three_full_2_window():
    speck = SpeckBlockCipher(number_of_rounds=9)
    sat = SatXorDifferentialModel(speck)
    number_of_full_windows = 3
    window_size = 2
    sat.set_window_size_heuristic_by_round(
        [window_size for _ in range(9)], number_of_full_windows=number_of_full_windows
    )
    result = sat.find_one_xor_differential_trail(lower_bound=30, upper_bound=30, solver_name=CADICAL_EXT)
    speck_components = speck.all_components()
    modadd_objects = list(filter(lambda obj: isinstance(obj, ModAdd), speck_components))

    carry_list = compute_modadd_xor(modadd_objects, result["components_values"])
    computed_number_of_full_windows = count_sequences_of_ones(carry_list, window_size)

    assert int(result["total_weight"]) == int(30.0)
    assert computed_number_of_full_windows == number_of_full_windows


def test_find_one_xor_differential_trail_with_fixed_weight_and_with_exactly_one_full_3_window():
    speck = SpeckBlockCipher(number_of_rounds=10)
    sat = SatXorDifferentialModel(speck)
    number_of_full_windows = 1
    window_size = 3
    probability_weight = 34
    sat.set_window_size_heuristic_by_round(
        [window_size for _ in range(10)], number_of_full_windows=number_of_full_windows, full_window_operator="exactly"
    )

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=(1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0),
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    sat.build_xor_differential_trail_model(34, fixed_variables=[plaintext, key])
    result = sat._solve_with_external_sat_solver(XOR_DIFFERENTIAL, PARKISSAT_EXT, ["-c=6"])
    speck_components = speck.all_components()
    modadd_objects = list(filter(lambda obj: isinstance(obj, ModAdd), speck_components))
    carry_list = compute_modadd_xor(modadd_objects, result["components_values"])
    computed_number_of_full_windows = count_sequences_of_ones(carry_list, window_size)

    assert int(result["total_weight"]) == int(probability_weight)
    assert computed_number_of_full_windows == number_of_full_windows


def test_find_one_xor_differential_trail_with_fixed_weight_9_rounds():
    speck = SpeckBlockCipher(number_of_rounds=9)
    sat = SatXorDifferentialModel(speck)

    sat.set_window_size_heuristic_by_round([2 for _ in range(9)])
    result = sat.find_one_xor_differential_trail(lower_bound=30, upper_bound=30, solver_name=CADICAL_EXT)

    assert int(result["total_weight"]) == 30


def test_find_one_xor_differential_trail_with_fixed_weight_with_at_least_one_full_window_parallel():
    speck = SpeckBlockCipher(number_of_rounds=10)
    sat = SatXorDifferentialModel(speck)
    sat.set_window_size_heuristic_by_round([3 for _ in range(10)], number_of_full_windows=1)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="not_equal",
        bit_positions=range(32),
        bit_values=(0,) * 32,
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    sat.build_xor_differential_trail_model(34, fixed_variables=[plaintext, key])
    result = sat._solve_with_external_sat_solver(XOR_DIFFERENTIAL, PARKISSAT_EXT, ["-c=10"])

    assert int(result["total_weight"]) == 34


def test_find_one_xor_differential_trail_with_fixed_weight_and_window_heuristic_per_component():
    speck = SpeckBlockCipher(number_of_rounds=3)
    filtered_objects = [obj.id for obj in speck.all_components() if obj.description[0] == "MODADD"]
    dict_of_window_heuristic_per_component = {}
    for component_id in filtered_objects:
        dict_of_window_heuristic_per_component[component_id] = 0
    sat = SatXorDifferentialModel(speck)
    sat.set_window_size_heuristic_by_component_id(dict_of_window_heuristic_per_component)
    result = sat.find_one_xor_differential_trail(lower_bound=3, upper_bound=3)

    assert int(result["total_weight"]) == 3


def test_build_xor_differential_trail_model_fixed_weight_and_parkissat():
    number_of_cores = 2
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(speck)
    sat.build_xor_differential_trail_model(3)
    result = sat._solve_with_external_sat_solver(XOR_DIFFERENTIAL, PARKISSAT_EXT, [f"-c={number_of_cores}"])

    assert int(result["total_weight"]) == 3


@requires_mallob
def test_build_xor_differential_trail_model_fixed_weight_and_mallob():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(speck)
    sat.build_xor_differential_trail_model(3)
    result = sat._solve_with_external_sat_solver(XOR_DIFFERENTIAL, MALLOB_EXT, ["-t=2"])

    assert result["status"] == SATISFIABLE
    assert int(result["total_weight"]) == 3


def repeat_input_difference(input_difference_, number_of_samples_, number_of_bytes_):
    bytes_array = input_difference_.to_bytes(number_of_bytes_, "big")
    np_array = np.array(list(bytes_array), dtype=np.uint8)
    column_array = np_array.reshape(-1, 1)

    return np.tile(column_array, (1, number_of_samples_))

def test_estimate_xor_differential_weight():
    from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
    p = '0x04400000000000000044400000000000'
    c = '0x00044004444404004400444044400040'
    w = 31
    s = "KISSAT_EXT"

    ublock = UblockBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(ublock)
    weight, trails= sat.estimate_xor_differential_weight(
        input_difference= p,
        output_difference= c,
        upper_weight= w,
        solver_name= s,
        log= True
    )
    assert round(weight,4) == 25.7146 and len(trails) == 8

    file_name = f"estimate_sat_xor_differential_weight__trails__{ublock}_{p}_{c}__geq{0}_leq{w}__{s}solver.log"
    with open(file_name, "r") as file:
        file_content = file.read()
    for trail in trails:
        assert str(trail) in file_content
    remove(file_name)
    
    file_name = f"estimate_sat_xor_differential_weight__{ublock}_{p}_{c}__geq{0}_leq{w}__{s}solver.log"
    with open(file_name, "r") as file:
        file_content = file.read()
    assert str(weight) in file_content
    remove(file_name)


    p = '0x8054A900'
    c = '0x00400542'
    r = 9
    w = 39
    s = "KISSAT_EXT"

    speck = SpeckBlockCipher(block_bit_size= 32, key_bit_size= 64, number_of_rounds= r)
    sat = SatXorDifferentialModel(speck)
    weight, trails= sat.estimate_xor_differential_weight(
    input_difference= p,
    output_difference= c,
    lower_weight= 30,
    upper_weight= w,
    solver_name= s
    )

    assert len(trails) == 27
    assert round(weight,2) == 29.47 # matches the differential weight reported in Table 2 of https://eprint.iacr.org/2016/209.pdf


# Goal: the parallel counter fixes the weight to a single value, so the estimate must search each weight of the
# interval in turn and find the same trails as with the sequential counter, which bounds the weight in one model.
@pytest.mark.parametrize(
    "lower_weight, trail_weights, differential_weight",
    [(None, [12, 14, 14, 15], 11.2996), (13, [14, 14, 15], 12.6781)],
)
def test_estimate_xor_differential_weight_finds_the_same_trails_with_both_counters(
    lower_weight, trail_weights, differential_weight
):
    simon = SimonBlockCipher(number_of_rounds=6)
    trails_by_counter = {}
    for counter in ("sequential", "parallel"):
        sat = SatXorDifferentialModel(simon, counter=counter)
        weight, trails = sat.estimate_xor_differential_weight(
            input_difference="0x04001110",
            output_difference="0x00400010",
            upper_weight=16,
            lower_weight=lower_weight,
        )
        assert weight == differential_weight
        assert sorted(int(trail["total_weight"]) for trail in trails) == trail_weights
        trails_by_counter[counter] = sorted(json.dumps(trail["components_values"], sort_keys=True) for trail in trails)

    assert trails_by_counter["sequential"] == trails_by_counter["parallel"]


# Goal: the search with Matsui bounds finds the same optimum as the plain search and only adds weight constraints
# to the unchanged propagation model.
@pytest.mark.parametrize(
    "cipher, matsui_bounds, lowest_weight",
    [
        (PresentBlockCipher(number_of_rounds=4), [2, 4, 8], 12),
        (SpeckBlockCipher(number_of_rounds=5), [0, 1, 3, 5], 9),
        (SimonBlockCipher(number_of_rounds=5), [0, 2, 4, 6], 8),
    ],
)
def test_find_lowest_weight_xor_differential_trail_with_matsui_bounds(cipher, matsui_bounds, lowest_weight):
    plain = SatXorDifferentialModel(cipher).find_lowest_weight_xor_differential_trail(solver_name=KISSAT_EXT)
    sat = SatXorDifferentialModel(cipher)
    trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(matsui_bounds, solver_name=KISSAT_EXT)
    assert plain["total_weight"] == trail["total_weight"] == lowest_weight
    assert trail["status"] == SATISFIABLE
    assert trail["test_name"] == "find_lowest_weight_xor_differential_trail_with_matsui_bounds"

    # the model is the unchanged propagation model plus the new weight constraints only
    reference = SatXorDifferentialModel(cipher)
    reference.build_xor_differential_trail_model()
    number_of_propagation_constraints = len(reference.model_constraints)
    assert sat.model_constraints[:number_of_propagation_constraints] == reference.model_constraints
    new_variables = sat._variables_list[len(reference._variables_list) :]
    assert sat._variables_list[: len(reference._variables_list)] == reference._variables_list
    assert new_variables and all(variable.startswith("matsui_") for variable in new_variables)


# Goal: the search starting from a given weight still finds the optimum and writes the solver log file.
def test_find_lowest_weight_xor_differential_trail_with_matsui_bounds_start_weight_and_log():
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{sat.cipher_id}__sat_find_lowest_weight_xor_differential_trail_with_matsui_bounds__{KISSAT_EXT}solver.log"
    )
    try:
        trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(
            [0, 1, 3, 5], solver_name=KISSAT_EXT, start_weight=7, log=True
        )
        assert trail["total_weight"] == 9
        assert path.exists(log_file_name)
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)


# Goal: the weight variables are correctly grouped by round, and a mismatch with the model raises an error.
def test_hw_variables_by_round():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(speck)
    sat.build_xor_differential_trail_model()
    hw_variables_by_round = sat._hw_variables_by_round()
    assert [len(round_variables) for round_variables in hw_variables_by_round] == [16, 32, 32]
    assert all(variable.startswith("hw_modadd_0_") for variable in hw_variables_by_round[0])
    assert "hw_modadd_2_7_15" in hw_variables_by_round[2]
    # the model must contain the weight variables of its components
    sat._variables_list.append("hw_extra")
    with pytest.raises(ValueError, match="do not match"):
        sat._hw_variables_by_round()


# Goal: the documented round-by-round loop, feeding each optimum as the next Matsui bound, gives the known lowest
# weights.
@pytest.mark.parametrize(
    "cipher_class, lowest_weights",
    [
        (PresentBlockCipher, [2, 4, 8, 12]),
        (SpeckBlockCipher, [0, 1, 3, 5, 9]),
    ],
)
def test_find_lowest_weight_xor_differential_trail_with_matsui_bounds_round_by_round(cipher_class, lowest_weights):
    # the loop documented in find_lowest_weight_xor_differential_trail_with_matsui_bounds
    matsui_bounds = []
    for number_of_rounds in range(1, len(lowest_weights) + 1):
        sat = SatXorDifferentialModel(cipher_class(number_of_rounds=number_of_rounds))
        trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(matsui_bounds, solver_name=KISSAT_EXT)
        matsui_bounds.append(int(trail["total_weight"]))
    assert matsui_bounds == lowest_weights


# Goal: in the related-key setting (key difference not zero), the search with Matsui bounds, fed round by round with
# the related-key lowest weights found by the classical search, finds the same lowest weights as the classical search.
@pytest.mark.parametrize(
    "cipher_class, lowest_weights",
    [
        (PresentBlockCipher, [0, 0, 2, 4, 7, 11]),
        (SpeckBlockCipher, [0, 0, 0, 0, 1, 4, 8]),
    ],
)
def test_find_lowest_weight_xor_differential_trail_with_matsui_bounds_related_key(cipher_class, lowest_weights):
    classical_weights = []
    matsui_weights = []
    for number_of_rounds in range(1, len(lowest_weights) + 1):
        cipher = cipher_class(number_of_rounds=number_of_rounds)
        key_size = cipher.inputs_bit_size[cipher.inputs.index(INPUT_KEY)]
        key = set_fixed_variables(INPUT_KEY, "not_equal", range(key_size), [0] * key_size)
        classical = SatXorDifferentialModel(cipher).find_lowest_weight_xor_differential_trail(
            fixed_values=[key], solver_name=KISSAT_EXT
        )
        # the bounds are the related-key lowest weights of the previous rounds found by the classical search
        matsui = SatXorDifferentialModel(cipher).find_lowest_weight_xor_differential_trail_with_matsui_bounds(
            classical_weights, fixed_values=[key], solver_name=KISSAT_EXT
        )
        classical_weights.append(int(classical["total_weight"]))
        matsui_weights.append(int(matsui["total_weight"]))
    assert classical_weights == lowest_weights
    assert matsui_weights == lowest_weights


def test_get_xor_differential_trail_checker_without_default_single_key_values():
    pytest.importorskip("pycryptosat")
    # the key difference must stay free: a nonzero key difference with a zero plaintext difference has a trail
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
    has_trail = SatXorDifferentialModel(speck).get_xor_differential_trail_checker()
    assert has_trail({"plaintext": 0, "key": 0x0001})

def _answer_unknown_at_call(monkeypatch, model, call):
    """Make the ``call``-th call of ``model.solve`` (counted from 1) give a solver answer UNKNOWN, with no trail."""
    solve = model.solve
    calls = []

    def solve_answering_unknown(*args, **kwargs):
        calls.append(None)
        solution = solve(*args, **kwargs)
        if len(calls) == call:
            solution.update(status="UNKNOWN", components_values={}, total_weight=None)
        return solution

    monkeypatch.setattr(model, "solve", solve_answering_unknown)


@pytest.mark.parametrize("solver_name", [KISSAT_EXT, CRYPTOMINISAT_EXT, CRYPTOMINISAT])
@pytest.mark.parametrize(
    "search, call",
    [
        (lambda sat, solver_name: sat.find_lowest_weight_xor_differential_trail(solver_name=solver_name), 1),
        (lambda sat, solver_name: sat.find_xor_differential_trail_down_to_weight(0, solver_name=solver_name), 2),
        (lambda sat, solver: sat.find_all_xor_differential_trails_with_fixed_weight(3, solver_name=solver), 2),
    ],
    ids=["lowest weight from below", "from above", "all with fixed weight"],
)
def test_exact_search_with_a_solver_answering_unknown(monkeypatch, search, call, solver_name):
    """
    Goal: an exact search raises when the solver answers neither SATISFIABLE nor UNSATISFIABLE.

    Method: a solver answer UNKNOWN has no weight, like UNSATISFIABLE. Read as UNSATISFIABLE, the search from below
    went on to the next weight, the search from above returned the previous trail as the best, and the search for all
    the trails stopped early. The solvers are external ones and one of Sage.
    """
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=3))
    _answer_unknown_at_call(monkeypatch, sat, call)
    with pytest.raises(SolverInconclusiveError, match="answered 'UNKNOWN', neither SATISFIABLE nor UNSATISFIABLE"):
        search(sat, solver_name)


def _cut_off_at_call(monkeypatch, model, call):
    """
    Make the ``call``-th call of ``model.solve`` (counted from 1) give a run cut off: UNKNOWN, with the unknown_reason
    "timeout" and no trail. Return the list of the keyword arguments of every call.
    """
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


# Goal: with a cut-off time long enough, the search is the exact search from above, and it says whether its trail is
# proved to have the lowest weight.
def test_search_xor_differential_trail_down_to_weight():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=5))

    trail = sat.search_xor_differential_trail_down_to_weight(0, 60, solver_name=KISSAT_EXT)
    assert (trail["status"], trail["solver_status"], trail["total_weight"]) == (SATISFIABLE, OPTIMAL_SOLUTION, 9.0)
    assert trail["test_name"] == "search_xor_differential_trail_down_to_weight"

    # stopped at end_weight: a trail of weight at most 12, not proved to have the lowest weight
    trail = sat.search_xor_differential_trail_down_to_weight(12, 60, solver_name=KISSAT_EXT)
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert 9 <= trail["total_weight"] <= 12

    # no trail of weight at most start_weight
    trail = sat.search_xor_differential_trail_down_to_weight(
        0, 60, solver_name=KISSAT_EXT, start_weight=8
    )
    assert (trail["status"], trail["solver_status"], trail["total_weight"]) == (UNSATISFIABLE, UNSATISFIABLE, None)


@pytest.mark.parametrize(
    "call, status, solver_status",
    [(1, UNKNOWN, UNKNOWN), (2, SATISFIABLE, SATISFIED)],
    ids=["first run cut off", "second run cut off"],
)
def test_search_xor_differential_trail_down_to_weight_cut_off(monkeypatch, call, status,
                                                                               solver_status):
    """
    Goal: the search stops at the first run cut off. It returns the best trail found, not proved to have the lowest
    weight, or UNKNOWN if none was found. Each run of the solver has the whole cut-off time.

    Method: a run of the solver cut off at a chosen step.
    """
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=5))
    calls = _cut_off_at_call(monkeypatch, sat, call)

    trail = sat.search_xor_differential_trail_down_to_weight(
        0, 60, solver_name=KISSAT_EXT, start_weight=20
    )
    assert (trail["status"], trail["solver_status"]) == (status, solver_status)
    if call == 1:
        assert trail["unknown_reason"] == "timeout"
        assert trail["total_weight"] is None
    else:  # the trail of the first run, of weight at most start_weight
        assert 9 <= trail["total_weight"] <= 20
        assert trail["components_values"]
    assert len(calls) == call
    assert all(kwargs["timeout_in_seconds"] == 60 and kwargs["allow_unknown"] for kwargs in calls)


def test_search_xor_differential_trail_down_to_weight_on_a_hard_search(tmp_path, monkeypatch):
    """
    Goal: on a search too long for the cut-off time, the solver is cut off and the search returns the best trail
    found, logging the cut-off.

    Method: the lowest weight of 9-round Speck32/64 is 30, which needs much longer than 3 seconds to prove.
    """
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=9)
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__sat_search_xor_differential_trail_down_to_weight_0_timeout_per_run_3__{KISSAT_EXT}solver.log"
    )
    try:
        trail = sat.search_xor_differential_trail_down_to_weight(
            0, 3, solver_name=KISSAT_EXT, log=True
        )
        with open(log_file_name) as f:
            lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert trail["total_weight"] >= 30
    assert lines[0].endswith(" o none f default cutoff 3s")
    assert lines[-2].split(" | ")[2].startswith("UNKNOWN wc <=")
    conclusion = lines[-1].split(" | ")[2]
    last_bound = int(trail["total_weight"]) - 1
    assert conclusion.startswith(f"STOPPED wg {trail['total_weight']:.2f} (cutoff at <={last_bound}) pt ")


def test_search_xor_differential_trail_down_to_weight_and_a_solver_of_sage():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=3))
    with pytest.raises(ValueError, match="SageMath solvers run inside Python and cannot be cut off"):
        sat.search_xor_differential_trail_down_to_weight(0, 60, solver_name=CRYPTOMINISAT)


def _crash_at_call(monkeypatch, model, call):
    """Make the ``call``-th call of ``model.solve`` (counted from 1) raise SolverCrashedError, as a solver killed."""
    solve = model.solve
    calls = []

    def crashing_solve(*args, **kwargs):
        calls.append(None)
        if len(calls) == call:
            raise SolverCrashedError("KISSAT_EXT printed no status line (killed by SIGKILL)\nend of stdout: ...")
        return solve(*args, **kwargs)

    monkeypatch.setattr(model, "solve", crashing_solve)


def test_search_xor_differential_trail_down_to_weight_and_a_solver_crashing(
    tmp_path, monkeypatch
):
    """
    Goal: with a cut-off, a solver failing after a trail was found stops the search, which returns the best trail
    found instead of losing it; the exact search, and a failure of the first run, still raise.
    """
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__sat_search_xor_differential_trail_down_to_weight_0_timeout_per_run_60__{KISSAT_EXT}solver.log"
    )
    _crash_at_call(monkeypatch, sat, 2)
    try:
        trail = sat.search_xor_differential_trail_down_to_weight(
            0, 60, solver_name=KISSAT_EXT, start_weight=20, log=True
        )
        with open(log_file_name) as f:
            conclusion = f.read().splitlines()[-1].split(" | ")[2]
        # the best trail found is also in its own file, which would remain if Python itself were killed
        with open(best_trail_file_name(log_file_name)) as f:
            saved_trail = json.load(f)
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert 9 <= trail["total_weight"] <= 20
    assert trail["solver_error"] == "SolverCrashedError: KISSAT_EXT printed no status line (killed by SIGKILL)"
    last_bound = int(trail["total_weight"]) - 1
    assert conclusion.startswith(f"STOPPED wg {trail['total_weight']:.2f} (crash at <={last_bound}) pt ")
    assert saved_trail["total_weight"] == trail["total_weight"]
    assert saved_trail["components_values"] == trail["components_values"]

    # the exact search raises
    _crash_at_call(monkeypatch, sat, 2)
    with pytest.raises(SolverCrashedError):
        sat.find_xor_differential_trail_down_to_weight(0, solver_name=KISSAT_EXT, start_weight=20)

    # no trail to return if the first run fails
    _crash_at_call(monkeypatch, sat, 1)
    with pytest.raises(SolverCrashedError):
        sat.search_xor_differential_trail_down_to_weight(0, 60, solver_name=KISSAT_EXT)
