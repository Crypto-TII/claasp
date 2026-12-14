import shutil
from os import path, remove

import numpy as np
import pytest

from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
from claasp.cipher_modules.models.sat.solvers import (
    CADICAL_EXT,
    CRYPTOMINISAT_EXT,
    KISSAT_EXT,
    MALLOB_EXT,
    PARKISSAT_EXT,
)
from claasp.cipher_modules.models.utils import forecast_file_name, set_fixed_variables
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
from claasp.components.modadd_component import ModAdd
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, SATISFIABLE, XOR_DIFFERENTIAL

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


def test_find_lowest_weight_xor_differential_trail():
    speck = speck_5rounds
    sat = SatXorDifferentialModel(speck, counter="parallel")
    trail = sat.find_lowest_weight_xor_differential_trail()

    assert int(trail["total_weight"]) == 9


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
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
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
        if path.exists(log_file_name):
            remove(log_file_name)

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
        if path.exists(log_file_name):
            remove(log_file_name)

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


def test_search_xor_differential_trail_down_to_weight():
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)

    trail = sat.search_xor_differential_trail_down_to_weight(0)
    assert trail["total_weight"] == 9.0
    assert trail["test_name"] == "search_xor_differential_trail_down_to_weight"

    # the search stops as soon as a trail of weight at most end_weight is found
    trail = sat.search_xor_differential_trail_down_to_weight(12)
    assert trail["status"] == SATISFIABLE
    assert 9 <= trail["total_weight"] <= 12

    # the search starts from a trail of weight at most start_weight
    trail = sat.search_xor_differential_trail_down_to_weight(0, start_weight=10)
    assert trail["total_weight"] == 9.0
    trail = sat.search_xor_differential_trail_down_to_weight(9, start_weight=9)
    assert trail["total_weight"] == 9.0

    # no trail of weight at most start_weight
    trail = sat.search_xor_differential_trail_down_to_weight(0, start_weight=8)
    assert trail["status"] == "UNSATISFIABLE"
    assert trail["total_weight"] is None


def test_search_xor_differential_trail_down_to_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)
    log_file_names = [
        f"{speck.id}__sat_search_xor_differential_trail_down_to_weight_{end_weight}__{CRYPTOMINISAT_EXT}solver.log"
        for end_weight in (12, 0)
    ]
    try:
        # the search stops at a trail of weight at most the end weight
        trail = sat.search_xor_differential_trail_down_to_weight(12, start_weight=20, log=True)
        # no trail of weight at most start_weight
        unsat_trail = sat.search_xor_differential_trail_down_to_weight(0, start_weight=8, log=True)
        log_contents = []
        for log_file_name in log_file_names:
            with open(log_file_name) as f:
                log_contents.append(f.read().splitlines())
    finally:
        for log_file_name in log_file_names:
            if path.exists(log_file_name):
                remove(log_file_name)

    end_lines, unsat_lines = log_contents
    assert end_lines[0].endswith(" o none f default start 20 end 12")
    assert end_lines[-1].split(" | ")[2].startswith(f"END wg {trail['total_weight']:.2f} (<= end 12) pt ")
    assert unsat_trail["total_weight"] is None
    assert unsat_lines[0].endswith(" o none f default start 8")
    assert unsat_lines[1].split(" | ")[2].startswith("UNSAT wc <=8 t ")
    assert unsat_lines[2].split(" | ")[2] == "UNSAT (no trail <=8)"
    assert len(unsat_lines) == 3


def _interrupt_solve_at_call(sat, monkeypatch, call_to_interrupt):
    """Make the ``call_to_interrupt``-th call of ``sat.solve`` raise KeyboardInterrupt, as Ctrl+C would."""
    solve = sat.solve
    calls = []

    def interrupted_solve(*args, **kwargs):
        calls.append(None)
        if len(calls) == call_to_interrupt:
            raise KeyboardInterrupt
        return solve(*args, **kwargs)

    monkeypatch.setattr(sat, "solve", interrupted_solve)


@pytest.mark.parametrize("search_from", ["below", "above"])
def test_find_lowest_weight_xor_differential_trail_interrupted(tmp_path, monkeypatch, search_from):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    sat = SatXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_trail_from_{search_from}__{CRYPTOMINISAT_EXT}solver.log"
    )
    _interrupt_solve_at_call(sat, monkeypatch, 3)
    try:
        with pytest.raises(KeyboardInterrupt):
            sat.find_lowest_weight_xor_differential_trail(log=True, search_from=search_from)
        with open(log_file_name) as f:
            log_lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    # the header, the two steps completed, then the step that was interrupted with what the search established
    assert len(log_lines) == 4
    interruption = log_lines[-1].split(" | ")[2]
    if search_from == "below":
        assert interruption.startswith("INTERRUPTED wc <=2 t ")
        assert interruption.endswith(" by SIGINT no trail <=1")
    else:
        best_weight = float(log_lines[2].split(" wg ")[1].split(" ")[0])
        best_trail = log_lines[2].split(" pt ")[1]
        assert interruption.startswith(f"INTERRUPTED wc <={int(best_weight) - 1} t ")
        assert interruption.endswith(f" by SIGINT best wg {best_weight:.2f} pt {best_trail}")


def test_search_xor_differential_trail_down_to_weight_with_wrong_weights():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="end_weight"):
        sat.search_xor_differential_trail_down_to_weight(-1)
    with pytest.raises(ValueError, match="start_weight"):
        sat.search_xor_differential_trail_down_to_weight(5, start_weight=4)


def test_search_xor_differential_trail_down_to_weight_related_key():
    speck = SpeckBlockCipher(number_of_rounds=5)
    sat = SatXorDifferentialModel(speck)
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="not_equal", bit_positions=range(64), bit_values=[0] * 64
    )
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="equal", bit_positions=range(32), bit_values=[0] * 32
    )
    trail = sat.search_xor_differential_trail_down_to_weight(0, fixed_values=[key, plaintext])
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

def test_compute_xor_differential_weight():
    from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
    p = '0x04400000000000000044400000000000'
    c = '0x00044004444404004400444044400040'
    w = 31
    s = "KISSAT_EXT"

    ublock = UblockBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(ublock)
    weight, trails= sat.compute_xor_differential_weight(
        plaintext= p,
        ciphertext= c,
        upper_weight= w,
        solver_name= s,
        log= True
    )
    assert round(weight,4) == 25.7146 and len(trails) == 8

    file_name = f"compute_sat_xor_differential_weight__trails__{ublock}_{p}_{c}__geq{0}_leq{w}__{s}solver.log"
    with open(file_name, "r") as file:
        file_content = file.read()
    for trail in trails:
        assert str(trail) in file_content
    remove(file_name)
    
    file_name = f"compute_sat_xor_differential_weight__{ublock}_{p}_{c}__geq{0}_leq{w}__{s}solver.log"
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
    weight, trails= sat.compute_xor_differential_weight(
    plaintext= p,
    ciphertext= c,
    lower_weight= 30,
    upper_weight= w,
    solver_name= s
    )

    assert len(trails) == 27
    assert round(weight,2) == 29.47 # matches the differential weight reported in Table 2 of https://eprint.iacr.org/2016/209.pdf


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
        if path.exists(log_file_name):
            remove(log_file_name)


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
