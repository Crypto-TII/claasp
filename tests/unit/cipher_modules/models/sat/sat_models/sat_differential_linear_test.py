import itertools
import math
import platform
from os import path, remove

import pytest

from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
from claasp.cipher_modules.models.sat.solvers import CADICAL_EXT
from claasp.cipher_modules.models.utils import (
    best_trail_file_name,
    differential_linear_checker_for_block_cipher_single_key,
    forecast_file_name,
    integer_to_bit_list,
    set_fixed_variables,
    truncated_differential_linear_checker_permutation,
)
from claasp.ciphers.block_ciphers.aradi_block_cipher_sbox import AradiBlockCipherSBox
from claasp.ciphers.block_ciphers.simeck_block_cipher import SimeckBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.permutations.chacha_permutation import ROUND_MODE_HALF, ChachaPermutation
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, OPTIMAL_SOLUTION, SATISFIABLE, SATISFIED


def test_differential_linear_trail_with_fixed_weight_6_rounds_speck():
    """Test for finding a differential-linear trail with fixed weight for 6 rounds of Speck."""
    speck = SpeckBlockCipher(number_of_rounds=6)
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2, 3):
        middle_part_components.append(speck.components_in_round(round_number))
    for round_number in range(3, 6):
        bottom_part_components.append(speck.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x05020402, 32, "big"),
    )

    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )

    ciphertext_difference = set_fixed_variables(
        component_id="cipher_output_5_12",
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x00040004, 32, "big"),
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(speck, component_model_list)

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=10, fixed_values=[key, plaintext, ciphertext_difference], solver_name=CADICAL_EXT, num_unknown_vars=2
    )
    assert trail["status"] == SATISFIABLE


def test_lowest_differential_linear_trail_with_fixed_weight_6_rounds_speck():
    """Test for finding the lowest differential-linear trail with fixed weight for 6 rounds of Speck."""
    speck = SpeckBlockCipher(number_of_rounds=6)
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2, 3):
        middle_part_components.append(speck.components_in_round(round_number))
    for round_number in range(3, 6):
        bottom_part_components.append(speck.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )

    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )

    ciphertext_difference = set_fixed_variables(
        component_id="cipher_output_5_12", constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(speck, component_model_list)

    trail = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
        fixed_values=[key, plaintext, ciphertext_difference], solver_name=CADICAL_EXT, num_unknown_vars=2
    )
    assert trail["status"] == SATISFIABLE



def _speck_6_rounds_differential_linear_model():
    """
    Return the cipher, the model and the fixed values of a differential-linear split of 6 rounds of Speck.

    It is the split of test_differential_linear_trail_with_fixed_weight_6_rounds_speck, with looser fixed values; its
    lowest weight is 10 (see test_lowest_differential_linear_trail_with_log_6_rounds_speck).
    """
    speck = SpeckBlockCipher(number_of_rounds=6)
    component_model_list = {
        "middle_part_components": [component.id for component in speck.components_in_round(2)],
        "bottom_part_components": [
            component.id for round_number in range(3, 6) for component in speck.components_in_round(round_number)
        ],
    }
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    ciphertext_difference = set_fixed_variables(
        component_id="cipher_output_5_12", constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )

    return speck, SatDifferentialLinearModel(speck, component_model_list), [key, plaintext, ciphertext_difference]


def test_lowest_differential_linear_trail_with_log_6_rounds_speck(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck, sat_heterogeneous_model, fixed_values = _speck_6_rounds_differential_linear_model()
    # same split as test_differential_linear_trail_with_fixed_weight_6_rounds_speck, which finds a trail of weight 10
    # with stricter fixed values (so the lowest weight here is at most 10); the log below proves it is exactly 10
    lowest_weight = 10
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_linear_trail_from_below__{CADICAL_EXT}solver.log"
    )
    try:
        trail = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
            fixed_values=fixed_values,
            solver_name=CADICAL_EXT,
            num_unknown_vars=2,
            log=True,
        )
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
        f" | 0:00:00 | {speck.id} XOR_DIFFERENTIAL_LINEAR_MODEL search from below s {CADICAL_EXT} o none f "
        "key[0:64]=0 plaintext[0:32]!=0 cipher_output_5_12[0:32]!=0"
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


def test_build_xor_differential_linear_model_with_fixed_variables():
    _, sat_heterogeneous_model, fixed_values = _speck_6_rounds_differential_linear_model()
    sat_heterogeneous_model.build_xor_differential_linear_model(10, 2)
    sat_heterogeneous_model.model_constraints.extend(
        sat_heterogeneous_model.fix_variables_value_constraints(
            fixed_values,
            sat_heterogeneous_model.regular_components,
            sat_heterogeneous_model.truncated_components,
            sat_heterogeneous_model.linear_components,
        )
    )
    manually_fixed_constraints = list(sat_heterogeneous_model.model_constraints)

    sat_heterogeneous_model.build_xor_differential_linear_model(10, 2, fixed_variables=fixed_values)
    assert sat_heterogeneous_model.model_constraints == manually_fixed_constraints

    sat_heterogeneous_model.build_xor_differential_linear_model(10, 2, fixed_variables=None)
    without_fixed_variables = len(sat_heterogeneous_model.model_constraints)
    assert without_fixed_variables < len(manually_fixed_constraints)


# Goal: the search stops as soon as it finds a trail of weight at most end_weight. With end_weight 0, it is the search
# from above of find_lowest_weight_xor_differential_linear_trail, tested with it.
def test_search_xor_differential_linear_trail_down_to_weight_6_rounds_speck():
    _, sat_heterogeneous_model, fixed_values = _speck_6_rounds_differential_linear_model()
    lowest_weight = 10
    end_weight = lowest_weight + 2

    trail = sat_heterogeneous_model.search_xor_differential_linear_trail_down_to_weight(
        end_weight, fixed_values=fixed_values, solver_name=CADICAL_EXT, num_unknown_vars=2
    )
    assert trail["status"] == SATISFIABLE
    assert lowest_weight <= trail["total_weight"] <= end_weight
    assert trail["test_name"] == "search_xor_differential_linear_trail_down_to_weight"


def test_lowest_differential_linear_trail_from_above_6_rounds_speck():
    _, sat_heterogeneous_model, fixed_values = _speck_6_rounds_differential_linear_model()
    lowest_weight = 10

    trail = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
        fixed_values=fixed_values, solver_name=CADICAL_EXT, num_unknown_vars=2, search_from="above"
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
    assert trail["test_name"] == "find_lowest_weight_differential_linear_trail"

    # start_weight is an upper bound for the lowest weight
    trail = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
        fixed_values=fixed_values,
        solver_name=CADICAL_EXT,
        num_unknown_vars=2,
        start_weight=lowest_weight + 2,
        search_from="above",
    )
    assert trail["total_weight"] == lowest_weight
    trail = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
        fixed_values=fixed_values,
        solver_name=CADICAL_EXT,
        num_unknown_vars=2,
        start_weight=lowest_weight - 1,
        search_from="above",
    )
    assert trail["status"] == "UNSATISFIABLE"
    assert trail["total_weight"] is None


def test_lowest_differential_linear_trail_from_above_with_log_6_rounds_speck(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck, sat_heterogeneous_model, fixed_values = _speck_6_rounds_differential_linear_model()
    lowest_weight = 10
    log_file_name = (
        f"{speck.id}__sat_find_lowest_weight_xor_differential_linear_trail_from_above__{CADICAL_EXT}solver.log"
    )
    try:
        trail = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
            fixed_values=fixed_values, solver_name=CADICAL_EXT, num_unknown_vars=2, log=True, search_from="above"
        )
        with open(log_file_name) as f:
            log_content = f.read()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} XOR_DIFFERENTIAL_LINEAR_MODEL search from above s {CADICAL_EXT} o none "
        "f key[0:64]=0 plaintext[0:32]!=0 cipher_output_5_12[0:32]!=0"
    )
    steps = [line.split(" | ")[2].split(" ") for line in log_lines[1:-1]]
    assert [step[0] for step in steps] == ["SAT"] * (len(steps) - 1) + ["UNSAT"]
    assert steps[0][1:3] == ["wc", "none"]
    assert steps[-1][1:3] == ["wc", f"<={lowest_weight - 1}"]
    weights = [float(step[step.index("wg") + 1]) for step in steps[:-1]]
    assert weights == sorted(weights, reverse=True)
    assert weights[-1] == trail["total_weight"]
    plaintext = trail["components_values"]["plaintext"]["value"]
    ciphertext = trail["components_values"]["cipher_output_5_12"]["value"]
    assert log_lines[-3].endswith(f" pt {plaintext} ct {ciphertext}")
    assert log_lines[-1].split(" | ")[2] == (
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} ct {ciphertext}"
    )


# Lv, Zhang, "Automated differential-linear cryptanalysis of SIMON-like ciphers via truncated differential", Designs,
# Codes and Cryptography 94, 196 (2026) (https://doi.org/10.1007/s10623-026-01931-w), Table 10: a differential-linear
# trail of 14 rounds of SIMECK32/64, given as
# - ``differences``: the plaintext difference, then the differences after rounds 1 to 4 (exact differential) and 5 to
#   8 (deterministic truncated differential, * for an unknown bit);
# - ``masks``: the linear masks after rounds 9 to 14;
# - ``differential_weight`` and ``linear_weight``: the probability weight of rounds 1 to 4 and the correlation weight
#   of rounds 9 to 14 (the weight of the trail is differential_weight + 2 * linear_weight = 18).
# Tables 5 and 6 are not used: the first rounds of Table 5 (SIMON32) are impossible for SIMON, but match SIMECK and
# Table 10 rotated by two bits; Table 6 (SIMON48) uses a probabilistic truncated transition (in round 8), which the
# deterministic truncated part of SatDifferentialLinearModel cannot express.
SIMECK32_14_ROUNDS_DIFFERENTIAL_LINEAR_TRAIL = {
    "differences": (
        "00010000000000000010100000000000",
        "00001000000000000001000000000000",
        "00000000000000000000100000000000",
        "00001000000000000000000000000000",
        "00010000000000000000100000000000",
        "001*1000000000*00001000000000000",
        "01***0000*000***001*1000000000*0",
        "1****000***0****01***0000*000***",
        "******0*********1****000***0****",
    ),
    "masks": (
        "00000100000000000000000000000000",
        "00000000000000000000010000000000",
        "00000100000000000000001000000000",
        "00000010000000000000010100000000",
        "00000101000000000000000010000000",
        "00000000100000000000010101000000",
    ),
    "differential_weight": 6,
    "linear_weight": 6,
}


# Goal: between the ends of a differential-linear trail of the literature (plaintext difference and output mask), the
# searches from below and from above find the weight of the trail of the paper, and the trail of the paper itself.
# Fixed: the plaintext difference, the output mask and a zero key difference.
# Searched: every difference and mask in between; rounds 1 to 4 form the differential part, rounds 5 to 8 the
# truncated part and rounds 9 to 14 the linear part. Only the components depending on the plaintext are in the
# truncated and linear parts: the paper takes independent round keys, while a linear part through the key schedule
# of SIMECK would cost 2 more. The truncated part is not limited (num_unknown_vars=None): the paper has 26 unknown bits
# after round 8.
# Data source: Lv, Zhang, Designs, Codes and Cryptography 2026, Table 10 (SIMECK32_14_ROUNDS_DIFFERENTIAL_LINEAR_TRAIL).
@pytest.mark.parametrize("search_from", ["below", "above"])
def test_lowest_differential_linear_trail_between_the_ends_of_a_simeck32_trail_of_the_literature(search_from):
    trail = SIMECK32_14_ROUNDS_DIFFERENTIAL_LINEAR_TRAIL
    simeck = SimeckBlockCipher(number_of_rounds=14)
    plaintext_dependent_ids = {INPUT_PLAINTEXT}
    for component in simeck.all_components():
        if any(input_id in plaintext_dependent_ids for input_id in component.input_id_links):
            plaintext_dependent_ids.add(component.id)

    def data_components(rounds):
        return [
            component.id
            for round_number in rounds
            for component in simeck.components_in_round(round_number)
            if component.id in plaintext_dependent_ids
        ]

    component_model_list = {
        "middle_part_components": data_components(range(4, 8)),
        "bottom_part_components": data_components(range(8, 14)),
    }
    sat_heterogeneous_model = SatDifferentialLinearModel(simeck, component_model_list)
    fixed_values = [
        set_fixed_variables(INPUT_KEY, "equal", range(64), (0,) * 64),
        set_fixed_variables(INPUT_PLAINTEXT, "equal", range(32), [int(bit) for bit in trail["differences"][0]]),
        set_fixed_variables("cipher_output_13_5", "equal", range(32), [int(bit) for bit in trail["masks"][-1]]),
    ]

    solution = sat_heterogeneous_model.find_lowest_weight_xor_differential_linear_trail(
        fixed_values=fixed_values, solver_name=CADICAL_EXT, num_unknown_vars=None, search_from=search_from
    )

    assert solution["status"] == SATISFIABLE
    assert solution["total_weight"] == trail["differential_weight"] + 2 * trail["linear_weight"]
    components_values = solution["components_values"]
    differential_weight, linear_weight = (
        sum(components_values[component["component_id"]]["weight"] for component in components)
        for components in (sat_heterogeneous_model.regular_components, sat_heterogeneous_model.linear_components)
    )
    assert differential_weight == trail["differential_weight"]
    assert linear_weight == trail["linear_weight"]

    # the trail found is the one of the paper, round by round; the truncated values write an unknown bit as ?
    round_output_ids = [f"intermediate_output_{round_number}_5" for round_number in range(13)] + ["cipher_output_13_5"]
    found_rounds = []
    for round_output_id in round_output_ids:
        value = components_values[round_output_id]["value"]
        if value.startswith("0x"):
            value = format(int(value, 16), "032b")
        found_rounds.append(value.replace("?", "*"))
    assert found_rounds == list(trail["differences"][1:]) + list(trail["masks"])


def test_differential_linear_trail_with_fixed_weight_3_rounds_chacha():
    """Test for finding a differential-linear trail with fixed weight for 3 rounds of ChaCha permutation."""
    chacha = ChachaPermutation(number_of_rounds=6, round_mode=ROUND_MODE_HALF)
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(1):
        top_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(1, 3):
        middle_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(3, 6):
        bottom_part_components.append(chacha.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(512),
        bit_values=integer_to_bit_list(
            0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008000000000000000000000000,
            512,
            "big",
        ),
    )

    cipher_output_5_24 = set_fixed_variables(
        component_id="cipher_output_5_24",
        constraint_type="equal",
        bit_positions=range(512),
        bit_values=integer_to_bit_list(
            0x00010000000100010000000100030003000000800000008000000000000001800000000000000001000000010000000201000101010000000000010103000101,
            512,
            "big",
        ),
    )

    modadd_3_15 = set_fixed_variables(
        component_id=f"modadd_3_15", constraint_type="not_equal", bit_positions=range(32), bit_values=[0] * 32
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(chacha, component_model_list)

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=5,
        fixed_values=[plaintext, modadd_3_15, cipher_output_5_24],
        solver_name=CADICAL_EXT,
        num_unknown_vars=511,
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] <= 5


def test_differential_linear_trail_with_fixed_weight_4_rounds_aradi():
    """Test for finding a differential-linear trail with fixed weight for 4 rounds of Aradi block cipher."""
    aradi = AradiBlockCipherSBox(number_of_rounds=4)
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(1):
        top_part_components.append(aradi.components_in_round(round_number))
    for round_number in range(1, 3):
        middle_part_components.append(aradi.components_in_round(round_number))
    for round_number in range(3, 4):
        bottom_part_components.append(aradi.components_in_round(round_number))
    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(128),
        bit_values=integer_to_bit_list(0x00000000000080000000000000008000, 128, "big"),
    )

    cipher_output_3_86 = set_fixed_variables(
        component_id="cipher_output_3_86",
        constraint_type="equal",
        bit_positions=range(128),
        bit_values=integer_to_bit_list(0x90900120800000011010002000000000, 128, "big"),
    )

    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(256), bit_values=[0] * 256
    )

    sbox_4_8 = set_fixed_variables(
        component_id="sbox_3_8", constraint_type="not_equal", bit_positions=range(4), bit_values=[0] * 4
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(aradi, component_model_list)

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=10,
        fixed_values=[key, plaintext, sbox_4_8, cipher_output_3_86],
        solver_name=CADICAL_EXT,
        num_unknown_vars=128 - 1,
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] <= 10


def test_differential_linear_trail_with_fixed_weight_4_rounds_chacha():
    """Test for finding a differential-linear trail with fixed weight for 4 rounds of ChaCha permutation."""
    chacha = ChachaPermutation(number_of_rounds=8, round_mode=ROUND_MODE_HALF)
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2):
        top_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(2, 4):
        middle_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(4, 8):
        bottom_part_components.append(chacha.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(512),
        bit_values=integer_to_bit_list(
            0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000088088780,
            512,
            "big",
        ),
    )

    modadd_4_15 = set_fixed_variables(
        component_id="modadd_4_15", constraint_type="not_equal", bit_positions=range(32), bit_values=[0] * 32
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(chacha, component_model_list)

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=32, fixed_values=[plaintext, modadd_4_15], solver_name=CADICAL_EXT, num_unknown_vars=511
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] <= 32


def test_differential_linear_trail_with_fixed_weight_4_rounds_chacha_second_case():
    """Test for finding a differential-linear trail with fixed weight for 4 rounds of ChaCha permutation."""
    chacha = ChachaPermutation(number_of_rounds=8, round_mode=ROUND_MODE_HALF)
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2):
        top_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(2, 4):
        middle_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(4, 8):
        bottom_part_components.append(chacha.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(512),
        bit_values=integer_to_bit_list(
            0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000088088780,
            512,
            "big",
        ),
    )

    modadd_4_15 = set_fixed_variables(
        component_id=f"modadd_4_15", constraint_type="not_equal", bit_positions=range(32), bit_values=(0,) * 32
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(chacha, component_model_list)

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=32, fixed_values=[plaintext, modadd_4_15], solver_name=CADICAL_EXT, num_unknown_vars=511
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] <= 32


def test_differential_linear_trail_with_fixed_weight_8_rounds_chacha_one_case():
    """Test for finding a differential-linear trail with fixed weight for 4 rounds of ChaCha permutation.
    This test is using in the middle part the semi-deterministic model.
    """
    chacha = ChachaPermutation(number_of_rounds=8, round_mode=ROUND_MODE_HALF)
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2):
        top_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(2, 3):
        middle_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(3, 8):
        bottom_part_components.append(chacha.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    state_size = 512
    initial_state_positions = [0] * state_size
    initial_state_positions[508] = 1

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=list(range(state_size)),
        bit_values=integer_to_bit_list(
            0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000,
            state_size,
            "big",
        ),
    )

    intermediate_output_2_24_string = "0000000000000000000000000000000000000000000000000000000000000000001000000010000000000?10000000100000010000000000000000000000000000000000010000000000000000000000?100000000000100000000000000000000000100000000000100000000000100001000100010001000100010001000100000001000000010001000000010000000000000000000000000010000000000000000000000?1000000000001000000000000000100000001000000000001000000000000000000000000000000000000000?100000001000100000001000000000000000000000000001000000000000000000000011000000000001000000"
    intermediate_output_2_24_position_values = []
    for intermediate_output_2_24_char in intermediate_output_2_24_string:
        if intermediate_output_2_24_char == "?":
            intermediate_output_2_24_position_values.append(2)
        else:
            intermediate_output_2_24_position_values.append(int(intermediate_output_2_24_char))

    intermediate_output_2_24 = set_fixed_variables(
        component_id="intermediate_output_2_24",
        constraint_type="equal",
        bit_positions=list(range(state_size)),
        bit_values=intermediate_output_2_24_position_values,
    )

    ciphertext = set_fixed_variables(
        component_id="cipher_output_7_24",
        constraint_type="equal",
        bit_positions=list(range(state_size)),
        bit_values=integer_to_bit_list(
            0x00000001000000000000000101010181000080800000000000000000000800800000100000000101000000010000000000000000000000010100000100000101,
            state_size,
            "big",
        ),
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(
        chacha, component_model_list, middle_part_model="sat_semi_deterministic_truncated_xor_differential_constraints"
    )

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=60,
        fixed_values=[plaintext, ciphertext, intermediate_output_2_24],
        solver_name=CADICAL_EXT,
        num_unknown_vars=8,
        unknown_window_size_configuration={
            "max_number_of_sequences_window_size_0": 80,
            "max_number_of_sequences_window_size_1": 25,
            "max_number_of_sequences_window_size_2": 190,
        },
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 13


@pytest.mark.skipif(platform.machine() in ("aarch64", "arm64"),
                    reason="SAT solve exceeds isolate-timeout on slower ARM runners")
def test_differential_linear_trail_with_fixed_weight_4_rounds_chacha_golden():
    """Test for finding a differential-linear trail with fixed weight for 4 rounds of ChaCha permutation.
    This test is using in the middle part the semi-deterministic model.
    """
    chacha = ChachaPermutation(number_of_rounds=8, round_mode=ROUND_MODE_HALF)
    # import ipdb; ipdb.set_trace()
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2):
        top_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(2, 4):
        middle_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(4, 8):
        bottom_part_components.append(chacha.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    state_size = 512

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="not_equal",
        bit_positions=list(range(state_size)),
        bit_values=(0,) * state_size,
    )

    modadd_3_0 = set_fixed_variables(
        component_id="modadd_4_0", constraint_type="not_equal", bit_positions=list(range(32)), bit_values=(0,) * 32
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(
        chacha, component_model_list, middle_part_model="sat_semi_deterministic_truncated_xor_differential_constraints"
    )

    trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
        weight=12,
        fixed_values=[plaintext, modadd_3_0],
        solver_name=CADICAL_EXT,
        num_unknown_vars=8,
    )
    print(trail)
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] <= 12


def test_diff_lin_chacha():
    """
    This test is verifying experimentally the test test_differential_linear_trail_with_fixed_weight_3_rounds_chacha
    """
    input_difference = 0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008000000000000000000000000
    output_mask = 0x00010000000100010000000100030003000000800000008000000000000001800000000000000001000000010000000201000101010000000000010103000101
    input_difference_as_string = bin(input_difference)[2:].zfill(512)
    output_mask_as_string = bin(output_mask)[2:].zfill(512)
    number_of_samples = 2**13
    number_of_rounds = 6
    state_size = 512
    chacha = ChachaPermutation(number_of_rounds=number_of_rounds, round_mode=ROUND_MODE_HALF)
    corr = truncated_differential_linear_checker_permutation(
        chacha, input_difference_as_string, output_mask_as_string, number_of_samples, state_size
    )
    abs_corr = abs(corr)
    assert abs(math.log(abs_corr, 2)) < 3


def test_diff_lin_chacha_8():
    """
    This test is verifying experimentally the test test_differential_linear_trail_with_fixed_weight_3_rounds_chacha
    """
    input_difference = 0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000
    output_mask = 0x00000001000000000000000101010181000080800000000000000000000800800000100000000101000000010000000000000000000000010100000100000101
    output_mask_as_string = bin(output_mask)[2:].zfill(512)
    number_of_samples = 2**10
    number_of_rounds = 8
    state_size = 512
    input_difference_as_string = bin(input_difference)[2:].zfill(512)
    chacha = ChachaPermutation(number_of_rounds=number_of_rounds, round_mode=ROUND_MODE_HALF)
    corr = truncated_differential_linear_checker_permutation(
        chacha, input_difference_as_string, output_mask_as_string, number_of_samples, state_size
    )
    abs_corr = abs(corr)
    assert abs(math.log(abs_corr, 2)) < 8


def test_diff_lin_speck():
    """
    This test is verifying experimentally the test test_differential_linear_trail_with_fixed_weight_6_rounds_speck
    """
    input_difference = 0x02110A04
    output_mask = 0x02000201
    output_mask_as_string = bin(output_mask)[2:].zfill(32)
    number_of_samples = 2**15
    number_of_rounds = 6
    fixed_key = 0x0
    speck = SpeckBlockCipher(number_of_rounds=number_of_rounds)
    block_size = speck.inputs_bit_size[0]
    key_size = speck.inputs_bit_size[1]
    corr = differential_linear_checker_for_block_cipher_single_key(
        speck, input_difference, output_mask_as_string, number_of_samples, block_size, key_size, fixed_key, seed=42
    )
    abs_corr = abs(corr)
    assert abs(math.log(abs_corr, 2)) <= 8


def test_diff_lin_aradi():
    """
    This test is verifying experimentally the test test_differential_linear_trail_with_fixed_weight_4_rounds_aradi
    """
    input_difference = 0x00000000000080000000000000008000
    output_mask = 0x90900120800000011010002000000000
    output_mask_as_string = bin(output_mask)[2:].zfill(128)
    number_of_samples = 2**12
    number_of_rounds = 4
    fixed_key = 0x90900120800000011010002000000000
    speck = AradiBlockCipherSBox(number_of_rounds=number_of_rounds)
    block_size = speck.inputs_bit_size[0]
    key_size = speck.inputs_bit_size[1]
    corr = differential_linear_checker_for_block_cipher_single_key(
        speck, input_difference, output_mask_as_string, number_of_samples, block_size, key_size, fixed_key, seed=42
    )
    abs_corr = abs(corr)
    assert abs(math.log(abs_corr, 2)) < 8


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
def test_search_xor_differential_linear_trail_down_to_weight_with_time_cutoff_6_rounds_speck(monkeypatch):
    _, sat_heterogeneous_model, fixed_values = _speck_6_rounds_differential_linear_model()
    lowest_weight = 10

    trail = sat_heterogeneous_model.search_xor_differential_linear_trail_down_to_weight_with_time_cutoff(
        0, 60, fixed_values=fixed_values, solver_name=CADICAL_EXT, num_unknown_vars=2
    )
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, OPTIMAL_SOLUTION)
    assert trail["total_weight"] == lowest_weight
    assert trail["test_name"] == "search_xor_differential_linear_trail_down_to_weight_with_time_cutoff"

    calls = _cut_off_at_call(monkeypatch, sat_heterogeneous_model, 2)
    trail = sat_heterogeneous_model.search_xor_differential_linear_trail_down_to_weight_with_time_cutoff(
        0, 60, fixed_values=fixed_values, solver_name=CADICAL_EXT, num_unknown_vars=2, start_weight=lowest_weight + 4
    )
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert lowest_weight <= trail["total_weight"] <= lowest_weight + 4
    assert len(calls) == 2
    assert all(kwargs["timeout_in_seconds"] == 60 and kwargs["allow_unknown"] for kwargs in calls)
