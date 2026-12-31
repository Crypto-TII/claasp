import json
import math
import os
import pickle
import re
import signal
import sys
import threading
import time
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace

import numpy as np
import pytest

from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
from claasp.cipher_modules.models.utils import (
    AllTrailsSearchLog,
    all_trails_file_name,
    best_trail_file_name,
    TrailSearchInterruptionLog,
    _sample_truncated_difference_from_string,
    _save_trail_search_conclusion,
    _w_diff_linear_sk,
    _w_diff_perm,
    _w_diff_trunc_perm,
    _w_diff_trunc_perm_io,
    _w_diff_trunc_sk,
    _w_linear_sk,
    _w_sdpi_diff_linear_perm,
    _w_sdpi_diff_perm,
    _w_trunc_diff_linear_perm,
    boomerang_checker_for_block_cipher_single_key,
    check_if_implemented_component,
    convert_solver_solution_to_dictionary,
    differential_checker_permutation,
    differential_linear_checker_for_block_cipher_single_key,
    differential_truncated_checker_permutation,
    differential_truncated_checker_permutation_input_and_output_truncated,
    differential_truncated_checker_single_key,
    exponential_predict,
    find_sign_for_xor_linear_trails,
    forecast_file_name,
    get_related_key_scenario_format_for_fixed_values,
    get_single_key_scenario_format_for_fixed_values,
    hex_to_bitlist,
    integer_to_bit_list,
    join_and_sanitize_strings,
    linear_checker_for_block_cipher_single_key,
    linear_checker_permutation,
    print_components_values,
    save_trail_found_by_minimization,
    save_trail_lower_bounds_and_time_estimates,
    save_trail_search_from_above_conclusion,
    save_trail_search_header,
    save_trail_upper_bounds_and_times,
    set_component_solution,
    set_component_value_weight_sign,
    set_fixed_variables,
    shared_difference_paired_input_differential_checker_permutation,
    shared_difference_paired_input_differential_linear_checker_permutation,
    to_bias_for_xor_linear_trail,
    to_correlation_for_xor_linear_trail,
    to_probability_for_xor_linear_trail,
    trail_search_result_from_above,
    truncated_differential_linear_checker_permutation,
    write_model_to_file,
    write_solution_to_file,
)
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.permutations.keccak_sbox_permutation import KeccakSboxPermutation
from claasp.ciphers.permutations.chacha_permutation import ROUND_MODE_HALF, ChachaPermutation
from claasp.ciphers.permutations.salsa_permutation import SalsaPermutation
from claasp.name_mappings import WORD_OPERATION

NOT_EQUAL = 'not equal'

class DummyIdentityBlockCipher:
    def evaluate_vectorized(self, inputs):
        return [inputs[0]]


class DummyComponent:
    def __init__(self, component_id, component_type, description=None, suffixes=None):
        self.id = component_id
        self.type = component_type
        self.description = description if description is not None else []
        self.suffixes = suffixes if suffixes is not None else [""]


class DummyCipherForMeasures:
    def __init__(self, components):
        self._components = components

    def all_components(self):
        return self._components


def test_hex_to_bitlist():
    assert hex_to_bitlist("0xabc10") == hex_to_bitlist("0Xabc10")
    assert hex_to_bitlist("0xabc10") == [1, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]


def test_hex_to_bitlist_invalid_prefix_raises():
    with pytest.raises(ValueError, match="Hex string must start with 0x"):
        hex_to_bitlist("abc10")


def test_check_if_implemented_component_invalid_word_operation():
    component = DummyComponent("wo_0", WORD_OPERATION, description=["UNSUPPORTED"])
    out = StringIO()
    with redirect_stdout(out):
        assert check_if_implemented_component(component) is False
    assert "wo_0 not yet implemented" in out.getvalue()


def test_join_and_sanitize_strings_and_write_model_to_file(tmp_path):
    assert join_and_sanitize_strings(["model°", "round#1"]) == "_model_round1"

    file_name = tmp_path / "model.txt"
    write_model_to_file(["line_1", "line_2"], str(file_name))
    assert file_name.read_text() == "line_1\nline_2\n"


def test_to_bias_and_probability_measure_conversion_branches():
    cipher = DummyCipherForMeasures([DummyComponent("c0", "sbox", suffixes=[""])])

    proba_solution = {
        "measure": "probability",
        "total_weight": 0.0,
        "components_values": {"c0": {"weight": 0.5}},
    }
    bias_solution = to_bias_for_xor_linear_trail(cipher, proba_solution)
    assert bias_solution["measure"] == "bias"

    bias_input = {
        "measure": "bias",
        "total_weight": 1.0,
        "components_values": {"c0": {"weight": 1.0}},
    }
    proba_from_bias = to_probability_for_xor_linear_trail(cipher, bias_input)
    assert proba_from_bias["measure"] == "probability"


def test_set_component_solution_helpers():
    assert set_component_value_weight_sign("0xab", 3, -1) == {"value": "0xab", "weight": 3, "sign": -1}
    assert set_component_solution("abcd") == {"value": "abcd"}
    assert set_component_solution("abcd", weight=2, sign=1) == {"value": "abcd", "weight": 2, "sign": 1}


def test_sample_truncated_difference_from_string_validation_and_bits():
    rng = np.random.default_rng(0)
    with pytest.raises(ValueError, match="pattern length"):
        _sample_truncated_difference_from_string("01", 2, 8, rng)
    with pytest.raises(ValueError, match="may only contain"):
        _sample_truncated_difference_from_string("0A000000", 2, 8, rng)

    samples = _sample_truncated_difference_from_string("10??????", 16, 8, np.random.default_rng(1))
    assert samples.shape == (1, 16)
    assert np.all((samples[0] & 0b10000000) == 0b10000000)
    assert np.all((samples[0] & 0b01000000) == 0)


def test_parallel_and_validation_paths_for_checker_helpers():
    cipher = DummyIdentityBlockCipher()

    corr_seq = differential_linear_checker_for_block_cipher_single_key(
        cipher, 0, "10000000", 32, 8, 8, 0, seed=7, num_workers=1
    )
    corr_par = differential_linear_checker_for_block_cipher_single_key(
        cipher, 0, "10000000", 32, 8, 8, 0, seed=7, num_workers=2
    )
    assert -1.0 <= corr_seq <= 1.0
    assert -1.0 <= corr_par <= 1.0

    lin_corr_par = linear_checker_for_block_cipher_single_key(
        cipher, "00000000", "00000000", 32, 8, 8, 0, seed=5, num_workers=2
    )
    assert lin_corr_par == 1.0

    prob_weight = differential_truncated_checker_single_key(
        cipher, 0, "00000000", 32, 8, 0, 8, seed=3, num_workers=2
    )
    assert math.isfinite(prob_weight)
    assert prob_weight <= 0.0

    impossible = differential_truncated_checker_permutation(
        cipher, 0, "11111111", 32, 8, seed=9, num_workers=2
    )
    assert impossible <= 0.0

    with pytest.raises(ValueError, match="State size must be a multiple of 8"):
        differential_checker_permutation(cipher, 0, 0, 8, 7)


def test_boomerang_checker_for_block_cipher_single_key():
    speck = SpeckBlockCipher(number_of_rounds=5)

    # deterministic edge cases: a zero difference on either side always returns
    assert boomerang_checker_for_block_cipher_single_key(speck, 0, 0, 4096, 32, 64, 0) == 1.0
    assert boomerang_checker_for_block_cipher_single_key(speck, 0x81008102, 0, 4096, 32, 64, 0) == 1.0
    assert boomerang_checker_for_block_cipher_single_key(speck, 0, 0x00008000, 4096, 32, 64, 0) == 1.0
    # the parallel path also returns 1.0 on a deterministic case
    assert boomerang_checker_for_block_cipher_single_key(speck, 0, 0, 4096, 32, 64, 0, num_workers=2) == 1.0

    # rounds 4 -> 7 sub-distinguisher (through the boomerang switch) of the SPECK32/64
    # characteristic from Wang, Wang, Sun, "SAT-aided Automatic Search of Boomerang
    # Distinguishers for ARX Ciphers", ToSC, Table 6: round-4 difference 0x81008102,
    # round-7 difference 0x0a040804, boomerang probability ~ 2^-14. Single-key, so a
    # 3-round reduced Speck reproduces it.
    prob = boomerang_checker_for_block_cipher_single_key(
        SpeckBlockCipher(number_of_rounds=3), 0x81008102, 0x0a040804, 1 << 18, 32, 64, 0, seed=1
    )
    assert 2 ** -17 < prob < 2 ** -11

    # input validation
    with pytest.raises(ValueError, match="State size must be a multiple of 8"):
        boomerang_checker_for_block_cipher_single_key(speck, 0, 0, 16, 7, 64, 0)
    with pytest.raises(ValueError, match="Key size must be a multiple of 8"):
        boomerang_checker_for_block_cipher_single_key(speck, 0, 0, 16, 32, 7, 0)


def test_print_components_values():
    old_stdout = sys.stdout
    result = StringIO()
    sys.stdout = result
    print_components_values({'components_values': {
        'plaintext': {
            'value': '0x1234',
            'weight': 0},
        'key': {
            'value': '0xabcd',
            'weight': 7}}})
    sys.stdout = old_stdout

    assert result.getvalue() == f"┌───────────────────────────┬──────────────────────────────────────────┬────────┐\n" \
                                f"│ COMPONENT ID              │ VALUE                                    │ WEIGHT │\n" \
                                f"├───────────────────────────┼──────────────────────────────────────────┼────────┤\n" \
                                f"│ plaintext                 │ 0x1234                                   │ -      │\n" \
                                f"├───────────────────────────┼──────────────────────────────────────────┼────────┤\n" \
                                f"│ key                       │ 0xabcd                                   │ 7      │\n" \
                                f"└───────────────────────────┴──────────────────────────────────────────┴────────┘\n"


def test_write_solution_to_file():
    speck = SpeckBlockCipher(number_of_rounds=4)
    file_name = 'claasp/previous_results/speck/sat/speck32_64_r22_cryptominisat.py'
    solution = convert_solver_solution_to_dictionary(speck.id, 'xor_differential', 'z3', 0.239, 175.5, [], 0)
    write_solution_to_file(solution, file_name)
    assert os.path.isfile(file_name)
    os.remove(file_name)


def test_to_bias_for_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4).remove_key_schedule()
    milp = MilpXorLinearModel(speck)
    plaintext = set_fixed_variables(component_id='plaintext', constraint_type=NOT_EQUAL,
                                    bit_positions=range(32), bit_values=integer_to_bit_list(0x0, 32, 'big'))
    trail = milp.find_lowest_weight_xor_linear_trail([plaintext])
    solution = to_bias_for_xor_linear_trail(speck, trail)

    assert str(solution['cipher']) == 'speck_p32_k64_o32_r4'
    assert solution['total_weight'] == 4.0
    assert solution['measure'] == 'bias'


def test_to_probability_for_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4).remove_key_schedule()
    milp = MilpXorLinearModel(speck)
    plaintext = set_fixed_variables(component_id='plaintext', constraint_type=NOT_EQUAL, bit_positions=range(32),
                                    bit_values=integer_to_bit_list(0x0, 32, 'big'))
    trail = milp.find_lowest_weight_xor_linear_trail([plaintext])
    solution = to_probability_for_xor_linear_trail(speck, trail)

    assert str(solution['cipher']) == 'speck_p32_k64_o32_r4'
    assert solution['measure'] == 'probability'
    assert solution['total_weight'] == 0.83


def test_to_correlation_for_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4).remove_key_schedule()
    milp = MilpXorLinearModel(speck)
    plaintext = set_fixed_variables(component_id='plaintext', constraint_type=NOT_EQUAL,
                                    bit_positions=range(32), bit_values=integer_to_bit_list(0x0, 32, 'big'))
    trail = milp.find_lowest_weight_xor_linear_trail([plaintext])
    solution = to_correlation_for_xor_linear_trail(speck, trail)

    assert str(solution['cipher']) == 'speck_p32_k64_o32_r4'
    assert solution['measure'] == 'correlation'
    assert solution['total_weight'] == 3.0


def test_find_sign_for_xor_linear_trails():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3).remove_key_schedule()
    milp = MilpXorLinearModel(speck)
    plaintext = set_fixed_variables(component_id='plaintext', constraint_type=NOT_EQUAL,
                                    bit_positions=range(8), bit_values=integer_to_bit_list(0x0, 8, 'big'))
    trails = milp.find_all_xor_linear_trails_with_fixed_weight(1, fixed_values=[plaintext])
    trails_with_sign = find_sign_for_xor_linear_trails(speck, trails)

    assert abs(trails_with_sign[0]['final_sign']) == 1


def test_get_related_key_scenario_format_for_fixed_values():
    speck = SpeckBlockCipher(number_of_rounds=4)
    fixed_values = get_related_key_scenario_format_for_fixed_values(speck)
    assert fixed_values[0]["constraint_type"] == 'not_equal'


def test_get_single_key_scenario_format_for_fixed_values():
    speck = SpeckBlockCipher(number_of_rounds=4)
    fixed_values = get_single_key_scenario_format_for_fixed_values(speck)
    assert fixed_values[0]["constraint_type"] == 'equal'
    assert fixed_values[1]["constraint_type"] == 'not_equal'


def test_differential_checker_permutation():
    cipher = ChachaPermutation(number_of_rounds=1, round_mode=ROUND_MODE_HALF)
    input_difference = 0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008000000000000000000000000
    output_difference = 0x00000000000000000000000000000000800000000000000000000000000000000008000000000000000000000000000000080000000000000000000000000000

    probability_weight = differential_checker_permutation(
        cipher, input_difference, output_difference, 1 << 12, 512, seed=42
    )
    assert abs(probability_weight) < 2


def test_differential_truncated_checker_permutation():
    cipher = ChachaPermutation(number_of_rounds=3, round_mode=ROUND_MODE_HALF)
    input_difference = 0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008000000000000000000000000
    output_difference = '100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000????????????????????????????????????????????????????????????????????1000000000000000????????????????????100000000000????????????????????????10000000????????????????????????????????????10000000????????????????????????????????????????????????1000000000000000????????????????????1000000000000000000010000000000010000000000000000000000000000000000000000000????????????????????????????????00000000000000001000000000000000'
    input_difference = format(input_difference, "0512b") 
    probability_weight = differential_truncated_checker_permutation_input_and_output_truncated(
        cipher, input_difference, output_difference, 1 << 12, 512, seed=42
    )
    assert abs(probability_weight) < 2


def test_differential_truncated_checker_permutation_input_and_output_truncated_inv():
    """
    Test the following backward truncated differential.
    
    This backward distinguisher covers 2.5 rounds of ChaCha (5 half rounds).
    This backward distinguisher starts at the 7.5 round of ChaCha and ends at the 5th round of ChaCha.
    This distinguisher was found using the MiniZinc probabilistic truncated XOR differential model. You can add more distinguishers to increase confidence.
    
    Theoretical cost: 1.47
    """
    input_trunc_diff = "".join((
        f"20220000022001201120202222222200201002022022112222000112002220020000202020202100000000002220002020020120010110001010100011010000",
        f"22222222222222222222222222222222222222222222222222222222222222220222222222221022222222222022222222200000000022222221222222222222",
        f"22222222222222200000000022222221222222222222222222222222222222220000222222221000000000000000000022222122222202222222222210222222",
        f"22201210121022202022222121200020102220112101220002000000010210011010100011010000002012211001100010000200222000000000000000000000"
    ))
    output_trunc_diff = "".join((
        f"22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222022222222222222222222222222222222",
        f"22222222222222222222222222222222222222222222222222222222222222222222222222220222222222220222222022222222222222222222222222222222",
        f"22222222222222222222222222222222222222222222222222222222222222222222222222222222010022222222222022222222222222222222222222222222",
        f"22222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222122222222222222222222222222222222"
    ))
    number_of_samples = 1 << 12
    state_size = 512
    chachaPermutation = ChachaPermutation(number_of_rounds=5, start_round=("even", "top"))
    inv_pickle_path = "tests/unit/cipher_modules/models/chacha_permutation_inv_5_rounds.pkl"
    # first check if path exists, if not compute the inverse and save it to a pickle file for faster loading in the future.
    if not os.path.isfile(inv_pickle_path):
        chachaPermutation_inv = chachaPermutation.cipher_inverse()
        with open(inv_pickle_path, "wb") as f:
            pickle.dump(chachaPermutation_inv, f)
    else:
        with open(inv_pickle_path, "rb") as f:
            chachaPermutation_inv = pickle.load(f)
    prob = differential_truncated_checker_permutation_input_and_output_truncated(
        chachaPermutation_inv,
        input_trunc_diff,
        output_trunc_diff,
        number_of_samples,
        state_size,
        seed=42,  # Use same seed as pattern generation
    )
    assert math.isfinite(prob)
    observed_probability = 2 ** prob
    assert math.isclose(observed_probability, 1 / 512, rel_tol=3)
    print(f"ChaCha truncated differential: log2(prob) = {prob:.3f}, prob = {observed_probability:.6f}")


def test_differential_truncated_checker_salsa_permutation_input_fixed_and_output_truncated():
    """
    Test Crowley's truncated differential for 2 rounds [Cro2005]_.
    Crowley's "2 rounds" = 2 × (columnround + transpose)
    CLAASP: 2 half-rounds = 1 classical Salsa round (columnround OR rowround)
    CLAASP: 4 half-rounds = 2 classical rounds = 1 double-round (columnround + rowround)
    Crowley 2×R = 1 Salsa double-round = 4 CLAASP half-rounds
    """
    salsaPermutation = SalsaPermutation(number_of_rounds=4)
    input_trunc_diff = int("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", 2)
    crowley_constraints = {
        (0, 1): 0x00201000,
        (0, 2): 0x40200000,
        (0, 3): 0x02000800,
        (2, 3): 0x00000040,
        (3, 0): 0x00000000,
        (3, 1): 0x00000100,
        (3, 2): 0x00200000,
        (3, 3): 0x04000080,
    }

    def build_truncated_pattern(constraints, state_bits):
        pattern = ['?'] * state_bits
        for (row, col), value in constraints.items():
            word_index = 4 * row + col
            start = 32 * word_index
            bits = f"{value:032b}"
            pattern[start:start + 32] = bits
        return ''.join(pattern)

    output_trunc_diff = build_truncated_pattern(crowley_constraints, 512)
    print(output_trunc_diff)
    
    number_of_samples = 1 << 12
    state_size = 512
    prob = differential_truncated_checker_permutation(
        salsaPermutation,
        input_trunc_diff, 
        output_trunc_diff,
        number_of_samples,
        state_size,
        seed=42,  # Use same seed as pattern generation
    )
    assert math.isfinite(prob)
    observed_probability = 2 ** prob
    assert math.isclose(observed_probability, 1 / 512, rel_tol=3)
    print(f"Salsa truncated differential (Crowley): log2(prob) = {prob:.3f}, prob = {observed_probability:.6f}")



def test_differential_truncated_checker_salsa_permutation_input_and_output_truncated():
    """
    Test Crowley's truncated differential for 2 rounds (starting from round 1) [Cro2005]_.
    Crowley's "2 rounds" = 2 × (columnround + transpose)
    CLAASP: 2 half-rounds = 1 classical Salsa round (columnround OR rowround)
    CLAASP: 4 half-rounds = 2 classical rounds = 1 double-round (columnround + rowround)
    Crowley 2×R = 1 Salsa double-round = 4 CLAASP half-rounds
    """
    salsaPermutation = SalsaPermutation(number_of_rounds=2, start_round=("even", "top"))
    input_trunc_diff = "0000000000000000000000000000000000000000001000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000????????????????????????????????00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000"
    crowley_constraints = {
        (0, 1): 0x00201000,
        (0, 2): 0x40200000,
        (0, 3): 0x02000800,
        (2, 3): 0x00000040,
        (3, 0): 0x00000000,
        (3, 1): 0x00000100,
        (3, 2): 0x00200000,
        (3, 3): 0x04000080,
    }

    def build_truncated_pattern(constraints, state_bits):
        pattern = ['?'] * state_bits
        for (row, col), value in constraints.items():
            word_index = 4 * row + col
            start = 32 * word_index
            bits = f"{value:032b}"
            pattern[start:start + 32] = bits
        return ''.join(pattern)

    output_trunc_diff = build_truncated_pattern(crowley_constraints, 512)
    print(output_trunc_diff)
    
    number_of_samples = 1 << 12
    state_size = 512
    prob = differential_truncated_checker_permutation_input_and_output_truncated(
        salsaPermutation,
        input_trunc_diff, 
        output_trunc_diff,
        number_of_samples,
        state_size,
        seed=43,  # Use same seed as pattern generation
    )
    assert math.isfinite(prob)
    observed_probability = 2 ** prob
    assert math.isclose(observed_probability, 1 / 512, rel_tol=3)
    print(f"Salsa truncated differential (Crowley): log2(prob) = {prob:.3f}, prob = {observed_probability:.6f}")


def test_differential_truncated_checker_salsa_permutation_input_and_output_truncated_2_rounds():
    """
    Test Crowley's truncated differential for 2 rounds (starting from round 1) [Cro2005]_.
    Crowley's "2 rounds" = 2 × (columnround + transpose)
    CLAASP: 2 half-rounds = 1 classical Salsa round (columnround OR rowround)
    CLAASP: 4 half-rounds = 2 classical rounds = 1 double-round (columnround + rowround)
    Crowley 2×R = 1 Salsa double-round = 4 CLAASP half-rounds
    """
    salsaPermutation = SalsaPermutation(number_of_rounds=4, start_round=("even", "top"))
    input_trunc_diff = "0000000000000000000000000000000000000000001000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000????????????????????????????????00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000"
    crowley_constraints = {
        (0, 3): 0x02002802,
    }

    def build_truncated_pattern(constraints, state_bits):
        pattern = ['?'] * state_bits
        for (row, col), value in constraints.items():
            word_index = 4 * row + col
            start = 32 * word_index
            bits = f"{value:032b}"
            pattern[start:start + 32] = bits
        return ''.join(pattern)

    output_trunc_diff = build_truncated_pattern(crowley_constraints, 512)
    number_of_samples = 1 << 15
    state_size = 512
    prob = differential_truncated_checker_permutation_input_and_output_truncated(
        salsaPermutation,
        input_trunc_diff, 
        output_trunc_diff,
        number_of_samples,
        state_size,
        seed=43,
    )
    assert math.isfinite(prob)
    observed_probability = 2 ** prob
    assert math.isclose(observed_probability, 1 / 512, rel_tol=3)
    print(f"Salsa truncated differential (Crowley): log2(prob) = {prob:.3f}, prob = {observed_probability:.6f}")

def test_truncated_differential_linear_checker_permutation():
    """
    Test the following forward differential-truncated-linear distinguishers.

    Distinguisher 1: 2 half rounds of ChaCha (1 classical round). Theoretical correlation is 0.

    10120220200000000101122222211010111011222110222022112200000000000000000000000000000000000000000010000000000000000000000000000000
    10120220220000000001002222211012111012222110222122121200000000001000000000000000000000000000000010000000000000000000000000000000
    12110211121122222222221111110002111112210222111122121221111111001022122200000000000000000000000010222222202000000000000000000000
    11122111111111201111022222112122111112221111111211111121122211111000000000000000022202221000000000000000000000001122222222200000

    00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000
    00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000010000000
    00000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
    00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000

    Distinguisher 2: 6 half rounds of ChaCha (3 classical rounds). Theoretical correlation uses probabilistic truncated cost 1.01 and linear part cost 3.
    00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000
    00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000
    00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000
    00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000002100000

    00000001000000000000000101000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001
    00000000000000001000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000
    00000000000000000000000100000000000000000000000000000000000000000000000000001000000000001100000000000000000000000000000000000001
    00000000000000000000000000000001000000000000000000000000000000000000000000000000000000001000000000000000000000000000000100000001
    """
    chacha = ChachaPermutation(number_of_rounds=4, round_mode=ROUND_MODE_HALF)
    input_truncated_diff = "".join((
        f"00000000000000000000000000000000011110222220222022200000222222111000000000000000000000000000000002221100222222220222200121000000",
        f"00000000000000000000000000000000000001222020022122200000222222100000000000000000000000000000000002221101222222220222200121000000",
        f"10000202221200000022211100000022020222202002212221222200222022221000000000000000000000000000000011120002222222200000220220111002",
        f"00122111222222220112121222020000111110110000000002122221110110121000000000000000100000000000000011111102211100001111001202222220"
    ))
    output_mask = "".join((
        f"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        f"00000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000",
        f"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000001",
        f"00000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    ))

    correlation = truncated_differential_linear_checker_permutation(
        chacha,        
        input_truncated_diff,
        output_mask,
        number_of_samples=1 << 12,
        state_size=512,
        seed=43,
    )
    assert math.isfinite(correlation)
    assert 1 == abs(correlation)  # Theoretical correlation is 1
    print(f"Chacha truncated linear differential: correlation = {correlation:.6f}")

    chacha = ChachaPermutation(number_of_rounds=6, round_mode=ROUND_MODE_HALF)
    theoretical_correlation = 2 ** (-1.01 - 2*3)  # probabilistic truncated cost + linear part cost
    input_truncated_diff = "".join((
        f"00000000000000000000000000000000011111111111111111111111111021100000000000000000000000000000000011201210000000111111110000000000",
        f"00000000000000000000000000000000111111111111111111111111111011100000000000000000000000000000000012111220000000111111210000000000",
        f"00210000000000000000000000000000200020011122221000000000000000000211111111000000000000000000000022200210001200021211120002000000",
        f"00000000000000002220000000000000011111111111111122222201211100100000000000000000000111111110000011011111000002201111122200122221"
    ))

    output_mask = "".join((
        f"00000001000000000000000100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000",
        f"00000000000000001001000000000000000000000000100000000000100000000000000000000000000000000000000000000000000000000000000000000000",
        f"00000000000000000000000100100000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000",
        f"00000000000000000000000000000001000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000"
    ))

    correlation = truncated_differential_linear_checker_permutation(
        chacha,        
        input_truncated_diff,
        output_mask,
        number_of_samples=1 << 13,
        state_size=512,
        seed=42,
    )
    print(f"Chacha truncated linear differential: correlation = {correlation:.6f}")
    assert math.isfinite(correlation)
    assert math.isclose(abs(correlation), theoretical_correlation, rel_tol=0.5)


def test_linear_checker_for_block_cipher_single_key_zero_masks():
    speck = SpeckBlockCipher(number_of_rounds=4)
    block_size = speck.inputs_bit_size[0]
    key_size = speck.inputs_bit_size[1]

    correlation = linear_checker_for_block_cipher_single_key(
        speck,
        "0" * block_size,
        "0" * block_size,
        number_of_samples=1 << 10,
        block_size=block_size,
        key_size=key_size,
        fixed_key=0,
        seed=42,
    )

    assert correlation == 1
    
def test_differential_linear_continuous_checker_speck_block_cipher():
    """
    The expected values correspond to the continuous correlations of the
    differential-linear part reported in Table 4 from [BGGMP2023]_.
    """
    expected_cipher = [
        0.0, 0.5, 0.0, 0.984375, -0.96875, -0.9375, -0.875, -0.75,
        -0.5, -0.0, 1.0, -1.0, -1.0, -1.0, -1.0, -1.0,
        0.0, -0.5, 0.0, 0.984375, -0.96875, -0.9375, -0.875, -0.75,
        -0.5, -0.0, 1.0, -1.0, -1.0, -1.0, -1.0, 1.0
    ]
    expected_cipher_aligned = expected_cipher[::-1]

    speck_cipher = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=1)
    input_difference = 0x10005000

    number_of_samples = 1 << 17
    block_size = speck_cipher.inputs_bit_size[0]
    key_size = speck_cipher.inputs_bit_size[1]

    results = []
    fixed_key = 0x00000000
    seed = 29

    for bit_pos in range(32):
        msb_pos = block_size - 1 - bit_pos
        mask_str = ['x'] * block_size 
        mask_str[msb_pos] = '1'
        output_mask = ''.join(mask_str)

        experimental_corr = differential_linear_checker_for_block_cipher_single_key(
            speck_cipher,
            input_difference,
            output_mask,
            number_of_samples,
            block_size,
            key_size,
            fixed_key,
            seed
        )
        corr_adjusted = -experimental_corr
        results.append((bit_pos, corr_adjusted))

    print("\n" + "="*55)
    print(f"{'Bit Position':<8} | {'Experimental Corr.':<15} | {'Theoretical Corr.':<15}")
    print("="*55)

    tol_err = 0.05

    for bit, exp_corr in reversed(results):
        theo_corr = expected_cipher_aligned[bit]
        print(f"{bit:<8} | {exp_corr: .4f}        | {theo_corr: .4f}")
        assert math.isclose(exp_corr, theo_corr, abs_tol=tol_err)

    print("-" * 55 + "\n")


def test_to_correlation_measure_branches():
    """Cover to_correlation_for_bias_measure and to_correlation_for_probability_measure paths."""
    cipher = DummyCipherForMeasures([DummyComponent("c0", "sbox", suffixes=["_i", "_o"])])

    # bias → correlation: total_weight and nonzero component weights each decrease by 1
    bias_sol = {
        "measure": "bias",
        "total_weight": 3.0,
        "components_values": {
            "c0_i": {"weight": 2.0},
            "c0_o": {"weight": 0.0},
        },
    }
    corr = to_correlation_for_xor_linear_trail(cipher, bias_sol)
    assert corr["measure"] == "correlation"
    assert corr["total_weight"] == 2.0
    assert corr["components_values"]["c0_i"]["weight"] == 1.0
    assert corr["components_values"]["c0_o"]["weight"] == 0.0  # zero stays zero

    # probability → correlation: log formula applied to total_weight and nonzero component weights
    proba_sol = {
        "measure": "probability",
        "total_weight": 0.5,
        "components_values": {
            "c0_i": {"weight": 0.0},
            "c0_o": {"weight": 0.5},
        },
    }
    corr2 = to_correlation_for_xor_linear_trail(cipher, proba_sol)
    assert corr2["measure"] == "correlation"
    assert isinstance(corr2["total_weight"], float)
    assert corr2["components_values"]["c0_i"]["weight"] == 0.0  # zero stays zero
    assert isinstance(corr2["components_values"]["c0_o"]["weight"], float)


def test_worker_functions_direct():
    """Call each _w_* worker function directly in-process to cover those code paths."""
    cipher = DummyIdentityBlockCipher()
    n = 32
    nb = 1  # 1 byte = 8-bit state
    kn = 1  # 1 byte = 8-bit key

    r = _w_diff_linear_sk((cipher, 0, "1" + "0" * 7, nb, kn, 0, n, 42))
    assert isinstance(r, int)

    r = _w_linear_sk((cipher, "0" * 8, "0" * 8, nb, kn, 0, n, 42))
    assert isinstance(r, int)

    r = _w_diff_perm((cipher, 0, 0, nb, n, 42))
    assert isinstance(r, int)

    r = _w_diff_trunc_perm((cipher, 0, "0" + "?" * 7, nb, n, 42))
    assert isinstance(r, int)

    r = _w_diff_trunc_sk((cipher, 0, "0" + "?" * 7, nb, kn, 0, n, 42))
    assert isinstance(r, int)

    r = _w_sdpi_diff_perm((cipher, 0, 0, nb, n, 42))
    assert isinstance(r, int)

    r = _w_sdpi_diff_linear_perm((cipher, 0, "1" + "0" * 7, nb, n, 42))
    assert isinstance(r, int)

    # _w_diff_trunc_perm_io: output all-wildcard triggers early return path
    r = _w_diff_trunc_perm_io((cipher, "?" * 8, "?" * 8, 8, nb, n, 42))
    assert r == n

    # _w_diff_trunc_perm_io: output with fixed bits exercises the full matching path
    r = _w_diff_trunc_perm_io((cipher, "?" * 8, "0" + "?" * 7, 8, nb, n, 42))
    assert isinstance(r, int)

    r = _w_trunc_diff_linear_perm((cipher, "?" * 8, "1" + "0" * 7, 8, nb, n, 42))
    assert isinstance(r, int)


def test_sample_truncated_difference_all_wildcard():
    """Cover the false branch of `if fixed_pos.size` when pattern has no fixed bits."""
    rng = np.random.default_rng(5)
    samples = _sample_truncated_difference_from_string("?" * 8, 4, 8, rng)
    assert samples.shape == (1, 4)


def test_sequential_shared_difference_and_truncated_sk_checkers():
    """Cover sequential (num_workers=1) paths for shared-difference and truncated-SK checkers."""
    cipher = DummyIdentityBlockCipher()

    # differential_truncated_checker_single_key sequential path
    pw = differential_truncated_checker_single_key(
        cipher, 0, "0" * 8, 64, 8, 0, 8, seed=11, num_workers=1
    )
    assert math.isfinite(pw)
    assert pw <= 0.0

    # shared_difference_paired_input_differential_checker_permutation sequential path
    pw2 = shared_difference_paired_input_differential_checker_permutation(
        cipher, 0, 0, 64, 8, seed=12, num_workers=1
    )
    assert math.isfinite(pw2)

    # shared_difference_paired_input_differential_linear_checker_permutation sequential path
    corr = shared_difference_paired_input_differential_linear_checker_permutation(
        cipher, 0, "1" + "0" * 7, 64, 8, seed=13, num_workers=1
    )
    assert -1.0 <= corr <= 1.0


# Keccak-p[200] linear trails (KeccakSboxPermutation, word_size=8): 1 round, weight 1 (|c| = 2^-1); 2 rounds, weight 4 (|c| = 2^-4).
KECCAK200_LINEAR_R1 = (0x404040c0404040404000222222222200020000008181818181, 0x101, 0.5)
KECCAK200_LINEAR_R2 = (0x0c040404040004040404020202020200000000000808080808, 0x08000000000000400000000000000000000000000000000000, 2 ** -4)


def test_linear_checker_permutation_keccak_p200_one_round():
    keccak = KeccakSboxPermutation(number_of_rounds=1, word_size=8)
    input_mask, output_mask, expected = KECCAK200_LINEAR_R1
    correlation = linear_checker_permutation(keccak, input_mask, output_mask, 1 << 13, 200, seed=11)
    assert math.isclose(abs(correlation), expected, abs_tol=0.05)
    as_bitstrings = linear_checker_permutation(keccak, format(input_mask, "0200b"), format(output_mask, "0200b"), 1 << 13, 200, seed=11)
    assert as_bitstrings == correlation
    parallel = linear_checker_permutation(keccak, input_mask, output_mask, 1 << 13, 200, seed=11, num_workers=2)
    assert math.isclose(abs(parallel), expected, abs_tol=0.05)


def test_linear_checker_permutation_keccak_p200_two_rounds():
    keccak = KeccakSboxPermutation(number_of_rounds=2, word_size=8)
    input_mask, output_mask, expected = KECCAK200_LINEAR_R2
    correlation = linear_checker_permutation(keccak, input_mask, output_mask, 1 << 15, 200, seed=11)
    assert math.isclose(abs(correlation), expected, abs_tol=0.02)
    # a wrong output mask gives a correlation at noise level
    noise = linear_checker_permutation(keccak, input_mask, output_mask ^ 0x1, 1 << 15, 200, seed=11)
    assert abs(noise) < 0.03


def test_linear_checker_permutation_rejects_invalid_arguments():
    keccak = KeccakSboxPermutation(number_of_rounds=1, word_size=8)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    with pytest.raises(ValueError):
        linear_checker_permutation(speck, 0x1, 0x1, 16, 32)
    with pytest.raises(ValueError):
        linear_checker_permutation(keccak, 0x1, 0x1, 16, 100)
    with pytest.raises(ValueError):
        linear_checker_permutation(keccak, "1" * 8, 0x1, 16, 200)
    with pytest.raises(ValueError):
        linear_checker_permutation(keccak, 1 << 200, 0x1, 16, 200)


def test_linear_checker_for_block_cipher_single_key_speck32_64_trails():
    # lowest-weight XOR linear trails of Speck32/64 found with SatXorLinearModel: 2 rounds weight 0 (|c| = 1), 3 rounds weight 1 (|c| = 2^-1)
    speck2 = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    speck3 = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    for key in (0x0, 0x1918111009080100):
        exact = linear_checker_for_block_cipher_single_key(speck2, format(0x00804021, "032b"), format(0x02010200, "032b"), 1 << 12, 32, 64, key, seed=5)
        assert abs(exact) == 1.0
        half = linear_checker_for_block_cipher_single_key(speck3, format(0x18000028, "032b"), format(0x02050204, "032b"), 1 << 14, 32, 64, key, seed=5)
        assert math.isclose(abs(half), 0.5, abs_tol=0.05)


def test_exponential_predict():
    x_obs = [1, 2, 3, 4, 5]
    y_obs = [2.1, 3.9, 8.2, 15.8, 32.5]
    predictions = exponential_predict(x_obs, y_obs, [6, 7, 8], seed=0)

    assert [p["x"] for p in predictions] == [6.0, 7.0, 8.0]
    for p in predictions:
        assert all(math.isfinite(p[key]) for key in ("y_pred", "y_low", "y_high"))
        assert p["y_low"] <= p["y_pred"] <= p["y_high"]
    assert predictions[0]["y_pred"] < predictions[1]["y_pred"] < predictions[2]["y_pred"]
    assert 50 < predictions[0]["y_pred"] < 80

    exact = exponential_predict([1, 2, 3, 4], [2, 4, 8, 16], 5, seed=0)
    assert len(exact) == 1
    assert math.isclose(exact[0]["y_pred"], 32)


def test_exponential_predict_invalid_inputs():
    with pytest.raises(ValueError):
        exponential_predict([1], [1.0], [2])
    with pytest.raises(ValueError):
        exponential_predict([1, 2], [1.0], [3])
    with pytest.raises(ValueError):
        exponential_predict([1, 2], [1.0, 0.0], [3])
    with pytest.raises(ValueError):
        exponential_predict([1, 2], [1.0, 2.0], [3], ci=100)
    with pytest.raises(ValueError):
        exponential_predict([1, 2], [1.0, 2.0], [3], prediction_quantile=1)


@pytest.mark.parametrize('prediction_quantile', [0, 1, -0.1, 1.1, float('nan'), float('inf'), -float('inf')])
def test_exponential_predict_rejects_invalid_quantiles(prediction_quantile):
    with pytest.raises(ValueError, match='prediction_quantile'):
        exponential_predict([1, 2], [1.0, 2.0], [3], prediction_quantile=prediction_quantile)


def test_save_trail_lower_bounds_and_time_estimates(tmp_path):
    file_name = str(tmp_path / "lowest_weight_search.log")
    forecast = forecast_file_name(file_name)
    best_file_name = best_trail_file_name(file_name)
    unsat_solution = {
        "cipher": "speck_p32_k64_o32_r5",
        "model_type": "xor_differential",
        "solver_name": "CRYPTOMINISAT_EXT",
        "status": "UNSATISFIABLE",
        "total_weight": None,
    }
    sat_solution = dict(
        unsat_solution,
        status="SATISFIABLE",
        total_weight=3.0,
        components_values={
            "plaintext": {"value": "0x00400000"},
            "key": {"value": "0x0000000000000000"},
            "cipher_output_4_12": {"value": "0x80008002", "weight": 0},
        },
    )
    searched_weights = [0, 1, 2, 3]
    search_times = [1.0, 2.0, 4.5, 9.0]
    try:
        save_trail_lower_bounds_and_time_estimates(file_name, unsat_solution, searched_weights[:1], search_times[:1])
        forecast_after_first_step = os.path.exists(forecast)
        save_trail_lower_bounds_and_time_estimates(
            file_name, unsat_solution, searched_weights[:2], search_times[:2], elapsed_time=3.4
        )
        save_trail_lower_bounds_and_time_estimates(file_name, unsat_solution, searched_weights[:3], search_times[:3])
        with open(forecast) as f:
            forecast_content = f.read()
        best_trail_before_last_step = os.path.exists(best_file_name)
        save_trail_lower_bounds_and_time_estimates(file_name, sat_solution, searched_weights, search_times)
        forecast_after_last_step = os.path.exists(forecast)
        with open(file_name) as f:
            content = f.read()
        with open(best_file_name) as f:
            best_trail = json.load(f)
    finally:
        for file_to_remove in (file_name, forecast, best_file_name):
            if os.path.exists(file_to_remove):
                os.remove(file_to_remove)

    lines = [line.split(" | ", 1)[1] for line in content.splitlines()]
    assert len(lines) == 5
    assert lines[0] == "0:00:01 | UNSAT wc <=0 t 0:00:01.00"
    # from the second step on, the expected time of the next weight is written
    assert lines[1].startswith("0:00:03 | UNSAT wc <=1 t 0:00:02.00 next <=2 est ")
    assert lines[2].startswith("0:00:08 | UNSAT wc <=2 t 0:00:04.50 next <=3 est ")
    assert lines[3] == "0:00:16 | SAT wc <=3 wg 3.00 t 0:00:09.00 pt 0x00400000 ct 0x80008002"
    assert lines[4] == "0:00:16 | OPTIMAL wg 3.00 (no trail <=2) pt 0x00400000 ct 0x80008002"
    # the forecast file holds only the latest estimates, and it is removed when a trail is found
    assert not forecast_after_first_step
    assert "estimates after the search for weight <= 2\n" in forecast_content
    assert "obs_weights = [0, 1, 2]\n" in forecast_content
    assert "next_weights = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12]\n" in forecast_content
    assert not forecast_after_last_step
    # the trail found is written to the best trail file, as in the searches from above
    assert not best_trail_before_last_step
    assert best_trail["total_weight"] == 3.0
    assert best_trail["components_values"] == sat_solution["components_values"]


@pytest.mark.parametrize(
    "searched_weights, lower_bound, expected_conclusion",
    [
        ([0], None, "OPTIMAL wg 3.00 (weight 0)"),
        ([3], 3, "OPTIMAL wg 3.00 (lower bound 3)"),
        ([3], None, "SAT wg 3.00 (first search wc <=3, lowest weight not proved)"),
    ],
)
def test_save_trail_lower_bounds_and_time_estimates_first_step(
    tmp_path, searched_weights, lower_bound, expected_conclusion
):
    file_name = str(tmp_path / "lowest_weight_search.log")
    sat_solution = {
        "cipher": "speck_p32_k64_o32_r5",
        "model_type": "xor_differential",
        "solver_name": "CRYPTOMINISAT_EXT",
        "status": "SATISFIABLE",
        "total_weight": 3.0,
        "components_values": {},
    }
    try:
        save_trail_lower_bounds_and_time_estimates(file_name, sat_solution, searched_weights, [1.0], 1.0, lower_bound)
        with open(file_name) as f:
            content = f.read()
        best_trail_written = os.path.exists(best_trail_file_name(file_name))
    finally:
        for file_to_remove in (file_name, best_trail_file_name(file_name)):
            if os.path.exists(file_to_remove):
                os.remove(file_to_remove)

    assert content.splitlines()[-1].endswith(f" | 0:00:01 | {expected_conclusion}")
    assert best_trail_written


def test_save_trail_search_header(tmp_path):
    file_name = str(tmp_path / "trail_search.log")
    fixed_values = [
        set_fixed_variables("key", "equal", range(64), [0] * 64),
        set_fixed_variables("plaintext", "equal", [0, 1, 2, 3, 8, 9, 10, 11], [1, 0, 1, 0, 0, 0, 0, 1]),
        set_fixed_variables("plaintext", "equal", [4, 5, 6], [0, 1, 1]),
        set_fixed_variables("cipher_output_4_12", "not_equal", range(16, 32), [0] * 16),
    ]
    try:
        save_trail_search_header(
            file_name, "speck_p32_k64_o32_r5", "xor_differential", "above", "KISSAT_EXT", None, fixed_values
        )
        save_trail_search_header(
            file_name,
            "speck_p32_k64_o32_r5",
            "xor_linear",
            "above",
            "MALLOB_EXT",
            ["-t=32", "-satsolver=k"],
            [],
            start_weight=20,
            end_weight=12,
        )
        save_trail_search_header(
            file_name, "speck_p32_k64_o32_r5", "xor_linear", "below", "CADICAL_EXT", None, [], start_weight=3
        )
        save_trail_search_header(
            file_name, "speck_p32_k64_o32_r5", "xor_differential", "minimization", "chuffed", ["-p", "4"], []
        )
        with open(file_name) as f:
            content = f.read()
    finally:
        if os.path.exists(file_name):
            os.remove(file_name)

    lines = content.splitlines()
    assert len(lines) == 4
    assert lines[0].endswith(
        " | 0:00:00 | speck_p32_k64_o32_r5 xor_differential search from above s KISSAT_EXT o none f key[0:64]=0 "
        "plaintext[0:4,8:12]=0xa1 plaintext[4:7]=0b011 cipher_output_4_12[16:32]!=0"
    )
    assert lines[1].endswith(
        " | 0:00:00 | speck_p32_k64_o32_r5 xor_linear search from above s MALLOB_EXT o -t=32 -satsolver=k f default "
        "start 20 end 12"
    )
    assert lines[2].endswith(
        " | 0:00:00 | speck_p32_k64_o32_r5 xor_linear search from below s CADICAL_EXT o none f default start 3"
    )
    assert lines[3].endswith(
        " | 0:00:00 | speck_p32_k64_o32_r5 xor_differential search by minimization s chuffed o -p 4 f default"
    )


def test_save_trail_upper_bounds_and_times(tmp_path):
    file_name = str(tmp_path / "search_from_above.log")
    sat_solution = {
        "cipher": "speck_p32_k64_o32_r5",
        "model_type": "xor_differential",
        "solver_name": "CRYPTOMINISAT_EXT",
        "status": "SATISFIABLE",
        "total_weight": 12.0,
        "solving_time_seconds": 2.0,
        "components_values": {
            "plaintext": {"value": "0x00400000"},
            "key": {"value": "0x0000000000000000"},
            "xor_0_2": {"value": "0x0040", "weight": 0},
            "cipher_output_4_12": {"value": "0x80008002", "weight": 0},
        },
    }
    related_key_solution = dict(
        sat_solution,
        total_weight=9.5,
        components_values=dict(sat_solution["components_values"], key={"value": "0x0000000000000040"}),
    )
    # in a real solution, "cipher" is the cipher object, whose inputs are the plaintext and the round keys here
    linear_solution = dict(
        sat_solution,
        cipher=SimpleNamespace(inputs=["plaintext", "key_0_2", "key_1_2", "key_2_2"]),
        model_type="xor_linear",
        total_weight=3.0,
        components_values={
            "plaintext": {"value": "0x00000010"},
            "key_0_2": {"value": "0x0020"},
            "key_1_2": {"value": "0x0000"},
            "key_2_2": {"value": "0x0001"},
            "cipher_output_2_12_o": {"value": "0x02050204", "weight": 0},
            "cipher_output_2_12_i": {"value": "0x02050204", "weight": 0},
        },
    )
    unsat_solution = dict(sat_solution, status="UNSATISFIABLE", total_weight=None, components_values={})
    # numbers of Sage or NumPy are written as JSON numbers
    sat_solution["total_weight"] = np.float64(12.0)
    sat_solution["components_values"]["xor_0_2"]["weight"] = np.int64(0)
    best_file_name = best_trail_file_name(file_name)

    def best_trail_weight():
        with open(best_file_name) as f:
            return json.load(f)["total_weight"]

    best_weights = []
    try:
        save_trail_upper_bounds_and_times(file_name, sat_solution, None, 2.0, 2.5)
        best_weights.append(best_trail_weight())
        save_trail_upper_bounds_and_times(file_name, related_key_solution, 11, 4.249, 7.0)
        best_weights.append(best_trail_weight())
        save_trail_upper_bounds_and_times(file_name, linear_solution, 8, 3.0, 10.0)
        best_weights.append(best_trail_weight())
        save_trail_upper_bounds_and_times(file_name, unsat_solution, 2, 3601.0, 3611.0)
        best_weights.append(best_trail_weight())
        with open(best_file_name) as f:
            best_trail = json.load(f)
        temporary_file_left = os.path.exists(f"{best_file_name}.tmp")
        with open(file_name) as f:
            content = f.read()
    finally:
        for name in (file_name, best_file_name):
            if os.path.exists(name):
                os.remove(name)

    # the file holds the last trail found, the best one, also after a step finding none; a value that JSON cannot
    # hold (the cipher object of the linear solution) is written as text
    assert best_weights == [12.0, 9.5, 3.0, 3.0]
    assert isinstance(best_weights[0], float)
    assert best_trail["components_values"] == linear_solution["components_values"]
    assert isinstance(best_trail["cipher"], str)
    assert not temporary_file_left

    lines = content.splitlines()
    assert len(lines) == 4
    # the elapsed time follows the timestamp; the input, key and output of the trail come last
    # the key is written only if it is not zero, i.e. not in the single-key setting
    assert lines[0].endswith(" | 0:00:02 | SAT wc none wg 12.00 t 0:00:02.00 pt 0x00400000 ct 0x80008002")
    assert lines[1].endswith(
        " | 0:00:07 | SAT wc <=11 wg 9.50 t 0:00:04.25 pt 0x00400000 k 0x0000000000000040 ct 0x80008002"
    )
    # for linear trails, the output is the output mask and only the non-zero round key masks are written
    assert lines[2].endswith(
        " | 0:00:10 | SAT wc <=8 wg 3.00 t 0:00:03.00 pt 0x00000010 k key_0_2=0x0020 key_2_2=0x0001 ct 0x02050204"
    )
    assert lines[3].endswith(" | 1:00:11 | UNSAT wc <=2 t 1:00:01.00")


# Goal: a trail found by a search minimizing the weight (MILP, CP) is written as a TRAIL line, without the weight
# constraint of the steps of the SAT searches, the key only if it is not zero, and the trail replaces the best one.
def test_save_trail_found_by_minimization(tmp_path):
    file_name = str(tmp_path / "search_by_minimization.log")
    solution = {
        "cipher": "speck_p32_k64_o32_r5",
        "model_type": "xor_differential",
        "solver_name": "HIGHS_EXT",
        "status": "SATISFIABLE",
        "total_weight": np.float64(12.0),
        "components_values": {
            "plaintext": {"value": "0x00400000"},
            "key": {"value": "0x0000000000000000"},
            "cipher_output_4_12": {"value": "0x80008002", "weight": 0},
        },
    }
    related_key_solution = dict(
        solution,
        total_weight=9.5,
        components_values=dict(solution["components_values"], key={"value": "0x0000000000000040"}),
    )
    try:
        save_trail_found_by_minimization(file_name, solution, 2.0, 2.5)
        save_trail_found_by_minimization(file_name, related_key_solution, 4.249, 7.0)
        with open(file_name) as f:
            lines = f.read().splitlines()
        with open(best_trail_file_name(file_name)) as f:
            best_trail = json.load(f)
    finally:
        for name in (file_name, best_trail_file_name(file_name)):
            if os.path.exists(name):
                os.remove(name)

    assert [line.split(" | ", 1)[1] for line in lines] == [
        "0:00:02 | TRAIL wg 12.00 t 0:00:02.00 pt 0x00400000 ct 0x80008002",
        "0:00:07 | TRAIL wg 9.50 t 0:00:04.25 pt 0x00400000 k 0x0000000000000040 ct 0x80008002",
    ]
    assert best_trail["total_weight"] == 9.5
    assert best_trail["components_values"]["key"]["value"] == "0x0000000000000040"


_TRAIL = {
    "cipher": "speck_p32_k64_o32_r5",
    "status": "SATISFIABLE",
    "total_weight": 9.0,
    "components_values": {
        "plaintext": {"value": "0x00400000"},
        "key": {"value": "0x0000000000000000"},
        "cipher_output_4_12": {"value": "0x80008002", "weight": 0},
    },
}
_TRAIL_OF_WEIGHT_0 = dict(_TRAIL, total_weight=0.0)
_UNSAT = {"status": "UNSATISFIABLE", "total_weight": None}
_TIMEOUT = {"status": "TIMEOUT", "total_weight": None}


@pytest.mark.parametrize(
    "best_solution, last_solution, searched_weight, start_weight, end_weight, expected",
    [
        # the first step found no trail
        (_UNSAT, _UNSAT, 8, 8, 0, "UNSAT (no trail <=8)"),
        (_UNSAT, _UNSAT, None, None, 0, "UNSAT (no trail)"),
        (_TIMEOUT, _TIMEOUT, 8, 8, 0, "STOPPED (TIMEOUT at the first step)"),
        # a trail of weight 0 is always the lightest
        (_TRAIL_OF_WEIGHT_0, _TRAIL_OF_WEIGHT_0, 0, None, 0, "OPTIMAL wg 0.00 (weight 0) pt 0x00400000 ct 0x80008002"),
        # the last step found a trail of weight at most end_weight
        (_TRAIL, _TRAIL, 12, None, 12, "END wg 9.00 (<= end 12) pt 0x00400000 ct 0x80008002"),
        # the last step proved that no lighter trail exists
        (_TRAIL, _UNSAT, 8, None, 0, "OPTIMAL wg 9.00 (no trail <=8) pt 0x00400000 ct 0x80008002"),
        # the last step gave neither SAT nor UNSAT
        (_TRAIL, _TIMEOUT, 8, None, 0, "STOPPED wg 9.00 (TIMEOUT at <=8) pt 0x00400000 ct 0x80008002"),
    ],
)
def test_save_trail_search_from_above_conclusion(
    tmp_path, best_solution, last_solution, searched_weight, start_weight, end_weight, expected
):
    file_name = str(tmp_path / "trail_search.log")
    try:
        save_trail_search_from_above_conclusion(
            file_name, best_solution, last_solution, searched_weight, start_weight, end_weight, 64.0
        )
        with open(file_name) as f:
            content = f.read()
    finally:
        if os.path.exists(file_name):
            os.remove(file_name)

    assert content.endswith(f" | 0:01:04 | {expected}\n")


# Goal: an interruption by Ctrl+C, or a failure by an exception (e.g. from a solver that crashed), appends one line
# saying so, with only the first line of the message of the exception, and lets the exception go on.
@pytest.mark.parametrize(
    "error, expected_line",
    [
        pytest.param(
            KeyboardInterrupt(), "INTERRUPTED wc <=13 t <step time> by SIGINT no trail <=12", id="ctrl-c"
        ),
        pytest.param(
            RuntimeError("the solver crashed (exit code 139)\nstdout: \nstderr: Segmentation fault"),
            "FAILED wc <=13 t <step time> by RuntimeError no trail <=12 | the solver crashed (exit code 139)",
            id="exception-with-a-message",
        ),
        pytest.param(
            IndexError(), "FAILED wc <=13 t <step time> by IndexError no trail <=12", id="exception-without-a-message"
        ),
    ],
)
def test_trail_search_interruption_log_when_interrupted_or_failing(tmp_path, monkeypatch, error, expected_line):
    file_name = str(tmp_path / "trail_search.log")
    sigterm_handler = signal.getsignal(signal.SIGTERM)
    # a frozen clock keeps the elapsed times in the line exact, however slow the machine running the test is
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    try:
        interruption_log = TrailSearchInterruptionLog(file_name, now - 75)
        interruption_log.start_step(13)
        interruption_log.set_result("no trail <=12")
        with pytest.raises(type(error)), interruption_log:
            raise error
        with open(file_name) as f:
            content = f.read()
    finally:
        if os.path.exists(file_name):
            os.remove(file_name)

    assert content.count("\n") == 1
    timestamp, elapsed, message = content.rstrip("\n").split(" | ", 2)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", timestamp)
    assert re.fullmatch(r"\d+:\d{2}:\d{2}", elapsed)
    assert re.search(r" t \d+:\d{2}:\d{2}\.\d{2} by ", message)
    message = re.sub(r" t \d+:\d{2}:\d{2}\.\d{2} by ", " t <step time> by ", message)
    assert message == expected_line
    assert signal.getsignal(signal.SIGTERM) is sigterm_handler


@pytest.mark.skipif(
    threading.current_thread() is not threading.main_thread(), reason="signal handlers need the main thread"
)
def test_trail_search_interruption_log_with_sigterm(tmp_path, monkeypatch):
    file_name = str(tmp_path / "trail_search.log")
    sigterm_handler = signal.getsignal(signal.SIGTERM)
    # a frozen clock keeps the elapsed times in the line exact, however slow the machine running the test is
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    try:
        interruption_log = TrailSearchInterruptionLog(file_name, now)
        interruption_log.start_step(None)
        pid = os.getpid()
        with pytest.raises(SystemExit) as exit_info, interruption_log:
            os.kill(pid, signal.SIGTERM)
        with open(file_name) as f:
            content = f.read()
    finally:
        if os.path.exists(file_name):
            os.remove(file_name)

    # the process would exit with the conventional status of a process terminated by SIGTERM
    assert exit_info.value.code == 143
    assert content.count("\n") == 1
    timestamp, elapsed, message = content.rstrip("\n").split(" | ", 2)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", timestamp)
    assert re.fullmatch(r"\d+:\d{2}:\d{2}", elapsed)
    assert re.fullmatch(r"INTERRUPTED wc none t \d+:\d{2}:\d{2}\.\d{2} by SIGTERM", message)
    assert signal.getsignal(signal.SIGTERM) is sigterm_handler


def test_trail_search_interruption_log_disabled_or_not_interrupted(tmp_path):
    file_name = str(tmp_path / "trail_search.log")
    sigterm_handler = signal.getsignal(signal.SIGTERM)
    disabled_log = TrailSearchInterruptionLog(file_name, time.time(), enabled=False)
    disabled_log.start_step(3)
    with disabled_log:
        assert signal.getsignal(signal.SIGTERM) is sigterm_handler
    with pytest.raises(KeyboardInterrupt), disabled_log:
        raise KeyboardInterrupt
    enabled_log = TrailSearchInterruptionLog(file_name, time.time())
    enabled_log.start_step(3)
    with enabled_log:
        enabled_log.set_result("no trail <=2")
    with pytest.raises(SystemExit), enabled_log:
        raise SystemExit(0)

    # nothing is logged if the search ends normally, or by an exit that is neither a signal nor a failure
    assert not os.path.exists(file_name)
    assert signal.getsignal(signal.SIGTERM) is sigterm_handler


_ALL_TRAILS_SEARCH = ("speck_p32_k64_o32_r5", "xor_differential", "CRYPTOMINISAT_EXT", None)
_TRAIL_OF_WEIGHT_9 = {
    "cipher": "speck_p32_k64_o32_r5",
    "model_type": "xor_differential",
    "solver_name": "CRYPTOMINISAT_EXT",
    "status": "SATISFIABLE",
    "total_weight": 9.0,
    "components_values": {
        "plaintext": {"value": "0x0211"},
        "key": {"value": "0x0000"},
        "cipher_output_4_12": {"value": "0x8000", "weight": 0},
    },
}


def _trail_of_weight_10(ciphertext):
    trail = json.loads(json.dumps(_TRAIL_OF_WEIGHT_9))
    trail["total_weight"] = 10.0
    trail["components_values"]["cipher_output_4_12"]["value"] = ciphertext
    return trail


# Goal: a search for all the trails logs each trail as soon as it is found, with the whole trail on its own line of the
# .jsonl file, and ends with the number of trails found.
def test_all_trails_search_log(tmp_path, monkeypatch):
    file_name = str(tmp_path / "all_trails.log")
    with open(all_trails_file_name(file_name), "w") as f:
        f.write('{"trail": "of an earlier search"}\n')
    sigterm_handler = signal.getsignal(signal.SIGTERM)
    # a frozen clock keeps the elapsed times in the lines exact, however slow the machine running the test is
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    unsat = {"status": "UNSATISFIABLE", "total_weight": None}
    trails = [_TRAIL_OF_WEIGHT_9, _trail_of_weight_10("0x8001"), _trail_of_weight_10("0x8002")]
    key = set_fixed_variables("key", "equal", range(64), [0] * 64)
    try:
        with AllTrailsSearchLog(file_name, *_ALL_TRAILS_SEARCH, [key], 9, 10) as trails_log:
            for weight, solution in ((9, trails[0]), (9, unsat), (10, trails[1]), (10, trails[2]), (10, unsat)):
                trails_log.start_step(weight)
                trails_log.save_step(solution)
        with open(file_name) as f:
            log_lines = [line.split(" | ", 1)[1] for line in f.read().splitlines()]
        with open(all_trails_file_name(file_name)) as f:
            saved_trails = [json.loads(line) for line in f]
    finally:
        for name in (file_name, all_trails_file_name(file_name)):
            if os.path.exists(name):
                os.remove(name)

    assert log_lines == [
        "0:00:00 | speck_p32_k64_o32_r5 xor_differential search all trails s CRYPTOMINISAT_EXT o none f key[0:64]=0 "
        "wc >=9 <=10",
        "0:00:00 | SAT wc =9 wg 9.00 t 0:00:00.00 pt 0x0211 ct 0x8000",
        "0:00:00 | UNSAT wc =9 t 0:00:00.00",
        "0:00:00 | SAT wc =10 wg 10.00 t 0:00:00.00 pt 0x0211 ct 0x8001",
        "0:00:00 | SAT wc =10 wg 10.00 t 0:00:00.00 pt 0x0211 ct 0x8002",
        "0:00:00 | UNSAT wc =10 t 0:00:00.00",
        "0:00:00 | ALL (3 trails)",
    ]
    # the trails of the earlier search are gone, those of this search are whole, one per line
    assert saved_trails == trails
    assert signal.getsignal(signal.SIGTERM) is sigterm_handler


# Goal: if a search for all the trails is interrupted, or fails, its log ends with the run that was going on and the
# number of trails found, which are all in the .jsonl file.
@pytest.mark.parametrize(
    "error, expected_line",
    [
        pytest.param(KeyboardInterrupt(), "INTERRUPTED wc =10 t 0:00:00.00 by SIGINT found 2 trails", id="ctrl-c"),
        pytest.param(
            RuntimeError("the solver crashed"),
            "FAILED wc =10 t 0:00:00.00 by RuntimeError found 2 trails | the solver crashed",
            id="solver-crash",
        ),
    ],
)
def test_all_trails_search_log_when_interrupted_or_failing(tmp_path, monkeypatch, error, expected_line):
    file_name = str(tmp_path / "all_trails.log")
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    trails = [_TRAIL_OF_WEIGHT_9, _trail_of_weight_10("0x8001")]
    try:
        with pytest.raises(type(error)), AllTrailsSearchLog(file_name, *_ALL_TRAILS_SEARCH, [], 9, 10) as trails_log:
            for solution in trails:
                trails_log.start_step(int(solution["total_weight"]))
                trails_log.save_step(solution)
            trails_log.start_step(10)
            raise error
        with open(file_name) as f:
            log_lines = [line.split(" | ", 2)[2] for line in f.read().splitlines()]
        with open(all_trails_file_name(file_name)) as f:
            saved_trails = [json.loads(line) for line in f]
    finally:
        for name in (file_name, all_trails_file_name(file_name)):
            if os.path.exists(name):
                os.remove(name)

    assert log_lines[0].endswith(" f default wc >=9 <=10")
    assert log_lines[1:] == [
        "SAT wc =9 wg 9.00 t 0:00:00.00 pt 0x0211 ct 0x8000",
        "SAT wc =10 wg 10.00 t 0:00:00.00 pt 0x0211 ct 0x8001",
        expected_line,
    ]
    assert saved_trails == trails


# Goal: when all the trails are searched in a single model, each run of the solver searches the whole interval, so the
# lines of the runs, and of the interruption, show the interval.
def test_all_trails_search_log_of_a_single_model(tmp_path, monkeypatch):
    file_name = str(tmp_path / "all_trails.log")
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    trails = [_trail_of_weight_10("0x8001"), _TRAIL_OF_WEIGHT_9]
    try:
        with pytest.raises(KeyboardInterrupt), AllTrailsSearchLog(
            file_name, *_ALL_TRAILS_SEARCH, [], 9, 10
        ) as trails_log:
            for solution in trails:
                trails_log.start_step(9, 10)
                trails_log.save_step(solution)
            trails_log.start_step(9, 10)
            raise KeyboardInterrupt
        with open(file_name) as f:
            log_lines = [line.split(" | ", 2)[2] for line in f.read().splitlines()]
        with open(all_trails_file_name(file_name)) as f:
            saved_trails = [json.loads(line) for line in f]
    finally:
        for name in (file_name, all_trails_file_name(file_name)):
            if os.path.exists(name):
                os.remove(name)

    assert log_lines[0].endswith(" f default wc >=9 <=10")
    assert log_lines[1:] == [
        "SAT wc >=9 <=10 wg 10.00 t 0:00:00.00 pt 0x0211 ct 0x8001",
        "SAT wc >=9 <=10 wg 9.00 t 0:00:00.00 pt 0x0211 ct 0x8000",
        "INTERRUPTED wc >=9 <=10 t 0:00:00.00 by SIGINT found 2 trails",
    ]
    assert saved_trails == trails


def test_all_trails_search_log_disabled(tmp_path):
    file_name = str(tmp_path / "all_trails.log")
    sigterm_handler = signal.getsignal(signal.SIGTERM)
    with AllTrailsSearchLog(file_name, *_ALL_TRAILS_SEARCH, [], 9, 9, enabled=False) as trails_log:
        assert signal.getsignal(signal.SIGTERM) is sigterm_handler
        trails_log.start_step(9)
        trails_log.save_step(_TRAIL_OF_WEIGHT_9)
    with pytest.raises(KeyboardInterrupt), AllTrailsSearchLog(
        file_name, *_ALL_TRAILS_SEARCH, [], 9, 9, enabled=False
    ) as trails_log:
        trails_log.start_step(9)
        raise KeyboardInterrupt

    assert os.listdir(tmp_path) == []


def test_trail_search_result_from_above():
    solution = {
        "cipher": "speck_p32_k64_o32_r5",
        "status": "SATISFIABLE",
        "total_weight": 15.0,
        "components_values": {
            "plaintext": {"value": "0x00400000"},
            "key": {"value": "0x0000000000000000"},
            "cipher_output_4_12": {"value": "0x80008002", "weight": 0},
        },
    }

    assert trail_search_result_from_above(solution) == "best wg 15.00 pt 0x00400000 ct 0x80008002"


@pytest.mark.parametrize(
    "outcome, reason, total_weight, expected",
    [
        ("OPTIMAL", "no trail <=8", 9.0, "OPTIMAL wg 9.00 (no trail <=8) pt 0x00400000 ct 0x80008002"),
        ("END", "<= end 12", 11.0, "END wg 11.00 (<= end 12) pt 0x00400000 ct 0x80008002"),
        ("UNSAT", "no trail <=8", None, "UNSAT (no trail <=8)"),
    ],
)
def test_save_trail_search_conclusion(tmp_path, outcome, reason, total_weight, expected):
    file_name = str(tmp_path / "trail_search.log")
    solution = {
        "cipher": "speck_p32_k64_o32_r5",
        "status": "SATISFIABLE" if total_weight is not None else "UNSATISFIABLE",
        "total_weight": total_weight,
        "components_values": {
            "plaintext": {"value": "0x00400000"},
            "key": {"value": "0x0000000000000000"},
            "cipher_output_4_12": {"value": "0x80008002", "weight": 0},
        },
    }
    try:
        _save_trail_search_conclusion(file_name, outcome, reason, solution, 75.0)
        with open(file_name) as f:
            content = f.read()
    finally:
        if os.path.exists(file_name):
            os.remove(file_name)

    assert content.endswith(f" | 0:01:15 | {expected}\n")


@pytest.mark.parametrize('prediction_quantile', [0.01, 0.6, 0.99])
def test_exponential_predict_accepts_fractional_quantiles(prediction_quantile):
    predictions = exponential_predict([1, 2, 3], [2.0, 4.0, 8.0], [4], prediction_quantile=prediction_quantile, n_bootstrap=5, seed=0)
    assert predictions[0]['y_pred'] == pytest.approx(16.0)
