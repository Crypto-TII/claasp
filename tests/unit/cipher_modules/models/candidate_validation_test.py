"""End-to-end candidate measurements, independent of solver trail weights."""

import math
import shutil
from itertools import permutations

import numpy as np
import pytest

from claasp.cipher import Cipher
from claasp.cipher_modules.models.candidate_validation import (
    _boomerang_characteristic_constraints,
    _boomerang_inputs,
    _scalar_boomerang_counts,
    validate_boomerang_trail,
    validate_candidate,
)
from claasp.cipher_modules.models.cp.mzn_model import MznModel
from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import (
    MznHadipourBoomerangModel,
)
from claasp.cipher_modules.models.milp.milp_model import MilpModel
from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.smt.smt_model import SmtModel
from claasp.cipher_modules.models.utils import boomerang_checker_for_permutation
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.DTOs.component_state import ComponentState
from claasp.name_mappings import BLOCK_CIPHER, PERMUTATION

SBOX = [12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2]


class ToyArxPermutation(Cipher):
    """A small reversible ARX Feistel network used for exact measurements."""

    def __init__(self, number_of_rounds=3):
        super().__init__("toy_arx", PERMUTATION, ["plaintext"], [8], 8)
        state = "plaintext"
        for _ in range(number_of_rounds):
            self.add_round()
            rotated = self.add_rotate_component([state], [list(range(4, 8))], 4, 1)
            added = self.add_modadd_component(
                [state, rotated.id], [list(range(4, 8)), list(range(4))], 4
            )
            right = self.add_xor_component(
                [state, added.id], [list(range(4)), list(range(4))], 4
            )
            state = self.add_round_output_component(
                [state, right.id], [list(range(4, 8)), list(range(4))], 8
            ).id
        self.add_cipher_output_component([state], [list(range(8))], 8)


def mini_speck_for_boomerang():
    """Build a three-round 8-bit ARX permutation with exact known quartets."""
    cipher = Cipher("mini_speck", PERMUTATION, ["plaintext"], [8], 8)
    left = ComponentState(["plaintext"], [list(range(4))])
    right = ComponentState(["plaintext"], [list(range(4, 8))])
    for round_index in range(3):
        cipher.add_round()
        cipher.add_rotate_component(left.id, left.input_bit_positions, 4, 1)
        left = ComponentState([cipher.get_current_component_id()], [list(range(4))])
        cipher.add_modadd_component(
            left.id + right.id, left.input_bit_positions + right.input_bit_positions, 4
        )
        left = ComponentState([cipher.get_current_component_id()], [list(range(4))])
        cipher.add_rotate_component(right.id, right.input_bit_positions, 4, -1)
        right = ComponentState([cipher.get_current_component_id()], [list(range(4))])
        cipher.add_xor_component(
            left.id + right.id, left.input_bit_positions + right.input_bit_positions, 4
        )
        right = ComponentState([cipher.get_current_component_id()], [list(range(4))])
        add_output = (cipher.add_cipher_output_component if round_index == 2
                      else cipher.add_round_output_component)
        add_output(left.id + right.id, left.input_bit_positions + right.input_bit_positions, 8)
    return cipher


def toy_sbox():
    cipher = Cipher("validation_sbox", PERMUTATION, ["plaintext"], [4], 4)
    cipher.add_round()
    box = cipher.add_sbox_component(["plaintext"], [[0, 1, 2, 3]], 4, SBOX)
    output = cipher.add_cipher_output_component([box.id], [[0, 1, 2, 3]], 4)
    return cipher, output.id


@pytest.mark.parametrize("model_class", [MznModel, SatModel, SmtModel, MilpModel])
def test_every_backend_exposes_the_same_xor_differential_validator(model_class):
    cipher, output = toy_sbox()
    model = model_class(cipher)
    candidate = {
        "model_type": "xor_differential",
        "components_values": {
            "plaintext": {"value": "0x1"},
            output: {"value": "0x5"},
        },
    }
    result = model.validate_candidate(candidate, "exhaustive")
    expected = sum(SBOX[x] ^ SBOX[x ^ 1] == 5 for x in range(16))
    assert result["successes"] == expected
    assert result["trials"] == 16
    assert result["observed_probability"] == expected / 16
    assert result["baseline_probability"] == pytest.approx(1 / 15)
    assert result["status"] == "EXACT"


@pytest.mark.parametrize("model_class", [MznModel, SatModel, SmtModel, MilpModel])
def test_every_backend_exposes_the_same_xor_linear_validator(model_class):
    cipher, output = toy_sbox()
    model = model_class(cipher)
    candidate = {
        "model_type": "xor_linear",
        "total_weight": 2,
        "components_values": {
            "plaintext_o": {"value": "0x1"},
            f"{output}_o": {"value": "0x5"},
        },
    }
    result = model.validate_candidate(candidate, "exhaustive")
    matches = sum(
        ((x & 1).bit_count() ^ (SBOX[x] & 5).bit_count()) % 2 == 0 for x in range(16)
    )
    assert result["successes"] == matches
    assert result["observed_correlation"] == 2 * matches / 16 - 1
    assert result["baseline_correlation"] == 0
    assert result["candidate_comparison"]["quantity"] == "absolute_correlation"
    assert result["candidate_comparison"]["implied_trail_value"] == 1 / 4
    assert result["candidate_comparison"]["observed_external_value"] == abs(
        result["observed_correlation"]
    )


def test_differential_linear_validator_uses_pair_parity():
    cipher, output = toy_sbox()
    candidate = {
        "model_type": "xor_differential_linear_one_solution",
        "total_weight": 2,
        "components_values": {
            "plaintext": {"value": "0x1"},
            f"{output}_o": {"value": "0x5"},
        },
    }
    result = validate_candidate(cipher, candidate, "exhaustive")
    matches = sum(
        (((SBOX[x] ^ SBOX[x ^ 1]) & 5).bit_count() % 2) == 0 for x in range(16)
    )
    assert result["successes"] == matches
    assert result["observed_correlation"] == 2 * matches / 16 - 1
    assert result["candidate_comparison"]["quantity"] == "absolute_correlation"


def test_boomerang_validator_counts_quartets_and_excludes_two_point_returns():
    cipher, output = toy_sbox()
    model = MznHadipourBoomerangModel(
        cipher,
        {
            "top_part_number_of_rounds": 0,
            "middle_part_number_of_rounds": 1,
            "bottom_part_number_of_rounds": 0,
        },
    )
    candidate = {
        "model_type": "boomerang",
        "total_weight": "3.0",
        "weight_type": "local_characteristic_weight_estimate",
        "components_values": {
            "upper_plaintext": {"value": "0x1"},
            f"lower_{output}": {"value": "0x5"},
        },
    }
    all_returns = model.validate_candidate(candidate, "exhaustive")
    nondegenerate = model.validate_candidate(
        candidate, "exhaustive", exclude_returning_quartets=True
    )
    assert all_returns["successes"] == 16
    assert nondegenerate["successes"] == 16
    assert all_returns["observed_probability"] == 1
    comparison = all_returns["candidate_comparison"]
    assert comparison["quantity"] == "probability"
    assert comparison["implied_trail_value"] == 1 / 8
    assert comparison["observed_minus_implied_value"] == 7 / 8
    assert comparison["observed_minus_reported_weight_bits"] == -3
    assert nondegenerate["baseline_probability"] < all_returns["baseline_probability"]


@pytest.mark.parametrize(
    "upper_boundary,lower_boundary,expected",
    [("0x31", "0x39", 0), ("0x31", "0x79", 16), ("0xfd", "0xf9", 4)],
)
def test_boomerang_characteristic_validator_counts_four_path_events(
    upper_boundary, lower_boundary, expected,
):
    cipher = mini_speck_for_boomerang()
    candidate = {
        "model_type": "boomerang",
        "total_weight": "6.36",
        "weight_type": "local_characteristic_weight_estimate",
        "components_values": {
            "upper_plaintext": {"value": "0x01"},
            "upper_intermediate_output_0_4": {"value": upper_boundary},
            "lower_intermediate_output_0_4": {"value": lower_boundary},
            "lower_cipher_output_2_4": {"value": "0x02"},
        },
    }
    result = validate_boomerang_trail(cipher, candidate, "exhaustive")
    assert result["differential"]["successes"] == 20
    assert result["trail"]["successes"] == expected
    assert result["trail"]["probability"] == expected / 256
    assert result["trail"]["status"] == "EXACT"
    assert result["local_model_probability_estimate"] == pytest.approx(2 ** -6.36)
    if expected == 16:
        model = MznHadipourBoomerangModel(
            cipher, {"top_part_number_of_rounds": 1,
                     "middle_part_number_of_rounds": 1,
                     "bottom_part_number_of_rounds": 1},
        )
        via_model = model.validate_boomerang_trail_for_permutation(candidate, "exhaustive")
        external_only = model.validate_candidate(candidate, "exhaustive")
        assert via_model["trail"]["successes"] == expected
        assert external_only["successes"] == result["differential"]["successes"]
        assert result["random_permutation_baseline_probability"] == (
            external_only["baseline_probability"]
        )


def test_sampled_boomerang_characteristic_has_interval_and_zero_hit_bound():
    cipher = mini_speck_for_boomerang()
    candidate = {
        "model_type": "boomerang",
        "components_values": {
            "upper_plaintext": {"value": "0x01"},
            "lower_intermediate_output_0_4": {"value": "0x39"},
            "lower_cipher_output_2_4": {"value": "0x02"},
        },
    }
    result = validate_boomerang_trail(cipher, candidate, 64, seed=11)
    assert result["trials"] == 64
    assert result["differential"]["status"] == "MEASURED"
    assert result["trail"]["successes"] == 0
    assert result["trail"]["status"] == "INCONCLUSIVE"
    assert result["trail"]["confidence_interval_95"] is not None
    assert result["trail"]["one_sided_upper_bound_95"] > 0


def test_vectorized_trail_count_matches_independent_scalar_replay():
    cipher = mini_speck_for_boomerang()
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x01"},
        "upper_intermediate_output_0_4": {"value": "0x31"},
        "lower_intermediate_output_0_4": {"value": "0x79"},
        "lower_cipher_output_2_4": {"value": "0x02"},
    }}
    measured = validate_boomerang_trail(cipher, trail, 128, seed=11)
    (inputs, _), _ = _boomerang_inputs(8, 128, 11, None, 1)
    scalar = _scalar_boomerang_counts(
        cipher, cipher.cipher_inverse(), inputs, 1, 2, None, None, False,
        _boomerang_characteristic_constraints(cipher, trail),
    )
    assert scalar == (measured["differential"]["successes"],
                      measured["trail"]["successes"])
    assert measured["trail"]["successes"] > 0


def test_boomerang_characteristic_rejects_unmapped_component():
    cipher = mini_speck_for_boomerang()
    candidate = {
        "model_type": "boomerang",
        "components_values": {
            "upper_plaintext": {"value": "0x01"},
            "lower_cipher_output_2_4": {"value": "0x02"},
            "upper_missing_component": {"value": "0x00"},
        },
    }
    with pytest.raises(ValueError, match="Unknown physical component"):
        validate_boomerang_trail(cipher, candidate, "exhaustive")


def test_named_boomerang_permutation_api_shares_endpoint_count():
    cipher, output = toy_sbox()
    model = MznHadipourBoomerangModel(
        cipher, {"top_part_number_of_rounds": 0,
                 "middle_part_number_of_rounds": 1,
                 "bottom_part_number_of_rounds": 0},
    )
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x1"},
        f"lower_{output}": {"value": "0x5"},
    }}
    measured = model.measure_boomerang_differential_for_permutation(
        1, 5, "exhaustive",
    )
    validated = model.validate_boomerang_trail_for_permutation(
        trail, "exhaustive",
    )
    assert measured["differential"] == validated["differential"]
    assert validated["trail"] == validated["differential"]
    assert validated["elapsed_seconds"] >= 0
    fixed = {"mask": 8, "value": 0, "scope": "initial_pair"}
    restricted = model.validate_boomerang_trail_for_permutation(
        trail, "exhaustive", fixed_input_bits=fixed,
    )
    assert restricted["trials"] == 8
    assert restricted["differential"]["successes"] <= 8
    assert "random_permutation_baseline_probability" not in restricted
    quartet_scope = model.validate_boomerang_trail_for_permutation(
        trail, "exhaustive",
        fixed_input_bits={"mask": 8, "value": 0, "scope": "quartet"},
    )
    assert quartet_scope["differential"]["successes"] <= (
        restricted["differential"]["successes"]
    )


def test_byte_aligned_boomerang_exhausts_restricted_input_space_vectorized():
    cipher = Cipher("identity", "permutation", ["plaintext"], [8], 8)
    cipher.add_round()
    output = cipher.add_cipher_output_component(["plaintext"], [list(range(8))], 8)
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x01"},
        f"lower_{output.id}": {"value": "0x01"},
    }}
    result = validate_boomerang_trail(
        cipher, trail, "exhaustive",
        fixed_input_bits={"mask": 0xf0, "value": 0xa0, "scope": "initial_pair"},
    )
    assert result["trials"] == 16
    assert result["trail"]["successes"] == 16
    assert result["trail"]["status"] == "EXACT"


def test_named_boomerang_keyed_api_and_per_key_summary():
    cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32,
                              number_of_rounds=2)
    model = MznHadipourBoomerangModel(
        cipher, {"top_part_number_of_rounds": 0,
                 "middle_part_number_of_rounds": 1,
                 "bottom_part_number_of_rounds": 1},
    )
    output = next(component.id for component in cipher.all_components()
                  if component.type == "cipher_output")
    trail = {"model_type": "boomerang", "components_values": {
        "upper_plaintext": {"value": "0x1"},
        f"lower_{output}": {"value": "0x63e"},
    }}
    one = model.validate_boomerang_trail_for_fixed_key(
        trail, key=0, trials=32, seed=7,
    )
    endpoint = model.measure_boomerang_differential_for_fixed_key(
        1, 0x63e, key=0, trials=32, seed=7,
    )
    assert one["differential"] == endpoint["differential"]
    assert one["trail"] == one["differential"]
    assert one["elapsed_seconds"] >= 0
    fixed_bits = {"mask": 0x8000, "value": 0, "scope": "initial_pair"}
    restricted_trail = model.validate_boomerang_trail_for_fixed_key(
        trail, key=0, trials=32, seed=7, fixed_input_bits=fixed_bits,
    )
    restricted_endpoint = model.measure_boomerang_differential_for_fixed_key(
        1, 0x63e, key=0, trials=32, seed=7, fixed_input_bits=fixed_bits,
    )
    assert restricted_trail["differential"] == restricted_endpoint["differential"]
    with pytest.raises(ValueError, match="changes fixed input bits"):
        model.validate_boomerang_trail_for_fixed_key(
            trail, key=0, trials=32, seed=7,
            fixed_input_bits={"mask": 1, "value": 0, "scope": "initial_pair"},
        )
    many = model.validate_boomerang_trail_over_keys(
        trail, keys=[0, 1], trials_per_key=32, seed=7,
    )
    assert many["number_of_keys"] == 2
    assert [row["fixed_key"] for row in many["per_key"]] == [0, 1]
    assert 0 <= many["mean_probability_over_supplied_keys"]["trail"] <= 1


def test_candidate_validation_rejects_missing_endpoints():
    cipher, _ = toy_sbox()
    with pytest.raises(ValueError, match="no output_difference"):
        validate_candidate(
            cipher,
            {
                "model_type": "xor_differential",
                "components_values": {"plaintext": {"value": "0x1"}},
            },
            10,
        )


def test_keyed_boomerang_reuses_the_existing_vectorized_checker():
    cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    candidate = {
        "model_type": "boomerang",
        "components_values": {
            "upper_plaintext": {"value": "0x0000"},
            f"lower_{output}": {"value": "0x0000"},
        },
    }
    result = validate_candidate(cipher, candidate, 32, fixed_key=0, seed=1)
    assert result["checker"] == "boomerang_checker_for_block_cipher_single_key"
    assert result["successes"] == 32
    assert result["observed_probability"] == 1
    assert result["confidence_interval_95"] is not None
    nondegenerate = validate_candidate(
        cipher, candidate, 32, fixed_key=0, seed=1, exclude_returning_quartets=True
    )
    assert nondegenerate["checker"] == "boomerang_checker_for_block_cipher_single_key"
    assert nondegenerate["successes"] == 0


def test_vectorized_filter_excludes_swapped_two_point_returns():
    cipher = Cipher("keyed_xor", BLOCK_CIPHER, ["plaintext", "key"], [8, 8], 8)
    cipher.add_round()
    xor = cipher.add_xor_component(
        ["plaintext", "key"], [list(range(8)), list(range(8))], 8
    )
    output = cipher.add_cipher_output_component([xor.id], [list(range(8))], 8)
    candidate = {
        "model_type": "boomerang",
        "components_values": {
            "upper_plaintext": {"value": "0x01"},
            f"lower_{output.id}": {"value": "0x01"},
        },
    }
    assert (
        validate_candidate(cipher, candidate, 32, fixed_key=0, seed=4)["successes"]
        == 32
    )
    assert (
        validate_candidate(
            cipher, candidate, 32, fixed_key=0, seed=4, exclude_returning_quartets=True
        )["successes"]
        == 0
    )


@pytest.mark.skipif(shutil.which("c++") is None, reason="requires a C++17 compiler")
def test_native_boomerang_differential_api_counts_full_and_nondegenerate_events():
    cipher = Cipher("keyed_xor", BLOCK_CIPHER, ["plaintext", "key"], [8, 8], 8)
    cipher.add_round()
    xor = cipher.add_xor_component(
        ["plaintext", "key"], [list(range(8)), list(range(8))], 8
    )
    cipher.add_cipher_output_component([xor.id], [list(range(8))], 8)
    model = MznHadipourBoomerangModel(
        cipher, {"top_part_number_of_rounds": 0,
                 "middle_part_number_of_rounds": 1,
                 "bottom_part_number_of_rounds": 0},
    )
    random_keys = model.measure_boomerang_differential_over_random_keys(
        1, 2, 128, seed=7, exclude_returning_quartets=True,
    )
    assert random_keys["differential"]["successes"] == 128
    assert random_keys["native_counter"]["compiler"]["source_sha256"]
    fixed_keys = model.measure_boomerang_differential_over_keys(
        1, 2, [0, 1], 64, seed=7,
        exclude_returning_quartets=True, backend="native",
    )
    assert [row["differential"]["successes"] for row in fixed_keys["per_key"]] == [64, 64]
    returning = model.measure_boomerang_differential_for_fixed_key(
        1, 1, key=0, trials=64, seed=7, backend="native",
    )
    assert returning["full_quartets"] == 64
    assert returning["nondegenerate_quartets"] == 0
    with pytest.raises(ValueError, match="native backend does not support"):
        model.measure_boomerang_differential_for_fixed_key(
            1, 2, key=0, trials=64, backend="native",
            fixed_input_bits={"mask": 1, "value": 0, "scope": "initial_pair"},
        )


@pytest.mark.skipif(shutil.which("c++") is None, reason="requires a C++17 compiler")
def test_native_permutation_measurement_uses_same_external_event():
    permutation = Cipher("identity", "permutation", ["plaintext"], [4], 4)
    permutation.add_round()
    permutation.add_cipher_output_component(["plaintext"], [list(range(4))], 4)
    model = MznHadipourBoomerangModel(
        permutation, {"top_part_number_of_rounds": 0,
                      "middle_part_number_of_rounds": 1,
                      "bottom_part_number_of_rounds": 0},
    )
    native = model.measure_boomerang_differential_for_permutation(
        1, 2, 64, seed=9, exclude_returning_quartets=True, backend="native",
    )
    python = model.measure_boomerang_differential_for_permutation(
        1, 2, "exhaustive", exclude_returning_quartets=True,
    )
    assert native["differential"]["successes"] == 64
    assert python["differential"]["successes"] == 16
    assert native["sampling"] == "random_plaintexts"


@pytest.mark.skipif(shutil.which("c++") is None, reason="requires a C++17 compiler")
def test_native_arx_counter_matches_python_exhaustive_quartet_count():
    from claasp.cipher_modules.models.native_boomerang_counter import NativeCounter

    cipher = mini_speck_for_boomerang()
    model = MznHadipourBoomerangModel(
        cipher, {"top_part_number_of_rounds": 1,
                 "middle_part_number_of_rounds": 1,
                 "bottom_part_number_of_rounds": 1},
    )
    native = NativeCounter(cipher).count(1, 2)
    python = model.measure_boomerang_differential_for_permutation(
        1, 2, "exhaustive", exclude_returning_quartets=True,
    )
    assert native["trials"] == python["trials"] == 256
    assert native["nondegenerate_hits"] == python["differential"]["successes"]


def test_explicit_truncated_checker_uses_existing_utility():
    cipher, output = toy_sbox()
    candidate = {
        "model_type": "deterministic_truncated_xor_differential",
        "components_values": {
            "plaintext": {"value": "0x1"},
            output: {"value": "0x0"},
        },
    }
    with pytest.raises(NotImplementedError, match="byte-aligned"):
        validate_candidate(
            cipher,
            candidate,
            16,
            checker="differential_truncated_checker_permutation",
            output_difference="????",
        )


def test_arx_differential_candidate_is_measured_over_all_inputs():
    cipher = ToyArxPermutation()
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    candidate = {
        "model_type": "xor_differential",
        "total_weight": 6,
        "components_values": {
            "plaintext": {"value": "0x12"},
            output: {"value": "0x80"},
        },
    }
    result = SatModel(cipher).validate_candidate(candidate, "exhaustive")
    assert result["successes"] == 18
    assert result["observed_probability"] == 18 / 256
    assert result["baseline_probability"] == pytest.approx(1 / 255)
    assert result["candidate_comparison"]["implied_trail_value"] == 1 / 64
    assert result["candidate_comparison"]["observed_minus_implied_value"] == (
        18 / 256 - 1 / 64
    )


def test_two_round_arx_boomerang_counts_nondegenerate_returns():
    cipher = ToyArxPermutation(number_of_rounds=2)
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    model = MznHadipourBoomerangModel(
        cipher,
        {
            "top_part_number_of_rounds": 0,
            "middle_part_number_of_rounds": 2,
            "bottom_part_number_of_rounds": 0,
        },
        middle_model="exact",
    )
    candidate = {
        "model_type": "boomerang",
        "total_weight": "0.0",
        "weight_type": "outer_characteristic_weight",
        "components_values": {
            "upper_plaintext": {"value": "0xfa"},
            f"lower_{output}": {"value": "0xf0"},
        },
    }
    result = model.validate_candidate(
        candidate, "exhaustive", exclude_returning_quartets=True
    )
    assert result["successes"] == 16
    assert result["trials"] == 256
    assert result["observed_probability"] == 1 / 16
    assert result["candidate_comparison"]["reported_weight_bits"] == 0
    assert "implied_trail_value" not in result["candidate_comparison"]
    assert result["candidate_comparison"]["reason"] == (
        "the score does not estimate the complete event"
    )


def test_keyless_vectorized_boomerang_matches_exact_arx_rate():
    cipher = ToyArxPermutation(number_of_rounds=2)
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    candidate = {
        "model_type": "boomerang",
        "components_values": {
            "upper_plaintext": {"value": "0xfa"},
            f"lower_{output}": {"value": "0xf0"},
        },
    }
    direct = boomerang_checker_for_permutation(
        cipher, 0xfa, 0xf0, 4097, 8, seed=1,
        exclude_returning_quartets=True, return_counts=True,
    )
    result = MznHadipourBoomerangModel(
        cipher,
        {
            "top_part_number_of_rounds": 0,
            "middle_part_number_of_rounds": 2,
            "bottom_part_number_of_rounds": 0,
        },
        middle_model="exact",
    ).validate_candidate(
        candidate, 4097, seed=1, exclude_returning_quartets=True
    )
    assert result["checker"] == "boomerang_checker_for_permutation"
    assert direct == (result["successes"], result["trials"])
    assert 0.04 < result["observed_probability"] < 0.09
    assert result["status"] == "MEASURED"
    assert result["confidence_interval_95"] is not None


def test_keyless_vectorized_boomerang_excludes_two_point_returns():
    cipher = ToyArxPermutation(number_of_rounds=2)
    assert boomerang_checker_for_permutation(cipher, 1, 0, 4097, 8, seed=2) == 1.0
    assert boomerang_checker_for_permutation(
        cipher, 1, 0, 4097, 8, seed=2,
        exclude_returning_quartets=True,
    ) == 0.0


def test_keyless_vectorized_boomerang_matches_independent_scalar_count():
    cipher = ToyArxPermutation(number_of_rounds=2)
    inverse = cipher.cipher_inverse()
    inputs = np.random.default_rng(17).integers(
        0, 256, size=(1, 257), dtype=np.uint8
    ).ravel()
    count = 0
    for sampled in inputs:
        plaintext_0 = int(sampled)
        plaintext_1 = plaintext_0 ^ 0xfa
        ciphertext_0 = cipher.evaluate([plaintext_0])
        ciphertext_1 = cipher.evaluate([plaintext_1])
        plaintext_2 = inverse.evaluate([ciphertext_0 ^ 0xf0])
        plaintext_3 = inverse.evaluate([ciphertext_1 ^ 0xf0])
        count += (
            plaintext_2 ^ plaintext_3 == 0xfa
            and plaintext_2 not in (plaintext_0, plaintext_1)
        )
    assert boomerang_checker_for_permutation(
        cipher, 0xfa, 0xf0, 257, 8, seed=17,
        exclude_returning_quartets=True, return_counts=True,
    ) == (count, 257)


def test_keyless_vectorized_boomerang_supports_ascon_and_explicit_inverse():
    from claasp.ciphers.permutations.ascon_sbox_sigma_permutation import (
        AsconSboxSigmaPermutation,
    )

    cipher = AsconSboxSigmaPermutation(number_of_rounds=1)
    inverse = cipher.cipher_inverse()
    assert boomerang_checker_for_permutation(
        cipher, 1, 0, 8, 320, seed=1, return_counts=True
    ) == (8, 8)
    assert boomerang_checker_for_permutation(
        cipher, 1, 0, 8, 320, seed=1, inverse_cipher=inverse,
        return_counts=True,
    ) == (8, 8)
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    result = validate_candidate(
        cipher,
        {
            "model_type": "boomerang",
            "components_values": {
                "upper_plaintext": {"value": "0x1"},
                f"lower_{output}": {"value": "0x0"},
            },
        },
        8,
        seed=1,
        inverse_cipher=inverse,
    )
    assert result["checker"] == "boomerang_checker_for_permutation"
    assert result["successes"] == 8
    with pytest.raises(ValueError, match="multiple of 8"):
        boomerang_checker_for_permutation(cipher, 1, 0, 8, 319)


def test_keyless_vectorized_boomerang_reports_keccak_inverse_limitation():
    from claasp.ciphers.permutations.keccak_sbox_permutation import (
        KeccakSboxPermutation,
    )

    cipher = KeccakSboxPermutation(number_of_rounds=1, word_size=8)
    with pytest.raises(ValueError, match="supply inverse_cipher"):
        boomerang_checker_for_permutation(cipher, 1, 0, 8, 200)


def test_keyless_vectorized_boomerang_supports_invertible_keccak():
    from claasp.ciphers.permutations.keccak_invertible_permutation import (
        KeccakInvertiblePermutation,
    )

    cipher = KeccakInvertiblePermutation(number_of_rounds=1, word_size=8)
    assert boomerang_checker_for_permutation(
        cipher, 1, 0, 8, 200, seed=1, return_counts=True
    ) == (8, 8)


def test_explicit_truncated_checker_runs_on_byte_aligned_cipher():
    cipher = ToyArxPermutation()
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    candidate = {
        "model_type": "deterministic_truncated_xor_differential",
        "components_values": {
            "plaintext": {"value": "0x12"},
            output: {"value": "0x80"},
        },
    }
    result = validate_candidate(
        cipher,
        candidate,
        32,
        checker="differential_truncated_checker_permutation",
        output_difference="0???????",
        seed=3,
    )
    assert result["checker"] == "differential_truncated_checker_permutation"
    assert 0 <= result["observed_probability"] <= 1


def test_keyed_differential_linear_checker_is_available():
    cipher = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=2)
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    candidate = {
        "model_type": "xor_differential_linear_one_solution",
        "components_values": {
            "plaintext": {"value": "0x0000"},
            f"{output}_o": {"value": "0x0001"},
        },
    }
    result = validate_candidate(cipher, candidate, 32, fixed_key=0, seed=4)
    assert (
        result["checker"] == "differential_linear_checker_for_block_cipher_single_key"
    )
    assert result["observed_correlation"] == 1


def test_zero_sampled_differential_count_is_inconclusive_with_bound():
    cipher = ToyArxPermutation()
    output = next(
        component.id
        for component in cipher.all_components()
        if component.type == "cipher_output"
    )
    candidate = {
        "model_type": "xor_differential",
        "total_weight": 6,
        "components_values": {
            "plaintext": {"value": "0x00"},
            output: {"value": "0x01"},
        },
    }
    result = validate_candidate(cipher, candidate, 32, seed=2)
    assert result["successes"] == 0
    assert result["status"] == "INCONCLUSIVE"
    assert "observed_minus_implied_value" not in result["candidate_comparison"]
    assert "zero sampled successes" in result["candidate_comparison"]["reason"]
    assert 0 < result["one_sided_upper_bound_95"] < 1


def test_candidate_comparison_keeps_weight_gap_when_probability_underflows():
    cipher, output = toy_sbox()
    candidate = {
        "model_type": "xor_differential",
        "total_weight": 1100,
        "components_values": {
            "plaintext": {"value": "0x0"},
            output: {"value": "0x0"},
        },
    }
    result = validate_candidate(cipher, candidate, "exhaustive")
    comparison = result["candidate_comparison"]
    assert comparison["implied_trail_value"] is None
    assert comparison["observed_external_value"] == 1
    assert comparison["observed_minus_reported_weight_bits"] == -1100
    assert "observed_minus_implied_value" not in comparison


def test_boomerang_random_baseline_matches_all_three_bit_permutations():
    """Independently enumerate random permutations, including two-point returns."""
    total = nondegenerate = 0
    for permutation in permutations(range(8)):
        inverse = [0] * 8
        for x, y in enumerate(permutation):
            inverse[y] = x
        x2 = inverse[permutation[0] ^ 1]
        x3 = inverse[permutation[1] ^ 1]
        if x2 ^ x3 == 1:
            total += 1
            nondegenerate += x2 not in (0, 1)
    denominator = math.factorial(8)
    assert total / denominator == pytest.approx(1 / 7 + 6 / 35)
    assert nondegenerate / denominator == pytest.approx(6 / 35)
