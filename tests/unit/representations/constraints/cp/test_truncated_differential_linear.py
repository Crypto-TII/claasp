import json
from itertools import product
from pathlib import Path

import pytest

from claasp.primitives import Present, ToySpeck
from claasp.representations.constraints.cp.truncated_differential_linear import (
    TruncatedDifferentialLinearModularAddTransition,
    TruncatedXorDifferentialLinearTrail,
    WordTruncatedXorDifferentialLinearCPModel,
)
from claasp.semantics.cryptanalysis import TruncatedXorDifference

FIXTURE = Path("tests/fixtures/analysis/truncated_differential_linear_toy_speck.json")
TOY_SPECK_ASSIGNMENT = json.loads(FIXTURE.read_text())["assignment"]


def _toy_model():
    model = WordTruncatedXorDifferentialLinearCPModel(
        ToySpeck(4), prefix_rounds=1, output_mask=0x11
    )
    model.cp_model()
    return model


def _brute_force_sum(left, right, mask):
    width = len(left)
    modulus = (1 << width) - 1

    def fillings(pattern):
        choices = [(0, 1) if bit == 2 else (bit,) for bit in pattern]
        return [int("".join(map(str, bits)), 2) for bits in product(*choices)]

    total = 0
    for a, b in product(fillings(left), fillings(right)):
        for x, y in product(range(1 << width), repeat=2):
            difference = ((x + y) & modulus) ^ (((x ^ a) + (y ^ b)) & modulus)
            total += -1 if bin(mask & difference).count("1") % 2 else 1
    return total


@pytest.mark.parametrize("width", (1, 2))
def test_tdlt_entries_match_exhaustive_fillings(width):
    symbols = "01?"
    for left, right in product(product(range(3), repeat=width), repeat=2):
        for mask in range(1 << width):
            transition = TruncatedDifferentialLinearModularAddTransition(
                "add",
                TruncatedXorDifference.parse("".join(symbols[bit] for bit in left)),
                TruncatedXorDifference.parse("".join(symbols[bit] for bit in right)),
                mask,
            )
            assert transition.signed_sum == _brute_force_sum(left, right, mask)


def test_tdlt_entry_on_wider_words_matches_exhaustive_fillings():
    left, right, mask = (1, 2, 0, 1), (0, 0, 2, 1), 0b0110
    transition = TruncatedDifferentialLinearModularAddTransition(
        "add", TruncatedXorDifference.parse("1?01"), TruncatedXorDifference.parse("00?1"), mask
    )
    assert transition.signed_sum == _brute_force_sum(left, right, mask)


def test_tdlt_transition_rejects_mismatched_widths_and_masks():
    two = TruncatedXorDifference.parse("01")
    with pytest.raises(ValueError, match="equal widths"):
        TruncatedDifferentialLinearModularAddTransition(
            "add", two, TruncatedXorDifference.parse("0"), 1
        )
    for mask in (4, -1, True):
        with pytest.raises(ValueError, match="fit"):
            TruncatedDifferentialLinearModularAddTransition("add", two, two, mask)


def test_partition_places_the_first_addition_layer_in_the_middle():
    model = WordTruncatedXorDifferentialLinearCPModel(ToySpeck(3), prefix_rounds=2)
    assert model.middle_component_ids == ("modular_add_2_1",)
    query = model.cp_model()
    source = query.source()
    assert "tdlt_modadd_nonzero(" in source
    assert "xor_linear_modadd(" in source
    assert "counter_based_probabilistic_truncated_modadd(" in source
    assert query.constraint_models[0].model is model.model_provenance


def test_invalid_partitions_and_boundaries_are_rejected():
    for prefix in (0, 3, True, 1.0):
        with pytest.raises(ValueError, match="prefix_rounds"):
            WordTruncatedXorDifferentialLinearCPModel(ToySpeck(3), prefix_rounds=prefix)
    for option in ({"input_difference": 0}, {"input_difference": 1 << 8}, {"output_mask": True}):
        with pytest.raises(ValueError, match="boundary"):
            WordTruncatedXorDifferentialLinearCPModel(ToySpeck(3), prefix_rounds=1, **option)


def test_unsupported_operations_are_rejected():
    with pytest.raises(NotImplementedError, match="does not support"):
        WordTruncatedXorDifferentialLinearCPModel(Present(number_of_rounds=2), prefix_rounds=1)


def test_decoding_requires_a_built_model():
    model = WordTruncatedXorDifferentialLinearCPModel(ToySpeck(4), prefix_rounds=1)
    with pytest.raises(ValueError, match="build the CP model"):
        model.decode_trail(TOY_SPECK_ASSIGNMENT)


def test_decoded_trail_is_rechecked_independently():
    trail = _toy_model().decode_trail(TOY_SPECK_ASSIGNMENT)
    assert isinstance(trail, TruncatedXorDifferentialLinearTrail)
    assert (trail.input_difference, trail.output_mask) == (0x88, 0x11)
    assert (trail.differential_scaled_weight, trail.linear_weight, trail.weight) == (0, 1, 2)
    (middle,) = trail.middle
    assert (str(middle.left), str(middle.right), middle.output_mask) == ("0000", "0100", 4)
    assert middle.signed_sum == -256
    assert dict(trail.masks)["modular_add_2_1"] == 0b0010


@pytest.mark.parametrize(
    ("name", "value", "message"),
    (
        ("d_input", [0, 0, 0, 0, 0, 0, 0, 0], "input difference"),
        ("d_3", [0, 0, 0, 0], "prefix propagation"),
        ("costs_1", [100, 0, 0, 0], "probabilistic truncated"),
        ("residue_12", 1, "table entry"),
        ("m_output", [0, 0, 0, 1, 0, 0, 1, 1], "output mask"),
        ("m_24", [0, 0, 0, 0], "branching"),
        ("z_23", [0, 0, 0, 0], "linear correlation"),
        ("scaled_weight", 0, "objective"),
    ),
)
def test_tampered_assignments_are_rejected(name, value, message):
    assignment = {**TOY_SPECK_ASSIGNMENT, name: value}
    model = _toy_model()
    with pytest.raises(ValueError, match=message):
        model.decode_trail(assignment)
