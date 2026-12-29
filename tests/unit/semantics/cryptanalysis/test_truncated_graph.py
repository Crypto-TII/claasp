"""Dependency-free deterministic truncated propagation through typed graphs."""

import pytest

from claasp.primitives import ChaChaPermutation, Craft, Simon, Speck
from claasp.primitives.single_component_primitives import BitwiseNot, ModularSubtract, Shift
from claasp.semantics.cryptanalysis import (
    TruncatedBit,
    TruncatedXorDifference,
    propagate_truncated_rounds,
    propagate_two_word_simon_round,
    propagate_two_word_speck_round,
)
from claasp.semantics.cryptanalysis.truncated_graph import (
    propagate_bits,
    propagate_component,
    round_cut,
)

PATTERNS = ("00000000011000000000000000000000", "0?01000000000000000100?000000000")


@pytest.mark.parametrize("pattern", PATTERNS)
def test_speck_and_simon_match_their_hand_written_round_functions(pattern):
    speck, simon = Speck(number_of_rounds=3), Simon(number_of_rounds=3)
    expected_speck = [TruncatedXorDifference.parse(pattern)]
    expected_simon = [TruncatedXorDifference.parse(pattern)]
    for round_number in range(3):
        expected_speck.append(
            propagate_two_word_speck_round(speck, expected_speck[-1], round_number)
        )
        expected_simon.append(propagate_two_word_simon_round(expected_simon[-1]))
    assert propagate_truncated_rounds(speck, pattern) == tuple(expected_speck)
    assert propagate_truncated_rounds(simon, pattern) == tuple(expected_simon)


def test_round_cuts_follow_the_order_later_rounds_read_the_state():
    cut = round_cut(Speck(number_of_rounds=2), "plaintext", 1)
    assert len(cut) == 32
    assert len({source for source, _ in cut}) == 2


def test_word_sboxes_and_xor_linear_layers_propagate():
    craft = propagate_truncated_rounds(Craft(number_of_rounds=2), "0" * 63 + "1")
    assert [str(boundary).count("?") for boundary in craft] == [0, 12, 24]
    chacha = propagate_truncated_rounds(ChaChaPermutation(number_of_rounds=1), "0" * 511 + "1")
    assert str(chacha[-1]).count("?") == 128


def test_single_components_use_their_three_valued_rules():
    assert str(propagate_truncated_rounds(Shift(4, 1, "left"), "1?01")[-1]) == "?010"
    assert str(propagate_truncated_rounds(BitwiseNot(4), "1?01")[-1]) == "1?01"
    assert str(propagate_truncated_rounds(ModularSubtract(4), "0001")[-1]) == "???1"
    simon = Simon(number_of_rounds=1)
    xor = next(c for c in simon.graph.components if type(c).__name__ == "Xor")
    one, zero = TruncatedBit.ONE, TruncatedBit.ZERO
    assert propagate_component(xor, [[one] * 16, [one] * 16]) == [zero] * 16
    bits = propagate_bits(simon, {("plaintext", 0): TruncatedBit.UNKNOWN}, simon.graph.components)
    assert bits["plaintext", 0] is TruncatedBit.UNKNOWN


def test_inputs_and_unsupported_components_are_rejected():
    speck = Speck(number_of_rounds=1)
    with pytest.raises(ValueError, match="must name a primitive input"):
        propagate_truncated_rounds(speck, "0" * 32, active_input="tweak")
    with pytest.raises(ValueError, match="32 bits"):
        propagate_truncated_rounds(speck, "0")
