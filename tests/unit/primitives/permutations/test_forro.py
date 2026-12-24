"""Forro over caller-supplied input words, and the shared latin-dance helpers."""

from types import SimpleNamespace

from claasp.graph.bit_builder import (
    BitState,
    add_intermediate_output_component_latin_dances_permutations,
    get_input_bit_positions_latin_dances,
)
from claasp.primitives import Forro


def _words(name, word_size=32):
    return [
        [
            BitState(
                name,
                [list(range((4 * row + column) * word_size, (4 * row + column + 1) * word_size))],
            )
            for column in range(4)
        ]
        for row in range(4)
    ]


def test_custom_input_state_reads_each_word_from_its_own_bits():
    state = int.from_bytes(bytes(range(64)), "big")
    custom = Forro(
        number_of_rounds=1,
        inputs=["state"],
        primitive_inputs_bit_size=[512],
        state_of_components=_words("state"),
    )
    assert custom.evaluate(state) == Forro(number_of_rounds=1).evaluate(state)


def test_round_boundaries_keep_the_positions_of_untouched_input_words():
    calls = []
    words = _words("state", 8)
    primitive = SimpleNamespace(
        state_of_components=words,
        WORD_SIZE=8,
        block_bit_size=128,
        add_round_output_component=lambda *arguments: calls.append(arguments),
    )
    add_intermediate_output_component_latin_dances_permutations(primitive, 0, 2)
    ((ids, positions, size),) = calls
    assert ids == ["state"] * 16
    assert size == 128
    assert positions == [list(range(8 * index, 8 * index + 8)) for index in range(16)]
    assert get_input_bit_positions_latin_dances(words[3][3], 8) == [list(range(120, 128))]
