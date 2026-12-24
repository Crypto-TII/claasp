"""BLAKE2 compression publishes one state boundary per round."""

from claasp.primitives import Blake2CompressionFunction
from claasp.transformations import slice_rounds


def test_every_round_publishes_a_state_that_recomposes_the_function():
    primitive = Blake2CompressionFunction(
        block_bit_size=256, state_bit_size=256, number_of_rounds=3, word_size=16
    )
    assert tuple(number for number, _ in primitive.graph.round_output_boundaries) == (0, 1, 2)
    message, state = 0x0123456789ABCDEF << 64, 0xFEDCBA9876543210
    expected = primitive.evaluate(input_message=message, input_state=state)
    for boundary in (0, 1):
        prefix = slice_rounds(primitive, 0, boundary).primitive
        suffix = slice_rounds(primitive, boundary + 1, 2).primitive
        middle = prefix.evaluate(input_message=message, input_state=state)
        assert suffix.evaluate(state=middle, input_message=message, input_state=state) == expected
