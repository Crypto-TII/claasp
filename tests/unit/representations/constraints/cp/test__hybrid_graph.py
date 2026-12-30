"""Tagged hybrid propagation through bit-level SPN graphs."""

from types import SimpleNamespace

import pytest

from claasp.components import Rotate, Shift
from claasp.primitives import Craft, Present, Speck
from claasp.representations.constraints.cp._hybrid_graph import (
    ZERO,
    HybridGraphCompiler,
    _wiring,
    middle_state,
    sbox_count,
    term_value,
)


def _move(kind, amount, direction):
    component = object.__new__(kind)
    unit = SimpleNamespace(encoded_bit_size=4)
    for name, value in (
        ("amount", amount),
        ("direction", direction),
        ("output_type", SimpleNamespace(unit_type=unit)),
    ):
        object.__setattr__(component, name, value)
    return component


def test_word_moves_copy_or_zero_fill_bits():
    assert _wiring(_move(Rotate, 1, "left"), 4) == [1, 2, 3, 0]
    assert _wiring(_move(Shift, 1, "right"), 4) == [None, 0, 1, 2]


def test_terms_read_constants_and_array_elements():
    assert term_value(ZERO, {}) == 0
    assert term_value("forward_input[2]", {"forward_input": [0, 0, 10]}) == 10


def test_present_compiles_with_key_additions_as_renaming():
    present = Present(number_of_rounds=1)
    compiled = HybridGraphCompiler(
        present, "plaintext", prefix="f_", first_tag=10, maximum_tag=160
    ).compile()
    assert (sbox_count(present, "plaintext"), len(compiled.sboxes), compiled.xors) == (16, 16, [])
    assert compiled.outputs[1] == "f_sbox_1_1_0_output[0]"
    assert compiled.groups[0] == (0, 16, 32, 48)


def test_craft_mix_columns_use_the_tagged_xor_rule():
    compiled = HybridGraphCompiler(
        Craft(number_of_rounds=1), "plaintext", prefix="f_", first_tag=10, maximum_tag=160
    ).compile()
    assert compiled.xors
    assert compiled.constraints[0].startswith("constraint if ")


def test_unsupported_components_and_cuts_are_rejected():
    compiler = HybridGraphCompiler(
        Speck(number_of_rounds=1), "plaintext", prefix="f_", first_tag=10, maximum_tag=10
    )
    with pytest.raises(NotImplementedError, match="ModularAdd"):
        compiler.compile()
    with pytest.raises(ValueError, match="one whole component output"):
        middle_state(Speck(number_of_rounds=2), 1, "plaintext")
