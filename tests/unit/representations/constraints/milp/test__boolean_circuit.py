import pytest

from claasp.primitives import (
    BitVectorSBox,
    IDEAMultiply,
    ModularAdd,
    ModularSubtract,
    Present,
    Simon,
    Speck,
    VariableRotate,
    VariableShift,
)
from claasp.representations.constraints.milp._boolean_circuit import _boolean_circuit


@pytest.mark.parametrize(
    "primitive",
    [
        ModularAdd(word_bit_size=2),
        ModularSubtract(word_bit_size=2),
        BitVectorSBox(3, [7, 1, 2, 3, 4, 5, 6, 0]),
        VariableRotate(bit_size=4, amount_bit_size=2, direction="left"),
        VariableRotate(bit_size=3, amount_bit_size=2, direction="right"),
        VariableShift(bit_size=4, amount_bit_size=3, direction="right"),
        VariableShift(bit_size=3, amount_bit_size=1, direction="left"),
        IDEAMultiply(1),
        IDEAMultiply(3),
        IDEAMultiply(2, 3),
    ],
    ids=lambda primitive: primitive.family_name,
)
def test_boolean_circuit_lowering_matches_exhaustive_small_graphs(primitive):
    from itertools import product

    lowered = _boolean_circuit(primitive)
    names = tuple(primitive.graph.input_arrays)
    limits = [
        1 << array.array_type.encoded_bit_size for array in primitive.graph.input_arrays.values()
    ]
    for inputs in product(*(range(limit) for limit in limits)):
        assignment = dict(zip(names, inputs))
        assert lowered.evaluate(**assignment) == primitive.evaluate(**assignment)


@pytest.mark.parametrize(
    "primitive", [Present(number_of_rounds=1), Speck(number_of_rounds=2), Simon(number_of_rounds=2)]
)
def test_boolean_circuit_preserves_real_primitive_wiring(primitive):
    from random import Random

    lowered = _boolean_circuit(primitive)
    rng = Random(9)
    for _ in range(4):
        assignment = {
            name: rng.getrandbits(array.array_type.encoded_bit_size)
            for name, array in primitive.graph.input_arrays.items()
        }
        assert lowered.evaluate(**assignment) == primitive.evaluate(**assignment)


def test_circuit_does_not_invent_semantics_for_generic_word_addition():
    from claasp.primitives import Add
    from claasp.unit_types import Word

    with pytest.raises(NotImplementedError, match="Add requires Bit"):
        _boolean_circuit(Add(unit_type=Word(2)))


def test_variable_shift_by_an_amount_reaching_a_non_power_of_two_width_is_rejected():
    component = VariableShift(bit_size=3, amount_bit_size=2)
    with pytest.raises(NotImplementedError, match="power-of-two width"):
        _boolean_circuit(component)


def test_inverted_idea_operands_are_rejected():
    from claasp import Primitive, UnitArrayType
    from claasp.components import IDEAMultiply as IDEAMultiplyComponent
    from claasp.unit_types import Word

    primitive = Primitive("inverse", {"x": UnitArrayType(Word(2), (2,))})
    primitive._builder.add_round()
    state = primitive.graph.input("x")
    primitive._builder.set_output(
        primitive._builder.add_component(
            IDEAMultiplyComponent((state[0], state[1]), inverse_inputs=(1,))
        )
    )
    with pytest.raises(NotImplementedError, match="invert IDEA"):
        _boolean_circuit(primitive)


def test_idea_full_adders_become_exact_lookups():
    from claasp.components import BitVectorSBox as BitVectorSBoxComponent

    lowered = _boolean_circuit(IDEAMultiply(2))
    lookups = [c for c in lowered.graph.components if isinstance(c, BitVectorSBoxComponent)]
    assert lookups
    assert all(c.table == (0, 1, 1, 2, 1, 2, 2, 3) for c in lookups)
