import random

import pytest

from claasp import (
    Primitive,
    PrimitiveKind,
    TransformationError,
    TransformationFailureReason,
    UnitArrayType,
    invert_primitive,
    partial_inverse,
)
from claasp.catalogue import catalogue
from claasp.components import (
    BitwiseAnd,
    Identity,
    ModularAdd,
    Permutation,
    Rotate,
    Shift,
    VariableRotate,
    Xor,
)
from claasp.graph import Selection, UnitArray
from claasp.primitives import RC5, Present, Simon, Speck
from claasp.primitives._catalogue_exports import load_export
from claasp.representations.execution import TransposedBatchExecutionDriver
from claasp.unit_types import Bit, Word

PLAINTEXT = 0x6574694C
KEY = 0x1918111009080100

REVIEWED_RETAINED_INPUT_PRIMITIVES = (
    "Add",
    "BinaryAffineMap",
    "BitVectorSBox",
    "BitwiseNot",
    "ChaChaBlockFunction",
    "CipherFour",
    "FeedbackRegister",
    "Heys",
    "IDEAMultiply",
    "Identity",
    "LinearMap",
    "ModularAdd",
    "ModularSubtract",
    "Permutation",
    "Power",
    "Rotate",
    "SBox",
    "ToyAES",
    "ToyFeistel",
    "ToySPN1",
    "ToySPN2",
    "VariableRotate",
    "Xor",
)


def test_complete_speck_inverse_matches_fixed_and_seeded_independent_evaluation():
    primitive = Speck()
    inverse = invert_primitive(primitive).primitive

    assert primitive.evaluate(PLAINTEXT, KEY) == 0xA86842F2
    assert inverse.evaluate(0xA86842F2, KEY) == PLAINTEXT
    random_source = random.Random(0xC1AA5)
    for _ in range(20):
        plaintext = random_source.getrandbits(32)
        key = random_source.getrandbits(64)
        assert inverse.evaluate(primitive.evaluate(plaintext, key), key) == plaintext


@pytest.mark.parametrize("primitive_name", REVIEWED_RETAINED_INPUT_PRIMITIVES)
def test_reviewed_retained_input_obligations_round_trip(primitive_name):
    record = catalogue.primitive(primitive_name)
    parameters = dict(record.parameter_sets[0].values)
    primitive = load_export(primitive_name)(**parameters)
    by_role = {
        primitive.graph.input_descriptor(name).role: name for name in primitive.graph.input_arrays
    }
    recover_input = next(
        (
            by_role[role]
            for role in ("plaintext", "state", "input_state", "input")
            if role in by_role
        ),
        next(iter(primitive.graph.input_arrays)),
    )
    inverse = primitive.edit.inverse(recover_input).primitive

    assert record.bijectivity_obligation
    for sample in (0x13579BDF, 0xECA86420):
        values = {
            name: (sample * (index + 1)) & ((1 << unit_array.array_type.encoded_bit_size) - 1)
            for index, (name, unit_array) in enumerate(primitive.graph.input_arrays.items())
        }
        output = primitive.evaluate(values)
        inverse_values = {"output": output}
        inverse_values.update(
            (name, value) for name, value in values.items() if name != recover_input
        )
        assert inverse.evaluate(inverse_values) == values[recover_input]


@pytest.mark.parametrize(
    ("primitive", "plaintext", "key", "ciphertext"),
    (
        (Present(number_of_rounds=2), 0, 0, 0xD0FF18FFFF008001),
        (Simon(number_of_rounds=2), 0x6120676E, 0x1211100A09080201, 0x6CD2E1AE),
    ),
)
def test_representative_bit_and_feistel_primitive_inverses_match_fixed_evidence(
    primitive,
    plaintext,
    key,
    ciphertext,
):
    assert primitive.evaluate(plaintext, key) == ciphertext
    assert invert_primitive(primitive).primitive.evaluate(ciphertext, key) == plaintext


def test_inverse_preserves_realization_and_records_transformation_separately():
    primitive = Speck(number_of_rounds=2)
    result = primitive.edit.inverse()
    inverse = result.primitive

    assert inverse.kind is PrimitiveKind.BLOCK_CIPHER
    assert inverse.realization is primitive.realization
    assert inverse.transformation_provenance[-1].operation == "inverse"
    assert primitive.transformation_provenance == ()
    assert not any(isinstance(component, Identity) for component in inverse.graph.components)
    assert tuple(inverse.graph.input_arrays) == ("output", "key")


def test_partial_inverse_recovers_through_equivalent_fanout_wires():
    graph = Primitive(
        "fanout",
        {"left": UnitArrayType(Word(8), (1,)), "right": UnitArrayType(Word(8), (1,))},
    )
    graph._builder.add_round()
    first = graph._builder.add_component(Xor(graph.graph.inputs()))
    second = graph._builder.add_component(Xor((first, graph.graph.input("right"))))
    graph._builder.set_output(second)

    inverse = partial_inverse(
        graph,
        graph.graph.input("left"),
        known={"observed": graph.graph.output, "right": graph.graph.input("right")},
    ).primitive

    assert inverse.evaluate(0xA5, 0x3C) == 0xA5
    assert len(inverse.graph.components) == 2
    assert not any(isinstance(component, Identity) for component in inverse.graph.components)


def test_partial_inverse_can_recover_an_internal_wire():
    graph = Primitive(
        "internal",
        {"left": UnitArrayType(Word(8), (1,)), "right": UnitArrayType(Word(8), (1,))},
    )
    graph._builder.add_round()
    mixed = graph._builder.add_component(Xor(graph.graph.inputs()))
    rotated = graph._builder.add_component(Xor((mixed, graph.graph.input("right"))))
    graph._builder.set_output(rotated)

    inverse = partial_inverse(
        graph,
        mixed,
        known={"observed": graph.graph.output, "right": graph.graph.input("right")},
    ).primitive
    assert inverse.evaluate(0xA5, 0x3C) == 0x99


def test_joint_xor_region_recovers_multiple_predecessors_without_a_solver():
    graph = Primitive(
        "joint",
        {"state": UnitArrayType(Word(4), (3,))},
        kind=PrimitiveKind.PERMUTATION,
    )
    graph._builder.add_round()
    state = graph.graph.input("state")
    x, y, z = (state[index] for index in range(3))
    outputs = (
        graph._builder.add_component(Xor((x, y))),
        graph._builder.add_component(Xor((y, z))),
        graph._builder.add_component(Xor((x, y, z))),
    )
    graph._builder.set_output(graph._builder.join(*outputs))

    inverse = invert_primitive(graph).primitive

    for value in range(1 << 12):
        assert inverse.evaluate(graph.evaluate(value)) == value


def test_pack_unpack_bindings_remain_structural_during_inversion():
    graph = Primitive(
        "packed", {"state": UnitArrayType(Word(8), (1,))}, kind=PrimitiveKind.PERMUTATION
    )
    graph._builder.add_round()
    bits = graph._builder.unpack_bits(graph.graph.input("state"))
    permuted = graph._builder.add_component(Permutation(bits, (7, 6, 5, 4, 3, 2, 1, 0)))
    graph._builder.set_output(graph._builder.pack_bits(permuted, 8))

    inverse = invert_primitive(graph).primitive
    for value in (0, 1, 0x5A, 0x80, 0xFF):
        assert inverse.evaluate(graph.evaluate(value)) == value
    assert tuple(binding.kind.value for binding in inverse.graph.bindings) == (
        "unpack_bits",
        "pack_bits",
    )
    assert not any(isinstance(component, Identity) for component in inverse.graph.components)


def test_stalls_report_multiple_predecessors_information_loss_and_disconnection():
    speck = Speck(number_of_rounds=1)
    with pytest.raises(TransformationError) as multiple:
        invert_primitive(speck, retained_inputs=())
    assert multiple.value.reason is TransformationFailureReason.MULTIPLE_PREDECESSORS

    shifted = Primitive("shifted", {"state": UnitArrayType(Word(8), (1,))})
    shifted._builder.add_round()
    shifted._builder.set_output(
        shifted._builder.add_component(Shift(shifted.graph.input("state"), 1, "left", "loss"))
    )
    with pytest.raises(TransformationError) as loss:
        invert_primitive(shifted)
    assert loss.value.reason is TransformationFailureReason.INFORMATION_LOSS
    assert loss.value.source_ids == ("loss",)

    disconnected = Primitive(
        "disconnected",
        {"left": UnitArrayType(Bit(), (1,)), "right": UnitArrayType(Bit(), (1,))},
    )
    disconnected._builder.add_round()
    disconnected._builder.set_output(disconnected.graph.input("right"))
    with pytest.raises(TransformationError) as absent:
        partial_inverse(
            disconnected,
            disconnected.graph.input("left"),
            known={"observed": disconnected.graph.output},
        )
    assert absent.value.reason is TransformationFailureReason.DISCONNECTED_DEPENDENCY


def test_zero_input_primitive_reports_an_ambiguous_boundary():
    graph = Primitive("constant", {})
    graph._builder.add_round()
    from claasp.components import Constant

    graph._builder.set_output(
        graph._builder.add_component(Constant(UnitArrayType(Bit(), (1,)), (1,)))
    )

    with pytest.raises(TransformationError) as caught:
        invert_primitive(graph)
    assert caught.value.reason is TransformationFailureReason.AMBIGUOUS_BOUNDARY


def test_inverse_retains_original_round_state_wires_without_extra_operations():
    from claasp.graph.propagation import resolve_selection

    primitive = Speck(number_of_rounds=3)
    inverse = invert_primitive(primitive, retained_inputs=("key",)).primitive
    ciphertext = primitive.evaluate(PLAINTEXT, KEY)
    forward = primitive.evaluate_with_trace(PLAINTEXT, KEY)
    backward = inverse.evaluate_with_trace(ciphertext, KEY)
    originals = dict(primitive.graph.round_output_boundaries)
    retained = vars(inverse)["_inverse_round_boundaries"]
    assert tuple(number for number, _ in retained) == tuple(originals)
    forward_bindings = {item.binding_id: item for item in primitive.graph.bindings}
    backward_bindings = {item.binding_id: item for item in inverse.graph.bindings}
    for number, pieces in retained:
        expected = tuple(
            value
            for part in originals[number]
            for value in resolve_selection(part, forward.values, forward_bindings)
        )
        observed = tuple(
            value
            for part in pieces
            for value in resolve_selection(part, backward.values, backward_bindings)
        )
        assert observed == expected


def _mini_speck(number_of_rounds):
    """Keyless Speck-shaped ARX permutation on two 4-bit words."""

    graph = Primitive(
        "mini_speck", {"state": UnitArrayType(Word(4), (2,))}, kind=PrimitiveKind.PERMUTATION
    )
    state = graph.graph.input("state")
    x: UnitArray | Selection = state[0]
    y: UnitArray | Selection = state[1]
    for _ in range(number_of_rounds):
        graph._builder.add_round()
        x = graph._builder.add_component(
            ModularAdd((graph._builder.add_component(Rotate(x, 1, "right")), y))
        )
        y = graph._builder.add_component(
            Xor((graph._builder.add_component(Rotate(y, 2, "left")), x))
        )
        graph._builder.set_round_output(x, y)
    graph._builder.set_output((x, y))
    return graph


@pytest.mark.parametrize("number_of_rounds", (1, 2))
def test_speck_shaped_arx_rounds_invert_in_scalar_and_batch_evaluation(number_of_rounds):
    graph = _mini_speck(number_of_rounds)
    inverse = invert_primitive(graph).primitive
    outputs = [graph.evaluate(value) for value in range(256)]

    assert [inverse.evaluate(output) for output in outputs] == list(range(256))
    batch = TransposedBatchExecutionDriver().evaluate(
        inverse, {"output": tuple((output >> 4, output & 15) for output in outputs)}
    )
    assert batch.outputs == tuple((value >> 4, value & 15) for value in range(256))


def _bit_permutation_graph(name):
    graph = Primitive(name, {"state": UnitArrayType(Bit(), (8,))}, kind=PrimitiveKind.PERMUTATION)
    graph._builder.add_round()
    return graph, graph.graph.input("state")


@pytest.mark.parametrize("wiring", ((2, 0, 3, 1), (2, 0, 2, 1)))
def test_known_xor_operand_keeps_reordered_and_repeated_bit_order(wiring):
    graph, state = _bit_permutation_graph("reordered_known_xor")
    pack = graph._builder.pack_bits
    nonlinear = graph._builder.add_component(
        BitwiseAnd((pack(state[(0, 1, 2, 3)], 4), pack(state[(1, 2, 3, 0)], 4)))
    )
    operand = pack(graph._builder.unpack_bits(nonlinear)[wiring], 4)
    mixed = graph._builder.add_component(Xor((operand, pack(state[(4, 5, 6, 7)], 4))))
    graph._builder.set_output(
        graph._builder.join(state[(0, 1, 2, 3)], graph._builder.unpack_bits(mixed))
    )
    inverse = invert_primitive(graph).primitive

    assert all(inverse.evaluate(graph.evaluate(value)) == value for value in range(256))


@pytest.mark.parametrize("direction", ("left", "right"))
def test_variable_rotation_inverts_with_a_recovered_data_dependent_amount(direction):
    graph, state = _bit_permutation_graph("triangular_variable_rotation")
    pack = graph._builder.pack_bits
    rotated = graph._builder.add_component(
        VariableRotate(pack(state[(4, 5, 6, 7)], 4), pack(state[(2, 0, 3, 1)], 4), direction)
    )
    graph._builder.set_output(
        graph._builder.join(state[(0, 1, 2, 3)], graph._builder.unpack_bits(rotated))
    )
    inverse = invert_primitive(graph).primitive

    assert all(inverse.evaluate(graph.evaluate(value)) == value for value in range(256))


def test_rc5_inverse_uses_the_known_rotation_amounts():
    primitive = RC5(number_of_rounds=4)
    inverse = invert_primitive(primitive, "plaintext").primitive
    random_source = random.Random(20261122)

    assert tuple(inverse.graph.input_arrays) == ("output", "key")
    for _ in range(8):
        key, plaintext = random_source.getrandbits(64), random_source.getrandbits(32)
        ciphertext = primitive.evaluate(key=key, plaintext=plaintext)
        assert inverse.evaluate(output=ciphertext, key=key) == plaintext
