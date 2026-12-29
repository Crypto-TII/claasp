import pytest

from claasp import (
    Primitive,
    PrimitiveKind,
    TransformationError,
    UnitArrayType,
    extract_key_schedule,
    inline_reorderings,
    prune_orphans,
    remove_key_schedule,
)
from claasp.components import Identity, LinearMap, Permutation, Rotate, Shift, Xor
from claasp.graph import as_selection
from claasp.primitives import Present, Speck
from claasp.provenance import TransformationRecord
from claasp.unit_types import Bit, Word

PLAINTEXT = 0x6574694C
KEY = 0x1918111009080100


def _published_values(primitive, observations, trace):
    cache = {}
    return tuple(
        primitive.graph.resolve_selection(as_selection(observation), trace.values, cache)
        for observation in observations
    )


def test_remove_key_schedule_externalizes_round_keys_and_preserves_evaluation():
    primitive = Speck(number_of_rounds=4)
    trace = primitive.evaluate_with_trace(PLAINTEXT, KEY)
    round_keys = _published_values(primitive, primitive.graph.round_keys, trace)
    result = remove_key_schedule(primitive)
    transformed = result.primitive
    supplied = {"plaintext": PLAINTEXT}
    supplied.update((f"round_key_{index}", value) for index, value in enumerate(round_keys))

    assert transformed.evaluate(**supplied) == primitive.evaluate(PLAINTEXT, KEY)
    assert tuple(transformed.graph.input_arrays) == (
        "plaintext",
        "round_key_0",
        "round_key_1",
        "round_key_2",
        "round_key_3",
    )
    assert transformed.graph.secret_inputs == (
        "round_key_0",
        "round_key_1",
        "round_key_2",
        "round_key_3",
    )
    assert transformed.kind is PrimitiveKind.BLOCK_CIPHER
    assert transformed.transformation_provenance[-1].operation == "remove_key_schedule"
    assert primitive.transformation_provenance == ()


def test_remove_key_schedule_without_injections_matches_zero_round_keys():
    primitive = Speck(number_of_rounds=4)
    retained = primitive.edit.remove_key_schedule().primitive
    removed = primitive.edit.remove_key_schedule(keep_round_key_injection=False).primitive
    zero_keys = {name: 0 for name in retained.graph.input_arrays if name.startswith("round_key_")}

    assert tuple(removed.graph.input_arrays) == ("plaintext",)
    assert removed.evaluate(PLAINTEXT) == retained.evaluate(plaintext=PLAINTEXT, **zero_keys)
    assert removed.kind is PrimitiveKind.FUNCTION
    assert all(
        not any(item.source.source_id.startswith("round_key_") for item in component.inputs)
        for component in removed.graph.components
    )


def test_prune_orphans_reconstructs_only_the_output_dependency_closure():
    graph = Primitive(
        "orphans",
        {"left": UnitArrayType(Word(8), (1,)), "right": UnitArrayType(Word(8), (1,))},
    )
    graph._builder.add_round()
    output = graph._builder.add_component(
        Xor(graph.graph.inputs()), primitive_round=graph.graph.rounds[-1]
    )
    graph._builder.add_component(Shift(graph.graph.input("left"), 1, "left"))
    graph._builder.set_output(output)

    pruned = prune_orphans(graph).primitive

    assert pruned.evaluate(0xA5, 0x3C) == graph.evaluate(0xA5, 0x3C)
    assert len(pruned.graph.components) == 1
    assert pruned.transformation_provenance[-1].operation == "prune_orphans"


def test_inline_reorderings_preserves_speck_and_present_semantics():
    cases = (
        (Speck(number_of_rounds=2), (PLAINTEXT, KEY)),
        (Present(number_of_rounds=2), (0, 0)),
    )
    for primitive, arguments in cases:
        transformed = inline_reorderings(primitive).primitive
        assert transformed.evaluate(*arguments) == primitive.evaluate(*arguments)
        assert not any(
            isinstance(component, (Permutation, Rotate))
            for component in transformed.graph.components
        )
        assert not any(
            isinstance(component, Identity) for component in transformed.graph.components
        )
        assert transformed.graph.bindings


def test_inline_reorderings_only_removes_permutation_matrices():
    graph = Primitive(
        "linear", {"state": UnitArrayType(Bit(), (3,))}, kind=PrimitiveKind.PERMUTATION
    )
    graph._builder.add_round()
    reordered = graph._builder.add_component(
        LinearMap(
            graph.graph.input("state"),
            ((0, 1, 0), (0, 0, 1), (1, 0, 0)),
        )
    )
    mixed = graph._builder.add_component(
        LinearMap(
            reordered,
            ((1, 1, 0), (0, 1, 0), (0, 0, 1)),
        )
    )
    graph._builder.set_output(mixed)

    transformed = graph.edit.inline_reorderings().primitive

    assert transformed.evaluate(0b101) == graph.evaluate(0b101)
    assert sum(isinstance(component, LinearMap) for component in transformed.graph.components) == 1
    assert tuple(binding.kind.value for binding in transformed.graph.bindings) == ("view",)


def test_public_round_reduction_method_uses_published_round_boundaries():
    primitive = Speck(number_of_rounds=3)
    reduced = primitive.edit.reduce_rounds(2).primitive
    assert reduced.evaluate(PLAINTEXT, KEY) == primitive.edit.slice(
        primitive.graph.round_outputs[1]
    ).primitive.evaluate(PLAINTEXT, KEY)


def test_extracted_key_schedule_computes_the_published_round_keys():
    primitive = Speck(number_of_rounds=2)
    trace = primitive.evaluate_with_trace(PLAINTEXT, KEY)
    round_keys = _published_values(primitive, primitive.graph.round_keys, trace)

    schedule = extract_key_schedule(primitive).primitive

    assert tuple(schedule.graph.input_arrays) == ("key",)
    assert schedule.evaluate(key=KEY) == (round_keys[0][0] << 16) | round_keys[1][0]
    record = schedule.transformation_provenance[-1]
    assert isinstance(record, TransformationRecord)
    assert record.operation == "extract_key_schedule"
    assert (
        Present(number_of_rounds=2)
        .edit.extract_key_schedule()
        .primitive.graph.output.array_type.encoded_bit_size
        == 192
    )


def test_extracting_a_key_schedule_requires_a_secret_input():
    primitive = Primitive("unkeyed", {"x": UnitArrayType(Word(4), (1,))})
    primitive._builder.add_round()
    primitive._builder.set_output(
        primitive._builder.add_component(
            Identity(primitive.graph.input("x")), primitive_round=primitive.graph.rounds[-1]
        )
    )
    with pytest.raises(TransformationError, match="no secret key input"):
        extract_key_schedule(primitive)
