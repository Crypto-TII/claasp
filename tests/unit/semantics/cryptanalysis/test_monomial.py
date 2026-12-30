"""Generic local component monomial semantics."""

from claasp.primitives import Present
from claasp.semantics.cryptanalysis import ComponentMonomialSemantics


def _component(primitive, component_id):
    return next(
        component
        for component in primitive.graph.components
        if component.component_id == component_id
    )


def test_sbox_and_permutation_semantics_are_selected_from_typed_components():
    primitive = Present(number_of_rounds=1)
    sbox = _component(primitive, "sbox_1_0")
    permutation = _component(primitive, "p_layer_1")

    assert ComponentMonomialSemantics.is_possible(sbox, (1,), 1)
    assert not ComponentMonomialSemantics.is_possible(sbox, (0,), 1)
    permutation_input = ComponentMonomialSemantics._permutation_input(permutation, 1)
    assert ComponentMonomialSemantics.is_possible(permutation, (permutation_input,), 1)


def test_boolean_addition_partitions_selected_output_variables_between_inputs():
    primitive = Present(number_of_rounds=1)
    addition = _component(primitive, "add_round_key_1")

    assert ComponentMonomialSemantics.is_possible(addition, (0b1001, 0b0110), 0b1111)
    assert ComponentMonomialSemantics.is_possible(addition, (0b1111, 0), 0b1111)
    assert not ComponentMonomialSemantics.is_possible(addition, (0b1001, 0b1000), 0b1001)


def test_structural_join_is_wiring_and_constants_have_exact_semantics():
    primitive = Present(number_of_rounds=1)
    counter = _component(primitive, "key_counter_1")

    joined = next(
        binding for binding in primitive.graph.bindings if binding.output_type.unit_count == 64
    )
    assert joined.kind.value == "join"
    assert len(primitive.graph.selection_bit_sources(joined.output.select_all())) == 64
    assert ComponentMonomialSemantics.is_possible(counter, (), 1)
    assert not ComponentMonomialSemantics.is_possible(counter, (), 2)


def test_bit_rules_agree_with_component_semantics_on_present():
    import random

    from claasp.semantics.cryptanalysis import BitMonomialRule

    primitive = Present(number_of_rounds=1)
    rng = random.Random(7)
    for component_id in ("sbox_1_0", "p_layer_1", "add_round_key_1"):
        component = _component(primitive, component_id)
        rule = BitMonomialRule.for_component(component)
        widths = tuple(item.array_type.encoded_bit_size or 0 for item in component.inputs)
        width = component.output_type.encoded_bit_size or 0
        for _ in range(64):
            masks = tuple(rng.getrandbits(size) for size in widths)
            output = rng.getrandbits(width)
            if component_id == "add_round_key_1":
                masks = (output & masks[0], output & ~masks[0])
            joined = tuple(m >> (s - 1 - b) & 1 for m, s in zip(masks, widths) for b in range(s))
            bits = tuple(output >> (width - 1 - b) & 1 for b in range(width))
            assert rule.allows(joined, bits) == ComponentMonomialSemantics.is_possible(
                component, masks, output
            )


def test_bit_rules_choose_live_inputs_and_report_reachable_outputs():
    from claasp.semantics.cryptanalysis import BitMonomialRule

    rows = BitMonomialRule("rows", rows=((0, 2), (1, 3), ()))
    assert rows.predecessor((1, 1, 0), (False, True, True, False)) == (0, 1, 1, 0)
    assert rows.predecessor((1, 1, 0), (False, False, False, True)) is None
    assert rows.live_outputs((True, False, False, False), 3) == (True, False, False)
    assert not rows.allows((1, 0, 1, 0), (1, 0, 0))

    conjunction = BitMonomialRule("and", operands=2)
    assert conjunction.allows((1, 0, 1, 0), (1, 0))
    assert conjunction.predecessor((1, 0), (True, True, False, True)) is None
    assert conjunction.live_outputs((True, True, True, False), 2) == (True, False)

    constant = BitMonomialRule("constant", constant=(1, 0))
    assert constant.predecessor((1, 0), ()) == ()
    assert constant.predecessor((0, 1), ()) is None
    assert constant.live_outputs((), 2) == (True, False)
