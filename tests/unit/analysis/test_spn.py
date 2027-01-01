from dataclasses import replace
from fractions import Fraction

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import TrailKind, TrailSearchBackend
from claasp.analysis.spn import (
    check_spn_linear_trail,
    check_spn_trail,
    find_spn_xor_differential,
    find_spn_xor_linear,
    spn_search_size,
    supports_spn_search,
)
from claasp.components import Add, BitVectorSBox, Permutation
from claasp.primitives import AES, Present, Simon, Speck
from claasp.semantics.cryptanalysis import SBoxTransitionSemantics
from claasp.unit_types import Bit

TOY_SBOX = (0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2)
TOY_MAPPING = (0, 2, 4, 6, 1, 3, 5, 7)


def _toy_spn(number_of_rounds=3):
    """Build an eight-bit SPN: two 4-bit S-boxes and a bit permutation."""

    state_type = UnitArrayType(Bit(), (8,))
    primitive = Primitive("toy_bit_spn", {"plaintext": state_type, "key": state_type})
    builder = primitive._builder
    state = primitive.graph.input("plaintext")
    key = primitive.graph.input("key")
    for number in range(1, number_of_rounds + 1):
        builder.add_round()
        state = builder.add_component(Add((state, key), component_id=f"ark_{number}"))
        halves = [
            builder.add_component(
                BitVectorSBox(
                    state[start : start + 4], TOY_SBOX, component_id=f"s_{number}_{index}"
                )
            )
            for index, start in enumerate((0, 4))
        ]
        state = builder.add_component(
            Permutation(builder.join(*halves), TOY_MAPPING, component_id=f"perm_{number}")
        )
        if number != number_of_rounds:
            builder.set_round_output(state)
    builder.set_output(state)
    return primitive


def _best_toy_trail(number_of_rounds, kind):
    """Return the best trail probability by exhaustive dynamic programming."""

    semantics = SBoxTransitionSemantics(TOY_SBOX)
    rows = {}
    for value in range(16):
        entries = []
        for output in range(16):
            transition = (
                semantics.xor_differential(value, output)
                if kind is TrailKind.XOR_DIFFERENTIAL
                else semantics.xor_linear(value, output)
            )
            if transition.is_possible:
                entries.append((output, Fraction(transition.numerator, transition.denominator)))
        rows[value] = tuple(entries)

    def permute(value):
        result = 0
        for position, source in enumerate(TOY_MAPPING):
            result |= ((value >> (7 - source)) & 1) << (7 - position)
        return result

    best = {state: Fraction(1) for state in range(1, 1 << 8)}
    for _ in range(number_of_rounds):
        reached: dict[int, Fraction] = {}
        for state, probability in best.items():
            for high, step_high in rows[(state >> 4) & 0xF]:
                for low, step_low in rows[state & 0xF]:
                    value = permute((high << 4) | low)
                    step = probability * step_high * step_low
                    if reached.get(value, Fraction(0)) < step:
                        reached[value] = step
        best = reached
    return max(best.values())


@pytest.mark.parametrize("number_of_rounds", (1, 2, 3))
def test_spn_search_matches_exhaustive_trail_enumeration_on_a_toy_bit_spn(number_of_rounds):
    primitive = _toy_spn(number_of_rounds)

    differential = find_spn_xor_differential(primitive)
    linear = find_spn_xor_linear(primitive)

    for result, kind, checker in (
        (differential, TrailKind.XOR_DIFFERENTIAL, check_spn_trail),
        (linear, TrailKind.XOR_LINEAR, check_spn_linear_trail),
    ):
        reference = _best_toy_trail(number_of_rounds, kind)
        assert Fraction(1, 2) ** int(result.trail.total_weight) == reference
        assert result.trail.total_weight == result.lower_bound
        assert result.is_optimal
        assert result.trail.input_pattern.value != 0
        assert checker(primitive, result.trail)


def test_spn_shape_is_read_from_the_wiring_not_the_family_name():
    assert spn_search_size(Present(number_of_rounds=3)) == (64, 4, 3)
    assert spn_search_size(_toy_spn(2)) == (8, 4, 2)
    assert supports_spn_search(Present(number_of_rounds=2))
    assert not supports_spn_search(Speck(number_of_rounds=2))
    assert not supports_spn_search(Simon(number_of_rounds=2))
    assert not supports_spn_search(AES(number_of_rounds=1))
    assert spn_search_size(Speck(number_of_rounds=2)) is None


def test_two_round_present_finds_exact_optimum_and_checks_every_step():
    primitive = Present(number_of_rounds=2)

    result = primitive.analysis.find_optimal_trail(backend="dependency_free")

    assert result.trail.total_weight == 4.0
    assert result.lower_bound == 4.0
    assert result.is_optimal
    assert result.trail.input_pattern.value != 0
    assert check_spn_trail(primitive, result.trail)
    assert "branch-and-bound over S-box DDT transitions" in result.provenance
    assert result.metadata.solver is None
    assert len(result.component_transitions) == 37
    assert result.component_transitions[-1].component_id == "final_add_round_key"
    assert not any(item.component_id.startswith("key_") for item in result.component_transitions)


def test_three_round_present_differential_optimum_is_proved_not_assumed():
    primitive = Present(number_of_rounds=3)

    result = primitive.analysis.find_optimal_trail(backend="dependency_free")

    assert result.trail.total_weight == result.lower_bound == 8.0
    assert result.is_optimal
    assert len(result.trail.steps) == 4
    assert check_spn_trail(primitive, result.trail)


def test_find_optimal_trail_accepts_typed_and_string_kinds_with_explicit_backend_selection():
    differential = Present(number_of_rounds=2).analysis.find_optimal_trail(
        "xor_differential", backend=TrailSearchBackend.DEPENDENCY_FREE
    )
    linear = Present(number_of_rounds=3).analysis.find_optimal_trail(
        TrailKind.XOR_LINEAR, backend="dependency_free"
    )

    assert differential.trail.kind is TrailKind.XOR_DIFFERENTIAL
    assert differential.trail.total_weight == 4
    assert linear.trail.kind is TrailKind.XOR_LINEAR
    assert linear.trail.total_weight == 4


def test_find_optimal_trail_rejects_invalid_combinations():
    analysis = Present(number_of_rounds=2).analysis

    with pytest.raises(ValueError, match="unsupported trail kind"):
        analysis.find_optimal_trail("boomerang")
    with pytest.raises(ValueError, match="unsupported trail-search backend"):
        analysis.find_optimal_trail("xor_differential", backend="gurobi")
    with pytest.raises(TypeError, match="cannot consume a custom solver"):
        analysis.find_optimal_trail("xor_differential", backend="dependency_free", solver=object())


def test_analyze_remains_a_supported_compatibility_alias():
    primitive = Present(number_of_rounds=2)

    assert primitive.analysis.primitive is primitive


def test_three_round_present_linear_weight_is_proved_and_keeps_its_signs():
    primitive = Present(number_of_rounds=3)

    result = primitive.analysis.find_optimal_trail(TrailKind.XOR_LINEAR, backend="dependency_free")

    assert result.trail.total_weight == result.lower_bound == 4.0
    assert result.is_optimal
    assert result.trail.input_pattern.value != 0
    assert "branch-and-bound over S-box LAT transitions" in result.provenance
    assert any(step.transition.sign == -1 for step in result.trail.steps)
    assert [item.sign for item in result.round_transitions] == [1, -1, 1]
    assert check_spn_linear_trail(primitive, result.trail)


def test_spn_checkers_reject_wrong_kinds_shapes_and_wiring():
    primitive = _toy_spn(2)
    trail = find_spn_xor_differential(primitive).trail
    linear = find_spn_xor_linear(primitive).trail

    assert check_spn_trail(primitive, trail)
    assert not check_spn_trail(primitive, linear)
    assert not check_spn_linear_trail(primitive, trail)
    assert not check_spn_trail(Speck(number_of_rounds=2), trail)
    assert not check_spn_trail(primitive, replace(trail, steps=trail.steps[:1]))
    bad_step = replace(trail.steps[0], component_id="perm_1")
    assert not check_spn_trail(primitive, replace(trail, steps=(bad_step,) + trail.steps[1:]))
    duplicate = replace(trail.steps[1], component_id=trail.steps[0].component_id)
    assert not check_spn_trail(primitive, replace(trail, steps=(trail.steps[0], duplicate)))


@pytest.mark.extended
def test_four_round_present_differential_optimum_is_proved():
    primitive = Present(number_of_rounds=4)

    result = find_spn_xor_differential(primitive)

    assert result.trail.total_weight == result.lower_bound == 12.0
    assert result.is_optimal
    assert len(result.trail.steps) == 6
    assert check_spn_trail(primitive, result.trail)
