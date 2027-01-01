from dataclasses import replace
from fractions import Fraction
from io import StringIO

import pytest

from claasp.analysis._trail_propagation import xor_differential_component_transitions
from claasp.analysis.arx import (
    check_arx_linear_trail,
    check_arx_trail,
    find_arx_xor_linear,
)
from claasp.primitives import Speck
from claasp.semantics.cryptanalysis import (
    ModularAddTransitionSemantics,
    ModularAddXorLinearSemantics,
    Trail,
    TrailKind,
    TrailStep,
    XorDifference,
    XorMask,
)


def test_modular_add_transition_counts_are_exact():
    semantics = ModularAddTransitionSemantics(4)

    deterministic = semantics.xor_differential(0x8, 0, 0x8)
    impossible = semantics.xor_differential(0x8, 0, 0x1)
    assert (deterministic.numerator, deterministic.denominator, deterministic.weight) == (
        256,
        256,
        0.0,
    )
    assert not impossible.is_possible
    assert semantics.check(deterministic)


@pytest.mark.external
def test_two_round_speck_finds_exact_optimum_and_checks_wiring():
    primitive = Speck(number_of_rounds=2)

    result = primitive.analysis.find_optimal_trail(kind="xor_differential")

    assert result.trail.total_weight == 1.0
    assert result.lower_bound == 1.0
    assert result.is_optimal
    assert result.provenance == (
        "SAT optimization by binary search over the differential-weight bound"
    )
    assert result.metadata.solver == "Kissat"
    assert result.metadata.solver_version is not None
    assert result.metadata.runtime_seconds is not None
    assert result.metadata.runtime_seconds >= 0
    assert result.metadata.peak_memory_bytes is not None
    assert result.metadata.peak_memory_bytes > 0
    assert len(result.component_transitions) == 10
    assert [item.component for item in result.component_transitions] == [
        "rotate right 7",
        "modular addition",
        "XOR",
        "rotate left 2",
        "XOR",
    ] * 2
    assert {
        "constant_0_5",
        "rotate_0_6",
        "modular_add_0_7",
        "xor_0_8",
        "rotate_0_9",
        "xor_0_10",
    }.isdisjoint(item.component_id for item in result.component_transitions)
    assert check_arx_trail(primitive, result.trail)

    output = StringIO()
    result.to_terminal(file=output)
    rendered = output.getvalue()
    assert f"0x{result.trail.input_pattern.value:08x}" in rendered
    assert f"0x{result.trail.output_pattern.value:08x}" in rendered
    assert "Round trail" in rendered
    assert "Relative probability" in rendered
    assert "Cumulative probability" in rendered
    assert "Kissat" not in rendered
    assert "rotate_0_0" not in rendered

    output = StringIO()
    result.to_terminal(details=True, file=output)
    rendered = output.getvalue()
    assert "solver" in rendered and "Kissat" in rendered
    assert "runtime" in rendered and "peak memory" in rendered
    assert "rotate_0_0" in rendered
    assert "xor_1_4" in rendered
    assert "modular_add_0_1" in rendered
    assert "Graph locations are evidence references" not in rendered


@pytest.mark.external
def test_three_round_speck_sat_search_finds_exact_optimum():
    primitive = Speck(number_of_rounds=3)

    result = primitive.analysis.find_optimal_trail(kind="xor_differential")

    assert result.trail.total_weight == result.lower_bound == 3
    assert result.is_optimal
    assert len(result.component_transitions) == 15
    assert len(result.round_transitions) == 3
    assert check_arx_trail(primitive, result.trail)


def test_modular_add_linear_correlation_retains_exact_sign():
    transition = ModularAddXorLinearSemantics(16).xor_linear(0x0800, 0x0800, 0x0C00)

    assert (transition.numerator, transition.denominator, transition.weight) == (
        1 << 31,
        1 << 32,
        1.0,
    )
    assert transition.sign == -1


def test_related_key_component_propagation_retains_the_key_schedule():
    primitive = Speck(number_of_rounds=2)
    semantics = ModularAddTransitionSemantics(16)
    trail = Trail(
        TrailKind.XOR_DIFFERENTIAL,
        XorDifference(0, 32),
        XorDifference(0x02040200, 32),
        (
            TrailStep("modular_add_0_1", semantics.xor_differential(0, 0, 0)),
            TrailStep("modular_add_0_7", semantics.xor_differential(0, 1, 1)),
            TrailStep(
                "modular_add_1_1",
                semantics.xor_differential(0x0200, 1, 0x0201),
            ),
        ),
    )

    components = xor_differential_component_transitions(
        primitive,
        trail,
        input_differences={"plaintext": 0, "key": 1},
    )

    assert len(components) == 16
    assert "modular_add_0_7" in {item.component_id for item in components}


def test_three_round_speck_linear_search_proves_the_exact_optimum():
    primitive = Speck(number_of_rounds=3)

    result = primitive.analysis.find_optimal_trail("xor_linear", backend="dependency_free")

    assert result.trail.total_weight == result.lower_bound == 1.0
    assert result.is_optimal
    assert result.trail.input_pattern.value == 0x00804001
    assert result.trail.output_pattern.value == 0x2C102010
    assert "Matsui branch-and-bound" in result.provenance
    assert result.metadata.solver is None
    assert [item.output_pattern.value for item in result.round_transitions] == [
        0x00000001,
        0x00040004,
        0x2C102010,
    ]
    assert [item.sign for item in result.round_transitions] == [1, 1, -1]
    assert check_arx_linear_trail(primitive, result.trail)


@pytest.mark.extended
def test_four_round_speck_linear_search_proves_the_exact_optimum():
    primitive = Speck(number_of_rounds=4)

    result = primitive.analysis.find_optimal_trail("xor_linear", backend="dependency_free")

    assert result.trail.total_weight == result.lower_bound == 3.0
    assert result.is_optimal
    assert result.trail.input_pattern.value == 0x40A030C1
    assert result.trail.output_pattern.value == 0x2C102010
    assert check_arx_linear_trail(primitive, result.trail)


def test_dependency_free_speck_search_uses_exact_matsui_branch_and_bound():
    primitive = Speck(number_of_rounds=2)

    result = primitive.analysis.find_optimal_trail("xor_differential", backend="dependency_free")

    assert result.trail.total_weight == result.lower_bound == 1
    assert result.is_optimal
    assert "Matsui branch-and-bound" in result.metadata.technique
    assert result.metadata.solver is None
    assert [item.output_pattern.value for item in result.round_transitions] == [
        0x80008000,
        result.trail.output_pattern.value,
    ]
    assert [(item.numerator, item.denominator) for item in result.round_transitions] == [
        (1, 1),
        (1, 2),
    ]
    assert check_arx_trail(primitive, result.trail)


def test_three_round_dependency_free_speck_search_proves_exact_optimum():
    primitive = Speck(number_of_rounds=3)

    result = primitive.analysis.find_optimal_trail("xor_differential", backend="dependency_free")

    assert result.trail.total_weight == result.lower_bound == 3
    assert result.is_optimal
    assert len(result.component_transitions) == 15
    assert [item.output_pattern.value for item in result.round_transitions] == [
        0x80008000,
        0x81008102,
        0x8000840A,
    ]
    assert [(item.numerator, item.denominator) for item in result.round_transitions] == [
        (1, 1),
        (1, 2),
        (1, 4),
    ]
    assert check_arx_trail(primitive, result.trail)


def test_trail_to_terminal_has_round_and_detailed_reports(capsys):
    primitive = Speck(number_of_rounds=2)
    result = primitive.analysis.find_optimal_trail(backend="dependency_free")
    assert not hasattr(result, "show")
    result.to_terminal()
    text = capsys.readouterr().out
    assert "Round trail" in text
    assert "Proved optimal." in text
    assert "modular_add_0_1" not in text
    output = StringIO()
    result.to_terminal(details=True, file=output)
    assert "modular_add_0_1" in output.getvalue()
    assert capsys.readouterr().out == ""


def test_arx_linear_checker_rejects_wrong_wiring_and_wrong_shape():
    from claasp.primitives import Simon, ToySpeck

    primitive = ToySpeck(number_of_rounds=4)
    trail = find_arx_xor_linear(primitive).trail
    assert check_arx_linear_trail(primitive, trail)
    assert not check_arx_linear_trail(Simon(number_of_rounds=2), trail)
    bad_step = replace(trail.steps[0], component_id="wrong")
    assert not check_arx_linear_trail(
        primitive, replace(trail, steps=(bad_step,) + trail.steps[1:])
    )
    assert not check_arx_linear_trail(primitive, replace(trail, steps=trail.steps[:1]))
    assert not check_arx_linear_trail(
        primitive, replace(trail, output_pattern=XorMask(0, trail.output_pattern.width))
    )


def _arx_state(shape, left, right):
    """Run the two-word ARX state function with a zero round key."""

    width = shape.width
    mask = (1 << width) - 1
    for round_shape in shape.rounds:
        alpha, beta = round_shape.alpha, round_shape.beta
        rotated = ((left >> alpha) | (left << (width - alpha))) & mask if alpha else left
        left = (rotated + right) & mask
        right = (((right << beta) | (right >> (width - beta))) & mask) ^ left
    return left, right


def _best_differential(shape):
    """Return the best (input, output, probability) by exhaustive pair counting."""

    from itertools import product

    width = shape.width
    states = tuple((left, right) for left, right in product(range(1 << width), repeat=2))
    values = {state: _arx_state(shape, *state) for state in states}
    pairs = len(states)
    best: tuple[tuple[int, int], tuple[int, int], float] = ((0, 0), (0, 0), 0.0)
    for difference in states:
        if difference == (0, 0):
            continue
        counts: dict[tuple[int, int], int] = {}
        for left, right in states:
            plain = values[left, right]
            other = values[left ^ difference[0], right ^ difference[1]]
            output = (plain[0] ^ other[0], plain[1] ^ other[1])
            counts[output] = counts.get(output, 0) + 1
        output, count = max(counts.items(), key=lambda item: item[1])
        if count / pairs > best[2]:
            best = (difference, output, count / pairs)
    return best


def test_matsui_search_matches_exhaustive_counting_on_a_toy_arx_graph():
    from claasp.analysis.arx import _find_arx_xor_differential_matsui
    from claasp.primitives import ToySpeck
    from claasp.semantics.cryptanalysis._arx_wiring import arx_shape

    primitive = ToySpeck(number_of_rounds=2)
    shape = arx_shape(primitive)
    difference, output, probability = _best_differential(shape)

    result = _find_arx_xor_differential_matsui(primitive)

    width = shape.width
    assert 2.0**-result.trail.total_weight == probability
    assert result.trail.input_pattern.value == (difference[0] << width) | difference[1]
    assert result.trail.output_pattern.value == (output[0] << width) | output[1]
    assert check_arx_trail(primitive, result.trail)
    assert result.is_optimal


def test_arx_shape_is_read_from_the_wiring_not_the_family_name():
    from claasp.analysis.arx import arx_search_size, supports_arx_search
    from claasp.primitives import Present, Simon, ToySpeck

    assert arx_search_size(ToySpeck(number_of_rounds=2)) == (4, 2)
    assert arx_search_size(Speck(number_of_rounds=3)) == (16, 3)
    assert arx_search_size(Speck(block_bit_size=64, key_bit_size=128, number_of_rounds=2)) == (
        32,
        2,
    )
    assert not supports_arx_search(Simon(number_of_rounds=2))
    assert not supports_arx_search(Present(number_of_rounds=2))


def test_arx_checker_rejects_a_trail_of_the_wrong_shape():
    from claasp.analysis.arx import _find_arx_xor_differential_matsui
    from claasp.primitives import Simon, ToySpeck

    primitive = ToySpeck(number_of_rounds=2)
    trail = _find_arx_xor_differential_matsui(primitive).trail
    assert check_arx_trail(primitive, trail)
    assert not check_arx_trail(Simon(number_of_rounds=2), trail)
    bad_step = replace(trail.steps[0], component_id="wrong")
    assert not check_arx_trail(primitive, replace(trail, steps=(bad_step,) + trail.steps[1:]))
    assert not check_arx_trail(primitive, replace(trail, steps=trail.steps[:1]))


def test_modular_add_correlations_above_matches_the_exact_semantics():
    from itertools import product

    from claasp.analysis._matsui import modular_add_correlations_above

    width, threshold = 3, Fraction(1, 4)
    semantics = ModularAddXorLinearSemantics(width)
    expected = {}
    for left, right, output in product(range(1 << width), repeat=3):
        transition = semantics.xor_linear(left, right, output)
        correlation = Fraction(transition.numerator, transition.denominator)
        if correlation > threshold:
            expected[left, right, output] = (correlation, transition.sign)

    found = modular_add_correlations_above(width, threshold)

    assert {
        (item.left, item.right, item.output): (item.correlation, item.sign) for item in found
    } == expected
    assert [item.correlation for item in found] == sorted(
        (item.correlation for item in found), reverse=True
    )
    assert all(item.left == 1 for item in modular_add_correlations_above(width, threshold, left=1))


def _best_linear_trail(shape):
    """Return the best mask-trail correlation by exhaustive dynamic programming."""

    from itertools import product

    width = shape.width
    mask = (1 << width) - 1
    semantics = ModularAddXorLinearSemantics(width)
    by_left: dict[int, list[tuple[int, int, Fraction]]] = {}
    for left, right, output in product(range(1 << width), repeat=3):
        transition = semantics.xor_linear(left, right, output)
        correlation = Fraction(transition.numerator, transition.denominator)
        if correlation:
            by_left.setdefault(left, []).append((right, output, correlation))

    def rotate_right(value, amount):
        return ((value >> amount) | (value << (width - amount))) & mask if amount else value

    def rotate_left(value, amount):
        return ((value << amount) | (value >> (width - amount))) & mask if amount else value

    best: dict[tuple[int, int], Fraction] = {
        (left, right): Fraction(1)
        for left, right in product(range(1 << width), repeat=2)
        if left or right
    }
    for round_shape in shape.rounds:
        reached: dict[tuple[int, int], Fraction] = {}
        for (left, right), correlation in best.items():
            for addend, output, step in by_left.get(rotate_right(left, round_shape.alpha), ()):
                next_right = rotate_left(right ^ addend, round_shape.beta)
                next_state = (output ^ next_right, next_right)
                if not any(next_state):
                    continue
                if reached.get(next_state, Fraction(0)) < correlation * step:
                    reached[next_state] = correlation * step
        best = reached
    return max(best.values())


def test_linear_matsui_search_matches_exhaustive_trail_enumeration_on_a_toy_arx_graph():
    from claasp.primitives import ToySpeck
    from claasp.semantics.cryptanalysis._arx_wiring import arx_shape

    primitive = ToySpeck(number_of_rounds=4)
    shape = arx_shape(primitive)

    result = find_arx_xor_linear(primitive)

    assert Fraction(1, 2) ** int(result.trail.total_weight) == _best_linear_trail(shape)
    assert result.trail.total_weight == 1.0
    assert result.is_optimal
    assert check_arx_linear_trail(primitive, result.trail)
