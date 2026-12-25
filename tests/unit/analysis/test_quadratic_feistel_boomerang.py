from collections import Counter
from fractions import Fraction
from itertools import product

import pytest

from claasp.analysis.quadratic_feistel_boomerang import (
    QuadraticFeistelBoomerangAnalysis,
    QuadraticFeistelKeyModel,
)


def _trace(point, keys, function, inverse=False):
    left, right = point >> 2, point & 3
    states = [point]
    for key in reversed(keys) if inverse else keys:
        if inverse:
            left, right = right, left ^ function(right) ^ key
        else:
            left, right = right ^ function(left) ^ key, left
        states.append((left << 2) | right)
    return list(reversed(states)) if inverse else states


def _count_retained(function, key_triples, nondegenerate=False):
    """Count retained three-round events over all inputs and differences."""
    counts: Counter[tuple[int, ...]] = Counter()
    for keys in key_triples:
        forward = [_trace(x, keys, function) for x in range(16)]
        inverse = [_trace(x, keys, function, True) for x in range(16)]
        for point, first in enumerate(forward):
            for delta in range(16):
                second = forward[point ^ delta]
                middle = first[1] ^ second[1]
                for nabla in range(16):
                    third, fourth = inverse[first[3] ^ nabla], inverse[second[3] ^ nabla]
                    if nondegenerate and len({point, point ^ delta, third[0], fourth[0]}) != 4:
                        continue
                    if third[0] ^ fourth[0] != delta or third[1] ^ fourth[1] != middle:
                        continue
                    lower = first[2] ^ third[2]
                    if second[2] ^ fourth[2] == lower:
                        key = (
                            delta >> 2,
                            delta & 3,
                            middle >> 2,
                            lower >> 2,
                            lower & 3,
                            nabla >> 2,
                        )
                        counts[key] += 1
    return counts


def _check_witness(boundary, witness, function):
    alpha, beta, gamma, c, d, e = boundary
    keys = witness.round_keys
    first = _trace(witness.plaintext, keys, function)
    second = _trace(witness.plaintext ^ (alpha << 2 | beta), keys, function)
    third = _trace(first[3] ^ (e << 2 | c), keys, function, True)
    fourth = _trace(second[3] ^ (e << 2 | c), keys, function, True)
    assert first[1] ^ second[1] == third[1] ^ fourth[1] == (gamma << 2 | alpha)
    assert first[2] ^ third[2] == second[2] ^ fourth[2] == (c << 2 | d)
    assert third[0] ^ fourth[0] == (alpha << 2 | beta)


def _check_contradiction(system):
    mask = rhs = 0
    for row, value in system.contradiction_rows():
        mask ^= row
        rhs ^= value
    assert (mask, rhs) == (0, 1)


@pytest.mark.parametrize("table", [(0, 0, 0, 1), (3, 2, 1, 3)])
def test_uniform_key_windows_match_complete_two_bit_cipher_counts(table):
    analysis = QuadraticFeistelBoomerangAnalysis(2, table)
    counts = _count_retained(table.__getitem__, product(range(4), repeat=3))
    for boundary in product(range(4), repeat=6):
        result = analysis.analyze(*boundary)
        assert result.key_model is QuadraticFeistelKeyModel.UNIFORM_MIDDLE_KEY
        assert result.probability == Fraction(counts[boundary], 1024)
        assert result.compatible == bool(counts[boundary])
        if result.compatible:
            _check_witness(boundary, result.witness, table.__getitem__)
        for _, system in result.systems:
            if not system.consistent:
                _check_contradiction(system)


@pytest.mark.parametrize("table", [(0, 0, 0, 1), (0, 0, 0, 3), (3, 2, 1, 3)])
def test_fixed_key_nondegenerate_windows_match_complete_two_bit_cipher_counts(table):
    analysis = QuadraticFeistelBoomerangAnalysis(2, table)
    counts = [
        _count_retained(table.__getitem__, [(key ^ 1, key, key ^ 2)], nondegenerate=True)
        for key in range(4)
    ]
    for boundary in product(range(4), repeat=6):
        if not (boundary[0] or boundary[1]) or not (boundary[5] or boundary[3]):
            continue
        probabilities = []
        for key in range(4):
            result = analysis.analyze(*boundary, middle_round_key=key, exclude_returning=True)
            assert result.probability == Fraction(counts[key][boundary], 16)
            returning = result.returning_probability
            assert returning is not None
            assert result.full_probability == result.probability + returning
            assert result.witness is None
            if result.fiber_counts:
                assert result.stacked_rank is not None
                assert result.key_target is not None
                scale = 1 << (2 + result.stacked_rank)
                assert result.probability == Fraction(result.fiber_counts[result.key_target], scale)
            probabilities.append(result.probability)
        averaged = analysis.analyze(*boundary, exclude_returning=True)
        assert averaged.probability == sum(probabilities) / 4
        if result.fiber_counts:
            assert result.uniform_middle_key_probability == averaged.probability
            assert result.key_independent == (len(set(probabilities)) == 1)


def test_five_bit_fixed_key_counts_depend_on_the_middle_key():
    def function(x):
        a, b, c, d, e = [(x >> i) & 1 for i in range(5)]
        return a * c + 2 * b * c + 4 * d * e

    analysis = QuadraticFeistelBoomerangAnalysis(5, function)
    first = analysis.analyze(1, 0, 0, 2, 0, 0, middle_round_key=0)
    second = analysis.analyze(1, 0, 0, 2, 0, 0, middle_round_key=4)
    assert (first.probability, first.overlap_rank, first.fiber_counts) == (
        Fraction(3, 8),
        1,
        (24, 8),
    )
    assert second.probability == Fraction(1, 8)
    assert not first.key_independent
    assert first.key_model is QuadraticFeistelKeyModel.FIXED_MIDDLE_KEY
    with pytest.raises(ValueError, match="exceeds max_overlap"):
        analysis.analyze(1, 0, 0, 2, 0, 0, middle_round_key=0, max_overlap=0)


def test_closure_obstruction_and_joint_contradiction_are_reported():
    analysis = QuadraticFeistelBoomerangAnalysis(2, lambda x: (x & 1) * (x >> 1))
    rejected = analysis.analyze(1, 0, 0, 2, 0, 0)
    assert rejected.system("upper").consistent
    assert rejected.system("lower").consistent
    _check_contradiction(rejected.system("joint"))
    obstructed = analysis.analyze(0, 0, 1, 0, 2, 0)
    assert (obstructed.obstruction, obstructed.nonzero_word) == ("middle_second_derivative", 1)
    assert analysis.analyze(0, 0, 1, 0, 2, 0, exclude_returning=False).probability == 0
    linear = QuadraticFeistelBoomerangAnalysis(1, (0, 0))
    returning = linear.analyze(1, 0, 0, 1, 0, 0, exclude_returning=True)
    assert returning.full_probability == returning.returning_probability == 1
    assert not returning.compatible


@pytest.mark.parametrize(
    ("arguments", "options", "message"),
    [
        ((0, (0, 1)), {}, "positive integer"),
        ((True, (0, 1)), {}, "positive integer"),
        ((2, (0, 1)), {}, "2\\*\\*word_bits"),
        ((2, lambda x: 4), {}, "does not fit"),
        ((2, lambda x: 0.5), {}, "word-sized"),
        ((3, lambda x: int(x == 7)), {}, "degree above two"),
    ],
)
def test_invalid_round_functions_are_rejected(arguments, options, message):
    with pytest.raises(ValueError, match=message):
        QuadraticFeistelBoomerangAnalysis(*arguments, **options)


def test_invalid_window_options_are_rejected():
    analysis = QuadraticFeistelBoomerangAnalysis(2, (0, 0, 0, 1))
    with pytest.raises(ValueError, match="fit the word size"):
        analysis.analyze(4, 0, 0, 0, 0, 0)
    with pytest.raises(ValueError, match="word-sized integers"):
        analysis.analyze("1", 0, 0, 0, 0, 0)
    with pytest.raises(ValueError, match="middle_round_key"):
        analysis.analyze(1, 0, 0, 1, 0, 0, middle_round_key=4)
    with pytest.raises(ValueError, match="max_overlap"):
        analysis.analyze(1, 0, 0, 1, 0, 0, max_overlap=-1)
    with pytest.raises(ValueError, match="nonzero external"):
        analysis.analyze(0, 0, 0, 1, 0, 0, exclude_returning=True)
