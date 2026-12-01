"""Tests for relaxed division-trail hub intervals and direct joins."""

import pytest

from claasp.cipher_modules.division_property_hub import (relaxed_division_hub_interval,
                                                         verify_relaxed_division_hub_junctions)


def test_hub_interval_and_infeasibility():
    assert relaxed_division_hub_interval([0b001, 0b010], [0b111, 0b011], 3) == (0b011, 0b011)
    assert relaxed_division_hub_interval([0b001], [0b111], 3) == (0b001, 0b111)
    assert relaxed_division_hub_interval([0b100], [0b011], 3) is None


def test_all_cross_pair_junctions_are_checked():
    calls = []

    def step_is_valid(source, target):
        calls.append((source, target))
        return source & ~target == 0

    interval = verify_relaxed_division_hub_junctions([0b001, 0b010], [0b111, 0b111],
                                                      [0b011, 0b111], 3, step_is_valid)
    assert interval == (0b011, 0b111)
    assert len(calls) == 4
    assert verify_relaxed_division_hub_junctions([0b001], [0b111], [0b000], 3,
                                                 step_is_valid) is None


@pytest.mark.parametrize("forward,backward,bits", [([], [1], 2), ([1], [], 2),
                                                      ([4], [1], 2), ([1], [1], 0)])
def test_invalid_frontiers(forward, backward, bits):
    with pytest.raises(ValueError):
        relaxed_division_hub_interval(forward, backward, bits)


def test_mismatched_junction_data():
    with pytest.raises(ValueError):
        verify_relaxed_division_hub_junctions([1], [1, 1], [1], 2, lambda _a, _b: True)
    with pytest.raises(TypeError):
        verify_relaxed_division_hub_junctions([1], [1], [1], 2, None)
