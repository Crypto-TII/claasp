"""Relaxed division-trail hub intervals, checked against exhaustive hub sets."""

from itertools import combinations
from typing import Any

import pytest

from claasp.analysis import (
    DivisionHubInterval,
    find_relaxed_division_hub_interval,
    verify_relaxed_division_hub_junctions,
)
from claasp.analysis.division_property import DivisionPropertyPathSearch
from claasp.primitives import Present


def test_hub_interval_and_infeasibility():
    assert find_relaxed_division_hub_interval(
        [0b001, 0b010], [0b111, 0b011], bit_size=3
    ) == DivisionHubInterval(0b011, 0b011, 3)
    assert find_relaxed_division_hub_interval([0b001], [0b111], bit_size=3) == (
        DivisionHubInterval(0b001, 0b111, 3)
    )
    assert find_relaxed_division_hub_interval([0b100], [0b011], bit_size=3) is None


def test_hub_interval_is_exactly_the_set_of_meeting_masks():
    masks = range(8)
    for forward in combinations(masks, 2):
        for backward in combinations(masks, 2):
            hubs = {
                hub
                for hub in masks
                if all(f & ~hub == 0 for f in forward) and all(hub & ~b == 0 for b in backward)
            }
            interval = find_relaxed_division_hub_interval(forward, backward, bit_size=3)
            if interval is None:
                assert not hubs
            else:
                assert hubs == {hub for hub in masks if interval.contains(hub)}
                assert interval.hub_count == len(hubs)


def test_all_cross_pair_junctions_are_checked():
    calls = []

    def step_is_valid(source, target):
        calls.append((source, target))
        return source & ~target == 0

    interval = verify_relaxed_division_hub_junctions(
        [0b001, 0b010],
        [0b111, 0b111],
        [0b011, 0b111],
        bit_size=3,
        first_step_is_valid=step_is_valid,
    )
    assert interval == DivisionHubInterval(0b011, 0b111, 3)
    assert len(calls) == 4
    assert (
        verify_relaxed_division_hub_junctions(
            [0b001], [0b111], [0b000], bit_size=3, first_step_is_valid=step_is_valid
        )
        is None
    )
    assert (
        verify_relaxed_division_hub_junctions(
            [0b100], [0b011], [0b011], bit_size=3, first_step_is_valid=step_is_valid
        )
        is None
    )


@pytest.mark.parametrize(
    "forward,backward,bits",
    [([], [1], 2), ([1], [], 2), ([4], [1], 2), ([1], [1], 0), ([True], [1], 2)],
)
def test_invalid_frontiers(forward, backward, bits):
    with pytest.raises(ValueError):
        find_relaxed_division_hub_interval(forward, backward, bit_size=bits)


def test_mismatched_junction_data():
    with pytest.raises(ValueError, match="same length"):
        verify_relaxed_division_hub_junctions(
            [1], [1, 1], [1], bit_size=2, first_step_is_valid=lambda _a, _b: True
        )
    not_callable: Any = None
    with pytest.raises(TypeError, match="callable"):
        verify_relaxed_division_hub_junctions(
            [1], [1], [1], bit_size=2, first_step_is_valid=not_callable
        )


def test_path_search_uses_the_state_width(capsys):
    search = DivisionPropertyPathSearch(Present(number_of_rounds=1))
    interval = search.find_relaxed_division_hub_interval([1 << 63], [(1 << 64) - 1])
    assert interval == DivisionHubInterval(1 << 63, (1 << 64) - 1, 64)
    assert search.find_relaxed_division_hub_interval(
        [1], [3], backward_first_outputs=[1], first_step_is_valid=lambda a, b: a == b
    ) == DivisionHubInterval(1, 3, 64)
    with pytest.raises(ValueError, match="together"):
        search.find_relaxed_division_hub_interval([1], [3], backward_first_outputs=[1])
    with pytest.raises(ValueError):
        search.find_relaxed_division_hub_interval([1 << 64], [1])
    interval.to_terminal()
    assert capsys.readouterr().out.startswith("Hub interval on 64 bits: 1000")
