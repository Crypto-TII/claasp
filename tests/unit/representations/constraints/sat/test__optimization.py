"""Integral weight minimization orders, cut-offs and witness checks."""

import pytest

from claasp.representations.constraints.sat._optimization import (
    INCONCLUSIVE,
    WeightSearchOutcome,
    minimize_integer,
)


class _Oracle:
    """Answer weight-at-most queries from a set of attainable weights."""

    def __init__(self, weights, cut_off_at=None):
        self.weights, self.cut_off_at, self.bounds = sorted(weights), cut_off_at, []

    def __call__(self, bound):
        self.bounds.append(bound)
        if len(self.bounds) == self.cut_off_at:
            return INCONCLUSIVE
        # The heaviest witness within the bound, as a solver may return any.
        fitting = [weight for weight in self.weights if bound is None or weight <= bound]
        return (fitting[-1], f"w{fitting[-1]}") if fitting else None


@pytest.mark.parametrize("order", ["binary", "from_below", "from_above"])
def test_every_order_proves_the_same_minimum(order):
    oracle = _Oracle({3, 5, 9})
    outcome = minimize_integer(oracle, order, ceiling=12)
    assert (outcome.lower, outcome.weight, outcome.witness) == (3, 3, "w3")
    assert outcome.proved
    assert not outcome.cut_off


def test_orders_query_bounds_in_their_documented_sequence():
    below, above, binary = _Oracle({3, 5, 9}), _Oracle({3, 5, 9}), _Oracle({3, 5, 9})
    minimize_integer(below, "from_below", ceiling=12)
    minimize_integer(above, "from_above", ceiling=12)
    minimize_integer(binary, "binary", ceiling=12)
    assert below.bounds == [0, 1, 2, 3]
    assert above.bounds == [None, 8, 4, 2]
    assert binary.bounds == [None, 4, 1, 2]


def test_a_cut_off_keeps_the_lightest_witness_and_the_proved_lower_bound():
    oracle = _Oracle({3, 5, 9}, cut_off_at=3)
    outcome = minimize_integer(oracle, "from_above", ceiling=12)
    assert (outcome.lower, outcome.weight, outcome.cut_off_bound) == (0, 5, 4)
    assert outcome.cut_off
    assert not outcome.proved
    below = minimize_integer(_Oracle({3}, cut_off_at=2), "from_below", ceiling=12)
    assert (below.lower, below.weight, below.cut_off) == (1, None, True)


def test_first_query_cut_off_or_unsat_returns_no_witness():
    cut = minimize_integer(_Oracle({3}, cut_off_at=1), "binary", upper=7, ceiling=12)
    assert cut == WeightSearchOutcome(0, cut_off=True, cut_off_bound=7)
    assert not cut.proved
    assert minimize_integer(_Oracle({3}), "from_above", upper=2, ceiling=12).weight is None
    none = minimize_integer(_Oracle(()), "from_below", lower=1, upper=4, ceiling=12)
    assert (none.lower, none.weight, none.cut_off) == (5, None, False)


def test_limits_start_and_stop_the_search():
    oracle = _Oracle({3, 5, 9})
    outcome = minimize_integer(oracle, "from_above", target=6, ceiling=12)
    assert (outcome.weight, outcome.proved, oracle.bounds) == (5, False, [None, 8])
    assert minimize_integer(_Oracle({3, 5}), "from_below", lower=3, ceiling=12).proved


def test_witnesses_contradicting_bounds_and_unknown_orders_are_rejected():
    with pytest.raises(RuntimeError, match="violates its bound"):
        minimize_integer(lambda bound: (9, None), "from_above", ceiling=12)
    with pytest.raises(RuntimeError, match="contradicts the lower bound"):
        minimize_integer(lambda bound: (1, None), "binary", lower=2, ceiling=12)
    with pytest.raises(ValueError, match="unknown weight search order"):
        minimize_integer(lambda bound: None, "sideways", ceiling=1)
