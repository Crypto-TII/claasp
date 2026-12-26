"""Kissat-backed search strategies and per-query cut-offs on ToySpeck."""

from subprocess import TimeoutExpired

import pytest

from claasp.drivers.solvers import KissatSolver
from claasp.primitives import ToySpeck

pytestmark = pytest.mark.external


class _CutOffAfter:
    """Delegate to Kissat, then cut off the query after ``answers`` answers."""

    def __init__(self, answers):
        self.solver, self.answers, self.calls = KissatSolver(), answers, 0

    def solve(self, formula):
        self.calls += 1
        if self.calls > self.answers:
            raise TimeoutExpired("kissat", 0.01)
        return self.solver.solve(formula)


@pytest.mark.parametrize("kind", ["xor_differential", "xor_linear"])
@pytest.mark.parametrize("strategy", ["from_below", "from_above"])
def test_strategies_match_the_binary_optimum(kind, strategy):
    analysis = ToySpeck(3).analysis
    reference = analysis.find_optimal_trail(kind, backend="sat")
    result = analysis.find_optimal_trail(kind, backend="sat", strategy=strategy, timeout_seconds=60)
    assert result.is_optimal
    assert result.trail.total_weight == reference.trail.total_weight


def test_a_cut_off_returns_the_first_trail_without_claiming_optimality():
    result = ToySpeck(3).analysis.find_lowest_weight_xor_differential_trail(
        solver=_CutOffAfter(1), strategy="from_above"
    )
    assert result.trail.total_weight >= 1
    assert result.lower_bound == 0.0
    assert not result.is_optimal


def test_differential_linear_from_above_matches_binary_and_keeps_a_cut_off_witness():
    analysis = ToySpeck(3).analysis
    reference = analysis.find_optimal_xor_differential_linear_trail(
        prefix_rounds=1, middle_rounds=1
    )
    above = analysis.find_optimal_xor_differential_linear_trail(
        prefix_rounds=1, middle_rounds=1, strategy="from_above", timeout_seconds=60
    )
    assert above.complete
    assert above.score == reference.score
    cut = analysis.find_optimal_xor_differential_linear_trail(
        prefix_rounds=1, middle_rounds=1, solver=_CutOffAfter(1), strategy="from_above"
    )
    assert cut.found
    assert not cut.complete
    assert cut.score <= reference.score
