"""Search strategies, weight limits and per-query cut-offs of the exact optimizer.

An in-process exhaustive solver on a two-bit AND keeps these tests independent
of external SAT executables; it returns the heaviest trail allowed, so a search
from above takes every descent step.
"""

import json
from itertools import product
from subprocess import TimeoutExpired

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import TrailSearchStrategy
from claasp.components import BitwiseAnd
from claasp.drivers.solvers import CPResult, CPStatus, SatResult, SatStatus
from claasp.graph import as_selection
from claasp.primitives import Heys, Present
from claasp.unit_types import Word


def _and_primitive():
    primitive = Primitive(
        "tiny_and",
        {"plaintext": UnitArrayType(Word(2), (1,)), "right": UnitArrayType(Word(2), (1,))},
    )
    primitive._builder.add_round()
    output = primitive._builder.add_component(
        BitwiseAnd(
            (
                as_selection(primitive.graph.input("plaintext")),
                as_selection(primitive.graph.input("right")),
            )
        )
    )
    primitive._builder.set_output(output)
    return primitive


class _HeaviestSolver:
    """Return the satisfying assignment with the most weight bits, or UNSAT."""

    def __init__(self, cut_off_at=None, unknown_at=None):
        self.cut_off_at, self.unknown_at, self.calls = cut_off_at, unknown_at, 0

    def solve(self, formula):
        self.calls += 1
        if self.calls == self.cut_off_at:
            raise TimeoutExpired("exhaustive", 1.5)
        if self.calls == self.unknown_at:
            return CPResult(CPStatus.UNKNOWN, None, 0.0, "exhaustive", "", "")
        weights = [i for i, name in enumerate(formula.variables) if name.startswith("weight_")]
        best = None
        for values in product((0, 1), repeat=formula.variable_count):
            assignment = dict(zip(formula.variables, values))
            if formula.is_satisfied(assignment) and (
                best is None or sum(values[i] for i in weights) > best[0]
            ):
                best = (sum(values[i] for i in weights), assignment)
        if best is None:
            return SatResult(SatStatus.UNSATISFIABLE, None, 0.0, "", "")
        return SatResult(SatStatus.SATISFIABLE, best[1], 0.0, "", "")


@pytest.mark.parametrize("strategy", tuple(TrailSearchStrategy))
def test_every_strategy_proves_the_same_optimum(strategy):
    result = _and_primitive().analysis.find_optimal_trail(
        backend="sat", solver=_HeaviestSolver(), strategy=strategy
    )
    assert (result.trail.total_weight, result.lower_bound, result.is_optimal) == (1.0, 1.0, True)
    assert strategy.value.replace("_", " ") in result.metadata.technique or (
        strategy is TrailSearchStrategy.BINARY and "binary search" in result.metadata.technique
    )


def test_a_cut_off_returns_the_lightest_trail_found_without_claiming_optimality(tmp_path):
    log = tmp_path / "search.jsonl"
    result = _and_primitive().analysis.find_lowest_weight_xor_differential_trail(
        solver=_HeaviestSolver(cut_off_at=2), strategy="from_above", log_file=log
    )
    assert (result.trail.total_weight, result.lower_bound, result.is_optimal) == (2.0, 0.0, False)
    assert "was cut off" in result.metadata.technique
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert [item.get("status") for item in records] == ["satisfiable", "cut_off", None]
    assert records[0]["weight"] == 2
    assert records[0]["strategy"] == "from_above"
    assert records[1]["runtime_seconds"] == 1.5
    assert records[2] == {
        "event": "conclusion",
        "kind": "xor_differential",
        "primitive": "tiny_and",
        "proved_minimum_weight": 0,
        "reason": "cut_off",
        "strategy": "from_above",
        "weight": 2,
    }


def test_an_unknown_answer_stops_the_linear_search_like_a_cut_off():
    result = _and_primitive().analysis.find_lowest_weight_xor_linear_trail(
        solver=_HeaviestSolver(unknown_at=2), strategy=TrailSearchStrategy.FROM_ABOVE
    )
    assert result.trail.total_weight > result.lower_bound == 0.0
    assert not result.is_optimal
    proved = _and_primitive().analysis.find_lowest_weight_xor_linear_trail(
        solver=_HeaviestSolver(), strategy=TrailSearchStrategy.FROM_ABOVE
    )
    assert proved.is_optimal


def test_a_cut_off_before_any_trail_raises_timeout_error():
    analysis = _and_primitive().analysis
    solver = _HeaviestSolver(cut_off_at=1)
    with pytest.raises(TimeoutError, match="before any xor_differential characteristic"):
        analysis.find_optimal_trail(backend="sat", solver=solver)


def test_weight_limits_start_stop_and_bound_the_search(tmp_path):
    analysis = _and_primitive().analysis
    stopped = analysis.find_optimal_trail(
        backend="sat", solver=_HeaviestSolver(), strategy="from_above", target_weight=2
    )
    assert (stopped.trail.total_weight, stopped.is_optimal) == (2.0, False)
    assert "stopped at target weight 2" in stopped.metadata.technique
    assumed = analysis.find_optimal_trail(
        backend="sat", solver=_HeaviestSolver(), strategy="from_below", minimum_weight=1
    )
    assert assumed.is_optimal
    assert "caller-certified minimum weight" in assumed.metadata.technique
    bounded = analysis.find_optimal_trail(backend="sat", solver=_HeaviestSolver(), maximum_weight=1)
    assert bounded.is_optimal
    solver = _HeaviestSolver()
    with pytest.raises(RuntimeError, match="of weight at most 0 exists"):
        analysis.find_optimal_trail(backend="sat", solver=solver, maximum_weight=0)
    solver = _HeaviestSolver()
    with pytest.raises(RuntimeError, match="of weight at most 0 exists"):
        analysis.find_optimal_trail(
            backend="sat", solver=solver, strategy="from_below", maximum_weight=0
        )
    log = tmp_path / "proved.jsonl"
    analysis.find_optimal_trail(backend="sat", solver=_HeaviestSolver(), log_file=log)
    conclusion = json.loads(log.read_text().splitlines()[-1])
    assert (conclusion["reason"], conclusion["weight"]) == ("proved_optimal", 1)


@pytest.mark.parametrize(
    ("options", "error"),
    (
        ({"strategy": "sideways"}, ValueError),
        ({"minimum_weight": -1}, ValueError),
        ({"maximum_weight": 1.5}, ValueError),
        ({"minimum_weight": 3, "maximum_weight": 2}, ValueError),
        ({"timeout_seconds": 0}, ValueError),
        ({"timeout_seconds": True}, ValueError),
        ({"timeout_seconds": 1, "solver": _HeaviestSolver()}, ValueError),
    ),
)
def test_invalid_search_options_are_rejected_before_solving(options, error):
    analysis = _and_primitive().analysis
    with pytest.raises(error):
        analysis.find_optimal_trail(backend="sat", **options)


def test_strategies_need_integral_weights_and_a_solver_backend():
    heys = Heys(number_of_rounds=1).analysis
    solver = _HeaviestSolver()
    with pytest.raises(NotImplementedError, match="integral transition weights"):
        heys.find_optimal_trail(kind="xor_linear", solver=solver, strategy="from_above")
    present = Present(number_of_rounds=2).analysis
    with pytest.raises(NotImplementedError, match="require a solver backend"):
        present.find_optimal_trail(backend="dependency_free", timeout_seconds=1)
