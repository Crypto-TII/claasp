"""Optimum searches of quasidifferential trails, driven by scripted solver answers."""

from fractions import Fraction

import pytest

from claasp.analysis import quasidifferential
from claasp.analysis.quasidifferential import (
    QuasidifferentialAnalysis,
    QuasidifferentialTrail,
    _extended,
    _lowest_weight,
)
from claasp.primitives import Speck
from claasp.representations.constraints.sat.model import CNFFormula

_WEIGHTS = ("w0", "w1", "w2")


def _trail(coefficient):
    return QuasidifferentialTrail("toy", {}, {}, 0, 0, (), Fraction(coefficient))


def _assignment(cost):
    return {name: index < cost for index, name in enumerate(_WEIGHTS)}


class _Model:
    """Stand-in model whose formulas only record the bound they were asked for."""

    weights = _WEIGHTS

    def __init__(self, *, factors=(), probability_denominator=8):
        self.factors = factors
        self.probability_denominator = probability_denominator

    def cnf_formula(self, *, minimum_score=None, maximum_cost=None):
        return {"minimum_score": minimum_score, "maximum_cost": maximum_cost}


def _script(monkeypatch, answer):
    """Route every solver query to ``answer(bounds)`` and record the bounds asked."""
    asked = []

    def solve(model, formula, selected):
        asked.append(formula)
        return answer(formula)

    monkeypatch.setattr(quasidifferential, "_solve", solve)
    return asked


def _cheapest_cost_one(bounds):
    cost = bounds["maximum_cost"]
    if cost is None:
        return _trail("1/8"), _assignment(3)
    return None if cost < 1 else (_trail("1/2"), _assignment(1))


def _best_score_four(bounds):
    score = bounds["minimum_score"]
    if score is None:
        return _trail("1/8"), _assignment(0)
    return None if score > 4 else (_trail("1/2"), _assignment(0))


def test_cost_search_proves_the_cheapest_trail(monkeypatch):
    asked = _script(monkeypatch, _cheapest_cost_one)
    best = _lowest_weight(_Model(), object())
    assert best.coefficient == Fraction(1, 2)
    assert best.is_optimal
    assert [bounds["maximum_cost"] for bounds in asked] == [None, 1, 0, 0]


def test_probability_search_proves_the_most_probable_trail(monkeypatch):
    asked = _script(monkeypatch, _best_score_four)
    best = _lowest_weight(_Model(factors=("f",)), object())
    assert best.coefficient == Fraction(1, 2)
    assert best.is_optimal
    assert [bounds["minimum_score"] for bounds in asked] == [None, 5, 3, 5]


def test_infeasible_constraints_have_no_optimum(monkeypatch):
    _script(monkeypatch, lambda bounds: None)
    assert _lowest_weight(_Model(), object()) is None


def test_fractional_model_needs_a_probability_denominator(monkeypatch):
    _script(monkeypatch, _best_score_four)
    model = _Model(factors=("f",), probability_denominator=None)
    solver = object()
    with pytest.raises(RuntimeError, match="no probability denominator"):
        _lowest_weight(model, solver)


def test_cost_search_rejects_an_unproved_optimum(monkeypatch):
    answers = iter([(_trail("1/8"), _assignment(2)), None, (_trail("1/2"), _assignment(1))])
    _script(monkeypatch, lambda bounds: next(answers))
    model, solver = _Model(), object()
    with pytest.raises(RuntimeError, match="strict improvement was not proved infeasible"):
        _lowest_weight(model, solver)


def test_probability_search_rejects_an_unproved_optimum(monkeypatch):
    answers = iter([(_trail("7/8"), _assignment(0)), None, (_trail("1"), _assignment(0))])
    _script(monkeypatch, lambda bounds: next(answers))
    model, solver = _Model(factors=("f",)), object()
    with pytest.raises(RuntimeError, match="strict improvement was not proved infeasible"):
        _lowest_weight(model, solver)


def test_extra_clauses_are_appended_with_their_label():
    formula = CNFFormula(("x", "y"), ((1, 2),), ("base",))
    extended = _extended(formula, [(-1,), (-2,)], label="block")
    assert extended.clauses == ((1, 2), (-1,), (-2,))
    assert extended.provenance == ("base", "block", "block")


def test_lowest_weight_trail_is_returned_by_the_facade(monkeypatch):
    found = _trail("1/2")
    monkeypatch.setattr(quasidifferential, "_lowest_weight", lambda model, selected: found)
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    assert analysis.find_lowest_weight_trail(backend="sat") is found
