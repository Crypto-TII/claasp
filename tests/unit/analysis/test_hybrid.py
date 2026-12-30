"""Typed phase boundaries retain exact versus sound-truncated claims."""

from dataclasses import replace
from types import SimpleNamespace

import pytest

from claasp.analysis import HybridXorDifferentialProblem, HybridXorDifferentialResult
from claasp.drivers.solvers import CPStatus
from claasp.primitives import Present, Speck
from claasp.semantics.cryptanalysis import (
    TruncatedXorDifference,
    propagate_two_word_speck_round,
)


class _ZeroSolver:
    """Return the all-zero exact prefix, a valid characteristic without a solver."""

    def __init__(self, problem, status=CPStatus.SATISFIED):
        variables = problem.prefix_model._sat_model.cnf_formula().variables
        self.result = SimpleNamespace(
            status=status, assignment=dict.fromkeys(variables, 0), runtime_seconds=0.0
        )

    def solve(self, query):
        return self.result


def test_speck_suffix_matches_the_hand_written_round_function():
    primitive = Speck(number_of_rounds=3)
    problem = HybridXorDifferentialProblem(primitive, exact_rounds=2, input_difference=0)
    start = TruncatedXorDifference.parse(f"{0x80008000:032b}")
    assert problem.propagate_suffix(0x80008000) == (
        start,
        propagate_two_word_speck_round(primitive, start, 2),
    )
    with pytest.raises(ValueError, match="32 bits"):
        problem.propagate_suffix(1 << 32)


def test_spn_suffix_starts_from_the_exact_round_output():
    problem = HybridXorDifferentialProblem(
        Present(number_of_rounds=3), exact_rounds=1, input_difference=1
    )
    boundaries = problem.propagate_suffix(1)
    assert [str(boundary).count("?") for boundary in boundaries] == [0, 3, 15]


def test_exact_prefix_and_sound_suffix_are_independently_checked():
    problem = HybridXorDifferentialProblem(
        Speck(number_of_rounds=2), exact_rounds=1, input_difference=0
    )
    result = problem.solve(_ZeroSolver(problem))
    assert isinstance(result, HybridXorDifferentialResult)
    assert problem.check(result)
    assert [str(boundary) for boundary in result.truncated_boundaries] == ["0" * 32] * 2
    assert not problem.check(replace(result, truncated_boundaries=result.truncated_boundaries[:1]))
    assert not problem.check(replace(result, exact_prefix=object()))
    assert not hasattr(result, "total_weight")
    assert not hasattr(result, "is_optimal")


def test_solver_outcomes_are_reported_explicitly():
    problem = HybridXorDifferentialProblem(
        Speck(number_of_rounds=2), exact_rounds=1, input_difference=1
    )
    assert problem.solve(_ZeroSolver(problem, CPStatus.UNSATISFIABLE)) is None
    unknown = _ZeroSolver(problem, CPStatus.UNKNOWN)
    with pytest.raises(RuntimeError, match="did not complete"):
        problem.solve(unknown)
    satisfied = _ZeroSolver(problem)
    with pytest.raises(ValueError, match="invalid word differential"):
        problem.solve(satisfied)


@pytest.mark.parametrize("rounds", [0, 3, True, 1.5])
def test_hybrid_requires_both_semantic_phases(rounds):
    with pytest.raises(ValueError):
        HybridXorDifferentialProblem(
            Speck(number_of_rounds=3), exact_rounds=rounds, input_difference=1
        )


def test_active_input_must_exist():
    with pytest.raises(ValueError, match="active_input"):
        HybridXorDifferentialProblem(
            Speck(number_of_rounds=2), exact_rounds=1, input_difference=1, active_input="tweak"
        )
