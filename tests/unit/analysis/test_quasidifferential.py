"""Backend selection of quasidifferential searches, without running a solver."""

import pytest

from claasp.analysis import TrailSearchBackend
from claasp.analysis.quasidifferential import QuasidifferentialAnalysis, _selected_solver
from claasp.drivers.solvers import KissatSolver, SatResult, SatStatus, Z3Solver
from claasp.primitives import Speck


class _Infeasible:
    """Answer every query UNSAT and remember the formulas it received."""

    def __init__(self):
        self.formulas = []

    def solve(self, formula):
        self.formulas.append(formula)
        return SatResult(SatStatus.UNSATISFIABLE, None, 0, "", "")


class _NoWitness:
    def solve(self, formula):
        return SatResult(SatStatus.SATISFIABLE, None, 0, "", "")


@pytest.mark.parametrize(
    ("backend", "expected"),
    [
        ("sat", KissatSolver),
        (TrailSearchBackend.SAT, KissatSolver),
        ("smt", Z3Solver),
        ("auto", Z3Solver),
        (TrailSearchBackend.AUTO, Z3Solver),
    ],
)
def test_backend_selects_the_default_solver(backend, expected):
    assert type(_selected_solver(backend, None)) is expected


def test_explicit_solver_overrides_the_backend_default():
    solver = _Infeasible()
    assert _selected_solver("sat", solver) is solver


@pytest.mark.parametrize("backend", ["milp", "cp", "dependency_free", "kissat", None])
def test_unsupported_backend_is_rejected(backend):
    with pytest.raises(ValueError, match="unsupported quasidifferential backend"):
        _selected_solver(backend, None)


def test_solver_without_solve_method_is_rejected():
    solver = object()
    with pytest.raises(TypeError, match="solve"):
        _selected_solver("sat", solver)


def test_backend_is_validated_before_the_model_is_built():
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    with pytest.raises(ValueError, match="unsupported quasidifferential backend"):
        analysis.estimate_fixed_key_probability(1, 1, 0, backend="milp")


def test_facade_entry_points_forward_backend_and_solver():
    analysis = Speck(number_of_rounds=1).analysis
    solver = _Infeasible()
    assert analysis.find_one_xor_quasidifferential_trail(backend="sat", solver=solver) is None
    enumeration = analysis.enumerate_xor_quasidifferential_trails(
        backend="smt", solver=solver, maximum_trails=3
    )
    assert enumeration.complete
    assert enumeration.trails == ()
    with pytest.raises(ValueError, match="no quasidifferential trail"):
        analysis.find_lowest_weight_xor_quasidifferential_trail(backend="sat", solver=solver)
    assert len(solver.formulas) == 3


def test_satisfiable_answer_without_witness_is_rejected():
    analysis = Speck(number_of_rounds=1).analysis
    solver = _NoWitness()
    with pytest.raises(RuntimeError, match="invalid quasidifferential witness"):
        analysis.enumerate_xor_quasidifferential_trails(backend="sat", solver=solver)
