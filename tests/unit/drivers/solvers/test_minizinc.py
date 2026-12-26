"""CNF execution normalizes CP statuses and preserves native CP contracts."""

from types import SimpleNamespace

import pytest

from claasp.drivers.solvers import CPResult, CPStatus, MiniZincSolver, SatResult, SatStatus
from claasp.representations.constraints.cp import MiniZincModel
from claasp.representations.constraints.sat import CNFFormula


def _output(monkeypatch, stdout):
    monkeypatch.setattr(
        "claasp.drivers.solvers.minizinc.shutil.which", lambda executable: "/fake/minizinc"
    )
    monkeypatch.setattr(
        "claasp.drivers.solvers.minizinc._run_process",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
    )


def test_cnf_returns_sat_result_with_checked_logical_names(monkeypatch):
    _output(monkeypatch, '{"v_x": true}\n----------\n')
    formula = CNFFormula(("x",), ((1,),), ("fixed",))
    result = MiniZincSolver().solve(formula)
    assert isinstance(result, SatResult)
    assert result.status is SatStatus.SATISFIABLE
    assert result.assignment == {"x": 1}
    assert formula.is_satisfied(result.assignment)


def test_cnf_unsat_is_a_common_boolean_status(monkeypatch):
    _output(monkeypatch, "=====UNSATISFIABLE=====\n")
    result = MiniZincSolver().solve(CNFFormula(("x",), ((1,), (-1,)), ("one", "zero")))
    assert isinstance(result, SatResult)
    assert result.status is SatStatus.UNSATISFIABLE
    assert result.assignment is None


@pytest.mark.parametrize(
    "stdout", ("=====UNKNOWN=====\n", '{"v_x": true}\n----------\n=====UNKNOWN=====\n')
)
def test_cnf_unknown_never_becomes_an_unsat_proof(monkeypatch, stdout):
    _output(monkeypatch, stdout)
    result = MiniZincSolver().solve(CNFFormula(("x",), ((1,),), ("fixed",)))
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "stdout", ("{}\n----------\n", '{"v_x": false}\n----------\n', '{"v_x": 2}\n----------\n')
)
def test_cnf_rejects_incomplete_nonboolean_or_false_witnesses(monkeypatch, stdout):
    _output(monkeypatch, stdout)
    with pytest.raises(RuntimeError, match="assignment"):
        MiniZincSolver().solve(CNFFormula(("x",), ((1,),), ("fixed",)))


def test_native_cp_results_keep_their_native_status_and_values(monkeypatch):
    _output(monkeypatch, '{"x": 3}\n----------\n')
    result = MiniZincSolver().solve(MiniZincModel(("var 0..4: x;",), ("constraint x = 3;",)))
    assert isinstance(result, CPResult)
    assert result.status is CPStatus.SATISFIED
    assert result.values == {"x": 3}


def _minimize():
    return MiniZincModel(("var 0..4: x;",), ("constraint x >= 1;",), "solve minimize x;")


@pytest.mark.parametrize(
    "stdout,complete",
    (
        ('{"x": 2}\n----------\n{"x": 1}\n----------\n==========\n', True),
        ('{"x": 2}\n----------\n', False),
    ),
)
def test_a_proved_optimum_is_told_apart_from_a_best_so_far(monkeypatch, stdout, complete):
    _output(monkeypatch, stdout)
    result = MiniZincSolver().solve(_minimize())
    assert result.status is CPStatus.SATISFIED
    assert result.values == {"x": 1 if complete else 2}
    assert (result.complete, result.is_optimal) == (complete, complete)


def test_unsat_or_unbounded_is_unsatisfiable_and_complete(monkeypatch):
    _output(monkeypatch, "=====UNSATorUNBOUNDED=====\n")
    result = MiniZincSolver(solver="coin-bc").solve(_minimize())
    assert (result.status, result.complete, result.is_optimal) == (
        CPStatus.UNSATISFIABLE,
        True,
        False,
    )


@pytest.mark.parametrize(
    "returncode,stdout,reason",
    (
        (-9, "", "failed \\(killed by SIGKILL\\)"),
        (0, "=====ERROR=====\n", "reported an error \\(exit code 0\\)"),
        (0, "% only comments\n", "printed no status or solution \\(exit code 0\\)"),
    ),
)
def test_minizinc_without_an_answer_raises_a_crash_error(monkeypatch, returncode, stdout, reason):
    from claasp.drivers.solvers import SolverCrashedError

    monkeypatch.setattr(
        "claasp.drivers.solvers.minizinc.shutil.which", lambda executable: "/fake/minizinc"
    )
    monkeypatch.setattr(
        "claasp.drivers.solvers.minizinc._run_process",
        lambda *args, **kwargs: SimpleNamespace(returncode=returncode, stdout=stdout, stderr=""),
    )
    solver = MiniZincSolver(solver="chuffed")
    problem = _minimize()
    with pytest.raises(SolverCrashedError, match="MiniZinc \\(chuffed\\) " + reason):
        solver.solve(problem)
