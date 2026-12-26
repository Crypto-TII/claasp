"""Drivers fail before execution when a representation would lose constraints."""

import pytest

from claasp.drivers.solvers import (
    GLPKSolver,
    HighsSolver,
    KissatSolver,
    MinisatSolver,
    MiniZincSolver,
    Z3Solver,
)
from claasp.representations.constraints.sat import NativeXorCNFFormula


@pytest.mark.parametrize(
    "driver",
    (KissatSolver(), MinisatSolver(), Z3Solver(), GLPKSolver(), HighsSolver(), MiniZincSolver()),
)
def test_plain_solver_paths_reject_native_parity_before_executable_lookup(driver, monkeypatch):
    import shutil

    def forbidden(*args, **kwargs):
        raise AssertionError("a lossy representation must fail before execution")

    monkeypatch.setattr(shutil, "which", forbidden)
    native = NativeXorCNFFormula(("x",), ((-1,),), ("zero",), (), ((1,),), ("one",))
    with pytest.raises(TypeError, match="native XOR"):
        driver.solve(native)


def test_z3_incremental_rejects_native_parity_before_starting_a_process():
    native = NativeXorCNFFormula(("x",), (), (), (), ((1,),), ("one",))
    with pytest.raises(TypeError, match="native XOR"):
        with Z3Solver(executable="definitely-no-z3").incremental(native):
            raise AssertionError("session must not start")


def test_z3_session_checks_assumptions_for_one_query_only(monkeypatch):
    from claasp.drivers.solvers import SatStatus, SolverCrashedError
    from claasp.representations.constraints.sat import CNFFormula

    # x == y
    formula = CNFFormula(("x", "y"), ((1, -2), (-1, 2)), ("equal", "equal"))
    with Z3Solver(timeout_seconds=10).incremental(formula) as session:
        assert session.check_sat_assuming({"x": 1, "y": 0}) is SatStatus.UNSATISFIABLE
        assert session.check_sat_assuming({"x": True, "y": True}) is SatStatus.SATISFIABLE
        assert session.solve(formula).status is SatStatus.SATISFIABLE
        with pytest.raises(ValueError, match="unknown variable"):
            session.check_sat_assuming({"z": 1})
        with pytest.raises(ValueError, match="Boolean"):
            session.check_sat_assuming({"x": 2})
        monkeypatch.setattr(session, "_exchange", lambda text, start: "unknown\n")
        assert session.check_sat_assuming({"x": 1}) is SatStatus.UNKNOWN
        monkeypatch.setattr(session, "_exchange", lambda text, start: "garbled\n")
        with pytest.raises(SolverCrashedError, match="answered 'garbled'"):
            session.check_sat_assuming({"x": 1})


def _fake_z3(monkeypatch, returncode, stdout):
    import subprocess

    monkeypatch.setattr("claasp.drivers.solvers.z3.shutil.which", lambda name: "/fake/z3")
    monkeypatch.setattr(
        "claasp.drivers.solvers.z3.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, returncode, stdout, ""),
    )


@pytest.mark.parametrize("answer", ("unknown", "timeout"))
def test_z3_undecided_answers_are_unknown_even_after_the_get_value_error(monkeypatch, answer):
    from claasp.drivers.solvers import SatStatus
    from claasp.representations.constraints.sat import CNFFormula

    _fake_z3(monkeypatch, 1, answer + '\n(error "model is not available")\n')
    result = Z3Solver().solve(CNFFormula(("x",), ((1,),), ("fixed",)))
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "returncode,stdout,reason",
    ((139, "", "failed \\(exit code 139\\)"), (0, "", "printed no answer \\(exit code 0\\)")),
)
def test_z3_without_an_answer_raises_a_crash_error(monkeypatch, returncode, stdout, reason):
    from claasp.drivers.solvers import SolverCrashedError
    from claasp.representations.constraints.sat import CNFFormula

    _fake_z3(monkeypatch, returncode, stdout)
    solver = Z3Solver()
    problem = CNFFormula(("x",), ((1,),), ("fixed",))
    with pytest.raises(SolverCrashedError, match="Z3 " + reason):
        solver.solve(problem)
