"""Additional DIMACS solvers report UNKNOWN or raise SolverCrashedError."""

import subprocess

import pytest

from claasp.drivers.solvers import CadicalSolver, SatStatus, SolverCrashedError, YicesSatSolver
from claasp.representations.constraints.sat import CNFFormula

_FORMULA = CNFFormula(("x",), ((1,),), ("fixed",))


def _fake(monkeypatch, returncode, stdout):
    monkeypatch.setattr("claasp.drivers.solvers.dimacs.shutil.which", lambda name: "/fake/solver")
    monkeypatch.setattr(
        "claasp.drivers.solvers.dimacs.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, returncode, stdout, ""),
    )


@pytest.mark.parametrize(
    "solver,stdout", ((CadicalSolver(), "s UNKNOWN\n"), (YicesSatSolver(), "unknown\n"))
)
def test_a_solver_stopped_before_deciding_reports_unknown(monkeypatch, solver, stdout):
    _fake(monkeypatch, 0, stdout)
    result = solver.solve(_FORMULA)
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "returncode,stdout,reason",
    (
        (-6, "", "printed no unambiguous SAT status \\(killed by SIGABRT\\)"),
        (0, "s SATISFIABLE\nv 1 0\n", "exited unexpectedly after reporting satisfiable"),
        (10, "s SATISFIABLE\nv x 0\n", "printed an invalid model"),
    ),
)
def test_a_solver_without_a_readable_answer_raises_a_crash_error(
    monkeypatch, returncode, stdout, reason
):
    _fake(monkeypatch, returncode, stdout)
    solver = CadicalSolver()
    with pytest.raises(SolverCrashedError, match="cadical " + reason):
        solver.solve(_FORMULA)
