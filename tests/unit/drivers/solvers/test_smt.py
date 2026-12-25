"""SMT-LIB solvers report UNKNOWN or raise SolverCrashedError."""

import subprocess

import pytest

from claasp.drivers.solvers import MathSatSolver, SatStatus, SolverCrashedError
from claasp.representations.constraints.sat import CNFFormula

_FORMULA = CNFFormula(("x",), ((1,),), ("fixed",))


def _fake(monkeypatch, returncode, stdout):
    monkeypatch.setattr("claasp.drivers.solvers.smt.shutil.which", lambda name: "/fake/mathsat")
    monkeypatch.setattr(
        "claasp.drivers.solvers.smt.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, returncode, stdout, ""),
    )


def test_an_unknown_answer_is_reported_and_never_read_as_unsat(monkeypatch):
    _fake(monkeypatch, 0, "unknown\n")
    result = MathSatSolver().solve(_FORMULA)
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "returncode,stdout,reason",
    (
        (139, "", "failed \\(exit code 139\\)"),
        (0, "", "printed no answer \\(exit code 0\\)"),
        (0, '(error "bad")\n', "answered '\\(error \"bad\"\\)' instead of a SAT status"),
        (0, "sat\n(model)\n", "printed an incomplete model"),
    ),
)
def test_an_answer_that_cannot_be_read_raises_a_crash_error(
    monkeypatch, returncode, stdout, reason
):
    _fake(monkeypatch, returncode, stdout)
    solver = MathSatSolver()
    with pytest.raises(SolverCrashedError, match="mathsat " + reason):
        solver.solve(_FORMULA)
