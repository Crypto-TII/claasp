"""GLPK reports UNKNOWN at its time limit and raises SolverCrashedError on failure."""

import subprocess
from pathlib import Path

import pytest

from claasp.drivers.solvers import GLPKSolver, SatStatus, SolverCrashedError
from claasp.representations.constraints.sat import CNFFormula

_FORMULA = CNFFormula(("x",), ((1,),), ("fixed",))


def _fake(monkeypatch, returncode, solution):
    def run(command, **kwargs):
        if solution is not None:
            Path(command[command.index("--write") + 1]).write_text(solution, encoding="ascii")
            Path(command[command.index("--wglp") + 1]).write_text("n j 1 x\n", encoding="ascii")
        return subprocess.CompletedProcess(command, returncode, "", "")

    monkeypatch.setattr("claasp.drivers.solvers.glpk.shutil.which", lambda name: "/fake/glpsol")
    monkeypatch.setattr("claasp.drivers.solvers.glpk.subprocess.run", run)


def test_a_time_limit_without_a_witness_is_unknown_for_boolean_formulas(monkeypatch):
    _fake(monkeypatch, 0, "s mip 1 1 u 0\n")
    result = GLPKSolver(timeout_seconds=1).solve(_FORMULA)
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "returncode,solution,reason",
    (
        (1, None, "failed \\(exit code 1\\)"),
        (0, None, "wrote no solution file \\(exit code 0\\)"),
        (0, "s mip 1 1 ? 0\n", "wrote an unrecognized solution status '\\?' \\(exit code 0\\)"),
    ),
)
def test_glpk_without_a_readable_answer_raises_a_crash_error(
    monkeypatch, returncode, solution, reason
):
    _fake(monkeypatch, returncode, solution)
    solver = GLPKSolver()
    with pytest.raises(SolverCrashedError, match="GLPK " + reason):
        solver.solve(_FORMULA)
