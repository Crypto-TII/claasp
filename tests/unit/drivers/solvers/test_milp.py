"""Command-line LP solvers report UNKNOWN or raise SolverCrashedError."""

import subprocess
from pathlib import Path

import pytest

from claasp.drivers.solvers import CbcSolver, SatStatus, SolverCrashedError
from claasp.representations.constraints.sat import CNFFormula

_FORMULA = CNFFormula(("x",), ((1,),), ("fixed",))


def _fake(monkeypatch, returncode, solution):
    def run(command, **kwargs):
        if solution is not None:
            Path(command[-1]).write_text(solution, encoding="ascii")
        return subprocess.CompletedProcess(command, returncode, "", "")

    monkeypatch.setattr("claasp.drivers.solvers.milp.shutil.which", lambda name: "/fake/cbc")
    monkeypatch.setattr("claasp.drivers.solvers.milp.subprocess.run", run)


def test_a_time_limit_without_a_witness_is_unknown_for_boolean_formulas(monkeypatch):
    _fake(monkeypatch, 0, "Stopped on time - objective value 0\n")
    result = CbcSolver(timeout_seconds=1).solve(_FORMULA)
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "returncode,solution,reason",
    (
        (-9, None, "failed \\(killed by SIGKILL\\)"),
        (0, None, "did not write a solution status \\(exit code 0\\)"),
    ),
)
def test_a_solver_without_a_readable_answer_raises_a_crash_error(
    monkeypatch, returncode, solution, reason
):
    _fake(monkeypatch, returncode, solution)
    solver = CbcSolver()
    with pytest.raises(SolverCrashedError, match="cbc " + reason):
        solver.solve(_FORMULA)
