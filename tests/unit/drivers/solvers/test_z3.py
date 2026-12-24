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
    assert result.status is SatStatus.UNKNOWN and result.assignment is None


@pytest.mark.parametrize(
    "returncode,stdout,reason",
    ((139, "", "failed \\(exit code 139\\)"), (0, "", "printed no answer \\(exit code 0\\)")),
)
def test_z3_without_an_answer_raises_a_crash_error(monkeypatch, returncode, stdout, reason):
    from claasp.drivers.solvers import SolverCrashedError
    from claasp.representations.constraints.sat import CNFFormula

    _fake_z3(monkeypatch, returncode, stdout)
    with pytest.raises(SolverCrashedError, match="Z3 " + reason):
        Z3Solver().solve(CNFFormula(("x",), ((1,),), ("fixed",)))
