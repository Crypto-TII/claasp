"""One error contract for solvers that give no usable answer."""

import pickle
import subprocess

import pytest

import claasp.drivers.solvers as solvers
from claasp.drivers.solvers import SolverCrashedError, SolverError, SolverInconclusiveError


def test_errors_are_runtime_errors_exported_from_the_solver_package():
    assert issubclass(SolverError, RuntimeError)
    assert issubclass(SolverCrashedError, SolverError)
    assert issubclass(SolverInconclusiveError, SolverError)
    assert not issubclass(SolverInconclusiveError, SolverCrashedError)
    assert {"SolverCrashedError", "SolverError", "SolverInconclusiveError"} <= set(solvers.__all__)


@pytest.mark.parametrize(
    "returncode,ending",
    (
        (-9, " (killed by SIGKILL)"),
        (-999, " (killed by signal 999)"),
        (3, " (exit code 3)"),
        (None, ""),
    ),
)
def test_message_names_the_solver_the_reason_and_how_it_ended(returncode, ending):
    error = SolverCrashedError("Kissat", "printed no status line", returncode=returncode)
    assert str(error).splitlines()[0] == "Kissat printed no status line" + ending


def test_message_quotes_only_the_end_of_long_outputs_and_keeps_them_whole():
    completed = subprocess.CompletedProcess(["z3"], 139, "x" * 600 + "END", None)
    error = SolverCrashedError.from_process("Z3", "printed no answer", completed)
    lines = str(error).splitlines()
    assert lines[1] == "end of stdout: " + ("x" * 600 + "END")[-500:]
    assert lines[2] == "end of stderr: "
    assert error.stdout.endswith("END")
    assert len(error.stdout) == 603
    assert error.stderr == ""


def test_crash_errors_survive_pickling_for_parallel_callers():
    error = SolverCrashedError("GLPK", "failed", returncode=1, stdout="out", stderr="err")
    copy = pickle.loads(pickle.dumps(error))
    assert (copy.solver, copy.reason, copy.returncode, copy.stdout, copy.stderr) == (
        "GLPK",
        "failed",
        1,
        "out",
        "err",
    )
    assert str(copy) == str(error)
