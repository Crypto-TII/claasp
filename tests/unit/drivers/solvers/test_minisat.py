import pytest

from claasp.drivers.solvers import MinisatSolver, SatStatus, SolverCrashedError
from claasp.representations.constraints.sat import CNFFormula


def test_minisat_result_parser_maps_dimacs_literals_to_names():
    status, assignment = MinisatSolver._parse_result("SAT\n1 -2 0\n", ("x", "y"))
    assert status is SatStatus.SATISFIABLE
    assert assignment == {"x": 1, "y": 0}


def test_minisat_result_parser_handles_unsatisfiable_result():
    assert MinisatSolver._parse_result("UNSAT\n", ("x",)) == (
        SatStatus.UNSATISFIABLE,
        None,
    )


def test_minisat_result_parser_rejects_malformed_or_incomplete_results():
    with pytest.raises(SolverCrashedError, match="unrecognized"):
        MinisatSolver._parse_result("UNKNOWN\n", ("x",))
    assert MinisatSolver._parse_result("INDETERMINATE\n", ("x",)) == (SatStatus.UNKNOWN, None)
    with pytest.raises(RuntimeError, match="incomplete"):
        MinisatSolver._parse_result("SAT\n1 0\n", ("x", "y"))


def test_minisat_validates_executable_timeout_and_assumptions():
    formula = CNFFormula(("x",), ((1,),), ("fixed",))
    with pytest.raises(ValueError, match="positive"):
        MinisatSolver(timeout_seconds=0)
    with pytest.raises(FileNotFoundError, match="was not found"):
        MinisatSolver("definitely-not-a-sat-solver").solve(formula)
    with pytest.raises(ValueError, match="unknown variable"):
        MinisatSolver._assumption_clauses(formula, {"y": 1})
    with pytest.raises(ValueError, match="must be Boolean"):
        MinisatSolver._assumption_clauses(formula, {"x": 2})


def test_sat_result_convenience_property():
    from claasp.drivers.solvers import SatResult

    result = SatResult(SatStatus.SATISFIABLE, {"x": 1}, 0.01, "", "")
    assert result.is_satisfiable


def _fake_minisat(monkeypatch, returncode, result_text):
    import subprocess
    from pathlib import Path

    def run(command, **kwargs):
        if result_text is not None:
            Path(command[-1]).write_text(result_text, encoding="ascii")
        return subprocess.CompletedProcess(command, returncode, "", "")

    monkeypatch.setattr("claasp.drivers.solvers.minisat.shutil.which", lambda name: "/fake/minisat")
    monkeypatch.setattr("claasp.drivers.solvers.minisat.subprocess.run", run)


def test_minisat_indeterminate_reports_unknown(monkeypatch):
    _fake_minisat(monkeypatch, 0, "INDETERMINATE\n")
    result = MinisatSolver().solve(CNFFormula(("x",), ((1,),), ("fixed",)))
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None


@pytest.mark.parametrize(
    "returncode,result_text,reason",
    (
        (-11, None, "failed \\(killed by SIGSEGV\\)"),
        (10, None, "did not create its result file"),
        (10, "UNSAT\n", "exit code and result status disagree"),
        (10, "SAT\n2 0\n", "wrote an assignment to an unknown variable"),
    ),
)
def test_minisat_without_a_readable_answer_raises_a_crash_error(
    monkeypatch, returncode, result_text, reason
):
    _fake_minisat(monkeypatch, returncode, result_text)
    solver = MinisatSolver()
    problem = CNFFormula(("x",), ((1,),), ("fixed",))
    with pytest.raises(SolverCrashedError, match="MiniSat " + reason):
        solver.solve(problem)
