import pytest

from claasp.drivers.solvers import KissatSolver, SatStatus, SolverCrashedError
from claasp.representations.constraints.sat import CNFFormula


def test_kissat_result_parser_maps_dimacs_literals_to_names():
    text = "s SATISFIABLE\nv 1 -2 0\n"
    status, literals = KissatSolver.parse_dimacs_result(text, returncode=10)
    assert status is SatStatus.SATISFIABLE
    assert literals == (1, -2)
    assert KissatSolver._named_assignment(literals, ("x", "y")) == {"x": 1, "y": 0}


def test_kissat_result_parser_handles_unsatisfiable_result():
    assert KissatSolver.parse_dimacs_result("s UNSATISFIABLE\n", returncode=20) == (
        SatStatus.UNSATISFIABLE,
        None,
    )


def test_kissat_result_parser_rejects_malformed_or_incomplete_results():
    with pytest.raises(SolverCrashedError, match="status disagree"):
        KissatSolver.parse_dimacs_result("s UNKNOWN\n", returncode=10)
    with pytest.raises(SolverCrashedError, match="no recognizable status"):
        KissatSolver.parse_dimacs_result("c interrupted\n", returncode=0)
    with pytest.raises(RuntimeError, match="incomplete"):
        KissatSolver._named_assignment((1,), ("x", "y"))
    with pytest.raises(RuntimeError, match="status disagree"):
        KissatSolver.parse_dimacs_result("s UNSATISFIABLE\n", returncode=10)
    with pytest.raises(RuntimeError, match="bad input"):
        KissatSolver.parse_dimacs_result("", returncode=1, stderr="bad input")


def test_kissat_builds_command_from_staged_input(tmp_path):
    source = tmp_path / "file with spaces.cnf"
    source.write_text("p cnf 1 1\n1 0\n")
    assert KissatSolver("bin/kissat").command(source, seed=33, options=("--sat",)) == [
        "bin/kissat",
        "--seed=33",
        "--sat",
        str(source),
    ]
    assert source.read_text() == "p cnf 1 1\n1 0\n"
    with pytest.raises(ValueError, match="nonnegative"):
        KissatSolver().command(source, seed=-1)


def test_kissat_validates_executable_timeout_and_assumptions():
    formula = CNFFormula(("x",), ((1,),), ("fixed",))
    with pytest.raises(ValueError, match="positive"):
        KissatSolver(timeout_seconds=0)
    with pytest.raises(FileNotFoundError, match="was not found"):
        KissatSolver("definitely-not-a-sat-solver").solve(formula)
    with pytest.raises(ValueError, match="unknown variable"):
        KissatSolver._assumption_clauses(formula, {"y": 1})
    with pytest.raises(ValueError, match="must be Boolean"):
        KissatSolver._assumption_clauses(formula, {"x": 2})


def test_kissat_parses_peak_memory_and_corrects_darwin_units():
    output = "c maximum-resident-set-size:       3732930560 bytes       3560 MB\n"
    assert KissatSolver._parse_peak_memory(output, "linux") == 3732930560
    assert KissatSolver._parse_peak_memory(output, "darwin") == 3645440


def _fake_kissat(monkeypatch, returncode, stdout, stderr=""):
    import subprocess

    monkeypatch.setattr("claasp.drivers.solvers.kissat.shutil.which", lambda name: "/fake/kissat")
    monkeypatch.setattr(
        "claasp.drivers.solvers.kissat.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, returncode, stdout, stderr),
    )


def test_kissat_stopped_before_deciding_reports_unknown(monkeypatch):
    _fake_kissat(monkeypatch, 0, "c limit reached\ns UNKNOWN\n")
    result = KissatSolver().solve(CNFFormula(("x",), ((1,),), ("fixed",)))
    assert result.status is SatStatus.UNKNOWN
    assert result.assignment is None
    assert not result.is_satisfiable


def test_kissat_killed_by_a_signal_raises_a_crash_error(monkeypatch):
    _fake_kissat(monkeypatch, -9, "c partial output", "out of memory")
    solver = KissatSolver()
    problem = CNFFormula(("x",), ((1,),), ("fixed",))
    with pytest.raises(SolverCrashedError, match="Kissat failed \\(killed by SIGKILL\\)") as error:
        solver.solve(problem)
    assert error.value.returncode == -9
    assert error.value.stderr == "out of memory"
