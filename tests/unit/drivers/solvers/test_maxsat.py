import subprocess
from pathlib import Path

import pytest

from claasp.drivers.solvers import MaxSATSolver, MaxSATStatus


def test_can_describe_a_replay_with_a_relative_executable():
    assert MaxSATSolver("bin/open-wbo", options=("-rnd-seed=33",)).command("model.wcnf") == [
        "bin/open-wbo",
        "-rnd-seed=33",
        "model.wcnf",
    ]


@pytest.mark.parametrize("witness", ("v 101\n", "v 1 -2\nv 3 0\n"))
def test_decodes_competition_and_signed_literal_witnesses(witness):
    result = MaxSATSolver.parse_dimacs_result(
        "o 3\no 2\ns OPTIMUM FOUND\n" + witness, variables=3, returncode=30
    )
    assert result.status is MaxSATStatus.OPTIMAL
    assert result.objective_value == 2
    assert result.assignment == (1, -2, 3)


def test_does_not_treat_an_interrupted_incumbent_as_an_optimum():
    result = MaxSATSolver.parse_dimacs_result(
        "o 2\ns OPTIMUM FOUND\nv 101\n", variables=3, returncode=None
    )
    assert result.status is MaxSATStatus.FEASIBLE
    assert result.objective_value == 2
    assert result.assignment == (1, -2, 3)


def test_rejects_invalid_result_status_and_witness():
    with pytest.raises(RuntimeError, match="status disagree"):
        MaxSATSolver.parse_dimacs_result("s UNSATISFIABLE\n", variables=2, returncode=30)
    with pytest.raises(ValueError, match="duplicate witness"):
        MaxSATSolver.parse_dimacs_result(
            "o 1\ns OPTIMUM FOUND\nv 1 -1 0", variables=2, returncode=30
        )
    with pytest.raises(ValueError, match="lacks an objective or a witness"):
        MaxSATSolver.parse_dimacs_result("o 1\ns OPTIMUM FOUND\n", variables=2, returncode=30)


def test_solver_uses_staged_input_and_checks_the_reported_cost(tmp_path, monkeypatch):
    source = tmp_path / "frozen input.wcnf"
    frozen = "p wcnf 1 2 3\n3 1 0\n2 -1 0\n"
    source.write_text(frozen)
    monkeypatch.setattr(
        "claasp.drivers.solvers.maxsat.shutil.which", lambda name: str(Path("/bin") / name)
    )
    driver = MaxSATSolver("open-wbo", options=("-algorithm=5", "-rnd-seed=33"), timeout_seconds=3)
    cost = 2

    def fake_run(command, *, timeout, **_kwargs):
        assert command == ["/bin/open-wbo", "-algorithm=5", "-rnd-seed=33", str(source)]
        assert timeout == 3
        return subprocess.CompletedProcess(command, 30, f"o {cost}\ns OPTIMUM FOUND\nv 1\n", "")

    monkeypatch.setattr("claasp.drivers.solvers.maxsat.subprocess.run", fake_run)
    assert driver.solve(source).objective_value == 2
    assert source.read_text() == frozen
    cost = 1
    with pytest.raises(ValueError, match="differs from the reported objective"):
        driver.solve(source)
