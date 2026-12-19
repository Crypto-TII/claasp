import copy
import os
import re
from types import SimpleNamespace

import pytest

from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.utils.utils import (
    _cms_satisfiability_checker,
    cnf_or,
    cnf_xor_seq,
    run_mallob,
    run_minisat,
    run_parkissat,
    run_sat_solver,
    run_yices,
)
from claasp.cipher_modules.models.solver_errors import SolverCrashedError, SolverInconclusiveError


def _fake_solver_specs(solver_name, shell_script):
    # the specs of ``solver_name``, running "sh -c <script>" instead of the solver: the arguments appended by the
    # runners (file names) are ignored by the script, and so is the formula given on the standard input
    specs = copy.deepcopy(next(spec for spec in solvers.SAT_SOLVERS_EXTERNAL if spec["solver_name"] == solver_name))
    specs["keywords"]["command"]["executable"] = "sh"
    specs["keywords"]["command"]["options"] = ["-c", shell_script]
    return specs


def _fake_mallob_specs(shell_script):
    return _fake_solver_specs(solvers.MALLOB_EXT, shell_script)


def test_cnf_or():
    assert cnf_or("r", ["a", "b", "c"]) == ["r -a", "r -b", "r -c", "-r a b c"]


def test_cnf_xor_seq():
    xor_seq = cnf_xor_seq(["i_0", "i_1", "r_7"], ["a_7", "b_7", "c_7", "d_7"])

    assert xor_seq[0] == "-i_0 a_7 b_7"
    assert xor_seq[1] == "i_0 -a_7 b_7"
    assert xor_seq[2] == "i_0 a_7 -b_7"
    assert xor_seq[-3] == "r_7 -i_1 d_7"
    assert xor_seq[-2] == "r_7 i_1 -d_7"
    assert xor_seq[-1] == "-r_7 -i_1 -d_7"


def test_run_mallob(tmp_path):
    specs = _fake_mallob_specs(
        "printf 'c 0.034 0 RESPONSE_TIME #1 0.031958 rev. 0\\ns SATISFIABLE\\nv 1 -2\\nv 3 0\\n'"
    )
    input_file = str(tmp_path / "input.cnf")
    status, solver_time, solver_memory, values = run_mallob(specs, [], "p cnf 3 0\n", input_file)

    assert status == "SATISFIABLE"
    assert solver_time == 0.031958
    assert solver_memory == 0
    assert values == ["1", "-2", "3"]
    assert not os.path.exists(input_file)


def test_run_mallob_without_status_line(tmp_path):
    specs = _fake_mallob_specs("exit 134")
    input_file = str(tmp_path / "input.cnf")
    with pytest.raises(SolverCrashedError, match=re.escape("MALLOB_EXT printed no status line (exit code 134)")):
        run_mallob(specs, [], "p cnf 3 0\n", input_file)

    assert not os.path.exists(input_file)


def test_parse_parkissat_output_keeps_only_the_model_after_the_status_line():
    from claasp.cipher_modules.models.sat.utils.utils import parse_parkissat_output

    output = ["c thread 3 model fragment", "v -1 2", "s SATISFIABLE", "v 1 -2 3", "c thread 1", "v -4 0", "v 5 0"]
    status, values = parse_parkissat_output(output)
    assert status == "SATISFIABLE"
    assert values == ["1", "-2", "3", "-4"]


def test_parse_parkissat_output_orders_literals_by_variable_and_tolerates_duplicates():
    from claasp.cipher_modules.models.sat.utils.utils import parse_parkissat_output

    output = ["s SATISFIABLE", "v 3 -1", "v 2 3 -1 0"]
    assert parse_parkissat_output(output) == ("SATISFIABLE", ["-1", "2", "3"])


def test_parse_parkissat_output_rejects_mixed_models():
    import pytest
    from claasp.cipher_modules.models.sat.utils.utils import parse_parkissat_output

    with pytest.raises(RuntimeError):
        parse_parkissat_output(["s SATISFIABLE", "v 1 -2", "v -1 2 0"])


def test_parse_parkissat_output_unsat():
    from claasp.cipher_modules.models.sat.utils.utils import parse_parkissat_output

    assert parse_parkissat_output(["c x", "s UNSATISFIABLE"]) == ("UNSATISFIABLE", "")


# A solver that crashes or is killed must raise a SolverCrashedError naming the solver and the reason, instead of an
# unrelated error (e.g. an IndexError) or a wrong answer. The fake solvers below are shell scripts printing what a
# failed solver prints. A solver answering UNKNOWN does not crash (see sat_model_test.py).


# every solver run by run_sat_solver: those reading the formula in DIMACS format from the standard input
RUN_SAT_SOLVER_SOLVERS = [
    spec["solver_name"] for spec in solvers.SAT_SOLVERS_EXTERNAL if spec["keywords"]["is_dimacs_compliant"]
]


@pytest.mark.parametrize("solver_name", RUN_SAT_SOLVER_SOLVERS)
@pytest.mark.parametrize(
    "shell_script, reason",
    [
        ("echo 'c crashed' >&2; exit 1", "printed no status line (exit code 1)"),
        ("kill -9 $$", "printed no status line (killed by SIGKILL)"),
        ("echo 's NOT_AN_ANSWER'", "answered NOT_AN_ANSWER (exit code 0)"),
    ],
    ids=["crash", "killed", "no answer"],
)
def test_run_sat_solver_without_answer(solver_name, shell_script, reason):
    specs = _fake_solver_specs(solver_name, shell_script)
    with pytest.raises(SolverCrashedError) as error:
        run_sat_solver(specs, [], "p cnf 3 0\n")

    assert str(error.value).splitlines()[0] == f"{solver_name} {reason}"


def test_run_minisat_without_answer(tmp_path):
    specs = _fake_solver_specs(solvers.MINISAT_EXT, "kill -9 $$")
    input_file, output_file = str(tmp_path / "input.cnf"), str(tmp_path / "output.txt")
    with pytest.raises(SolverCrashedError, match=re.escape("MINISAT_EXT printed no status line (killed by SIGKILL)")):
        run_minisat(specs, [], "p cnf 3 0\n", input_file, output_file)

    assert not os.path.exists(input_file)


def test_run_parkissat_without_answer(tmp_path):
    specs = _fake_solver_specs(solvers.PARKISSAT_EXT, "exit 3")
    input_file = str(tmp_path / "input.cnf")
    with pytest.raises(SolverCrashedError, match=re.escape("PARKISSAT_EXT printed no status line (exit code 3)")):
        run_parkissat(specs, [], "p cnf 3 0\n", input_file)

    assert not os.path.exists(input_file)


def test_run_yices_without_answer(tmp_path):
    specs = _fake_solver_specs(solvers.YICES_SAT_EXT, "kill -9 $$")
    input_file = str(tmp_path / "input.cnf")
    with pytest.raises(SolverCrashedError, match=re.escape("YICES_SAT_EXT printed no status line (killed by SIGKILL)")):
        run_yices(specs, [], "p cnf 3 0\n", input_file)

    assert not os.path.exists(input_file)


def test_cms_satisfiability_checker():
    pytest.importorskip("pycryptosat")
    # a_0 = a_1, c_0 is true, and b and c_1 appear in no clause
    cipher = SimpleNamespace(inputs_size_to_dict=lambda: {"a": 2, "b": 1, "c": 2}, all_components=lambda: [])
    is_satisfiable = _cms_satisfiability_checker(["a_0 -a_1", "-a_0 a_1", "c_0"],
                                                 SatModel.fix_variables_value_constraints, cipher)
    assert is_satisfiable({"a": 0b11})
    assert not is_satisfiable({"a": 0b10})
    assert is_satisfiable({"a": 0b00})
    assert is_satisfiable({"c": 0b11})
    assert not is_satisfiable({"c": 0b01})
    with pytest.raises(ValueError, match="does not fit"):
        is_satisfiable({"a": 0b100})
    with pytest.raises(ValueError, match="has no variable in the model"):
        is_satisfiable({"b": 1})


def test_cms_satisfiability_checker_answering_unknown(monkeypatch):
    """
    Goal: the CryptoMiniSat checker raises when CryptoMiniSat stops before deciding, instead of answering False.

    Method: CryptoMiniSat answers None (stopped before deciding), which was returned as is and read as unsatisfiable
    by the impossible-property search, which then called the property impossible.
    """
    pycryptosat = pytest.importorskip("pycryptosat")

    class SolverStoppingBeforeDeciding:
        def add_clause(self, clause):
            pass

        def solve(self, assumptions=None):
            return None, None

    monkeypatch.setattr(pycryptosat, "Solver", SolverStoppingBeforeDeciding)
    cipher = SimpleNamespace(inputs_size_to_dict=lambda: {"a": 2}, all_components=lambda: [])
    is_satisfiable = _cms_satisfiability_checker(["a_0 -a_1", "-a_0 a_1"], SatModel.fix_variables_value_constraints,
                                                 cipher)
    with pytest.raises(SolverInconclusiveError, match="CryptoMiniSat answered UNKNOWN"):
        is_satisfiable({"a": 0b11})


# the end of the output of a Kissat before 4.0 stopped by --conflicts=10 (seen in CI): it prints no status line then
_KISSAT_3_STOPPED_AT_A_LIMIT = """printf '%s\\n' 'c ---- [ resources ] ----' 'c' \\
'c maximum-resident-set-size:        424914944 bytes        405 MB' \\
'c process-time:                                              0.01 seconds' 'c' \\
'c ---- [ shutting down ] ----' 'c' 'c exit 0'"""


def test_run_sat_solver_with_kissat_before_4_stopped_at_a_limit():
    """
    Goal: Kissat before 4.0, stopped at a limit, answers UNKNOWN, although it prints no status line, instead of
    raising SolverCrashedError (it did not crash).
    """
    status, solver_time, solver_memory, values = run_sat_solver(
        _fake_solver_specs(solvers.KISSAT_EXT, _KISSAT_3_STOPPED_AT_A_LIMIT), [], "p cnf 3 0\n"
    )
    assert (status, solver_time, values) == ("UNKNOWN", 0.01, [])
    assert solver_memory == 424914944 / 10**6

    # the same output, but with another exit code, is not an answer
    with pytest.raises(SolverCrashedError, match="^KISSAT_EXT printed no status line \\(exit code 1\\)"):
        run_sat_solver(
            _fake_solver_specs(solvers.KISSAT_EXT, _KISSAT_3_STOPPED_AT_A_LIMIT + "; exit 1"), [], "p cnf 3 0\n"
        )
