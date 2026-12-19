import copy
import os
import re
import subprocess
import time
from types import SimpleNamespace

import pytest

from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.sat.utils.utils import (
    SolverCutOff,
    _cms_satisfiability_checker,
    _run_solver_process,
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
    specs = _fake_solver_specs(solvers.KISSAT_EXT, _KISSAT_3_STOPPED_AT_A_LIMIT + "; exit 1")
    with pytest.raises(SolverCrashedError, match="^KISSAT_EXT printed no status line \\(exit code 1\\)"):
        run_sat_solver(specs, [], "p cnf 3 0\n")


# A solver run with a timeout is cut off when it is still running after it: it is killed with every process it started,
# also those in a session of their own (as the MPI daemon started by Mallob), and SolverCutOff is raised.


def _processes_are_dead(pids, timeout=5):
    # SIGKILL is delivered asynchronously: a killed process may still be listed as running for a short while
    psutil = pytest.importorskip("psutil")

    def is_dead(pid):
        try:
            return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return True

    deadline = time.time() + timeout
    while not all(is_dead(pid) for pid in pids):
        if time.time() > deadline:
            return False
        time.sleep(0.05)
    return True


def _wait_for_pids(pid_file, count):
    # the pids written by a fake solver, once it has started its processes
    for _ in range(100):
        if os.path.exists(pid_file):
            with open(pid_file) as f:
                pids = [int(pid) for pid in f.read().split()]
            if len(pids) == count:
                return pids
        time.sleep(0.05)
    raise AssertionError(f"{pid_file} not written")


# a fake solver starting a process in its process group and one in a session of its own, then waiting
_SOLVER_WITH_CHILDREN = (
    "sleep 300 & echo $! >> {pid_file}; setsid sleep 300 & echo $! >> {pid_file}; echo $$ >> {pid_file}; wait"
)


def test_run_solver_process_cuts_off_the_solver_and_every_process_it_started(tmp_path):
    pid_file = str(tmp_path / "pids")
    command = ["sh", "-c", _SOLVER_WITH_CHILDREN.format(pid_file=pid_file)]
    start_time = time.time()
    with pytest.raises(SolverCutOff, match="^FAKE_EXT was cut off after 1 seconds$") as cut_off:
        _run_solver_process("FAKE_EXT", command, timeout=1)

    assert 1 <= cut_off.value.elapsed_time < 10
    assert time.time() - start_time < 10
    pids = _wait_for_pids(pid_file, 3)
    assert _processes_are_dead(pids)


def test_run_solver_process_kills_the_solver_when_interrupted(tmp_path, monkeypatch):
    # Goal: the solver runs in a session of its own, so Ctrl+C does not reach it: claasp must kill it.
    pid_file = str(tmp_path / "pids")
    command = ["sh", "-c", _SOLVER_WITH_CHILDREN.format(pid_file=pid_file)]

    communicate = subprocess.Popen.communicate
    calls = []

    def interrupted_communicate(process, input=None, timeout=None):
        # only the wait for the solver is interrupted, not the runs of ps made to stop it
        calls.append(None)
        if len(calls) > 1:
            return communicate(process, input, timeout)
        _wait_for_pids(pid_file, 3)
        raise KeyboardInterrupt

    monkeypatch.setattr(subprocess.Popen, "communicate", interrupted_communicate)
    with pytest.raises(KeyboardInterrupt):
        _run_solver_process("FAKE_EXT", command, timeout=60)

    assert _processes_are_dead(_wait_for_pids(pid_file, 3))


def test_run_solver_process_without_cutoff_gives_the_output_of_the_solver():
    completed = _run_solver_process("FAKE_EXT", ["sh", "-c", "cat; echo done >&2"], "s SATISFIABLE\n", timeout=60)
    assert (completed.returncode, completed.stdout, completed.stderr) == (0, "s SATISFIABLE\n", "done\n")
    completed = _run_solver_process("FAKE_EXT", ["sh", "-c", "cat"], "s SATISFIABLE\n")
    assert completed.stdout == "s SATISFIABLE\n"


@pytest.mark.parametrize("solver_name", RUN_SAT_SOLVER_SOLVERS)
def test_run_sat_solver_cut_off(solver_name):
    specs = _fake_solver_specs(solver_name, "sleep 300")
    with pytest.raises(SolverCutOff, match=f"^{solver_name} was cut off after 0.5 seconds$"):
        run_sat_solver(specs, [], "p cnf 3 0\n", timeout=0.5)


def test_run_sat_solver_on_a_remote_host_cannot_be_cut_off():
    specs = _fake_solver_specs(solvers.KISSAT_EXT, "sleep 300")
    with pytest.raises(ValueError, match="remote host cannot be cut off"):
        run_sat_solver(specs, [], "p cnf 3 0\n", "host", timeout=1)


@pytest.mark.parametrize(
    "solver_name, run",
    [
        (solvers.MINISAT_EXT, lambda specs, input_file, output_file: run_minisat(
            specs, [], "p cnf 3 0\n", input_file, output_file, timeout=0.5)),
        (solvers.PARKISSAT_EXT, lambda specs, input_file, _: run_parkissat(
            specs, [], "p cnf 3 0\n", input_file, timeout=0.5)),
        (solvers.MALLOB_EXT, lambda specs, input_file, _: run_mallob(
            specs, [], "p cnf 3 0\n", input_file, timeout=0.5)),
        (solvers.YICES_SAT_EXT, lambda specs, input_file, _: run_yices(
            specs, [], "p cnf 3 0\n", input_file, timeout=0.5)),
    ],
    ids=["minisat", "parkissat", "mallob", "yices"],
)
def test_runner_with_files_cut_off_removes_its_files(tmp_path, solver_name, run):
    input_file, output_file = str(tmp_path / "input.cnf"), str(tmp_path / "output.txt")
    specs = _fake_solver_specs(solver_name, "sleep 300")
    with pytest.raises(SolverCutOff, match=f"^{solver_name} was cut off after 0.5 seconds$"):
        run(specs, input_file, output_file)
    assert os.listdir(tmp_path) == []


def test_remove_mallob_shared_memory_removes_only_the_files_of_the_mallob_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(sat_utils, "_MALLOB_SHARED_MEMORY", str(tmp_path))
    files_of_8 = ["edu.kit.iti.mallob.8.0.#1~1", "edu.kit.iti.mallob.8.0.#1~1.pipe-childtoparent"]
    other_files = ["edu.kit.iti.mallob.80.0.#1~1", "edu.kit.iti.mallob.colleaguerecognition.ac4d9c6e5abcf465.0"]
    for file_name in files_of_8 + other_files:
        (tmp_path / file_name).write_text("")

    sat_utils._remove_mallob_shared_memory(8)
    assert sorted(os.listdir(tmp_path)) == sorted(other_files)

    monkeypatch.setattr(sat_utils, "_MALLOB_SHARED_MEMORY", str(tmp_path / "missing"))
    sat_utils._remove_mallob_shared_memory(80)  # no error without the folder


def test_run_solver_process_sends_sigterm_first(tmp_path):
    # Goal: the solver is first asked to end (SIGTERM), so that it can clean up, e.g. Mallob its shared memory files.
    cleaned_file = tmp_path / "cleaned"
    command = ["sh", "-c", f"trap 'echo cleaned > {cleaned_file}; exit 0' TERM; sleep 300 & wait"]
    start_time = time.time()
    with pytest.raises(SolverCutOff):
        _run_solver_process("FAKE_EXT", command, timeout=0.5)
    assert cleaned_file.read_text() == "cleaned\n"
    assert time.time() - start_time < sat_utils._STOP_GRACE_SECONDS + 0.5  # no wait once it has ended


def test_run_solver_process_kills_what_ignores_sigterm(tmp_path, monkeypatch):
    # Goal: a solver, or a process it started in its process group, ignoring SIGTERM is killed with SIGKILL.
    monkeypatch.setattr(sat_utils, "_STOP_GRACE_SECONDS", 0.3)
    pid_file = str(tmp_path / "pids")
    script = f"trap '' TERM; sleep 300 & echo $! >> {pid_file}; echo $$ >> {pid_file}; wait"
    start_time = time.time()
    with pytest.raises(SolverCutOff):
        _run_solver_process("FAKE_EXT", ["sh", "-c", script], timeout=0.5)
    assert time.time() - start_time >= 0.5 + 0.3  # SIGKILL only after the grace time
    assert _processes_are_dead(_wait_for_pids(pid_file, 2))


def test_run_solver_process_keeps_the_answer_of_a_solver_ending_at_the_deadline(monkeypatch):
    # Goal: a solver that ended just when the time ran out is not cut off: its answer is returned.
    communicate = subprocess.Popen.communicate
    calls = []

    def communicate_until_the_end(process, input=None, timeout=None):
        calls.append(None)
        if len(calls) == 1:  # the time runs out as the solver ends
            process.wait()
            raise subprocess.TimeoutExpired(process.args, timeout)
        return communicate(process, input, timeout)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate_until_the_end)
    completed = _run_solver_process("FAKE_EXT", ["sh", "-c", "echo 's SATISFIABLE'"], timeout=1)
    assert (completed.returncode, completed.stdout) == (0, "s SATISFIABLE\n")


def test_descendants():
    parents = {10: 1, 11: 10, 12: 11, 13: 10, 20: 1, 21: 20}
    assert sorted(sat_utils._descendants(10, parents)) == [11, 12, 13]
    assert sat_utils._descendants(12, parents) == []


def test_signal_process_tree_ignores_processes_already_gone(monkeypatch):
    # on macOS, killpg on a group holding only zombies fails with PermissionError; gone processes give
    # ProcessLookupError: neither is an error when stopping a solver
    def killpg(group_id, signal_number):
        raise PermissionError

    def kill(pid, signal_number):
        raise ProcessLookupError

    monkeypatch.setattr(sat_utils.os, "killpg", killpg)
    monkeypatch.setattr(sat_utils.os, "kill", kill)
    sat_utils._signal_process_tree(123, [124, 125], 9)
