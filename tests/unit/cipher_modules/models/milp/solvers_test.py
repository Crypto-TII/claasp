import os

from claasp.cipher_modules.models.milp.solvers import SOLVER_LOG_FILE_NAMES, remove_solver_log_files


# Goal: the log files of HiGHS (HiGHS.log, or Highs.log since HiGHS 1.15) and of Gurobi (gurobi.log) are removed, and
# the removal does not fail if a file does not exist, e.g. because another example run in parallel removed it.
def test_remove_solver_log_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for file_name in SOLVER_LOG_FILE_NAMES:
        with open(file_name, "w") as log_file:
            log_file.write("Running the solver\n")
    other_file_name = "other.log"
    with open(other_file_name, "w") as other_file:
        other_file.write("not a log of a solver\n")

    remove_solver_log_files()
    remove_solver_log_files()

    assert os.listdir() == [other_file_name]
