import contextlib
import io
import json
import os
import time

import pytest

from claasp.cipher_modules.models.cp.minizinc_utils.mzn_progress_log import (
    MznProgressLog,
    create_progress_log,
    time_limit_in_seconds,
)
from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_linear_model import MznXorLinearModel
from claasp.cipher_modules.models.cp.solvers import CHUFFED, CPSAT
from claasp.cipher_modules.models.utils import best_trail_file_name, set_fixed_variables
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import SATISFIABLE, UNKNOWN, UNSATISFIABLE, XOR_DIFFERENTIAL

SEARCH_NAME = "find_lowest_weight_xor_differential_trail"
LINEAR_SEARCH_NAME = "find_lowest_weight_xor_linear_trail"


def _log_file_name(cipher, search_name, solver_name):
    return f"{cipher.id}__cp_{search_name}__{solver_name}solver.log"


def _remove_log_files(log_file_name):
    for file_name in (log_file_name, best_trail_file_name(log_file_name)):
        if os.path.exists(file_name):
            os.remove(file_name)


def _single_key_fixed_values():
    key = set_fixed_variables("key", "equal", range(64), [0] * 64)
    plaintext = set_fixed_variables("plaintext", "not_equal", range(32), [0] * 32)
    return [key, plaintext]


def _messages(lines):
    # the lines without the timestamp and the elapsed time
    return [line.split(" | ", 2)[2] for line in lines]


def _read_log_of_search(search, log_file_name):
    try:
        trail = search()
        with open(log_file_name) as log_file:
            lines = log_file.read().splitlines()
        best_trail = None
        if os.path.exists(best_trail_file_name(log_file_name)):
            with open(best_trail_file_name(log_file_name)) as best_trail_file:
                best_trail = json.load(best_trail_file)
        return trail, _messages(lines), best_trail
    finally:
        _remove_log_files(log_file_name)


def test_time_limit_in_seconds():
    assert time_limit_in_seconds(None, True, 4) is None
    assert time_limit_in_seconds(60000, True, None) == 60
    assert time_limit_in_seconds(2500, True, 4) == 2.5
    assert time_limit_in_seconds(60, False, 4) == 60
    # without processors, the MiniZinc Python interface is given no time limit
    assert time_limit_in_seconds(60, False, None) is None


def test_create_progress_log_with_unsupported_searches(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=2)
    cp = MznXorDifferentialModel(speck)
    start_time = time.time()
    try:
        with pytest.raises(ValueError, match="not available for the globalizer solver"):
            create_progress_log(cp, SEARCH_NAME, XOR_DIFFERENTIAL, "globalizer", [], start_time)
        # a solver unknown to the log (here unknown to MiniZinc too) is refused as well
        with pytest.raises(ValueError, match="not available for the no_such_solver solver"):
            create_progress_log(cp, SEARCH_NAME, XOR_DIFFERENTIAL, "no_such_solver", [], start_time)
        with pytest.raises(ValueError, match="not available for the gecode solver with solve_external=True"):
            create_progress_log(cp, SEARCH_NAME, XOR_DIFFERENTIAL, "gecode", [], start_time, solve_external=True)
        with pytest.raises(ValueError, match="not available with solve_with_API=True"):
            create_progress_log(cp, SEARCH_NAME, XOR_DIFFERENTIAL, CHUFFED, [], start_time, solve_with_API=True)
        with pytest.raises(ValueError, match="not available with solve_with_API=True"):
            cp.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, solve_with_API=True, log=True)
        # the error is raised before anything is written
        for solver_name in ("globalizer", "no_such_solver", "gecode", CHUFFED, CPSAT):
            assert not os.path.exists(_log_file_name(speck, SEARCH_NAME, solver_name))
    finally:
        for solver_name in ("globalizer", "no_such_solver", "gecode", CHUFFED, CPSAT):
            _remove_log_files(_log_file_name(speck, SEARCH_NAME, solver_name))


def test_progress_log_bounds_and_conclusions(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=2)
    cp = MznXorDifferentialModel(speck)
    log_file_name = _log_file_name(speck, SEARCH_NAME, CHUFFED)
    try:
        progress_log = create_progress_log(
            cp, SEARCH_NAME, XOR_DIFFERENTIAL, CHUFFED, [], time.time(), solve_external=True, timelimit=5000
        )
        progress_log.start_solver_run()
        progress_log.process_line("%%%mzn-stat: objectiveBound=0\n")
        # a bound reported slightly above an integer objective, or below it, is rounded down
        progress_log.process_line("%%%mzn-stat: objectiveBound=100.0000002\n")
        progress_log.process_line("%%%mzn-stat: objectiveBound=99.9988793397\n")
        progress_log.process_line("%%%mzn-stat: objectiveBound=250.5\n")
        progress_log.process_line("%%%mzn-stat: objectiveBound=-inf\n")
        progress_log.write_final({"cipher": speck, "status": UNKNOWN, "total_weight": None})
        progress_log.write_final({"cipher": speck, "status": UNSATISFIABLE, "total_weight": None})
        with open(log_file_name) as log_file:
            messages = _messages(log_file.read().splitlines())
        assert messages == [
            f"{speck.id} xor_differential search by minimization s chuffed o none f default cutoff 5s",
            # no trail found yet: no upper bound and no gap
            "weight >= 1.00 | weight <= inf | gap n/a",
            "weight >= 2.50 | weight <= inf | gap n/a",
            "STOPPED (cutoff, lower bound 2.50, no trail found)",
            "UNSAT (no trail)",
        ]
        assert not os.path.exists(best_trail_file_name(log_file_name))
    finally:
        _remove_log_files(log_file_name)


def test_progress_log_failure_does_not_stop_the_search():
    speck = SpeckBlockCipher(number_of_rounds=2)
    cp = MznXorDifferentialModel(speck)
    log_file_name = os.path.join(f"missing_directory_{time.time()}", "file.log")
    progress_log = MznProgressLog(log_file_name, cp, XOR_DIFFERENTIAL, CHUFFED, None, time.time())
    with contextlib.redirect_stdout(io.StringIO()) as output:
        progress_log.process_line("%%%mzn-stat: objectiveBound=100\n")
    assert "Live logging of the search stopped because of an error" in output.getvalue()
    with contextlib.redirect_stdout(io.StringIO()) as output:
        progress_log.process_line("%%%mzn-stat: objectiveBound=200\n")
        progress_log.write_final({"cipher": speck, "status": UNSATISFIABLE, "total_weight": None})
    assert output.getvalue() == ""
    assert not os.path.exists(log_file_name)


@pytest.mark.parametrize("solve_external", [False, True])
def test_find_lowest_weight_xor_differential_trail_with_log(solve_external, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    fixed_values = _single_key_fixed_values()
    log_file_name = _log_file_name(speck, SEARCH_NAME, CHUFFED)
    expected_trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(
        fixed_values, solver_name=CHUFFED, solve_external=solve_external
    )
    cp = MznXorDifferentialModel(speck)
    trail, messages, best_trail = _read_log_of_search(
        lambda: cp.find_lowest_weight_xor_differential_trail(
            fixed_values, solver_name=CHUFFED, solve_external=solve_external, log=True
        ),
        log_file_name,
    )

    # the log does not change the result
    for key in ("total_weight", "components_values", "status", "solver_status", "model_type", "test_name"):
        assert trail[key] == expected_trail[key]
    assert trail["total_weight"] == "5.0"
    assert messages[0] == (
        f"{speck.id} xor_differential search by minimization s chuffed o none f key[0:64]=0 plaintext[0:32]!=0"
    )
    # chuffed reports no lower bound: there is no bounds line
    trail_messages = messages[1:-1]
    assert trail_messages
    assert all(message.startswith("TRAIL wg ") for message in trail_messages)
    weights = [float(message.split(" wg ")[1].split()[0]) for message in trail_messages]
    assert weights == sorted(weights, reverse=True)
    assert len(set(weights)) == len(weights)
    assert weights[-1] == 5.0
    output_id = speck.all_components_ids()[-1]
    plaintext = trail["components_values"]["plaintext"]["value"]
    output = trail["components_values"][output_id]["value"]
    assert trail_messages[-1].endswith(f" pt {plaintext} ct {output}")
    assert messages[-1] == f"OPTIMAL wg 5.00 (search complete) pt {plaintext} ct {output}"
    assert best_trail["total_weight"] == "5.0"
    assert best_trail["components_values"] == trail["components_values"]


def test_find_lowest_weight_xor_differential_trail_with_log_and_lower_bounds(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    log_file_name = _log_file_name(speck, SEARCH_NAME, CPSAT)
    cp = MznXorDifferentialModel(speck)
    trail, messages, best_trail = _read_log_of_search(
        lambda: cp.find_lowest_weight_xor_differential_trail(
            _single_key_fixed_values(), solver_name=CPSAT, num_of_processors=4, timelimit=600, log=True
        ),
        log_file_name,
    )

    assert trail["total_weight"] == "5.0"
    assert trail["solver_status"] == "OPTIMAL_SOLUTION"
    assert messages[0].endswith(" s cp-sat o -p 4 f key[0:64]=0 plaintext[0:32]!=0 cutoff 600s")
    assert any(message.startswith("TRAIL wg ") for message in messages)
    # each bounds line has the lower bound proved so far, and the weight of the last trail as upper bound
    bounds_messages = [message for message in messages if message.startswith("weight >= ")]
    assert bounds_messages
    lower_bounds = []
    upper_bound = None
    for message in messages[1:-1]:
        if message.startswith("TRAIL wg "):
            upper_bound = float(message.split(" wg ")[1].split()[0])
            continue
        lower, upper, gap = message.split(" | ")
        lower_bounds.append(float(lower.split(">= ")[1]))
        assert upper == f"weight <= {upper_bound:.2f}"
        assert gap == f"gap {(upper_bound - lower_bounds[-1]) / upper_bound * 100:.1f}%"
    assert lower_bounds == sorted(lower_bounds)
    assert lower_bounds[0] > 0
    assert all(bound <= 5.0 for bound in lower_bounds)
    assert messages[-1].startswith("OPTIMAL wg 5.00 (search complete) pt ")
    assert best_trail["total_weight"] == "5.0"


@pytest.mark.parametrize("solve_external", [False, True])
def test_find_lowest_weight_xor_linear_trail_with_log(solve_external, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    log_file_name = _log_file_name(speck, LINEAR_SEARCH_NAME, CHUFFED)
    expected_trail = MznXorLinearModel(speck).find_lowest_weight_xor_linear_trail(
        solver_name=CHUFFED, solve_external=solve_external
    )
    cp = MznXorLinearModel(speck)
    trail, messages, best_trail = _read_log_of_search(
        lambda: cp.find_lowest_weight_xor_linear_trail(solver_name=CHUFFED, solve_external=solve_external, log=True),
        log_file_name,
    )

    for key in ("total_weight", "components_values", "status", "solver_status", "model_type", "test_name"):
        assert trail[key] == expected_trail[key]
    assert trail["total_weight"] == "3.0"
    assert messages[0] == f"{speck.id} xor_linear search by minimization s chuffed o none f default"
    assert messages[-2].startswith("TRAIL wg 3.00 t ")
    assert messages[-1].startswith("OPTIMAL wg 3.00 (search complete) pt ")
    assert best_trail["components_values"] == trail["components_values"]


def test_find_lowest_weight_xor_differential_trail_with_log_and_time_limit(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=7)
    log_file_name = _log_file_name(speck, SEARCH_NAME, CHUFFED)
    cp = MznXorDifferentialModel(speck)
    trail, messages, best_trail = _read_log_of_search(
        lambda: cp.find_lowest_weight_xor_differential_trail(
            _single_key_fixed_values(), solver_name=CHUFFED, timelimit=3000, solve_external=True, log=True
        ),
        log_file_name,
    )

    # the lowest weight of 7 rounds is 21, which chuffed does not prove in 3 seconds
    assert trail["status"] == SATISFIABLE
    assert trail["solver_status"] == "SATISFIED"
    assert messages[0].endswith(" cutoff 3s")
    weight = float(trail["total_weight"])
    assert messages[-2].startswith(f"TRAIL wg {weight:.2f} t ")
    assert messages[-1].startswith(f"STOPPED wg {weight:.2f} (cutoff) pt ")
    assert float(best_trail["total_weight"]) == weight


def test_find_lowest_weight_xor_differential_trail_with_log_interrupted(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    log_file_name = _log_file_name(speck, SEARCH_NAME, CHUFFED)
    write_trail = MznProgressLog._write_trail

    def write_trail_then_interrupt(progress_log, solution):
        write_trail(progress_log, solution)
        raise KeyboardInterrupt

    monkeypatch.setattr(MznProgressLog, "_write_trail", write_trail_then_interrupt)
    cp = MznXorDifferentialModel(speck)
    try:
        with pytest.raises(KeyboardInterrupt):
            cp.find_lowest_weight_xor_differential_trail(
                _single_key_fixed_values(), solver_name=CHUFFED, solve_external=True, log=True
            )
        with open(log_file_name) as log_file:
            messages = _messages(log_file.read().splitlines())
        assert len(messages) == 3
        assert messages[1].startswith("TRAIL wg ")
        weight = messages[1].split(" wg ")[1].split()[0]
        assert messages[2].startswith("INTERRUPTED wc none t ")
        assert f" by SIGINT best wg {weight} pt 0x" in messages[2]
    finally:
        _remove_log_files(log_file_name)
