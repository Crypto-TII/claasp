import json
import math
import os
from os import path, remove

import pytest

from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
from claasp.cipher_modules.models.smt.solvers import YICES_EXT, Z3_EXT
from claasp.cipher_modules.models.utils import (
    all_trails_file_name,
    best_trail_file_name,
    forecast_file_name,
    integer_to_bit_list,
    linear_checker_for_block_cipher_single_key,
    set_fixed_variables,
)
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import (
    INPUT_KEY,
    INPUT_PLAINTEXT,
    OPTIMAL_SOLUTION,
    SATISFIABLE,
    SATISFIED,
    UNKNOWN,
    UNSATISFIABLE,
    XOR_LINEAR,
)


def test_branch_xor_linear_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)

    constraints = smt.branch_xor_linear_constraints()

    assert constraints[0] == "(assert (not (xor plaintext_0_o rot_0_0_0_i)))"
    assert constraints[1] == "(assert (not (xor plaintext_1_o rot_0_0_1_i)))"
    assert constraints[-2] == "(assert (not (xor xor_2_10_14_o cipher_output_2_12_30_i)))"
    assert constraints[-1] == "(assert (not (xor xor_2_10_15_o cipher_output_2_12_31_i)))"


def test_build_xor_linear_trail_model():
    speck = SpeckBlockCipher(number_of_rounds=1)
    smt = SmtXorLinearModel(speck)
    smt.build_xor_linear_trail_model()
    constraints = smt.model_constraints

    assert constraints[:2] == ["(set-option :print-success false)", "(set-logic QF_UF)"]
    assert constraints[-3:] == ["(check-sat)", "(get-model)", "(exit)"]
    assert "(declare-const plaintext_0_o Bool)" in constraints
    assert not any(variable.startswith("dummy_hw_") for variable in smt._variables_list)


def test_cipher_input_xor_linear_variables():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)
    variables = smt.cipher_input_xor_linear_variables()

    assert len(variables) == sum(speck.inputs_bit_size)
    assert variables[:2] == ["plaintext_0_o", "plaintext_1_o"]
    assert variables[-1] == "key_63_o"


def test_find_all_xor_linear_trails_with_fixed_weight():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)
    trails = smt.find_all_xor_linear_trails_with_fixed_weight(1)

    assert len(trails) == 4
    assert all(int(trail["total_weight"]) == 1 for trail in trails)
    assert trails[-1]["test_name"] == "find_all_xor_linear_trails_with_fixed_weight"


def test_find_all_xor_linear_trails_with_fixed_weight_parallel():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck, counter="parallel")
    trails = smt.find_all_xor_linear_trails_with_fixed_weight(1)

    assert len(trails) == 4
    assert all(int(trail["total_weight"]) == 1 for trail in trails)


def test_find_all_xor_linear_trails_with_weight_at_most():
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    key = set_fixed_variables(INPUT_KEY, "not_equal", list(range(16)), [0] * 16)
    trails = smt.find_all_xor_linear_trails_with_weight_at_most(0, 3, fixed_values=[key])

    assert len(trails) == 73
    assert all(trail["test_name"] == "find_all_xor_linear_trails_with_weight_at_most" for trail in trails)


def _read_all_trails_search_files(log_file_name):
    """Return the lines of the log of a search for all the trails, without timestamps, and the trails it saved."""
    try:
        with open(log_file_name) as f:
            log_lines = [line.split(" | ", 2)[2] for line in f.read().splitlines()]
        with open(all_trails_file_name(log_file_name)) as f:
            saved_trails = [json.loads(line) for line in f]
    finally:
        for file_name in (log_file_name, all_trails_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    return log_lines, saved_trails


# Goal: with log=True, each trail is written as soon as it is found: one line per run of the solver in the log and the
# whole trail on its own line of the .jsonl file. Without log, no file is written. The trails are the same.
def test_find_all_xor_linear_trails_with_fixed_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=3)
    log_file_name = f"{speck.id}__smt_find_all_xor_linear_trails_with_fixed_weight_1__{Z3_EXT}solver.log"
    trails_without_log = SmtXorLinearModel(speck).find_all_xor_linear_trails_with_fixed_weight(1)
    assert os.listdir(tmp_path) == []
    try:
        trails = SmtXorLinearModel(speck).find_all_xor_linear_trails_with_fixed_weight(1, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [trail["components_values"] for trail in trails] == [
        trail["components_values"] for trail in trails_without_log
    ]
    assert log_lines[0] == f"{speck.id} xor_linear search all trails s {Z3_EXT} o none f default wc =1"
    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == ["SAT wc =1 wg 1.00"] * 4 + ["UNSAT wc =1"]
    plaintext = trails[0]["components_values"]["plaintext"]["value"]
    ciphertext = trails[0]["components_values"]["cipher_output_2_12_o"]["value"]
    assert f" pt {plaintext} " in log_lines[1]
    assert log_lines[1].endswith(f" ct {ciphertext}")
    assert log_lines[-1] == "ALL (4 trails)"
    assert [trail["components_values"] for trail in saved_trails] == [trail["components_values"] for trail in trails]
    assert os.listdir(tmp_path) == []


def test_find_all_xor_linear_trails_with_weight_at_most_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
    key = set_fixed_variables(INPUT_KEY, "not_equal", list(range(16)), [0] * 16)
    log_file_name = f"{speck.id}__smt_find_all_xor_linear_trails_with_weight_at_most_3_min_weight_0__{Z3_EXT}solver.log"
    try:
        trails = SmtXorLinearModel(speck).find_all_xor_linear_trails_with_weight_at_most(
            0, 3, fixed_values=[key], log=True
        )
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert len(trails) == 73
    assert log_lines[0].endswith(" o none f key[0:16]!=0 wc >=0 <=3")
    # one log for all the weights, each followed by the run finding no other trail of that weight
    expected_runs = []
    for weight in range(4):
        number_of_trails = sum(1 for trail in trails if trail["total_weight"] == weight)
        expected_runs += [f"SAT wc ={weight} wg {weight}.00"] * number_of_trails + [f"UNSAT wc ={weight}"]
    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == expected_runs
    assert log_lines[-1] == "ALL (73 trails)"
    assert [trail["components_values"] for trail in saved_trails] == [trail["components_values"] for trail in trails]


def test_find_lowest_weight_xor_linear_trail():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    trail = smt.find_lowest_weight_xor_linear_trail()

    assert trail["total_weight"] == 3.0
    assert trail["test_name"] == "find_lowest_weight_xor_linear_trail"
    input_mask = bin(int(trail["components_values"][INPUT_PLAINTEXT]["value"], 16))[2:].zfill(32)
    output_mask = bin(int(trail["components_values"]["cipher_output_3_12_o"]["value"], 16))[2:].zfill(32)

    corr = linear_checker_for_block_cipher_single_key(
        speck,
        input_mask,
        output_mask,
        number_of_samples=2**14,
        block_size=32,
        key_size=64,
        fixed_key=0,
        seed=None,
    )
    empirical_weight = abs(math.log(abs(corr), 2)) if corr != 0 else float("inf")
    theoretical_weight = float(trail["total_weight"])
    assert math.isfinite(empirical_weight)
    # With only 2**14 samples this is noisy; enforce a soft upper bound vs. theory.
    assert empirical_weight <= theoretical_weight + 2.0


def test_find_lowest_weight_xor_linear_trail_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    lowest_weight = 3
    log_file_name = f"{speck.id}__smt_find_lowest_weight_xor_linear_trail_from_below__{Z3_EXT}solver.log"
    try:
        trail = smt.find_lowest_weight_xor_linear_trail(log=True)
        with open(log_file_name) as f:
            log_content = f.read()
        forecast_left = path.exists(forecast_file_name(log_file_name))
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()

    # a line describing the search, one line per searched weight, then the conclusion
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} xor_linear search from below s {Z3_EXT} o none f default"
    )
    steps = [line.split(" | ")[2] for line in log_lines[1:-1]]
    # every weight from 0 to lowest_weight - 1, and only those, is reported as UNSATISFIABLE, in order
    assert [step.split(" ")[:3] for step in steps] == [
        ["UNSAT", "wc", f"<={weight}"] for weight in range(0, lowest_weight)
    ] + [["SAT", "wc", f"<={lowest_weight}"]]
    # the expected time of the next weight follows every UNSATISFIABLE step except the first one
    assert [" next <=" in step for step in steps] == [False] + [True] * (lowest_weight - 0 - 1) + [False]
    assert f" wg {lowest_weight}.00 t " in steps[-1]

    # the conclusion proves the lowest weight and gives the returned trail
    plaintext = trail["components_values"]["plaintext"]["value"]
    assert log_lines[-1].split(" | ")[2].startswith(
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} "
    )
    # the estimates of the next weights are removed when the search ends
    assert not forecast_left


def test_find_one_xor_linear_trail():
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    trail = smt.find_one_xor_linear_trail()

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r4"
    assert trail["model_type"] == XOR_LINEAR
    assert trail["solver_name"] == Z3_EXT
    assert trail["status"] == SATISFIABLE
    assert trail["test_name"] == "find_one_xor_linear_trail"
    assert int(trail["components_values"]["modadd_0_1_i"]["value"], 16) >= 0
    assert trail["components_values"]["modadd_0_1_i"]["weight"] == 0
    assert trail["components_values"]["modadd_0_1_i"]["sign"] == 1
    assert int(trail["components_values"]["xor_0_4_o"]["value"], 16) >= 0
    assert trail["components_values"]["xor_0_4_o"]["weight"] == 0
    assert trail["components_values"]["xor_0_4_o"]["sign"] == 1


def test_find_one_xor_linear_trail_with_fixed_weight():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)
    result = smt.find_one_xor_linear_trail(lower_bound=7, upper_bound=7)

    assert result["total_weight"] == 7.0


def test_find_one_xor_linear_trail_with_wrong_bounds():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)

    with pytest.raises(ValueError, match="lower_bound must be <= upper_bound"):
        smt.find_one_xor_linear_trail(lower_bound=8, upper_bound=7)

    smt = SmtXorLinearModel(speck, counter="parallel")

    with pytest.raises(ValueError, match="No search allowed using different bounds and parallel counter."):
        smt.find_one_xor_linear_trail(lower_bound=6, upper_bound=7)


def test_fix_variables_value_xor_linear_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)
    fixed_variables = [
        {
            "component_id": "plaintext",
            "constraint_type": "equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 0, 1, 1],
        },
        {
            "component_id": "ciphertext",
            "constraint_type": "not_equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 1, 1, 0],
        },
    ]
    constraints = smt.fix_variables_value_xor_linear_constraints(fixed_variables)

    assert constraints == [
        "(assert plaintext_0_o)",
        "(assert (not plaintext_1_o))",
        "(assert plaintext_2_o)",
        "(assert plaintext_3_o)",
        "(assert (or (not ciphertext_0_o) (not ciphertext_1_o) (not ciphertext_2_o) ciphertext_3_o))",
    ]

    fixed_variables = [set_fixed_variables(INPUT_PLAINTEXT, "equal", range(4), integer_to_bit_list(5, 4, "big"))]
    assert smt.fix_variables_value_xor_linear_constraints(fixed_variables) == [
        "(assert (not plaintext_0_o))",
        "(assert plaintext_1_o)",
        "(assert (not plaintext_2_o))",
        "(assert plaintext_3_o)",
    ]


def test_fix_variables_value_xor_linear_constraints_with_wrong_constraint_type():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)
    fixed_variables = [set_fixed_variables(INPUT_PLAINTEXT, "equal", range(4), integer_to_bit_list(5, 4, "big"))]
    fixed_variables[0]["constraint_type"] = "lesser"

    with pytest.raises(ValueError, match="constraint type not defined or misspelled."):
        smt.fix_variables_value_xor_linear_constraints(fixed_variables)


def test_weight_xor_linear_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorLinearModel(speck)
    smt.build_xor_linear_trail_model()

    assert smt.weight_xor_linear_constraints(7) == smt.weight_constraints(7)


def test_find_lowest_weight_xor_linear_trail_from_above():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    trail = smt.find_lowest_weight_xor_linear_trail(solver_name=Z3_EXT, search_from="above")

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 3.0
    assert trail["test_name"] == "find_lowest_weight_xor_linear_trail"
    # start_weight is an upper bound for the lowest weight
    trail = smt.find_lowest_weight_xor_linear_trail(solver_name=Z3_EXT, search_from="above", start_weight=6)
    assert trail["total_weight"] == 3.0
    trail = smt.find_lowest_weight_xor_linear_trail(solver_name=Z3_EXT, search_from="above", start_weight=2)
    assert trail["status"] == UNSATISFIABLE


def test_find_lowest_weight_xor_linear_trail_from_above_with_yices():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    trail = smt.find_lowest_weight_xor_linear_trail(solver_name=YICES_EXT, search_from="above")

    assert trail["solver_name"] == YICES_EXT
    assert trail["total_weight"] == 3.0


def test_find_lowest_weight_xor_linear_trail_with_wrong_search_from():
    smt = SmtXorLinearModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="search_from"):
        smt.find_lowest_weight_xor_linear_trail(solver_name=Z3_EXT, search_from="middle")


def test_find_lowest_weight_xor_linear_trail_from_above_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    lowest_weight = 3
    log_file_name = f"{speck.id}__smt_find_lowest_weight_xor_linear_trail_from_above__{Z3_EXT}solver.log"
    try:
        trail = smt.find_lowest_weight_xor_linear_trail(solver_name=Z3_EXT, search_from="above", log=True)
        with open(log_file_name) as f:
            log_content = f.read()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()
    assert log_lines[0].endswith(f" | 0:00:00 | {speck.id} xor_linear search from above s {Z3_EXT} o none f default")
    unsat_lines = [line for line in log_lines if " | UNSAT " in line]
    assert len(unsat_lines) == 1
    assert f" | UNSAT wc <={lowest_weight - 1} t " in unsat_lines[0]
    assert log_lines[-2] == unsat_lines[0]
    assert " | SAT wc " in log_lines[-3]
    assert f" wg {lowest_weight}.00 t " in log_lines[-3]
    plaintext = trail["components_values"]["plaintext"]["value"]
    ciphertext = trail["components_values"]["cipher_output_3_12_o"]["value"]
    # the input, the key masks and the output mask of the trail come last
    assert f" pt {plaintext} " in log_lines[-3]
    assert log_lines[-3].endswith(f" ct {ciphertext}")
    conclusion = log_lines[-1].split(" | ")[2]
    assert conclusion.startswith(f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} ")
    assert conclusion.endswith(f" ct {ciphertext}")


# Goal: the search stops as soon as it finds a trail of weight at most end_weight. With end_weight 0, it is the search
# from above of find_lowest_weight_xor_linear_trail, tested with it.
def test_find_xor_linear_trail_down_to_weight():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    smt = SmtXorLinearModel(speck)

    trail = smt.find_xor_linear_trail_down_to_weight(6, solver_name=Z3_EXT)
    assert trail["status"] == SATISFIABLE
    assert 3 <= trail["total_weight"] <= 6
    assert trail["test_name"] == "find_xor_linear_trail_down_to_weight"
    # no trail of weight at most start_weight
    trail = smt.find_xor_linear_trail_down_to_weight(0, solver_name=Z3_EXT, start_weight=2)
    assert (trail["status"], trail["total_weight"]) == (UNSATISFIABLE, None)


def test_find_xor_linear_trail_down_to_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    log_file_name = f"{speck.id}__smt_find_xor_linear_trail_down_to_weight_6__{Z3_EXT}solver.log"
    try:
        trail = smt.find_xor_linear_trail_down_to_weight(6, solver_name=Z3_EXT, start_weight=10, log=True)
        with open(log_file_name) as f:
            lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert lines[0].endswith(f" xor_linear search from above s {Z3_EXT} o none f default start 10 end 6")
    assert lines[1].split(" | ")[2].startswith("SAT wc <=10 wg ")
    assert lines[-1].split(" | ")[2].startswith(f"END wg {trail['total_weight']:.2f} (<= end 6) pt ")


def test_find_xor_linear_trail_down_to_weight_with_parallel_counter():
    smt = SmtXorLinearModel(SpeckBlockCipher(number_of_rounds=2), counter="parallel")
    with pytest.raises(ValueError, match="parallel counter"):
        smt.find_xor_linear_trail_down_to_weight(0, solver_name=Z3_EXT)


def _cut_off_at_call(monkeypatch, model, call):
    """
    Make the ``call``-th call of ``model.solve`` (counted from 1) give a run cut off: UNKNOWN, with the unknown_reason
    "timeout" and no trail. Return the list of the keyword arguments of every call.
    """
    solve = model.solve
    calls = []

    def solve_cut_off(*args, **kwargs):
        calls.append(kwargs)
        solution = solve(*args, **kwargs)
        if len(calls) == call:
            solution.update(status=UNKNOWN, unknown_reason="timeout", components_values={}, total_weight=None)
        return solution

    monkeypatch.setattr(model, "solve", solve_cut_off)
    return calls


# Goal: with a cut-off time long enough, the search is the exact search from above and proves the lowest weight; when
# a run is cut off, it returns the best trail found, not proved to have the lowest weight.
def test_search_xor_linear_trail_down_to_weight(monkeypatch):
    smt = SmtXorLinearModel(SpeckBlockCipher(number_of_rounds=4))
    trail = smt.search_xor_linear_trail_down_to_weight(0, 60, solver_name=Z3_EXT)
    assert (trail["status"], trail["solver_status"], trail["total_weight"]) == (SATISFIABLE, OPTIMAL_SOLUTION, 3.0)
    assert trail["test_name"] == "search_xor_linear_trail_down_to_weight"

    calls = _cut_off_at_call(monkeypatch, smt, 2)
    trail = smt.search_xor_linear_trail_down_to_weight(0, 60, solver_name=Z3_EXT, start_weight=10)
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert 3 <= trail["total_weight"] <= 10
    assert len(calls) == 2
    assert all(kwargs["timeout_in_seconds"] == 60 and kwargs["allow_unknown"] for kwargs in calls)


def test_search_xor_linear_trail_down_to_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorLinearModel(speck)
    log_file_name = (
        f"{speck.id}__smt_search_xor_linear_trail_down_to_weight_0_timeout_per_run_60__{Z3_EXT}solver.log"
    )
    try:
        trail = smt.search_xor_linear_trail_down_to_weight(0, 60, solver_name=Z3_EXT, log=True)
        with open(log_file_name) as f:
            lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["solver_status"] == OPTIMAL_SOLUTION
    assert lines[0].endswith(f" xor_linear search from above s {Z3_EXT} o none f default cutoff 60s")
    assert lines[-1].split(" | ")[2].startswith(f"OPTIMAL wg {trail['total_weight']:.2f} (no trail <=2) pt ")
