import json
import os
import shutil
from os import path, remove

import pytest

from claasp.cipher import Cipher
from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
from claasp.cipher_modules.models.smt.solvers import MATHSAT_EXT, YICES_EXT, Z3_EXT
from claasp.cipher_modules.models.solver_errors import SolverCrashedError, SolverInconclusiveError
from claasp.cipher_modules.models.utils import (
    all_trails_file_name,
    best_trail_file_name,
    forecast_file_name,
    integer_to_bit_list,
    set_fixed_variables,
)
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.rc5_block_cipher import RC5BlockCipher
from claasp.ciphers.single_component_ciphers.fsr_cipher import FsrCipher
from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
from claasp.name_mappings import (
    INPUT_KEY,
    INPUT_PLAINTEXT,
    OPTIMAL_SOLUTION,
    SATISFIABLE,
    SATISFIED,
    UNKNOWN,
    UNSATISFIABLE,
    XOR_DIFFERENTIAL,
)

requires_mathsat = pytest.mark.skipif(shutil.which("mathsat") is None, reason="MathSAT not available in PATH")

speck_5rounds = SpeckBlockCipher(number_of_rounds=5)


def test_build_xor_differential_trail_model():
    speck = SpeckBlockCipher(number_of_rounds=1)
    smt = SmtXorDifferentialModel(speck)
    smt.build_xor_differential_trail_model()
    constraints = smt.model_constraints

    assert constraints[:2] == ["(set-option :print-success false)", "(set-logic QF_UF)"]
    assert constraints[-3:] == ["(check-sat)", "(get-model)", "(exit)"]
    assert "(declare-const plaintext_0 Bool)" in constraints
    assert not any(variable.startswith("dummy_hw_") for variable in smt._variables_list)


@pytest.mark.parametrize(
    "cipher, unsupported",
    [
        (RC5BlockCipher(number_of_rounds=1), "var_rot"),
        (FsrCipher(register_size=2, description=[[[2, [[0]]]], 1]), "fsr_0_0"),
    ],
)
def test_build_xor_differential_model_refuses_unsupported_components(cipher, unsupported):
    """Do not return an underconstrained model after an unsupported operation."""
    model = SmtXorDifferentialModel(cipher)
    with pytest.raises(NotImplementedError, match=unsupported):
        model.build_xor_differential_trail_model()


def test_find_all_xor_differential_trails_with_fixed_weight():
    smt = SmtXorDifferentialModel(speck_5rounds)
    trails = smt.find_all_xor_differential_trails_with_fixed_weight(9)

    assert len(trails) == 2
    assert all(int(trail["total_weight"]) == 9 for trail in trails)
    assert trails[-1]["test_name"] == "find_all_xor_differential_trails_with_fixed_weight"


def test_find_all_xor_differential_trails_with_fixed_weight_parallel():
    smt = SmtXorDifferentialModel(speck_5rounds, counter="parallel")
    trails = smt.find_all_xor_differential_trails_with_fixed_weight(9)

    assert len(trails) == 2
    assert all(int(trail["total_weight"]) == 9 for trail in trails)


def test_find_all_xor_differential_trails_with_weight_at_most():
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck)
    trails = smt.find_all_xor_differential_trails_with_weight_at_most(10, 9)

    assert len(trails) == 28
    assert all(trail["test_name"] == "find_all_xor_differential_trails_with_weight_at_most" for trail in trails)


def test_find_all_xor_differential_trails_with_weight_at_most_accepts_default_min_weight_and_no_crash():
    """Test that single-argument call finds all trails 'at most' that weight (min_weight=0 by default)."""
    cipher = SboxCipher(bit_size=3, lookup_table=[0, 1, 2, 3, 4, 5, 6, 7])
    smt = SmtXorDifferentialModel(cipher)

    # Single-arg call: find all trails "at most 1 weight" → [0, 1]
    trails_default_range = smt.find_all_xor_differential_trails_with_weight_at_most(1)
    assert len(trails_default_range) == 7
    assert all(float(t["total_weight"]) == 0.0 for t in trails_default_range)

    # Two-arg call: find all trails with weight in [0, 17]
    trails = smt.find_all_xor_differential_trails_with_weight_at_most(17, 0)
    assert len(trails) == 7
    assert all(float(t["total_weight"]) == 0.0 for t in trails)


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
def test_find_all_xor_differential_trails_with_fixed_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    log_file_name = f"{speck.id}__smt_find_all_xor_differential_trails_with_fixed_weight_9__{Z3_EXT}solver.log"
    trails_without_log = SmtXorDifferentialModel(speck).find_all_xor_differential_trails_with_fixed_weight(9)
    assert os.listdir(tmp_path) == []
    try:
        trails = SmtXorDifferentialModel(speck).find_all_xor_differential_trails_with_fixed_weight(9, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [trail["components_values"] for trail in trails] == [
        trail["components_values"] for trail in trails_without_log
    ]
    assert log_lines[0] == f"{speck.id} xor_differential search all trails s {Z3_EXT} o none f default wc =9"
    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == ["SAT wc =9 wg 9.00"] * 2 + ["UNSAT wc =9"]
    plaintext = trails[0]["components_values"]["plaintext"]["value"]
    ciphertext = trails[0]["components_values"]["cipher_output_4_12"]["value"]
    assert log_lines[1].endswith(f" pt {plaintext} ct {ciphertext}")
    assert log_lines[-1] == "ALL (2 trails)"
    assert [trail["components_values"] for trail in saved_trails] == [trail["components_values"] for trail in trails]
    assert os.listdir(tmp_path) == []


# Goal: with the sequential counter, all the trails are searched in a single model, so each run of the solver searches
# the whole interval and only the last one is UNSAT; with the parallel counter, the weights are searched in turn. The
# trails are returned sorted by weight, while the .jsonl file holds them in the order they were found.
@pytest.mark.parametrize(
    "counter, expected_steps",
    [
        ("sequential", ["SAT wc >=9 <=10"] * 28 + ["UNSAT wc >=9 <=10"]),
        ("parallel", ["SAT wc =9"] * 2 + ["UNSAT wc =9"] + ["SAT wc =10"] * 26 + ["UNSAT wc =10"]),
    ],
)
def test_find_all_xor_differential_trails_with_weight_at_most_with_log(tmp_path, monkeypatch, counter, expected_steps):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    log_file_name = (
        f"{speck.id}__smt_find_all_xor_differential_trails_with_weight_at_most_10_min_weight_9__{Z3_EXT}solver.log"
    )
    smt = SmtXorDifferentialModel(speck, counter=counter)
    try:
        trails = smt.find_all_xor_differential_trails_with_weight_at_most(10, 9, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [trail["total_weight"] for trail in trails] == [9.0] * 2 + [10.0] * 26
    assert log_lines[0].endswith(" o none f default wc >=9 <=10")
    assert [line.split(" wg ")[0].split(" t ")[0] for line in log_lines[1:-1]] == expected_steps
    assert log_lines[-1] == "ALL (28 trails)"
    assert _sorted_trails(saved_trails) == _sorted_trails(trails)


def _sorted_trails(trails):
    """Return the values of the components of ``trails``, as JSON, sorted: the trails regardless of their order."""
    return sorted(json.dumps(trail["components_values"], sort_keys=True) for trail in trails)


# Goal: both counters find the same trails, also from the default min_weight=0, where the sequential counter needs a
# single model and the parallel counter one model per weight, the first ones having no trail.
def test_find_all_xor_differential_trails_with_weight_at_most_finds_the_same_trails_with_both_counters():
    trails_by_counter = {}
    for counter in ("sequential", "parallel"):
        smt = SmtXorDifferentialModel(speck_5rounds, counter=counter)
        trails_by_counter[counter] = smt.find_all_xor_differential_trails_with_weight_at_most(10)

    for trails in trails_by_counter.values():
        assert [trail["total_weight"] for trail in trails] == [9.0] * 2 + [10.0] * 26
        assert all(trail["test_name"] == "find_all_xor_differential_trails_with_weight_at_most" for trail in trails)
    assert _sorted_trails(trails_by_counter["sequential"]) == _sorted_trails(trails_by_counter["parallel"])


# Goal: when a search for all the trails is interrupted by Ctrl+C, the trails found are saved and the log says how many.
def test_find_all_xor_differential_trails_with_fixed_weight_interrupted(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck)
    log_file_name = f"{speck.id}__smt_find_all_xor_differential_trails_with_fixed_weight_9__{Z3_EXT}solver.log"
    _interrupt_solve_at_call(smt, monkeypatch, 3, KeyboardInterrupt())
    try:
        with pytest.raises(KeyboardInterrupt):
            smt.find_all_xor_differential_trails_with_fixed_weight(9, log=True)
    finally:
        log_lines, saved_trails = _read_all_trails_search_files(log_file_name)

    assert [line.split(" t ")[0] for line in log_lines[1:-1]] == ["SAT wc =9 wg 9.00"] * 2
    assert log_lines[-1].startswith("INTERRUPTED wc =9 t ")
    assert log_lines[-1].endswith(" by SIGINT found 2 trails")
    assert [trail["total_weight"] for trail in saved_trails] == [9.0, 9.0]


def test_find_lowest_weight_xor_differential_trail():
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck)
    trail = smt.find_lowest_weight_xor_differential_trail()

    assert trail["total_weight"] == 9.0
    assert trail["test_name"] == "find_lowest_weight_xor_differential_trail"


def test_find_lowest_weight_xor_differential_trail_parallel():
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck, counter="parallel")
    trail = smt.find_lowest_weight_xor_differential_trail()

    assert int(trail["total_weight"]) == 9


def test_find_lowest_weight_xor_differential_trail_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorDifferentialModel(speck)
    start_weight = 2
    lowest_weight = 5
    log_file_name = f"{speck.id}__smt_find_lowest_weight_xor_differential_trail_from_below__{Z3_EXT}solver.log"
    try:
        trail = smt.find_lowest_weight_xor_differential_trail(start_weight=start_weight, log=True)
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
        f" | 0:00:00 | {speck.id} xor_differential search from below s {Z3_EXT} o none f default start {start_weight}"
    )
    steps = [line.split(" | ")[2] for line in log_lines[1:-1]]
    # every weight from start_weight to lowest_weight - 1, and only those, is reported as UNSATISFIABLE, in order
    assert [step.split(" ")[:3] for step in steps] == [
        ["UNSAT", "wc", f"<={weight}"] for weight in range(start_weight, lowest_weight)
    ] + [["SAT", "wc", f"<={lowest_weight}"]]
    # the expected time of the next weight follows every UNSATISFIABLE step except the first one
    assert [" next <=" in step for step in steps] == [False] + [True] * (lowest_weight - start_weight - 1) + [False]
    assert f" wg {lowest_weight}.00 t " in steps[-1]

    # the conclusion proves the lowest weight and gives the returned trail
    plaintext = trail["components_values"]["plaintext"]["value"]
    assert log_lines[-1].split(" | ")[2].startswith(
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} "
    )
    # the estimates of the next weights are removed when the search ends
    assert not forecast_left


def test_find_one_xor_differential_trail():
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="not_equal",
        bit_positions=range(32),
        bit_values=(0,) * 32,
    )
    trail = smt.find_one_xor_differential_trail(fixed_values=[plaintext])

    assert str(trail["cipher"]) == "speck_p32_k64_o32_r5"
    assert trail["model_type"] == XOR_DIFFERENTIAL
    assert trail["solver_name"] == Z3_EXT
    assert trail["status"] == SATISFIABLE
    assert trail["test_name"] == "find_one_xor_differential_trail"
    assert int(trail["components_values"]["intermediate_output_0_6"]["value"], 16) >= 0
    assert trail["components_values"]["intermediate_output_0_6"]["weight"] == 0
    assert int(trail["components_values"]["cipher_output_4_12"]["value"], 16) >= 0
    assert trail["components_values"]["cipher_output_4_12"]["weight"] == 0


@pytest.mark.parametrize("solver_name", [pytest.param(MATHSAT_EXT, marks=requires_mathsat), YICES_EXT])
def test_find_one_xor_differential_trail_with_other_solvers(solver_name):
    smt = SmtXorDifferentialModel(speck_5rounds)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="not_equal",
        bit_positions=range(32),
        bit_values=(0,) * 32,
    )
    # a tight upper bound keeps MathSAT and Yices fast: with the default one (32) they take minutes
    trail = smt.find_one_xor_differential_trail(fixed_values=[plaintext], upper_bound=9, solver_name=solver_name)

    assert trail["solver_name"] == solver_name
    assert trail["status"] == SATISFIABLE
    assert int(trail["total_weight"]) <= 9


def test_find_one_xor_differential_trail_with_fixed_weight():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorDifferentialModel(speck)
    result = smt.find_one_xor_differential_trail(lower_bound=3, upper_bound=3)

    assert int(result["total_weight"]) == 3


def test_find_one_xor_differential_trail_with_fixed_weight_parallel():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorDifferentialModel(speck, counter="parallel")
    result = smt.find_one_xor_differential_trail(lower_bound=3, upper_bound=3)

    assert int(result["total_weight"]) == 3


def test_find_one_xor_differential_trail_with_wrong_bounds():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorDifferentialModel(speck)

    with pytest.raises(ValueError, match="lower_bound must be <= upper_bound"):
        smt.find_one_xor_differential_trail(lower_bound=4, upper_bound=3)

    smt = SmtXorDifferentialModel(speck, counter="parallel")

    with pytest.raises(ValueError, match="No search allowed using different bounds and parallel counter."):
        smt.find_one_xor_differential_trail(lower_bound=2, upper_bound=3)


@requires_mathsat
def test_build_xor_differential_trail_model_fixed_weight_and_mathsat():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorDifferentialModel(speck)
    smt.build_xor_differential_trail_model(3)
    result = smt.solve(XOR_DIFFERENTIAL, solver_name=MATHSAT_EXT)

    assert result["status"] == SATISFIABLE
    assert int(result["total_weight"]) == 3


def test_get_operands():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorDifferentialModel(speck)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="equal", bit_positions=range(32), bit_values=(0,) * 31 + (1,)
    )
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )
    trail = smt.find_one_xor_differential_trail(fixed_values=[plaintext, key])
    operands = smt.get_operands(trail)

    assert len(operands) == sum(speck.inputs_bit_size)
    assert operands[:2] == ["plaintext_0", "plaintext_1"]
    assert operands[31] == "(not plaintext_31)"
    assert operands[-1] == "key_63"

def _answer_unknown_at_call(monkeypatch, model, call):
    """Make the ``call``-th call of ``model.solve`` (counted from 1) give a solver answer UNKNOWN, with no trail."""
    solve = model.solve
    calls = []

    def solve_answering_unknown(*args, **kwargs):
        calls.append(None)
        solution = solve(*args, **kwargs)
        if len(calls) == call:
            solution.update(status="UNKNOWN", components_values={}, total_weight=None)
        return solution

    monkeypatch.setattr(model, "solve", solve_answering_unknown)


@pytest.mark.parametrize("solver_name", [Z3_EXT, YICES_EXT])
@pytest.mark.parametrize(
    "search, call",
    [
        (lambda smt, solver_name: smt.find_lowest_weight_xor_differential_trail(solver_name=solver_name), 1),
        (
            lambda smt, solver_name: smt.find_lowest_weight_xor_differential_trail(
                solver_name=solver_name, search_from="above"
            ),
            2,
        ),
        (lambda smt, solver: smt.find_all_xor_differential_trails_with_fixed_weight(3, solver_name=solver), 2),
    ],
    ids=["lowest weight", "lowest weight from above", "all with fixed weight"],
)
def test_exact_search_with_a_solver_answering_unknown(monkeypatch, search, call, solver_name):
    """
    Goal: an exact search raises when the solver answers neither SATISFIABLE nor UNSATISFIABLE.

    Method: a solver answer UNKNOWN has no weight, like UNSATISFIABLE. Read as UNSATISFIABLE, the search for the lowest
    weight went on to the next weight, the search from above returned the previous trail as the best, and the search
    for all the trails stopped early.
    """
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=3))
    _answer_unknown_at_call(monkeypatch, smt, call)
    with pytest.raises(SolverInconclusiveError, match="answered 'UNKNOWN', neither SATISFIABLE nor UNSATISFIABLE"):
        search(smt, solver_name)


def test_find_lowest_weight_xor_differential_trail_from_above():
    smt = SmtXorDifferentialModel(speck_5rounds)
    trail = smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="above")

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == 9.0
    assert trail["test_name"] == "find_lowest_weight_xor_differential_trail"

    # start_weight is an upper bound for the lowest weight
    trail = smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="above", start_weight=12)
    assert trail["total_weight"] == 9.0
    trail = smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="above", start_weight=9)
    assert trail["total_weight"] == 9.0
    trail = smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="above", start_weight=8)
    assert trail["status"] == UNSATISFIABLE
    assert trail["total_weight"] is None


@pytest.mark.parametrize("solver_name", [pytest.param(MATHSAT_EXT, marks=requires_mathsat), YICES_EXT])
def test_find_lowest_weight_xor_differential_trail_from_above_with_other_solvers(solver_name):
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=4))
    trail = smt.find_lowest_weight_xor_differential_trail(solver_name=solver_name, search_from="above")

    assert trail["solver_name"] == solver_name
    assert trail["total_weight"] == 5.0


def test_find_lowest_weight_xor_differential_trail_with_wrong_search_from():
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="search_from"):
        smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="middle")


def test_find_lowest_weight_xor_differential_trail_from_above_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorDifferentialModel(speck)
    lowest_weight = 5
    log_file_name = f"{speck.id}__smt_find_lowest_weight_xor_differential_trail_from_above__{Z3_EXT}solver.log"
    try:
        trail = smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="above", log=True)
        with open(log_file_name) as f:
            log_content = f.read()
        with open(best_trail_file_name(log_file_name)) as f:
            saved_trail = json.load(f)
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] == lowest_weight
    log_lines = log_content.splitlines()

    # a line describing the search, then one line per searched weight bound, then the conclusion
    assert log_lines[0].endswith(
        f" | 0:00:00 | {speck.id} xor_differential search from above s {Z3_EXT} o none f default"
    )
    steps = [line.split(" | ")[2].split(" ") for line in log_lines[1:-1]]

    # only the last search is UNSATISFIABLE, and it proves the lower bound
    assert [step[0] for step in steps] == ["SAT"] * (len(steps) - 1) + ["UNSAT"]

    # the first search has no weight bound, then the bound decreases strictly, down to lowest_weight - 1
    assert steps[0][1:3] == ["wc", "none"]
    searched_weights = [int(step[2].removeprefix("<=")) for step in steps[1:]]
    assert searched_weights == sorted(searched_weights, reverse=True)
    assert len(set(searched_weights)) == len(searched_weights)
    assert searched_weights[-1] == lowest_weight - 1

    # every SATISFIABLE search logs a trail lighter than the previous one, the last one being the returned trail
    weights = [float(step[step.index("wg") + 1]) for step in steps[:-1]]
    assert weights == sorted(weights, reverse=True)
    assert weights[-1] == trail["total_weight"]
    plaintext = trail["components_values"]["plaintext"]["value"]
    ciphertext = trail["components_values"]["cipher_output_3_12"]["value"]
    # the input and output of the trail come last; single-key setting: the key is not written
    assert log_lines[-3].endswith(f" pt {plaintext} ct {ciphertext}")
    assert log_lines[-1].split(" | ")[2] == (
        f"OPTIMAL wg {lowest_weight}.00 (no trail <={lowest_weight - 1}) pt {plaintext} ct {ciphertext}"
    )
    # the best trail found is saved in its own file
    assert saved_trail["total_weight"] == trail["total_weight"]
    assert saved_trail["components_values"] == trail["components_values"]


# Goal: the search stops as soon as it finds a trail of weight at most end_weight. With end_weight 0, it is the search
# from above of find_lowest_weight_xor_differential_trail, tested with it.
def test_find_xor_differential_trail_down_to_weight():
    smt = SmtXorDifferentialModel(speck_5rounds)

    trail = smt.find_xor_differential_trail_down_to_weight(12, solver_name=Z3_EXT)
    assert trail["status"] == SATISFIABLE
    assert 9 <= trail["total_weight"] <= 12
    assert trail["test_name"] == "find_xor_differential_trail_down_to_weight"

    # the first trail, of weight at most start_weight, is enough
    trail = smt.find_xor_differential_trail_down_to_weight(9, solver_name=Z3_EXT, start_weight=9)
    assert trail["total_weight"] == 9.0


def test_find_xor_differential_trail_down_to_weight_with_log(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck)
    log_file_names = [
        f"{speck.id}__smt_find_xor_differential_trail_down_to_weight_{end_weight}__{Z3_EXT}solver.log"
        for end_weight in (12, 5)
    ]
    try:
        # the search stops at a trail of weight at most the end weight
        trail = smt.find_xor_differential_trail_down_to_weight(12, solver_name=Z3_EXT, start_weight=20, log=True)
        # no trail of weight at most start_weight
        unsat_trail = smt.find_xor_differential_trail_down_to_weight(5, solver_name=Z3_EXT, start_weight=8, log=True)
        log_contents = []
        for log_file_name in log_file_names:
            with open(log_file_name) as f:
                log_contents.append(f.read().splitlines())
    finally:
        for log_file_name in log_file_names:
            for file_name in (log_file_name, best_trail_file_name(log_file_name)):
                if path.exists(file_name):
                    remove(file_name)

    end_lines, unsat_lines = log_contents
    assert end_lines[0].endswith(" o none f default start 20 end 12")
    assert end_lines[-1].split(" | ")[2].startswith(f"END wg {trail['total_weight']:.2f} (<= end 12) pt ")
    assert unsat_trail["total_weight"] is None
    assert unsat_lines[0].endswith(" o none f default start 8 end 5")
    assert unsat_lines[1].split(" | ")[2].startswith("UNSAT wc <=8 t ")
    assert unsat_lines[2].split(" | ")[2] == "UNSAT (no trail <=8)"
    assert len(unsat_lines) == 3


def _interrupt_solve_at_call(smt, monkeypatch, call_to_interrupt, exception):
    """Make the ``call_to_interrupt``-th call of ``smt.solve`` raise ``exception``, e.g. KeyboardInterrupt as Ctrl+C."""
    solve = smt.solve
    calls = []

    def interrupted_solve(*args, **kwargs):
        calls.append(None)
        if len(calls) == call_to_interrupt:
            raise exception
        return solve(*args, **kwargs)

    monkeypatch.setattr(smt, "solve", interrupted_solve)


# Goal: when a search is interrupted by Ctrl+C or fails by an exception (e.g. from a solver that crashed), the log keeps
# the steps completed and ends with a line saying so, with what the search had established.
@pytest.mark.parametrize(
    "error, outcome, cause, message_end",
    [
        pytest.param(KeyboardInterrupt(), "INTERRUPTED", "SIGINT", "", id="ctrl-c"),
        pytest.param(
            RuntimeError("the solver crashed"), "FAILED", "RuntimeError", " | the solver crashed", id="solver-crash"
        ),
    ],
)
@pytest.mark.parametrize("search_from", ["below", "above"])
def test_find_lowest_weight_xor_differential_trail_interrupted_or_failing(
    tmp_path, monkeypatch, search_from, error, outcome, cause, message_end
):
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtXorDifferentialModel(speck)
    log_file_name = f"{speck.id}__smt_find_lowest_weight_xor_differential_trail_from_{search_from}__{Z3_EXT}solver.log"
    _interrupt_solve_at_call(smt, monkeypatch, 3, error)
    try:
        with pytest.raises(type(error)):
            smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, log=True, search_from=search_from)
        with open(log_file_name) as f:
            log_lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, forecast_file_name(log_file_name), best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    # the header, the two steps completed, then the step that was interrupted with what the search established
    assert len(log_lines) == 4
    last_line = log_lines[-1].split(" | ", 2)[2]
    if search_from == "below":
        assert last_line.startswith(f"{outcome} wc <=2 t ")
        assert last_line.endswith(f" by {cause} no trail <=1{message_end}")
    else:
        best_weight = float(log_lines[2].split(" wg ")[1].split(" ")[0])
        best_trail = log_lines[2].split(" pt ")[1]
        assert last_line.startswith(f"{outcome} wc <={int(best_weight) - 1} t ")
        assert last_line.endswith(f" by {cause} best wg {best_weight:.2f} pt {best_trail}{message_end}")


def test_find_xor_differential_trail_down_to_weight_with_wrong_weights():
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
    with pytest.raises(ValueError, match="end_weight"):
        smt.find_xor_differential_trail_down_to_weight(-1, solver_name=Z3_EXT)
    with pytest.raises(ValueError, match="start_weight"):
        smt.find_xor_differential_trail_down_to_weight(5, solver_name=Z3_EXT, start_weight=4)


def test_find_xor_differential_trail_down_to_weight_with_parallel_counter():
    """
    Goal: the search from above refuses the parallel counter.

    Method: the parallel counter fixes the weight exactly instead of bounding it, so a step finding no trail of weight
    exactly the bound would wrongly prove the last trail found optimal.
    """
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2), counter="parallel")
    with pytest.raises(ValueError, match="parallel counter"):
        smt.find_xor_differential_trail_down_to_weight(0, solver_name=Z3_EXT)
    with pytest.raises(ValueError, match="parallel counter"):
        smt.find_lowest_weight_xor_differential_trail(solver_name=Z3_EXT, search_from="above")
    with pytest.raises(ValueError, match="parallel counter"):
        smt.search_xor_differential_trail_down_to_weight(0, 60, solver_name=Z3_EXT)


def test_find_xor_differential_trail_down_to_weight_related_key():
    smt = SmtXorDifferentialModel(speck_5rounds)
    key = set_fixed_variables(
        component_id=INPUT_KEY, constraint_type="not_equal", bit_positions=range(64), bit_values=[0] * 64
    )
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT, constraint_type="equal", bit_positions=range(32), bit_values=[0] * 32
    )
    trail = smt.find_xor_differential_trail_down_to_weight(0, fixed_values=[key, plaintext], solver_name=Z3_EXT)
    from_below = smt.find_lowest_weight_xor_differential_trail(fixed_values=[key, plaintext], solver_name=Z3_EXT)

    assert trail["total_weight"] == from_below["total_weight"]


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


# Goal: with a cut-off time long enough, the search is the exact search from above, and it says whether its trail is
# proved to have the lowest weight.
def test_search_xor_differential_trail_down_to_weight():
    smt = SmtXorDifferentialModel(speck_5rounds)

    trail = smt.search_xor_differential_trail_down_to_weight(0, 60, solver_name=Z3_EXT)
    assert (trail["status"], trail["solver_status"], trail["total_weight"]) == (SATISFIABLE, OPTIMAL_SOLUTION, 9.0)
    assert trail["test_name"] == "search_xor_differential_trail_down_to_weight"

    # stopped at end_weight: a trail of weight at most 12, not proved to have the lowest weight
    trail = smt.search_xor_differential_trail_down_to_weight(12, 60, solver_name=Z3_EXT)
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert 9 <= trail["total_weight"] <= 12

    # no trail of weight at most start_weight
    trail = smt.search_xor_differential_trail_down_to_weight(0, 60, solver_name=Z3_EXT, start_weight=8)
    assert (trail["status"], trail["solver_status"], trail["total_weight"]) == (UNSATISFIABLE, UNSATISFIABLE, None)


@pytest.mark.parametrize(
    "call, status, solver_status",
    [(1, UNKNOWN, UNKNOWN), (2, SATISFIABLE, SATISFIED)],
    ids=["first run cut off", "second run cut off"],
)
def test_search_xor_differential_trail_down_to_weight_cut_off(monkeypatch, call, status, solver_status):
    """
    Goal: the search stops at the first run cut off. It returns the best trail found, not proved to have the lowest
    weight, or UNKNOWN if none was found. Each run of the solver has the whole cut-off time.

    Method: a run of the solver cut off at a chosen step.
    """
    smt = SmtXorDifferentialModel(speck_5rounds)
    calls = _cut_off_at_call(monkeypatch, smt, call)

    trail = smt.search_xor_differential_trail_down_to_weight(0, 60, solver_name=Z3_EXT, start_weight=20)
    assert (trail["status"], trail["solver_status"]) == (status, solver_status)
    if call == 1:
        assert trail["unknown_reason"] == "timeout"
        assert trail["total_weight"] is None
    else:  # the trail of the first run, of weight at most start_weight
        assert 9 <= trail["total_weight"] <= 20
        assert trail["components_values"]
    assert len(calls) == call
    assert all(kwargs["timeout_in_seconds"] == 60 and kwargs["allow_unknown"] for kwargs in calls)


def test_search_from_above_counts_the_weight_of_modsub():
    """
    Goal: the weight of a trail counts its MODSUB components, which the weight bound of each step also counts.

    Method: on one MODSUB of two 8-bit words, the lowest weight from the input difference 0x0300 is 2 (as SAT finds).
    Without the weight of MODSUB every trail would weigh 0: the search from above would stop at its first trail and
    return it as the lightest one.
    """
    cipher = Cipher("modsub_toy", "permutation", [INPUT_PLAINTEXT], [16], 8)
    cipher.add_round()
    modsub = cipher.add_modsub_component([INPUT_PLAINTEXT, INPUT_PLAINTEXT], [list(range(8)), list(range(8, 16))], 8)
    cipher.add_cipher_output_component([modsub.id], [list(range(8))], 8)
    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=range(16),
        bit_values=integer_to_bit_list(0x0300, 16, "big"),
    )
    smt = SmtXorDifferentialModel(cipher)

    trail = smt.find_one_xor_differential_trail([plaintext], lower_bound=3, upper_bound=3, solver_name=Z3_EXT)
    assert trail["total_weight"] == 3.0
    trail = smt.search_xor_differential_trail_down_to_weight(0, 60, [plaintext], solver_name=Z3_EXT, start_weight=8)
    assert (trail["total_weight"], trail["solver_status"]) == (2.0, OPTIMAL_SOLUTION)


@pytest.mark.parametrize("solver_name", [pytest.param(MATHSAT_EXT, marks=requires_mathsat), YICES_EXT, Z3_EXT])
def test_search_xor_differential_trail_down_to_weight_on_a_hard_search(tmp_path, monkeypatch, solver_name):
    """
    Goal: on a search too long for the cut-off time, the solver is cut off and the search returns the best trail
    found, logging the cut-off.

    Method: the lowest weight of 9-round Speck32/64 is 30, which needs much longer than 3 seconds to prove; the first
    trail, searched without weight bound, is found in less than a second.
    """
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(number_of_rounds=9)
    smt = SmtXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__smt_search_xor_differential_trail_down_to_weight_0_timeout_per_run_3__{solver_name}solver.log"
    )
    try:
        trail = smt.search_xor_differential_trail_down_to_weight(0, 3, solver_name=solver_name, log=True)
        with open(log_file_name) as f:
            lines = f.read().splitlines()
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)

    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert trail["total_weight"] >= 30
    assert lines[0].endswith(f" s {solver_name} o none f default cutoff 3s")
    assert lines[-2].split(" | ")[2].startswith("UNKNOWN wc <=")
    conclusion = lines[-1].split(" | ")[2]
    last_bound = int(trail["total_weight"]) - 1
    assert conclusion.startswith(f"STOPPED wg {trail['total_weight']:.2f} (cutoff at <={last_bound}) pt ")


def _crash_at_call(monkeypatch, model, call):
    """Make the ``call``-th call of ``model.solve`` (counted from 1) raise SolverCrashedError, as a solver killed."""
    solve = model.solve
    calls = []

    def crashing_solve(*args, **kwargs):
        calls.append(None)
        if len(calls) == call:
            raise SolverCrashedError("Z3_EXT printed no answer (killed by SIGKILL)\nend of stdout: ...")
        return solve(*args, **kwargs)

    monkeypatch.setattr(model, "solve", crashing_solve)


def test_search_xor_differential_trail_down_to_weight_and_a_solver_crashing(tmp_path, monkeypatch):
    """
    Goal: with a cut-off, a solver failing after a trail was found stops the search, which returns the best trail
    found instead of losing it; the exact search, and a failure of the first run, still raise.
    """
    monkeypatch.chdir(tmp_path)
    speck = speck_5rounds
    smt = SmtXorDifferentialModel(speck)
    log_file_name = (
        f"{speck.id}__smt_search_xor_differential_trail_down_to_weight_0_timeout_per_run_60__{Z3_EXT}solver.log"
    )
    _crash_at_call(monkeypatch, smt, 2)
    try:
        trail = smt.search_xor_differential_trail_down_to_weight(
            0, 60, solver_name=Z3_EXT, start_weight=20, log=True
        )
        with open(log_file_name) as f:
            conclusion = f.read().splitlines()[-1].split(" | ")[2]
        # the best trail found is also in its own file, which would remain if Python itself were killed
        with open(best_trail_file_name(log_file_name)) as f:
            saved_trail = json.load(f)
    finally:
        for file_name in (log_file_name, best_trail_file_name(log_file_name)):
            if path.exists(file_name):
                remove(file_name)
    assert (trail["status"], trail["solver_status"]) == (SATISFIABLE, SATISFIED)
    assert 9 <= trail["total_weight"] <= 20
    assert trail["solver_error"] == "SolverCrashedError: Z3_EXT printed no answer (killed by SIGKILL)"
    last_bound = int(trail["total_weight"]) - 1
    assert conclusion.startswith(f"STOPPED wg {trail['total_weight']:.2f} (crash at <={last_bound}) pt ")
    assert saved_trail["total_weight"] == trail["total_weight"]
    assert saved_trail["components_values"] == trail["components_values"]

    # the exact search raises
    _crash_at_call(monkeypatch, smt, 2)
    with pytest.raises(SolverCrashedError):
        smt.find_xor_differential_trail_down_to_weight(0, solver_name=Z3_EXT, start_weight=20)

    # no trail to return if the first run fails
    _crash_at_call(monkeypatch, smt, 1)
    with pytest.raises(SolverCrashedError):
        smt.search_xor_differential_trail_down_to_weight(0, 60, solver_name=Z3_EXT)
