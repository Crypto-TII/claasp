import itertools
import shutil
import time

import pytest

from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.smt import solvers
from claasp.cipher_modules.models.smt.smt_model import SmtModel
from claasp.cipher_modules.models.smt.smt_models.smt_cipher_model import SmtCipherModel
from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
from claasp.cipher_modules.models.smt.solvers import MATHSAT_EXT, YICES_EXT, Z3_EXT
from claasp.cipher_modules.models.solver_errors import SolverCrashedError, SolverInconclusiveError
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.tea_block_cipher import TeaBlockCipher
from claasp.name_mappings import INPUT_PLAINTEXT, SATISFIABLE, UNKNOWN, UNSATISFIABLE

requires_mathsat = pytest.mark.skipif(shutil.which("mathsat") is None, reason="MathSAT not available in PATH")


def test_solve():
    # testing with Z3
    tea = TeaBlockCipher(number_of_rounds=32)
    smt = SmtCipherModel(tea)
    smt.build_cipher_model()
    solution = smt.solve("cipher", solver_name=Z3_EXT)
    assert str(solution["cipher"]) == "tea_p64_k128_o64_r32"
    assert solution["status"] == SATISFIABLE
    assert int(solution["components_values"]["modadd_0_3"]["value"], 16) >= 0
    assert int(solution["components_values"]["cipher_output_31_16"]["value"], 16) >= 0


@pytest.mark.parametrize("solver_name", [pytest.param(MATHSAT_EXT, marks=requires_mathsat), YICES_EXT])
def test_solve_with_other_solvers(solver_name):
    simon = SimonBlockCipher(number_of_rounds=32)
    smt = SmtCipherModel(simon)
    smt.build_cipher_model()
    solution = smt.solve("cipher", solver_name=solver_name)
    assert str(solution["cipher"]) == "simon_p32_k64_o32_r32"
    assert solution["solver_name"] == solver_name
    assert solution["status"] == SATISFIABLE
    assert int(solution["components_values"]["rot_0_3"]["value"], 16) >= 0
    assert int(solution["components_values"]["cipher_output_31_13"]["value"], 16) >= 0


@pytest.mark.parametrize(
    "shell_script, first_line_of_the_error",
    [
        ("echo 'segmentation fault' >&2; exit 139", "Z3_EXT printed no answer (exit code 139)"),
        ("echo 'not an answer'", "Z3_EXT answered not an answer (exit code 0)"),
    ],
    ids=["crash", "no answer"],
)
def test_solve_without_answer(monkeypatch, shell_script, first_line_of_the_error):
    # A solver that crashes must raise a SolverCrashedError naming the solver and the reason, instead of an unrelated
    # error (an AttributeError) or a wrong answer. The fake solver is a shell script printing what a failed solver
    # prints. A solver answering unknown does not crash (see the next test).
    z3_specs = next(spec for spec in solvers.SMT_SOLVERS_EXTERNAL if spec["solver_name"] == Z3_EXT)
    command = {**z3_specs["keywords"]["command"], "executable": "sh", "options": ["-c", shell_script]}
    specs = {**z3_specs, "keywords": {**z3_specs["keywords"], "command": command}}
    monkeypatch.setattr(solvers, "SMT_SOLVERS_EXTERNAL", [specs])
    smt = SmtModel(SpeckBlockCipher(number_of_rounds=1))

    with pytest.raises(SolverCrashedError) as error:
        smt.solve("xor_differential", solver_name=Z3_EXT)

    assert str(error.value).splitlines()[0] == first_line_of_the_error


# options stopping each solver at its time limit, long before it decides
STOPPING_OPTIONS = {Z3_EXT: ["-t:50"], YICES_EXT: ["--timeout=1"]}


@pytest.mark.parametrize("solver_name", list(STOPPING_OPTIONS))
def test_solve_with_a_solver_stopping_before_deciding(monkeypatch, solver_name):
    """
    Goal: a solver stopping before deciding gives the status UNKNOWN when it is allowed, and otherwise raises
    SolverInconclusiveError, instead of a SolverCrashedError (it did not crash).

    Method: real solvers, with a time limit stopping them long before they decide whether a 7-round Speck32/64 trail
    of weight at most 17 exists (none does: the lowest weight is 21).
    """
    specs = next(spec for spec in solvers.SMT_SOLVERS_EXTERNAL if spec["solver_name"] == solver_name)
    command = {**specs["keywords"]["command"]}
    command["options"] = command["options"] + STOPPING_OPTIONS[solver_name]
    stopping_specs = {**specs, "keywords": {**specs["keywords"], "command": command}}
    monkeypatch.setattr(solvers, "SMT_SOLVERS_EXTERNAL", [stopping_specs])
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=7))
    smt.build_xor_differential_trail_model(weight=17)

    solution = smt.solve("xor_differential", solver_name=solver_name, allow_unknown=True)
    assert solution["status"] == UNKNOWN
    assert solution["unknown_reason"] == "solver"
    assert solution["components_values"] == {}
    assert solution["total_weight"] is None

    with pytest.raises(SolverInconclusiveError, match=f"{solver_name} answered 'UNKNOWN', neither SATISFIABLE nor "
                                                      "UNSATISFIABLE \\(unknown_reason: solver\\)"):
        smt.solve("xor_differential", solver_name=solver_name)


def _record_killed_processes(monkeypatch):
    """Record each solver cut off, with all the processes it started, when it is stopped."""
    psutil = pytest.importorskip("psutil")
    stop_process_tree = sat_utils._stop_process_tree
    killed = []

    def recording_stop_process_tree(process):
        solver = psutil.Process(process.pid)
        killed.append([solver] + solver.children(recursive=True))
        stop_process_tree(process)

    monkeypatch.setattr(sat_utils, "_stop_process_tree", recording_stop_process_tree)
    return killed


def _are_dead(processes, timeout=5):
    # SIGKILL is delivered asynchronously: a killed process may still be listed as running for a short while
    psutil = pytest.importorskip("psutil")

    def is_dead(process):
        try:
            return process.status() == psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return True

    deadline = time.time() + timeout
    while not all(is_dead(process) for process in processes):
        if time.time() > deadline:
            return False
        time.sleep(0.05)
    return True


@pytest.mark.parametrize("solver_name", [pytest.param(MATHSAT_EXT, marks=requires_mathsat), YICES_EXT, Z3_EXT])
def test_solve_with_a_cut_off(monkeypatch, solver_name):
    """
    Goal: a solver still running after timeout_in_seconds is cut off: it is stopped, with every process it started,
    and its answer is UNKNOWN, with the unknown_reason 'timeout', when it is allowed; otherwise it raises
    SolverInconclusiveError.

    Method: real solvers, cut off after 1 second, long before they decide whether a 7-round Speck32/64 trail of weight
    at most 17 exists (none does: the lowest weight is 21).
    """
    killed = _record_killed_processes(monkeypatch)
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=7))
    smt.build_xor_differential_trail_model(weight=17)

    solution = smt.solve("xor_differential", solver_name=solver_name, allow_unknown=True, timeout_in_seconds=1)
    assert solution["status"] == UNKNOWN
    assert solution["unknown_reason"] == "timeout"
    assert solution["components_values"] == {}
    assert solution["total_weight"] is None
    # a solver cut off reports nothing: the time is the wall-clock time, the memory is counted as 0
    assert 1 <= solution["solving_time_seconds"] < 10
    assert solution["memory_megabytes"] == 0
    assert len(killed) == 1
    assert _are_dead(killed[0])

    with pytest.raises(SolverInconclusiveError, match=f"{solver_name} answered 'UNKNOWN', neither SATISFIABLE nor "
                                                      "UNSATISFIABLE \\(unknown_reason: timeout\\)"):
        smt.solve("xor_differential", solver_name=solver_name, timeout_in_seconds=1)
    assert len(killed) == 2
    assert _are_dead(killed[1])


@pytest.mark.parametrize("solver_name", [pytest.param(MATHSAT_EXT, marks=requires_mathsat), YICES_EXT, Z3_EXT])
def test_solve_with_a_cut_off_not_reached(solver_name):
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=3))
    smt.build_xor_differential_trail_model(weight=3)
    solution = smt.solve("xor_differential", solver_name=solver_name, timeout_in_seconds=60)
    assert solution["status"] == SATISFIABLE
    assert "unknown_reason" not in solution
    assert solution["total_weight"] == 3.0
    assert solution["memory_megabytes"] > 0


@pytest.mark.parametrize("timeout_in_seconds", [0, -1])
def test_solve_with_a_wrong_cut_off(timeout_in_seconds):
    smt = SmtXorDifferentialModel(SpeckBlockCipher(number_of_rounds=1))
    smt.build_xor_differential_trail_model()
    with pytest.raises(ValueError, match="timeout_in_seconds must be positive"):
        smt.solve("xor_differential", solver_name=Z3_EXT, timeout_in_seconds=timeout_in_seconds)


def test_solver_names():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtModel(speck)
    solver_names = smt.solver_names()
    assert isinstance(solver_names, list)
    assert len(solver_names) > 0
    # Check that each entry has the required keys
    for solver in solver_names:
        assert "solver_brand_name" in solver
        assert "solver_name" in solver
        assert "keywords" not in solver  # verbose=False by default

    # Test verbose mode
    verbose_solver_names = smt.solver_names(verbose=True)
    assert isinstance(verbose_solver_names, list)
    # All SMT solvers are external, so they should have keywords when verbose=True
    for solver in verbose_solver_names:
        assert "keywords" in solver


def test_fix_variables_value_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtModel(speck)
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
    assert smt.fix_variables_value_constraints(fixed_variables) == [
        "(assert plaintext_0)",
        "(assert (not plaintext_1))",
        "(assert plaintext_2)",
        "(assert plaintext_3)",
        "(assert (or (not ciphertext_0) (not ciphertext_1) (not ciphertext_2) ciphertext_3))",
    ]

    fixed_variables = [set_fixed_variables(INPUT_PLAINTEXT, "equal", range(4), integer_to_bit_list(5, 4, "big"))]
    assert smt.fix_variables_value_constraints(fixed_variables) == [
        "(assert (not plaintext_0))",
        "(assert plaintext_1)",
        "(assert (not plaintext_2))",
        "(assert plaintext_3)",
    ]

    fixed_variables = [set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(4), integer_to_bit_list(5, 4, "big"))]
    assert smt.fix_variables_value_constraints(fixed_variables) == [
        "(assert (or plaintext_0 (not plaintext_1) plaintext_2 (not plaintext_3)))"
    ]

    smt = SmtXorDifferentialModel(speck)
    cipher_output_id = speck.all_components_ids()[-1]
    fixed_values = [set_fixed_variables(INPUT_PLAINTEXT, "equal", range(32), [0] * 31 + [1])]
    fixed_values.append(set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(32), [0] * 31 + [1]))
    trail = smt.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail["status"] == UNSATISFIABLE
    assert trail["total_weight"] is None
    assert trail["components_values"] == {}

    fixed_values = [set_fixed_variables(INPUT_PLAINTEXT, "equal", range(32), [0] * 31 + [1])]
    trail = smt.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail["status"] == SATISFIABLE
    assert trail["components_values"][INPUT_PLAINTEXT]["value"] == "0x00000001"
    assert cipher_output_id in trail["components_values"]


def test_fix_variables_value_constraints_with_wrong_constraint_type():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtModel(speck)
    fixed_variables = [set_fixed_variables(INPUT_PLAINTEXT, "equal", range(4), integer_to_bit_list(5, 4, "big"))]
    fixed_variables[0]["constraint_type"] = "lesser"

    with pytest.raises(ValueError, match="constraint type not defined or misspelled."):
        smt.fix_variables_value_constraints(fixed_variables)


def test_get_xor_probability_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtModel(speck)
    template = [[(0, 0), (1, 1)], [(1, 0), (0, 2)]]

    assert smt.get_xor_probability_constraints(["a", "b", "c"], template) == [
        "(assert (or a (not b)))",
        "(assert (or (not a) c))",
    ]


def test_model_constraints():
    with pytest.raises(Exception):
        speck = SpeckBlockCipher(number_of_rounds=4)
        smt = SmtModel(speck)
        smt.model_constraints()


def test_properties():
    speck = SpeckBlockCipher(number_of_rounds=4)
    smt = SmtModel(speck)

    assert smt.cipher_id == "speck_p32_k64_o32_r4"
    assert smt.sboxes_ddt_templates == {}
    assert smt.sboxes_lat_templates == {}


def test_weight_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtXorDifferentialModel(speck)
    smt.build_xor_differential_trail_model()
    assert len(smt.weight_constraints(7)) == 2

    variables, constraints = smt.weight_constraints(0)
    hw_list = [variable_id for variable_id in smt._variables_list if variable_id.startswith("hw_")]
    assert variables == []
    assert constraints == [f"(assert (not {variable}))" for variable in hw_list]

    smt = SmtXorDifferentialModel(speck, counter="parallel")
    smt.build_xor_differential_trail_model()
    assert len(smt.weight_constraints(7)) == 2


def test_parallel_counter_branch():
    speck = SpeckBlockCipher(number_of_rounds=3)
    smt = SmtModel(speck, counter="parallel")

    variables, constraints = smt._parallel_counter(["hw_0", "hw_1", "hw_2"], 5)

    assert variables
    assert constraints
    assert any(variable.startswith("r_") for variable in variables)
    assert "dummy_hw_3" in variables
    # the weight 5 = 0b101 is fixed on the result bits, MSB first
    assert constraints[-3:] == ["(assert r_0_0_0)", "(assert (not r_0_0_1))", "(assert r_0_0_2)"]


def _parse_smt_formula(tokens):
    """Read one formula from a list of SMT-LIB tokens: a name, or a list [operator, arguments...]."""
    token = tokens.pop(0)
    if token != "(":
        return token
    expression = []
    while tokens[0] != ")":
        expression.append(_parse_smt_formula(tokens))
    tokens.pop(0)
    return expression


def _evaluate_smt_formula(formula, assignment):
    """Evaluate a formula written with the operators of the counters: assert, not, and, =>."""
    if isinstance(formula, str):
        return {"true": True, "false": False}.get(formula, assignment.get(formula))
    operator, *arguments = formula
    values = [_evaluate_smt_formula(argument, assignment) for argument in arguments]
    if operator in ("assert", "and"):
        return all(values)
    if operator == "not":
        return not values[0]
    if operator == "=>":
        return not values[0] or values[1]
    raise ValueError(f"operator {operator} not supported")


def _satisfiable_hamming_weights(variables, asserts):
    """
    Return the numbers of 1s of the values of ``variables`` that satisfy every assert, with some value of the other
    variables of the asserts.
    """
    formulae = [_parse_smt_formula(assertion.replace("(", " ( ").replace(")", " ) ").split()) for assertion in asserts]

    def names(formula):
        return {formula} if isinstance(formula, str) else set().union(*(names(argument) for argument in formula[1:]))

    auxiliary_variables = sorted(set().union(*map(names, formulae)) - set(variables) - {"true", "false"})
    hamming_weights = set()
    for values in itertools.product((False, True), repeat=len(variables) + len(auxiliary_variables)):
        assignment = dict(zip(variables + auxiliary_variables, values))
        if all(_evaluate_smt_formula(formula, assignment) for formula in formulae):
            hamming_weights.add(sum(values[: len(variables)]))
    return hamming_weights


@pytest.mark.parametrize("greater_or_equal", [False, True])
def test_sequential_counter_algorithm_with_every_small_number_of_variables_and_limit(greater_or_equal):
    """
    The sequential counter allows exactly the assignments satisfying its limit, for every small case.

    Goal: "at most w" (or "at least w" for greater_or_equal) of n variables must allow exactly the assignments whose
    number of 1s respects the limit, for n from 0 to 3 and w from -1 to 5. These include the limits handled without
    the counter (no variables, w = 0, w >= n and impossible limits), several of which used to raise an IndexError.

    Method: brute force. Every value of the n variables and of the counter's own variables is tried against the
    SMT-LIB asserts returned; the numbers of 1s among the n variables in the satisfying assignments must be exactly
    the numbers allowed by the limit.
    """
    smt = SmtModel(SpeckBlockCipher(number_of_rounds=1))
    for number_of_variables in range(4):
        variables = [f"hw_{i}" for i in range(number_of_variables)]
        for weight in range(-1, 6):
            _, asserts = smt._sequential_counter_algorithm(variables, weight, "dummy", greater_or_equal)
            # the numbers of 1s among the n variables allowed by the limit
            expected = {
                hamming_weight
                for hamming_weight in range(number_of_variables + 1)
                if (hamming_weight >= weight if greater_or_equal else hamming_weight <= weight)
            }
            assert _satisfiable_hamming_weights(variables, asserts) == expected, (number_of_variables, weight)
