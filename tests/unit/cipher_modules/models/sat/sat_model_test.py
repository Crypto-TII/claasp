import itertools
import os
import shutil
import time

import pytest

from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.sat_models.sat_cipher_model import SatCipherModel
from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
import claasp.cipher_modules.models.sat.sat_model as sat_model_module
from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.sat.solvers import (
    CADICAL_EXT,
    CRYPTOMINISAT,
    CRYPTOMINISAT_EXT,
    GLUCOSE_EXT,
    KISSAT_EXT,
    MALLOB_EXT,
    MINISAT_EXT,
    PARKISSAT_EXT,
)
from claasp.cipher_modules.models.solver_errors import SolverInconclusiveError
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.tea_block_cipher import TeaBlockCipher
from claasp.name_mappings import SATISFIABLE, UNKNOWN, UNSATISFIABLE


def test_solve():
    # testing with system solver
    tea = TeaBlockCipher(number_of_rounds=32)
    sat = SatCipherModel(tea)
    sat.build_cipher_model()
    solution = sat.solve("cipher", solver_name=CRYPTOMINISAT_EXT)
    assert str(solution["cipher"]) == "tea_p64_k128_o64_r32"
    assert eval(solution["components_values"]["modadd_0_3"]["value"]) >= 0
    assert eval(solution["components_values"]["cipher_output_31_16"]["value"]) >= 0
    # testing with sage solver
    simon = SimonBlockCipher(number_of_rounds=32)
    sat = SatCipherModel(simon)
    sat.build_cipher_model()
    solution = sat.solve("cipher", solver_name=CRYPTOMINISAT)
    assert str(solution["cipher"]) == "simon_p32_k64_o32_r32"
    assert eval(solution["components_values"]["rot_0_3"]["value"]) >= 0
    assert eval(solution["components_values"]["cipher_output_31_13"]["value"]) >= 0


def test_solver_names():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatModel(speck)
    solver_names = sat.solver_names()
    assert isinstance(solver_names, list)
    assert len(solver_names) > 0
    # Check that each entry has the required keys
    for solver in solver_names:
        assert 'solver_brand_name' in solver
        assert 'solver_name' in solver
        assert 'keywords' not in solver  # verbose=False by default
    
    # Test verbose mode
    verbose_solver_names = sat.solver_names(verbose=True)
    assert isinstance(verbose_solver_names, list)
    # External solvers should have keywords when verbose=True
    external_solvers = [s for s in verbose_solver_names if 'keywords' in s]
    assert len(external_solvers) > 0


def test_fix_variables_value_constraints():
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
    assert SatModel.fix_variables_value_constraints(fixed_variables) == [
        "plaintext_0",
        "-plaintext_1",
        "plaintext_2",
        "plaintext_3",
        "-ciphertext_0 -ciphertext_1 -ciphertext_2 ciphertext_3",
    ]

    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(speck)
    fixed_values = [set_fixed_variables('plaintext', 'equal', range(32), [(speck.all_components_ids()[-1], list(range(32)))])]
    trail = sat.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['components_values']['plaintext']['value'] == trail['components_values'][speck.all_components_ids()[-1]]['value']

    fixed_values = [set_fixed_variables('plaintext', 'not_equal', range(32), [(speck.all_components_ids()[-1], list(range(32)))])]
    trail = sat.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['components_values']['plaintext']['value'] != trail['components_values'][speck.all_components_ids()[-1]]['value']

    fixed_values = [set_fixed_variables('plaintext', 'equal', range(32), [0]*31+[1])]
    fixed_values.append(set_fixed_variables(speck.all_components_ids()[-1], 'equal', range(32), [0]*31+[1]))
    fixed_values.append(set_fixed_variables('plaintext', 'not_equal', range(32), [(speck.all_components_ids()[-1], list(range(32)))]))
    trail = sat.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['status'] == 'UNSATISFIABLE'


def test_build_xor_differential_sat_model_from_dictionary():
    component_model_types = []
    speck = SpeckBlockCipher(number_of_rounds=3)

    plaintext = set_fixed_variables(
        component_id="plaintext",
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x00400000, 32, "big"),
    )

    cipher_output = set_fixed_variables(
        component_id="cipher_output_2_12",
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x8000840A, 32, "big"),
    )

    key = set_fixed_variables(
        component_id="key", constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )

    for component in speck.all_components():
        print(component.id)
        component_model_type = {
            "component_id": component.id,
            "component_object": component,
            "model_type": "sat_xor_differential_propagation_constraints",
        }
        component_model_types.append(component_model_type)
    sat_model = SatCipherModel(speck)
    sat_model.build_generic_sat_model_from_dictionary([plaintext, key, cipher_output], component_model_types)
    variables, constraints = sat_model.weight_constraints(3)
    sat_model._variables_list.extend(variables)
    sat_model._model_constraints.extend(constraints)
    result = sat_model._solve_with_external_sat_solver("xor_differential", PARKISSAT_EXT, ["-c=6"])
    assert result["status"] == "SATISFIABLE"


def test_build_generic_sat_model_from_dictionary():
    component_model_types = []
    speck = SpeckBlockCipher(number_of_rounds=3)

    plaintext = set_fixed_variables(
        component_id="plaintext",
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x00400000, 32, "big"),
    )

    key = set_fixed_variables(
        component_id="key", constraint_type="equal", bit_positions=range(64), bit_values=(0,) * 64
    )

    for component in speck.all_components():
        component_model_type = {
            "component_id": component.id,
            "component_object": component,
            "model_type": "sat_xor_differential_propagation_constraints",
        }
        component_model_types.append(component_model_type)

    for component_model_type in component_model_types:
        if component_model_type["component_id"] in [
            "xor_2_10",
            "rot_2_9",
            "xor_2_8",
            "modadd_2_7",
            "rot_2_6",
            "xor_2_5",
            "rot_2_4",
            "xor_2_3",
            "modadd_2_2",
            "rot_2_1",
            "constant_2_0",
            "cipher_output_2_12",
            "intermediate_output_2_11",
        ]:
            component_model_type["model_type"] = "sat_bitwise_deterministic_truncated_xor_differential_constraints"

    sat_model = SatCipherModel(speck)
    sat_model.build_generic_sat_model_from_dictionary([plaintext, key], component_model_types)
    result = sat_model._solve_with_external_sat_solver("xor_differential", KISSAT_EXT, [])
    assert result["status"] == "SATISFIABLE"


def test_model_constraints():
    with pytest.raises(Exception):
        speck = SpeckBlockCipher(number_of_rounds=4)
        sat = SatModel(speck)
        sat.model_constraints()


def test_weight_constraints():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatXorDifferentialModel(speck)
    sat.build_xor_differential_trail_model()
    assert len(sat.weight_constraints(7)) == 2


def test_parallel_counter_branch():
    speck = SpeckBlockCipher(number_of_rounds=3)
    sat = SatModel(speck, counter="parallel")

    variables, constraints = sat._parallel_counter(["hw_0", "hw_1", "hw_2"], 5)

    assert variables
    assert constraints
    assert any(variable.startswith("r_") for variable in variables)


def _satisfiable_hamming_weights(variables, clauses):
    """
    Return the numbers of 1s of the values of ``variables`` that satisfy every clause, with some value of the other
    variables of the clauses. A clause is a string of literals x or -x separated by spaces.
    """
    clauses = [clause.split() for clause in clauses]
    auxiliary_variables = sorted({literal.lstrip("-") for clause in clauses for literal in clause} - set(variables))
    hamming_weights = set()
    for values in itertools.product((0, 1), repeat=len(variables) + len(auxiliary_variables)):
        assignment = dict(zip(variables + auxiliary_variables, values))
        # a literal x is true when x is 1, a literal -x when x is 0
        if all(
            any(assignment[literal.lstrip("-")] != literal.startswith("-") for literal in clause) for clause in clauses
        ):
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
    CNF clauses returned; the numbers of 1s among the n variables in the satisfying assignments must be exactly
    the numbers allowed by the limit.
    """
    sat = SatModel(SpeckBlockCipher(number_of_rounds=1))
    for number_of_variables in range(4):
        variables = [f"hw_{i}" for i in range(number_of_variables)]
        for weight in range(-1, 6):
            _, clauses = sat._sequential_counter_algorithm(variables, weight, "dummy", greater_or_equal)
            # the numbers of 1s among the n variables allowed by the limit
            expected = {
                hamming_weight
                for hamming_weight in range(number_of_variables + 1)
                if (hamming_weight >= weight if greater_or_equal else hamming_weight <= weight)
            }
            assert _satisfiable_hamming_weights(variables, clauses) == expected, (number_of_variables, weight)


def _hard_xor_differential_model():
    """Return the model of the 7-round Speck32/64 trails of weight at most 17: none (the lowest is 21), hard to tell."""
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=7))
    sat.build_xor_differential_trail_model(weight=17)
    return sat


# options stopping each solver at a limit, long before it decides: what each one then prints differs
STOPPING_OPTIONS = {
    KISSAT_EXT: ["--conflicts=10"],  # s UNKNOWN
    CRYPTOMINISAT_EXT: ["--maxconfl", "10"],  # s INDETERMINATE, exit code 15
    CADICAL_EXT: ["-c", "10"],  # no status line, only "c UNKNOWN"
    GLUCOSE_EXT: ["-cpu-lim=1"],  # s INDETERMINATE
    MINISAT_EXT: ["-cpu-lim=1"],  # INDETERMINATE, on the last line
    MALLOB_EXT: ["-jwl=1"],  # no status line, only a comment "TIMEOUT/UNKNOWN #1 ..."
}


@pytest.mark.parametrize(
    "solver_name",
    [
        pytest.param(
            solver_name,
            marks=pytest.mark.skipif(
                solver_name == MALLOB_EXT and shutil.which("mallob") is None, reason="Mallob not available in PATH"
            ),
        )
        for solver_name in STOPPING_OPTIONS
    ],
)
def test_solve_with_a_solver_stopping_before_deciding(solver_name):
    """
    Goal: a solver stopping before deciding, e.g. at a limit given in its options, gives the status UNKNOWN when it is
    allowed, and otherwise raises SolverInconclusiveError, instead of a SolverCrashedError (it did not crash).

    Method: real solvers, with a limit stopping them long before they decide.
    """
    sat = _hard_xor_differential_model()
    solution = sat.solve("xor_differential", solver_name=solver_name, options=STOPPING_OPTIONS[solver_name],
                         allow_unknown=True)
    assert solution["status"] == UNKNOWN
    assert solution["unknown_reason"] == "solver"
    assert solution["components_values"] == {}
    assert solution["total_weight"] is None

    with pytest.raises(SolverInconclusiveError, match=f"{solver_name} answered 'UNKNOWN', neither SATISFIABLE nor "
                                                      "UNSATISFIABLE \\(unknown_reason: solver\\)"):
        sat.solve("xor_differential", solver_name=solver_name, options=STOPPING_OPTIONS[solver_name])


@pytest.mark.parametrize("answer, status", [(False, UNSATISFIABLE), (None, UNKNOWN)])
def test_solve_with_a_solver_of_sage_answering_unsatisfiable_or_unknown(monkeypatch, answer, status):
    """
    Goal: a solver of Sage stopping before deciding gives the status UNKNOWN, no longer UNSATISFIABLE.

    Method: the solvers of Sage answer False when the model is unsatisfiable and None when they stopped before
    deciding; both were read as UNSATISFIABLE.
    """

    class SolverOfSage:
        def __init__(self, solver):
            pass

        def add_clause(self, clause):
            pass

        def add_xor_clause(self, literals, rhs):
            pass

        def __call__(self):
            return answer

    monkeypatch.setattr(sat_model_module, "SAT", SolverOfSage)
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=2))
    sat.build_xor_differential_trail_model()
    assert sat.solve("xor_differential", solver_name=CRYPTOMINISAT, allow_unknown=True)["status"] == status


def _very_hard_xor_differential_model():
    """Return the model of the 9-round Speck32/64 trails of weight at most 29: none (the lowest is 30), very hard."""
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=9))
    sat.build_xor_differential_trail_model(weight=29)
    return sat


def _record_killed_processes(monkeypatch):
    """Record the solvers cut off, with all the processes they started, when they are killed."""
    psutil = pytest.importorskip("psutil")
    kill_process_tree = sat_utils._kill_process_tree
    killed = []

    def recording_kill_process_tree(process):
        solver = psutil.Process(process.pid)
        killed.append([solver] + solver.children(recursive=True))
        kill_process_tree(process)

    monkeypatch.setattr(sat_utils, "_kill_process_tree", recording_kill_process_tree)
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


# CryptoMiniSat with several threads, ParKissat with several threads and Mallob, which starts processes of its own
CUT_OFF_SOLVERS = [
    (KISSAT_EXT, None),
    (CADICAL_EXT, None),
    (CRYPTOMINISAT_EXT, ["--threads=4"]),
    (PARKISSAT_EXT, ["-c=4"]),
    pytest.param(MALLOB_EXT, None, marks=pytest.mark.skipif(shutil.which("mallob") is None, reason="no Mallob")),
]


@pytest.mark.parametrize("solver_name, options", CUT_OFF_SOLVERS)
def test_solve_with_a_solver_cut_off(monkeypatch, solver_name, options):
    """
    Goal: a solver still running after timeout_in_seconds is killed, with every process it started, and gives the
    status UNKNOWN with the unknown_reason "timeout" when it is allowed; otherwise SolverInconclusiveError is raised.

    Method: real solvers, on a model they need much longer than the timeout to decide.
    """
    killed = _record_killed_processes(monkeypatch)
    sat = _very_hard_xor_differential_model()
    solution = sat.solve("xor_differential", solver_name=solver_name, options=options, allow_unknown=True,
                         timeout_in_seconds=2)
    assert solution["status"] == UNKNOWN
    assert solution["unknown_reason"] == "timeout"
    assert solution["components_values"] == {}
    assert solution["total_weight"] is None
    assert 2 <= solution["solving_time_seconds"] < 20
    assert solution["memory_megabytes"] == 0
    assert len(killed) == 1
    if solver_name == MALLOB_EXT:
        assert len(killed[0]) > 1  # Mallob runs its solvers in processes of their own
        # Mallob removes its shared memory files when it ends: claasp removes them when it kills it
        prefix = f"edu.kit.iti.mallob.{killed[0][0].pid}."
        assert not [name for name in os.listdir("/dev/shm") if name.startswith(prefix)]
    assert _are_dead(killed[0])

    with pytest.raises(SolverInconclusiveError, match=f"{solver_name} answered 'UNKNOWN', neither SATISFIABLE nor "
                                                      "UNSATISFIABLE \\(unknown_reason: timeout\\)"):
        sat.solve("xor_differential", solver_name=solver_name, options=options, timeout_in_seconds=1)
    assert len(killed) == 2
    assert _are_dead(killed[1])


def test_solve_with_a_timeout_not_reached():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=3))
    sat.build_xor_differential_trail_model()
    solution = sat.solve("xor_differential", solver_name=KISSAT_EXT, timeout_in_seconds=60)
    assert solution["status"] == SATISFIABLE
    assert "unknown_reason" not in solution


def test_solve_with_a_timeout_and_a_solver_of_sage_or_a_wrong_timeout():
    sat = SatXorDifferentialModel(SpeckBlockCipher(number_of_rounds=3))
    sat.build_xor_differential_trail_model()
    with pytest.raises(ValueError, match="SageMath solvers run inside Python and cannot be cut off"):
        sat.solve("xor_differential", solver_name=CRYPTOMINISAT, timeout_in_seconds=60)
    with pytest.raises(ValueError, match="timeout_in_seconds must be positive"):
        sat.solve("xor_differential", solver_name=KISSAT_EXT, timeout_in_seconds=0)
