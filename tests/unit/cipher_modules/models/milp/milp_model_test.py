import os
import re
import time

import pytest
from sage.numerical.mip import MIPSolverException

from claasp.cipher_modules.models.milp import milp_model
from claasp.cipher_modules.models.milp.milp_model import (
    MilpModel,
    _run_and_stream_output,
    get_independent_input_output_variables,
    get_input_output_variables,
)
from claasp.cipher_modules.models.milp.milp_models.milp_xor_differential_model import MilpXorDifferentialModel
from claasp.cipher_modules.models.milp.milp_models.milp_xor_linear_model import MilpXorLinearModel
from claasp.cipher_modules.models.milp.solvers import SOLVER_DEFAULT
from claasp.cipher_modules.models.milp.utils.utils import MilpSolverCrashedError
from claasp.cipher_modules.models.solver_errors import SolverCrashedError
from claasp.cipher_modules.models.utils import set_fixed_variables
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.name_mappings import INPUT_PLAINTEXT, SATISFIABLE, UNSATISFIABLE, XOR_DIFFERENTIAL, XOR_LINEAR


def test_solver_names():
    speck = SpeckBlockCipher(number_of_rounds=3)
    milp = MilpModel(speck)
    solver_names = milp.solver_names()
    assert isinstance(solver_names, list)
    assert len(solver_names) > 0
    # Check that each entry has the required keys
    for solver in solver_names:
        assert 'solver_brand_name' in solver
        assert 'solver_name' in solver
        assert 'keywords' not in solver  # verbose=False by default
    
    # Test verbose mode
    verbose_solver_names = milp.solver_names(verbose=True)
    assert isinstance(verbose_solver_names, list)
    # External solvers should have keywords when verbose=True
    external_solvers = [s for s in verbose_solver_names if 'keywords' in s]
    assert len(external_solvers) > 0


def test_get_independent_input_output_variables():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    component = speck.component_from_id("xor_1_10")
    input_output_variables = get_independent_input_output_variables(component)

    assert len(input_output_variables[0]) == 32
    assert input_output_variables[0][0] == "xor_1_10_0_i"
    assert input_output_variables[0][1] == "xor_1_10_1_i"
    assert input_output_variables[0][30] == "xor_1_10_30_i"
    assert input_output_variables[0][31] == "xor_1_10_31_i"

    assert len(input_output_variables[1]) == 16
    assert input_output_variables[1][0] == "xor_1_10_0_o"
    assert input_output_variables[1][1] == "xor_1_10_1_o"
    assert input_output_variables[1][14] == "xor_1_10_14_o"
    assert input_output_variables[1][15] == "xor_1_10_15_o"


def test_get_input_output_variables():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    component = speck.component_from_id("rot_0_0")
    input_output_variables = get_input_output_variables(component)

    assert len(input_output_variables[0]) == 16
    assert input_output_variables[0][0] == "plaintext_0"
    assert input_output_variables[0][1] == "plaintext_1"
    assert input_output_variables[0][14] == "plaintext_14"
    assert input_output_variables[0][15] == "plaintext_15"

    assert len(input_output_variables[1]) == 16
    assert input_output_variables[1][0] == "rot_0_0_0"
    assert input_output_variables[1][1] == "rot_0_0_1"
    assert input_output_variables[1][14] == "rot_0_0_14"
    assert input_output_variables[1][15] == "rot_0_0_15"


def test_fix_variables_value_constraints():
    simon = SimonBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpModel(simon)
    milp.init_model_in_sage_milp_class()
    fixed_variables = [
        {
            "component_id": INPUT_PLAINTEXT,
            "constraint_type": "equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 0, 1, 1],
        },
        {
            "component_id": "cipher_output_1_8",
            "constraint_type": "not_equal",
            "bit_positions": [0, 1, 2, 3],
            "bit_values": [1, 1, 1, 0],
        },
    ]
    constraints = milp.fix_variables_value_constraints(fixed_variables)

    assert len(constraints) == 9
    assert str(constraints[0]) == "x_0 == 1"
    assert str(constraints[1]) == "x_1 == 0"
    assert str(constraints[2]) == "x_2 == 1"
    assert str(constraints[3]) == "x_3 == 1"
    assert str(constraints[4]) == "x_4 == 1 - x_5"
    assert str(constraints[5]) == "x_6 == 1 - x_7"
    assert str(constraints[6]) == "x_8 == 1 - x_9"
    assert str(constraints[7]) == "x_10 == x_11"
    assert str(constraints[8]) == "1 <= x_4 + x_6 + x_8 + x_10"

    speck = SpeckBlockCipher(number_of_rounds=3)
    milp = MilpXorDifferentialModel(speck)
    fixed_values = [set_fixed_variables('plaintext','equal',range(32),[(speck.all_components_ids()[-1],list(range(32)))])]
    trail = milp.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['components_values']['plaintext']['value'] == trail['components_values'][speck.all_components_ids()[-1]]['value']

    fixed_values = [set_fixed_variables('plaintext','not_equal',range(32),[(speck.all_components_ids()[-1],list(range(32)))])]
    trail = milp.find_one_xor_differential_trail(fixed_values=fixed_values, solver_name='SCIP_EXT')
    assert trail['components_values']['plaintext']['value'] != trail['components_values'][speck.all_components_ids()[-1]]['value']

    fixed_values = [set_fixed_variables('plaintext','equal',range(32),[0]*31+[1])]
    fixed_values.append(set_fixed_variables(speck.all_components_ids()[-1],'equal',range(32),[0]*31+[1]))
    fixed_values.append(set_fixed_variables('plaintext','not_equal',range(32),[(speck.all_components_ids()[-1],list(range(32)))]))
    trail = milp.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['status'] == 'UNSATISFIABLE'


def test_model_constraints():
    with pytest.raises(Exception):
        speck = SpeckBlockCipher(number_of_rounds=4)
        milp = MilpModel(speck)
        milp.model_constraints()


def test_solve():
    speck = SpeckBlockCipher(number_of_rounds=4)
    milp = MilpXorDifferentialModel(speck)
    milp.init_model_in_sage_milp_class()
    milp.add_constraints_to_build_in_sage_milp_class()
    differential_solution = milp.solve(XOR_DIFFERENTIAL)

    assert str(differential_solution["cipher"]) == "speck_p32_k64_o32_r4"
    assert differential_solution["model_type"] == "xor_differential"
    assert differential_solution["components_values"]["key"]["weight"] == 0
    assert differential_solution["components_values"]["modadd_0_1"]["weight"] >= 0
    assert differential_solution["solver_name"] == SOLVER_DEFAULT
    assert differential_solution["total_weight"] >= 0.0

    milp = MilpXorLinearModel(speck)
    milp.init_model_in_sage_milp_class()
    milp.add_constraints_to_build_in_sage_milp_class()
    linear_solution = milp.solve("xor_linear")

    assert str(linear_solution["cipher"]) == "speck_p32_k64_o32_r4"
    assert linear_solution["model_type"] == XOR_LINEAR
    assert differential_solution["components_values"]["key"]["weight"] == 0
    assert linear_solution["components_values"]["modadd_1_7_i"]["weight"] >= 0
    assert linear_solution["solver_name"] == SOLVER_DEFAULT
    assert linear_solution["total_weight"] >= 0.0


def _is_running(process_id):
    # a killed process not yet removed by its parent is a zombie, which no longer runs
    try:
        with open(f"/proc/{process_id}/stat") as stat_file:
            return stat_file.read().rsplit(")", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def test_run_and_stream_output_stops_the_solver_when_interrupted():
    process_ids = []

    def interrupt(line):
        process_ids.append(int(line))
        raise KeyboardInterrupt

    # as for a solver, the shell starts a long-running process, whose process id it prints
    with pytest.raises(KeyboardInterrupt):
        _run_and_stream_output("sleep 30 & echo $!; wait", interrupt)
    deadline = time.time() + 5
    while _is_running(process_ids[0]) and time.time() < deadline:
        time.sleep(0.1)
    assert not _is_running(process_ids[0])


# zero plaintext difference, and also a nonzero one: no trail has both
IMPOSSIBLE_PLAINTEXT_DIFFERENCE = [
    set_fixed_variables(INPUT_PLAINTEXT, "equal", range(32), [0] * 32),
    set_fixed_variables(INPUT_PLAINTEXT, "not_equal", range(32), [0] * 32),
]


@pytest.mark.parametrize("solver_name", ["HIGHS_EXT", "GLPK_EXT", "SCIP_EXT", "GLPK"])
def test_solve_reads_the_answer_of_the_solver(solver_name):
    """
    Goal: a solver that answers is still read correctly, now that only its explicit answer counts.

    Method: with each installed solver, a model with a solution is SATISFIABLE and one without is UNSATISFIABLE.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    trail = milp.find_one_xor_differential_trail(upper_bound=5, solver_name=solver_name)
    assert trail["status"] == SATISFIABLE
    assert 0.0 <= trail["total_weight"] <= 5.0
    trail = milp.find_one_xor_differential_trail(fixed_values=IMPOSSIBLE_PLAINTEXT_DIFFERENCE, solver_name=solver_name)
    assert trail["status"] == UNSATISFIABLE


@pytest.mark.parametrize(
    "solver_script, message",
    [
        # what HiGHS prints when its time limit is reached before it finds a solution
        (
            'echo "  Status            Time limit reached"; echo "  Timing            0.00 (total)"',
            "HIGHS_EXT found no optimal solution and did not prove that there is none (exit code 0)",
        ),
        ('echo "free(): invalid pointer" >&2; exit 134', "HIGHS_EXT failed (exit code 134)"),
        # the solver runs in a shell, which reports a solver killed by signal 9 as exit code 128 + 9
        ("kill -9 $$", "HIGHS_EXT failed (exit code 137)"),
        ('echo "ERROR: cannot read the model" >&2', "HIGHS_EXT wrote an error (exit code 0)"),
    ],
    ids=["time limit", "crash", "killed", "error"],
)
def test_solve_with_external_solver_without_answer(monkeypatch, tmp_path, solver_script, message):
    """
    Goal: an external solver that gives no answer raises an error instead of being read as SATISFIABLE.

    Method: a shell script stands for HiGHS (keeping its patterns), after writing an empty solution file at the path
    given to it, as a solver stopped while writing would; the error names the solver and why it gave no answer, it is
    also a MIPSolverException, and neither the model file nor the solution file is left.
    """
    highs_specs = next(specs for specs in milp_model.MILP_SOLVERS_EXTERNAL if specs["solver_name"] == "HIGHS_EXT")
    # the solution file path, written after the executable, is the script's $0
    command = {"executable": f"sh -c 'touch \"$0\"; {solver_script}'", "output_file": "", "format": ["executable", "output_file"]}
    fake_specs = {**highs_specs, "keywords": {**highs_specs["keywords"], "command": command}}
    monkeypatch.setattr(milp_model, "MILP_SOLVERS_EXTERNAL", [fake_specs])
    monkeypatch.setattr(milp_model, "MODEL_DEFAULT_PATH", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    with pytest.raises(MilpSolverCrashedError, match=re.escape(message)) as error:
        milp.find_one_xor_differential_trail(solver_name="HIGHS_EXT")
    assert isinstance(error.value, SolverCrashedError)
    assert isinstance(error.value, MIPSolverException)
    assert os.listdir(tmp_path) == []


def test_solve_with_internal_solver_failing():
    """
    Goal: a solver of Sage that fails raises an error instead of being read as UNSATISFIABLE.

    Method: GLPK, with a time limit of 0, stops before it finds a solution; the error keeps what it raised as its cause.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    milp = MilpXorDifferentialModel(speck)
    milp.init_model_in_sage_milp_class("GLPK")
    milp.add_constraints_to_build_in_sage_milp_class()
    milp.model.solver_parameter("timelimit", 0)
    with pytest.raises(MilpSolverCrashedError, match="The MILP solver of Sage failed: GLPK: The time limit") as error:
        milp.solve(XOR_DIFFERENTIAL, solver_name="GLPK")
    assert isinstance(error.value.__cause__, MIPSolverException)
