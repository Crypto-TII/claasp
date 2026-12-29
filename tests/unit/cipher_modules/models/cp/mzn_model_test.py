import re
import subprocess
import time
from types import SimpleNamespace

import pytest
from minizinc import Status

import claasp.cipher_modules.models.cp.mzn_model as mzn_model_module
from claasp.cipher_modules.models.cp.mzn_model import (
    MiniZincModelParts,
    MznModel,
    get_solver_output_status,
    get_solver_result_status,
    is_optimisation_model,
    set_solver_status,
)
from claasp.cipher_modules.models.cp.mzn_models.mzn_cipher_model_arx_optimized import MznCipherModelARXOptimized
from claasp.cipher_modules.models.cp.mzn_models.mzn_deterministic_truncated_xor_differential_model_arx_optimized import (
    MznDeterministicTruncatedXorDifferentialModelARXOptimized,
)
from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model import MznXorDifferentialModel
from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model_arx_optimized import (
    MznXorDifferentialModelARXOptimized,
)
from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_linear_model import MznXorLinearModel
from claasp.cipher_modules.models.solver_errors import SolverCrashedError
from claasp.cipher_modules.models.utils import get_bit_bindings, integer_to_bit_list, set_fixed_variables
from claasp.ciphers.block_ciphers.midori_block_cipher import MidoriBlockCipher
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.raiden_block_cipher import RaidenBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.toys.toyaes_block_cipher import ToyAESBlockCipher
from claasp.name_mappings import SATISFIABLE, UNKNOWN, UNSATISFIABLE


class _FakeDuration:
    def __init__(self, seconds):
        self._seconds = seconds

    def total_seconds(self):
        return self._seconds


def test_assemble_model_orders_variables_constraints_outputs():
    speck = SpeckBlockCipher(number_of_rounds=1)
    model = MznModel(speck)
    model._model_prefix = []
    model._variables_declarations = ["var int: x;"]
    model._model_constraints = ["constraint x = 1;", "solve satisfy;"]
    model.mzn_output_directives = ['output ["x=", show(x)];']

    assert model.assemble_model() == (
        "var int: x;\n"
        "constraint x = 1;\n"
        "solve satisfy;\n"
        'output ["x=", show(x)];\n'
    )


def test_minizinc_model_parts_lines_concatenates_in_order():
    parts = MiniZincModelParts(
        prefix=['include "globals.mzn";'],
        variables=["var int: x;"],
        constraints=["constraint x = 1;", "solve satisfy;"],
        outputs=['output ["x=", show(x)];'],
    )

    assert parts.lines() == [
        'include "globals.mzn";',
        "var int: x;",
        "constraint x = 1;",
        "solve satisfy;",
        'output ["x=", show(x)];',
    ]


@pytest.mark.parametrize(
    "solver_stats,expected_time",
    [
        ({"solveTime": _FakeDuration(1.25), "nSolutions": 0}, 1.25),
        ({"time": _FakeDuration(2.5), "nSolutions": 0}, 2.5),
        ({"flatTime": _FakeDuration(3.75), "nSolutions": 0}, 3.75),
        ({"initTime": _FakeDuration(4.0), "nSolutions": 0}, 4.0),
        ({"nSolutions": 0}, 0),
    ],
)
def test_parse_solver_output_time_stat_fallbacks(monkeypatch, solver_stats, expected_time):
    speck = SpeckBlockCipher(number_of_rounds=1)
    model = MznModel(speck)

    def fake_convert_to_dictionary(_cipher, _model_type, _solver_name, time, memory, _components_values, _total_weight):
        return {"time": time, "memory": memory}

    monkeypatch.setattr(mzn_model_module, "convert_solver_solution_to_dictionary", fake_convert_to_dictionary)

    output = SimpleNamespace(statistics=solver_stats, status=None, solution=None)
    parsed = model._parse_solver_output(
        output,
        model_type="xor_differential_one_solution",
        solve_external=False,
        solver_name="cp-sat",
    )

    assert parsed["time"] == expected_time


def test_without_intermediate_solutions():
    output = (
        "%%%mzn-stat: objective=700\n"
        "Trail weight = 700\n"
        "----------\n"
        "% Pruned 10 learnt clauses\n"
        "Trail weight = 500\n"
        "----------\n"
        "==========\n"
        "%%%mzn-stat: solveTime=0.5\n"
    )

    assert mzn_model_module._without_intermediate_solutions(output) == (
        "%%%mzn-stat: objective=700\n"
        "% Pruned 10 learnt clauses\n"
        "Trail weight = 500\n"
        "----------\n"
        "==========\n"
        "%%%mzn-stat: solveTime=0.5\n"
    )
    single_solution = "Trail weight = 500\n----------\n==========\n"
    assert mzn_model_module._without_intermediate_solutions(single_solution) == single_solution


def test_run_and_stream_output():
    lines = []
    process = mzn_model_module._run_and_stream_output(
        ["sh", "-c", "cat; echo error >&2; exit 3"], "first\nsecond\n", lines.append
    )

    assert lines == ["first\n", "second\n"]
    assert (process.returncode, process.stdout, process.stderr) == (3, "first\nsecond\n", "error\n")


def test_run_and_stream_output_stops_the_solver_when_interrupted():
    def interrupt(line):
        raise KeyboardInterrupt

    start = time.time()
    with pytest.raises(KeyboardInterrupt):
        mzn_model_module._run_and_stream_output(["sh", "-c", "cat; sleep 60"], "first\n", interrupt)

    # without being stopped, the command would run for 60 seconds before returning
    assert time.time() - start < 30


def test_solver_names():
    speck = SpeckBlockCipher(number_of_rounds=3)
    mzn = MznModel(speck)
    solver_names = mzn.solver_names()
    assert isinstance(solver_names, list)
    assert len(solver_names) > 0
    # Check that each entry has the required keys
    for solver in solver_names:
        assert 'solver_brand_name' in solver
        assert 'solver_name' in solver
        assert 'keywords' not in solver  # verbose=False by default
    
    # Test verbose mode
    verbose_solver_names = mzn.solver_names(verbose=True)
    assert isinstance(verbose_solver_names, list)
    # External solvers should have keywords when verbose=True
    external_solvers = [s for s in verbose_solver_names if 'keywords' in s]
    assert len(external_solvers) > 0


def test_model_uses_sbox_word_size_for_two_step_friendly_cipher():
    mzn = MznModel(PresentBlockCipher(number_of_rounds=1))

    assert mzn.word_size == 4


def test_first_step_fixed_variables_use_two_step_friendly_check():
    present = PresentBlockCipher(number_of_rounds=1)
    mzn = MznModel(present)
    fixed_variables = [
        set_fixed_variables("plaintext", "equal", list(range(4)), integer_to_bit_list(0, 4, "big"))
    ]

    constraints = mzn.fix_variables_value_constraints(fixed_variables, step="first_step")

    assert constraints == ["constraint plaintext[0] = 0;"]

    speck = SpeckBlockCipher(number_of_rounds=1)
    mzn = MznModel(speck)
    with pytest.raises(ValueError, match="Cipher not compatible with the two-step trail search"):
        mzn.fix_variables_value_constraints(fixed_variables, step="first_step")


@pytest.mark.filterwarnings("ignore::DeprecationWarning:")
def test_build_mix_column_truncated_table():
    aes = ToyAESBlockCipher(number_of_rounds=3)
    mzn = MznModel(aes)
    mix_column = aes.component_from(0, 21)
    assert (
        mzn.build_mix_column_truncated_table(mix_column) == "array[0..93, 1..8] of int: "
        "mix_column_truncated_table_mix_column_0_21 = array2d(0..93, 1..8, ["
        "0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,0,1,1,0,0,1,1,1,1,0,"
        "1,0,0,1,1,1,1,1,0,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,0,1,1,0,1,0,1,1,1,"
        "0,1,0,1,0,1,1,1,1,0,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,0,1,1,0,1,0,1,1,0,1,1,0,1,1,0,1,0,1,1,0,1,"
        "1,1,0,0,1,1,0,1,1,1,1,0,1,1,1,0,0,1,1,0,1,1,1,0,1,0,1,0,1,1,1,0,1,1,0,0,1,1,1,0,1,1,1,0,1,1,1,"
        "1,0,0,1,0,1,1,1,1,0,1,0,0,1,1,1,1,0,1,1,0,1,1,1,1,1,0,0,0,1,1,1,1,1,0,1,0,1,1,1,1,1,1,0,0,1,1,"
        "1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,0,1,1,0,0,1,1,1,1,0,1,0,"
        "0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,0,1,1,0,1,0,1,1,1,0,1,0,1,0,1,1,1,1,1,"
        "0,1,1,0,0,1,1,1,0,1,1,0,1,0,1,1,0,1,1,0,1,1,0,1,0,1,1,0,1,1,1,1,0,1,1,1,0,0,1,1,0,1,1,1,0,1,0,"
        "1,0,1,1,1,0,1,1,1,0,1,1,1,1,0,0,1,0,1,1,1,1,0,1,1,0,1,1,1,1,1,0,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,"
        "1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,0,1,1,1,0,0,1,1,1,0,1,1,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,"
        "0,1,1,1,0,1,0,1,1,0,1,1,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,0,1,1,0,1,0,1,1,0,1,1,0,1,1,1,1,0,1,1,"
        "1,0,0,1,1,0,1,1,1,0,1,1,1,0,1,1,1,1,0,1,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,"
        "0,1,1,0,1,1,1,0,0,1,1,1,1,1,1,0,1,0,0,1,1,1,1,0,1,0,1,0,1,1,1,0,1,0,1,1,1,1,1,0,1,1,0,0,1,1,1,"
        "0,1,1,0,1,1,1,1,0,1,1,1,0,1,1,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,0,1,1,1,1,0,0,1,1,1,1,"
        "1,1,0,1,0,0,1,1,1,1,0,1,0,1,1,1,1,1,0,1,1,0,1,1,1,1,0,1,1,1,1,1,1,1,1,0,0,0,1,1,1,1,1,0,0,1,1,"
        "1,1,1,1,0,1,0,1,1,1,1,1,0,1,1,1,1,1,1,1,1,0,0,1,1,1,1,1,1,0,1,1,1,1,1,1,1,1,0,1,1,1,1,1,1,1,1]);"
    )


def test_find_possible_number_of_active_sboxes():
    midori = MidoriBlockCipher()
    mzn = MznModel(midori)
    model = mzn.find_possible_number_of_active_sboxes(9)
    assert model == {3, 4}


def test_fix_variables_value_constraints():
    raiden = RaidenBlockCipher(number_of_rounds=1)
    mzn = MznXorDifferentialModelARXOptimized(raiden)
    mzn.build_xor_differential_trail_model()
    fixed_variables = [
        {"component_id": "key", "constraint_type": "equal", "bit_positions": [0, 1, 2, 3], "bit_values": [0, 1, 0, 1]}
    ]

    constraint_key_y_0 = "constraint key_y0 = 0;"
    assert mzn.fix_variables_value_constraints_for_ARX(fixed_variables)[0] == constraint_key_y_0

    fixed_variables = [
        {
            "component_id": "plaintext",
            "constraint_type": "sum",
            "bit_positions": [0, 1, 2, 3],
            "operator": ">",
            "value": "0",
        }
    ]

    assert (
        mzn.fix_variables_value_constraints_for_ARX(fixed_variables)[0]
        == "constraint plaintext_y0+plaintext_y1+plaintext_y2+plaintext_y3>0;"
    )

    raiden = RaidenBlockCipher(number_of_rounds=1)
    mzn = MznDeterministicTruncatedXorDifferentialModelARXOptimized(raiden)
    mzn.build_deterministic_truncated_xor_differential_trail_model()

    fixed_variables = [
        {"component_id": "key", "constraint_type": "equal", "bit_positions": [0, 1, 2, 3], "bit_values": [0, 1, 0, 1]}
    ]

    assert mzn.fix_variables_value_constraints_for_ARX(fixed_variables)[0] == constraint_key_y_0

    raiden = RaidenBlockCipher(number_of_rounds=1)
    mzn = MznCipherModelARXOptimized(raiden)
    mzn.build_cipher_model()

    fixed_variables = [
        {"component_id": "key", "constraint_type": "equal", "bit_positions": [0, 1, 2, 3], "bit_values": [0, 1, 0, 1]}
    ]

    assert mzn.fix_variables_value_constraints_for_ARX(fixed_variables)[0] == constraint_key_y_0

    speck = SpeckBlockCipher(number_of_rounds=3)
    mzn = MznXorDifferentialModel(speck)
    fixed_values = [set_fixed_variables('plaintext','equal',range(32),[(speck.all_components_ids()[-1],list(range(32)))])]
    trail = mzn.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['components_values']['plaintext']['value'] == trail['components_values'][speck.all_components_ids()[-1]]['value']

    mzn.initialise_model()
    fixed_values = [set_fixed_variables('plaintext','not_equal',range(32),[(speck.all_components_ids()[-1],list(range(32)))])]
    trail = mzn.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['components_values']['plaintext']['value'] != trail['components_values'][speck.all_components_ids()[-1]]['value']

    mzn.initialise_model()
    fixed_values = [set_fixed_variables('plaintext','equal',range(32),[0]*31+[1])]
    fixed_values.append(set_fixed_variables(speck.all_components_ids()[-1],'equal',range(32),[0]*31+[1]))
    fixed_values.append(set_fixed_variables('plaintext','not_equal',range(32),[(speck.all_components_ids()[-1],list(range(32)))]))
    trail = mzn.find_one_xor_differential_trail(fixed_values=fixed_values)
    assert trail['status'] == 'UNSATISFIABLE'


def test_model_constraints():
    with pytest.raises(Exception):
        speck = SpeckBlockCipher(number_of_rounds=4)
        mzn = MznModel(speck)
        mzn.model_constraints()

def test_build_generic_cp_model_from_dictionary_xor_differential():

    """
    Differential ARX validation for Speck.

    The input and output differences used in the tests are taken from
    Table 4 (Differential Characteristics for Speck32/48/64) of:

    Kai Fu et al., "MILP-Based Automatic Search Algorithms for
    Differential and Linear Trails for Speck", https://eprint.iacr.org/2016/407.pdf
    """
    speck = SpeckBlockCipher(number_of_rounds=3)
    model = MznXorDifferentialModelARXOptimized(speck)
    component_and_model_types = []
    fixed_variables = []

    fixed_variables.append(
        set_fixed_variables(
            component_id="plaintext",
            constraint_type="equal",
            bit_positions=list(range(32)),
            bit_values=integer_to_bit_list(0x02110A04, 32, 'big')
        )
    )

    fixed_variables.append(
        set_fixed_variables(
            component_id="cipher_output_2_12",
            constraint_type="equal",
            bit_positions=list(range(32)),
            bit_values=integer_to_bit_list(0x80008000, 32, 'big')
        )
    )

    for component in speck.all_components():
        component_and_model_types.append({
            "component_object": component,
            "model_type": "minizinc_xor_differential_propagation_constraints"
        })
    model.build_generic_cp_model_from_dictionary(component_and_model_types, fixed_variables)

    weight=6
    constraints = model.weight_constraints(weight)
    model._model_constraints.extend(constraints)
    model.init_constraints()
    model._model_constraints.extend(model.objective_generator())
    model._model_constraints.extend(model.weight_constraints())

    result = model.solve_for_ARX(solver_name="cp-sat")

    total_weight = MznXorDifferentialModelARXOptimized._get_total_weight(result)

    trail = model._parse_result(
        result,
        "cp-sat",
        total_weight,
        "xor_differential",
        model._variables_declarations,
        model.cipher_id,
        model.probability_vars,
    )

    status = trail["status"]

    assert status in {
        "SATISFIABLE",
        "OPTIMAL",
        "OPTIMAL_SOLUTION",
        "ALL_SOLUTIONS",
    }

    assert "total_weight" in trail
    assert float(trail["total_weight"]) == 6

def test_build_generic_cp_model_from_dictionary_xor_linear():
    """
    Linear validation for Speck.

    The linear input/output masks used in the tests are taken from
    Table 6 of:

    Kai Fu et al., "MILP-Based Automatic Search Algorithms for
    Differential and Linear Trails for Speck", https://eprint.iacr.org/2016/407.pdf
    """
    speck = SpeckBlockCipher(
        block_bit_size=32,
        key_bit_size=64,
        number_of_rounds=3)
    model = MznXorLinearModel(speck)
    
    plaintext = set_fixed_variables(
        component_id='plaintext',
        constraint_type='equal',
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x03805224, 32, 'big')
    )

    output = set_fixed_variables(
        component_id="cipher_output_2_12",
        constraint_type="equal",
        bit_positions=range(32),
        bit_values=integer_to_bit_list(0x40A000C1, 32, 'big')
    )

    model.initialise_model()

    cipher_without_key_schedule = model._cipher.remove_key_schedule()
    model._cipher = cipher_without_key_schedule
    model.bit_bindings, model.bit_bindings_for_intermediate_output = get_bit_bindings(
        model._cipher, lambda record: f"{record[0]}_{record[2]}[{record[1]}]"
    )

    component_and_model_types = []
    for component in model._cipher.all_components():
        component_and_model_types.append({
            "component_object": component,
            "model_type": "cp_xor_linear_mask_propagation_constraints"
        })
    model.build_generic_cp_model_from_dictionary(component_and_model_types, [plaintext, output])

    constraints = model.branch_xor_linear_constraints()
    model._model_constraints.extend(constraints)
    weight = 5
    variables, constraints = model.weight_xor_linear_constraints(weight)
    model._variables_declarations.extend(variables)
    model._model_constraints.extend(constraints)
    variables, constraints = model.input_xor_linear_constraints()
    model._variables_declarations.extend(variables)
    model._model_constraints.extend(constraints)
    model._model_constraints.extend(model.final_xor_linear_constraints(weight))

    result = model.solve(model_type="xor_linear_one_solution", solver_name="cp-sat")
    
    trail = result if isinstance(result, dict) else result.to_dict()

    status = trail["status"]

    assert status in {
        Status.SATISFIED,
        Status.OPTIMAL_SOLUTION,
        Status.ALL_SOLUTIONS,
        "SATISFIABLE",
        "OPTIMAL",
    }

    assert "total_weight" in trail
    assert float(trail["total_weight"]) == 5.0

def test_build_generic_cp_model_with_unknown_component_type():

    cipher = SpeckBlockCipher(number_of_rounds=1)
    model = MznXorDifferentialModel(cipher)

    component = cipher.all_components()[0]
    component._type = "UNKNOWN_COMPONENT_TYPE"

    component_and_model_types = [{
        "component_object": component,
        "model_type": "cp_xor_differential_propagation_constraints"
    }]

    model.build_generic_cp_model_from_dictionary(component_and_model_types)

    assert model._model_constraints is not None

def test_get_command_for_solver_process_invalid_solver_name():
    cipher = SpeckBlockCipher(number_of_rounds=1)
    model = MznXorDifferentialModel(cipher)

    error_raised = False

    try:
        model.get_command_for_solver_process(
            model_type="xor_differential_one_solution",
            solver_name="invalid_solver",
            num_of_processors=None,
            timelimit=None
        )
    except NameError:
        error_raised = True

    assert error_raised is True


def test_get_command_for_solver_process_intermediate_solutions_flag():
    cipher = SpeckBlockCipher(number_of_rounds=1)
    model = MznXorDifferentialModel(cipher)

    command_without_intermediate = model.get_command_for_solver_process(
        model_type="xor_differential_one_solution",
        solver_name="chuffed",
        num_of_processors=None,
        timelimit=None,
        intermediate_solutions=False,
    )
    command_with_intermediate = model.get_command_for_solver_process(
        model_type="xor_differential_one_solution",
        solver_name="chuffed",
        num_of_processors=None,
        timelimit=None,
        intermediate_solutions=True,
    )

    assert "-i" not in command_without_intermediate
    assert "-i" in command_with_intermediate


def test_mzn_model_rejects_invalid_solver_type():
    cipher = SpeckBlockCipher(number_of_rounds=1)

    error_raised = False

    try:
        MznXorDifferentialModel(cipher, sat_or_milp="invalid")
    except TypeError:
        error_raised = True

    assert error_raised is True

def test_build_generic_cp_model_with_fixed_variables_non_arx():
    cipher = SpeckBlockCipher(number_of_rounds=1)
    model = MznXorDifferentialModel(cipher)

    fixed_variables = [
        set_fixed_variables(
            component_id="plaintext",
            constraint_type="equal",
            bit_positions=[0, 1],
            bit_values=[1, 0],
        )
    ]

    component_and_model_types = [
        {
            "component_object": component,
            "model_type": "cp_xor_differential_propagation_constraints",
        }
        for component in cipher.all_components()
    ]

    model.build_generic_cp_model_from_dictionary(
        component_and_model_types,
        fixed_variables
    )

    assert len(model._model_constraints) > 0


# zero plaintext difference, and also a nonzero one: no trail has both
IMPOSSIBLE_PLAINTEXT_DIFFERENCE = [
    set_fixed_variables("plaintext", "equal", range(32), [0] * 32),
    set_fixed_variables("plaintext", "not_equal", range(32), [0] * 32),
]


@pytest.mark.parametrize("solve_external", [True, False], ids=["external", "internal"])
def test_solve_reads_the_answer_of_the_solver(solve_external):
    """
    Goal: a solver that answers is still read correctly, now that a run without an answer raises.

    Method: a model with a solution is SATISFIABLE and one without is UNSATISFIABLE, with MiniZinc run both as a
    subprocess and through its Python interface.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    cp = MznXorDifferentialModel(speck)
    trail = cp.find_one_xor_differential_trail(solver_name="chuffed", solve_external=solve_external)
    assert trail["status"] == SATISFIABLE
    assert trail["solver_status"] == "SATISFIED"
    trail = cp.find_one_xor_differential_trail(
        fixed_values=IMPOSSIBLE_PLAINTEXT_DIFFERENCE, solver_name="chuffed", solve_external=solve_external
    )
    assert trail["status"] == UNSATISFIABLE
    assert trail["solver_status"] == "UNSATISFIABLE"


def test_solve_external_reaching_the_time_limit_before_a_solution(monkeypatch):
    """
    Goal: MiniZinc stopped by its time limit before any solution gives an UNKNOWN result, no longer a SATISFIABLE one.

    Method: simulate MiniZinc's =====UNKNOWN===== response when its time limit expires before a solution. The
    result is UNKNOWN, with no values and no weight. A real 1 ms limit is unreliable because the solver can finish.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    cp = MznXorDifferentialModel(speck)
    monkeypatch.setattr(
        cp, "get_command_for_solver_process", lambda *args, **kwargs: ["sh", "-c", "echo =====UNKNOWN====="]
    )
    trail = cp.find_one_xor_differential_trail(solver_name="chuffed", timelimit=1, solve_external=True)
    assert trail["status"] == UNKNOWN
    assert trail["solver_status"] == "UNKNOWN"
    assert trail["components_values"] == {}
    assert trail["total_weight"] is None


def _run_ending_after_a_solution(returncode):
    """Return subprocess.run, changed to end MiniZinc after its last solution, before proving it optimal."""
    run = subprocess.run

    def run_ending_after_a_solution(*args, **kwargs):
        solver_process = run(*args, **kwargs)
        lines = solver_process.stdout.splitlines(keepends=True)
        assert "==========\n" in lines
        lines.remove("==========\n")
        solver_process.stdout = "".join(lines)
        solver_process.returncode = returncode
        return solver_process

    return run_ending_after_a_solution


def test_solve_external_reaching_the_time_limit_after_a_solution(monkeypatch):
    """
    Goal: MiniZinc stopped by its time limit after a solution still gives that solution, SATISFIABLE, but no longer
    as if it were proved optimal (issue #774).

    Method: a real search for the lowest weight, whose output loses its last line, "==========" (the proof of
    optimality), as when the time limit stops the search after a solution; the solution is still read, and its
    solver_status is SATISFIED, not OPTIMAL_SOLUTION as for the complete search.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    optimal_trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(
        solver_name="chuffed", solve_external=True
    )
    assert optimal_trail["solver_status"] == "OPTIMAL_SOLUTION"
    monkeypatch.setattr(mzn_model_module.subprocess, "run", _run_ending_after_a_solution(0))
    trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(
        solver_name="chuffed", solve_external=True
    )
    assert trail["status"] == SATISFIABLE
    assert trail["solver_status"] == "SATISFIED"
    assert trail["total_weight"] == optimal_trail["total_weight"]
    assert trail["components_values"] == optimal_trail["components_values"]


def test_solve_external_failing_after_a_solution(monkeypatch):
    """
    Goal: the solutions printed by MiniZinc before it failed are still returned, with a warning.

    Method: as in the previous test, but MiniZinc then exits with code 1; each solution printed is complete, so the
    solution is still read, as before, and a warning gives the exit code.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    optimal_trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(
        solver_name="chuffed", solve_external=True
    )
    monkeypatch.setattr(mzn_model_module.subprocess, "run", _run_ending_after_a_solution(1))
    with pytest.warns(UserWarning, match="chuffed ended with exit code 1 after printing solutions"):
        trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(
            solver_name="chuffed", solve_external=True
        )
    assert trail["status"] == SATISFIABLE
    assert trail["components_values"] == optimal_trail["components_values"]


def test_solve_internal_reaching_the_time_limit_before_a_solution(monkeypatch):
    """
    Goal: MiniZinc stopped by its time limit before any solution gives an UNKNOWN result, no longer an UNSATISFIABLE
    one, when run through its Python interface.

    Method: the interface answers with the status UNKNOWN and no solution, as when its time limit is reached first.
    """

    class InstanceReachingTheTimeLimit:
        def __init__(self, *args):
            pass

        def solve(self, **kwargs):
            return SimpleNamespace(status=Status.UNKNOWN, statistics={}, solution=None)

    monkeypatch.setattr(mzn_model_module, "Instance", InstanceReachingTheTimeLimit)
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    cp = MznXorDifferentialModel(speck)
    trail = cp.find_one_xor_differential_trail(solver_name="chuffed")
    assert trail["status"] == UNKNOWN
    assert trail["solver_status"] == "UNKNOWN"
    assert trail["components_values"] == {}
    assert trail["total_weight"] is None


def test_solve_internal_reaching_the_time_limit_after_a_solution(monkeypatch):
    """
    Goal: through MiniZinc's Python interface, a search for the lowest weight stopped by its time limit after a
    solution gives that solution, SATISFIABLE, but not as if it were proved optimal (issue #774).

    Method: a real search whose result keeps its solution but has the status SATISFIED instead of OPTIMAL_SOLUTION, as
    when the time limit stops the search after a solution. A real time limit is unreliable: the solver can finish.
    """
    instance_class = mzn_model_module.Instance

    class InstanceReachingTheTimeLimit(instance_class):
        def solve(self, **kwargs):
            result = super().solve(**kwargs)
            assert result.status == Status.OPTIMAL_SOLUTION
            return SimpleNamespace(status=Status.SATISFIED, statistics=result.statistics, solution=result.solution)

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    optimal_trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(solver_name="chuffed")
    assert optimal_trail["solver_status"] == "OPTIMAL_SOLUTION"
    monkeypatch.setattr(mzn_model_module, "Instance", InstanceReachingTheTimeLimit)
    trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(solver_name="chuffed")
    assert trail["status"] == SATISFIABLE
    assert trail["solver_status"] == "SATISFIED"
    assert trail["total_weight"] == optimal_trail["total_weight"]


@pytest.mark.parametrize("solve_external", [True, False], ids=["external", "internal"])
def test_solve_with_intermediate_solutions_proves_only_the_last_one_optimal(solve_external):
    """
    Goal: of the intermediate solutions of a complete search for the lowest weight, only the last is OPTIMAL_SOLUTION.

    Method: each solution improves on the previous ones, so the earlier ones are SATISFIED; with MiniZinc run both as
    a subprocess and through its Python interface.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
    cp = MznXorDifferentialModel(speck)
    key = set_fixed_variables("key", "equal", range(64), [0] * 64)
    plaintext = set_fixed_variables("plaintext", "not_equal", range(32), [0] * 32)
    cp.build_xor_differential_trail_model(-1, [key, plaintext])
    trails = cp.solve(
        "xor_differential", solver_name="chuffed", solve_external=solve_external, intermediate_solutions_=True
    )
    trails = trails if isinstance(trails, list) else [trails]
    assert [trail["solver_status"] for trail in trails] == ["SATISFIED"] * (len(trails) - 1) + ["OPTIMAL_SOLUTION"]
    assert trails[-1]["total_weight"] == min(trail["total_weight"] for trail in trails)


def test_solve_internal_with_a_single_intermediate_solution(monkeypatch):
    """
    Goal: a search for intermediate solutions whose first solution is already the last gives that solution, instead
    of failing with AttributeError on the list of solutions.

    Method: MiniZinc's Python interface gives intermediate solutions as a list, also of one solution; a real result is
    reduced to its last solution, in a list, as when the solver finds the optimum first.
    """
    instance_class = mzn_model_module.Instance

    class InstanceFindingTheOptimumFirst(instance_class):
        def solve(self, **kwargs):
            result = super().solve(**kwargs)
            assert isinstance(result.solution, list)
            statistics = {**result.statistics, "nSolutions": 1}
            return SimpleNamespace(status=result.status, statistics=statistics, solution=result.solution[-1:])

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=3)
    cp = MznXorDifferentialModel(speck)
    cp.build_xor_differential_trail_model(-1)
    optimal_trail = cp.solve("xor_differential_one_solution", solver_name="chuffed")
    monkeypatch.setattr(mzn_model_module, "Instance", InstanceFindingTheOptimumFirst)
    trail = cp.solve("xor_differential", solver_name="chuffed", intermediate_solutions_=True)
    assert trail["status"] == SATISFIABLE
    assert trail["solver_status"] == "OPTIMAL_SOLUTION"
    assert trail["total_weight"] == optimal_trail["total_weight"]


def test_lowest_weight_search_stopped_by_a_real_time_limit_is_not_reported_optimal():
    """
    Goal: the case of issue #774: a search for the lowest weight stopped by a real time limit is OPTIMAL_SOLUTION only
    with the lowest weight.

    Method: the lowest weight of 6-round Speck32/64 in the single-key setting is 13; in 2 seconds the solver usually
    stops with a higher weight (SATISFIED) or before a trail (UNKNOWN), depending on the machine. Through the Python
    interface the time limit needs a number of processors, which chuffed does not take there.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=6)
    key = set_fixed_variables("key", "equal", range(64), [0] * 64)
    plaintext = set_fixed_variables("plaintext", "not_equal", range(32), [0] * 32)
    trail = MznXorDifferentialModel(speck).find_lowest_weight_xor_differential_trail(
        [key, plaintext], solver_name="cp-sat", timelimit=2, num_of_processors=1
    )
    if trail["solver_status"] == "OPTIMAL_SOLUTION":
        assert float(trail["total_weight"]) == 13
    elif trail["solver_status"] == "SATISFIED":
        assert trail["status"] == SATISFIABLE
        assert float(trail["total_weight"]) >= 13
    else:
        assert (trail["status"], trail["solver_status"]) == (UNKNOWN, "UNKNOWN")


def test_search_for_all_trails_stopped_by_a_real_time_limit_is_not_reported_complete():
    """
    Goal: the trails found by a search for all the trails stopped by a real time limit are SATISFIED, not
    ALL_SOLUTIONS, so that an incomplete list is told from a complete one.

    Method: 3-round Speck8/16 with no key difference has 4274 trails of weight at most 6 (chuffed lists them in about
    3 seconds, cp-sat with one processor in about 30); in 2 seconds cp-sat lists a few hundred. The empty list, when
    the solver stops before a trail, is what this method returns for no trail too.
    """
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=3)
    key = set_fixed_variables("key", "equal", range(16), [0] * 16)
    plaintext = set_fixed_variables("plaintext", "not_equal", range(8), [0] * 8)
    trails = MznXorDifferentialModel(speck).find_all_xor_differential_trails_with_weight_at_most(
        6, 0, [key, plaintext], solver_name="cp-sat", timelimit=2, num_of_processors=1
    )
    solver_statuses = {trail["solver_status"] for trail in trails}
    if solver_statuses == {"ALL_SOLUTIONS"}:
        assert len(trails) == 4274
    elif trails:
        assert solver_statuses == {"SATISFIED"}
        assert len(trails) < 4274
        assert all(trail["status"] == SATISFIABLE for trail in trails)


@pytest.mark.parametrize(
    "model, optimisation",
    [
        ("var 0..3: weight;\nsolve minimize weight;\n", True),
        ("solve :: int_search(x, input_order, indomain_min)\n      maximize count(x, 0);", True),
        ("% solve minimize weight;\nsolve satisfy;\n", False),
        ("var 0..3: minimize_me;\nsolve satisfy;\n", False),
    ],
    ids=["minimize", "annotated maximize", "commented out", "satisfy"],
)
def test_is_optimisation_model(model, optimisation):
    assert is_optimisation_model(model) is optimisation


@pytest.mark.parametrize(
    "lines, optimisation, expected",
    [
        (["x = 1", "----------", "=========="], True, Status.OPTIMAL_SOLUTION),
        (["x = 1", "----------", "=========="], False, Status.ALL_SOLUTIONS),
        (["x = 3", "----------", "x = 2", "----------"], True, Status.SATISFIED),
        (["x = 1", "----------"], False, Status.SATISFIED),
        (["=====UNSATISFIABLE====="], True, Status.UNSATISFIABLE),
        (["=====UNSATorUNBOUNDED====="], True, Status.UNSATISFIABLE),
        (["=====UNKNOWN====="], True, Status.UNKNOWN),
    ],
    ids=[
        "optimal",
        "all solutions",
        "time limit after solutions",
        "one solution",
        "unsat",
        "unsat or unbounded",
        "time limit before a solution",
    ],
)
def test_get_solver_output_status(lines, optimisation, expected):
    """
    Goal: MiniZinc's output gives the same status as its Python interface would: OPTIMAL_SOLUTION only with
    "==========" after the solutions of a model that minimizes or maximizes.
    """
    assert get_solver_output_status(lines, optimisation) == expected


def test_set_solver_status():
    """
    Goal: solver_status is MiniZinc's status by name, and only the last solution of a run can be OPTIMAL_SOLUTION.
    """
    solutions = [{"status": SATISFIABLE} for _ in range(3)]
    assert set_solver_status(solutions, Status.OPTIMAL_SOLUTION) is solutions
    assert [solution["solver_status"] for solution in solutions] == ["SATISFIED", "SATISFIED", "OPTIMAL_SOLUTION"]
    assert all(solution["status"] == SATISFIABLE for solution in solutions)
    solutions = [{}, {}]
    set_solver_status(solutions, Status.ALL_SOLUTIONS)
    assert [solution["solver_status"] for solution in solutions] == ["ALL_SOLUTIONS", "ALL_SOLUTIONS"]
    assert set_solver_status({}, Status.SATISFIED) == {"solver_status": "SATISFIED"}
    assert set_solver_status({}, Status.UNBOUNDED) == {"solver_status": "UNSATISFIABLE"}
    assert set_solver_status([], Status.UNKNOWN) == []


@pytest.mark.parametrize(
    "solver_script, message",
    [
        ("echo =====ERROR=====", "chuffed answered ERROR (exit code 0)"),
        ("echo 'Error: type error: undefined identifier' >&2; exit 1", "chuffed failed (exit code 1)"),
        ("kill -9 $$", "chuffed failed (killed by SIGKILL)"),
        ("true", "chuffed printed no solution and no status (exit code 0)"),
    ],
    ids=["error status", "error", "killed", "no output"],
)
def test_solve_external_without_answer(monkeypatch, solver_script, message):
    """
    Goal: MiniZinc that gives no answer raises an error naming the solver and why, instead of an unrelated error
    (e.g. UnboundLocalError when it was killed) or a SATISFIABLE trail with no values.

    Method: a shell script stands for MiniZinc.
    """
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    cp = MznXorDifferentialModel(speck)
    cp.build_xor_differential_trail_model()
    monkeypatch.setattr(cp, "get_command_for_solver_process", lambda *args, **kwargs: ["sh", "-c", solver_script])
    with pytest.raises(SolverCrashedError, match=re.escape(message)):
        cp.solve("xor_differential", solver_name="chuffed", solve_external=True)


def test_get_solver_result_status():
    """
    Goal: a MiniZinc result without an answer raises an error instead of being read as UNSATISFIABLE.

    Method: ERROR raises; a solution, UNSATISFIABLE, UNBOUNDED (how the interface reads "=====UNSATorUNBOUNDED=====",
    e.g. from MIP solvers) and UNKNOWN (e.g. a time limit) are answers.
    """
    with pytest.raises(SolverCrashedError, match="cp-sat answered ERROR"):
        get_solver_result_status("cp-sat", SimpleNamespace(status=Status.ERROR))
    for result_status in (Status.SATISFIED, Status.ALL_SOLUTIONS, Status.OPTIMAL_SOLUTION):
        assert get_solver_result_status("cp-sat", SimpleNamespace(status=result_status)) == SATISFIABLE
    for result_status in (Status.UNSATISFIABLE, Status.UNBOUNDED):
        assert get_solver_result_status("coin-bc", SimpleNamespace(status=result_status)) == UNSATISFIABLE
    assert get_solver_result_status("cp-sat", SimpleNamespace(status=Status.UNKNOWN)) == UNKNOWN
