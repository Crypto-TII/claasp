from types import SimpleNamespace

import pytest
from minizinc import Status

from claasp.cipher_modules.models.cp.mzn_models.mzn_xor_differential_model_arx_optimized import (
    MznXorDifferentialModelARXOptimized,
)
from claasp.cipher_modules.models.cp.solvers import CPSAT
from claasp.ciphers.block_ciphers.raiden_block_cipher import RaidenBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.tea_block_cipher import TeaBlockCipher

SPECK4 = SpeckBlockCipher(number_of_rounds=4, block_bit_size=32, key_bit_size=64)
MZN4 = MznXorDifferentialModelARXOptimized(SPECK4)

SPECK5 = SpeckBlockCipher(number_of_rounds=5, block_bit_size=32, key_bit_size=64)
MZN5 = MznXorDifferentialModelARXOptimized(SPECK5)


def generate_fixed_variables(block_size, key_size):
    bit_positions = list(range(block_size))
    bit_positions_key = list(range(key_size))
    fixed_variables = [
        {
            "component_id": "plaintext",
            "constraint_type": "sum",
            "bit_positions": bit_positions,
            "operator": ">",
            "value": "0",
        },
        {
            "component_id": "key",
            "constraint_type": "sum",
            "bit_positions": bit_positions_key,
            "operator": "=",
            "value": "0",
        },
    ]
    return fixed_variables


fixed_variables_32_64 = generate_fixed_variables(32, 64)
fixed_variables_64_128 = generate_fixed_variables(64, 128)


def test_build_lowest_weight_xor_differential_trail_model():
    MZN5.build_lowest_weight_xor_differential_trail_model(fixed_variables_32_64)
    result = MZN5.solve_for_ARX(CPSAT)
    assert result.statistics["nSolutions"] > 1


def test_build_lowest_xor_differential_trails_with_at_most_weight():
    MZN5.build_lowest_xor_differential_trails_with_at_most_weight(100, fixed_variables_32_64)
    result = MZN5.solve_for_ARX(CPSAT)

    assert result.statistics["nSolutions"] > 1


def test_find_all_xor_differential_trails_with_fixed_weight():
    result = MZN5.find_all_xor_differential_trails_with_fixed_weight(
        5, solver_name=CPSAT, fixed_values=fixed_variables_32_64
    )

    assert result["total_weight"] is None


def test_find_all_xor_differential_trails_after_a_complete_search():
    """
    Goal: a search for all the trails that finishes returns them as ALL_SOLUTIONS; before, it crashed reading the list
    of solutions as one solution.

    Method: in 4-round Speck32/64 with no key difference, the search finds one trail of weight 5, the lowest weight.
    """
    trails = MznXorDifferentialModelARXOptimized(SPECK4).find_all_xor_differential_trails_with_fixed_weight(
        5, solver_name=CPSAT, fixed_values=fixed_variables_32_64
    )
    assert [(trail["total_weight"], trail["status"], trail["solver_status"]) for trail in trails] == [
        (5, "ALL_SOLUTIONS", "ALL_SOLUTIONS")
    ]


@pytest.mark.parametrize("status", [Status.SATISFIED, Status.ALL_SOLUTIONS, Status.OPTIMAL_SOLUTION])
def test_get_total_weight_reads_a_list_of_solutions_whatever_the_status(status):
    """
    Goal: all solutions and intermediate solutions, which MiniZinc gives as a list, are parsed as a list also when the
    search finished (ALL_SOLUTIONS, OPTIMAL_SOLUTION), not only when it was stopped (SATISFIED).
    """
    result = SimpleNamespace(status=status, solution=[SimpleNamespace(objective=5)], objective=5)
    assert MznXorDifferentialModelARXOptimized._get_total_weight(result) == "list_of_solutions"


def test_find_all_xor_differential_trails_with_weight_at_most():
    result = MZN4.find_all_xor_differential_trails_with_weight_at_most(
        1, solver_name=CPSAT, fixed_values=fixed_variables_32_64
    )
    assert result[0]["total_weight"] > 1


def test_find_lowest_weight_xor_differential_trail():
    result = MZN5.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    assert result["total_weight"] == 9
    assert result["status"] == result["solver_status"] == "OPTIMAL_SOLUTION"

    mzn = MznXorDifferentialModelARXOptimized(SPECK5, [0, 0, 0, 0, 0])
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    assert result["total_weight"] == 9

    speck = SpeckBlockCipher(number_of_rounds=4)
    mzn = MznXorDifferentialModelARXOptimized(speck)
    bit_positions_key = list(range(64))
    fixed_variables = [
        {
            "component_id": "key",
            "constraint_type": "sum",
            "bit_positions": bit_positions_key,
            "operator": ">",
            "value": "0",
        }
    ]
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables)
    assert result["total_weight"] == 0

    tea = TeaBlockCipher(number_of_rounds=2)
    mzn = MznXorDifferentialModelARXOptimized(tea)
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_64_128)
    assert result["total_weight"] > 1

    raiden = RaidenBlockCipher(number_of_rounds=2)
    mzn = MznXorDifferentialModelARXOptimized(raiden, sat_or_milp="milp")
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_64_128)
    assert result["total_weight"] == 6

    pr_weights_per_round = [
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
    ]
    mzn = MznXorDifferentialModelARXOptimized(SPECK5, probability_weight_per_round=pr_weights_per_round)
    solution = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    round1_weight = solution["component_values"]["modadd_0_1"]["weight"]
    assert 2 <= round1_weight <= 4
    component_values = solution["component_values"]
    round2_weight = component_values["modadd_1_2"]["weight"] + component_values["modadd_1_7"]["weight"]
    round3_weight = component_values["modadd_2_2"]["weight"] + component_values["modadd_2_7"]["weight"]
    round4_weight = component_values["modadd_3_2"]["weight"] + component_values["modadd_3_7"]["weight"]
    round5_weight = component_values["modadd_4_2"]["weight"] + component_values["modadd_4_7"]["weight"]
    assert 2 <= round2_weight <= 4
    assert 2 <= round3_weight <= 4
    assert 2 <= round4_weight <= 4
    assert 2 <= round5_weight <= 4

    mzn = MznXorDifferentialModelARXOptimized(SPECK5, sat_or_milp="milp")
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    assert result["total_weight"] == 9

    mzn = MznXorDifferentialModelARXOptimized(SPECK5, [0, 0, 0, 0, 0])
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    assert result["total_weight"] == 9

    speck = SpeckBlockCipher(number_of_rounds=4)
    mzn = MznXorDifferentialModelARXOptimized(speck, sat_or_milp="milp")
    bit_positions_key = list(range(64))
    fixed_variables = [
        {
            "component_id": "key",
            "constraint_type": "sum",
            "bit_positions": bit_positions_key,
            "operator": ">",
            "value": "0",
        }
    ]
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables)
    assert result["total_weight"] == 0

    tea = TeaBlockCipher(number_of_rounds=2)
    mzn = MznXorDifferentialModelARXOptimized(tea, sat_or_milp="milp")
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_64_128)
    assert result["total_weight"] > 1

    raiden = RaidenBlockCipher(number_of_rounds=2)
    mzn = MznXorDifferentialModelARXOptimized(raiden, sat_or_milp="milp")
    result = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_64_128)
    assert result["total_weight"] == 6

    pr_weights_per_round = [
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
        {"min_bound": 2, "max_bound": 4},
    ]
    mzn = MznXorDifferentialModelARXOptimized(
        SPECK5, probability_weight_per_round=pr_weights_per_round, sat_or_milp="milp"
    )
    solution = mzn.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    round1_weight = solution["component_values"]["modadd_0_1"]["weight"]
    assert 2 <= round1_weight <= 4
    component_values = solution["component_values"]
    round2_weight = component_values["modadd_1_2"]["weight"] + component_values["modadd_1_7"]["weight"]
    round3_weight = component_values["modadd_2_2"]["weight"] + component_values["modadd_2_7"]["weight"]
    round4_weight = component_values["modadd_3_2"]["weight"] + component_values["modadd_3_7"]["weight"]
    round5_weight = component_values["modadd_4_2"]["weight"] + component_values["modadd_4_7"]["weight"]
    assert 2 <= round2_weight <= 4
    assert 2 <= round3_weight <= 4
    assert 2 <= round4_weight <= 4
    assert 2 <= round5_weight <= 4


def test_find_lowest_weight_for_short_xor_differential_trail():
    MZN4.set_max_number_of_carries_on_arx_cipher(0)
    MZN4.set_max_number_of_nonlinear_carries(0)
    result = MZN4.find_lowest_weight_xor_differential_trail(solver_name=CPSAT, fixed_values=fixed_variables_32_64)
    assert result["total_weight"] == 5


def test_get_probability_vars_from_key_schedule():
    mzn = MznXorDifferentialModelARXOptimized(SPECK4)
    mzn.build_xor_differential_trail_model(fixed_variables=[])
    expected_result = ["p_modadd_1_2_0", "p_modadd_2_2_0", "p_modadd_3_2_0"]
    assert set(mzn.get_probability_vars_from_key_schedule()) == set(expected_result)


def test_get_probability_vars_from_permutation():
    mzn = MznXorDifferentialModelARXOptimized(SPECK4)
    mzn.build_xor_differential_trail_model(fixed_variables=[])
    expected_result = ["p_modadd_0_1_0", "p_modadd_1_7_0", "p_modadd_2_7_0", "p_modadd_3_7_0"]
    assert set(mzn.get_probability_vars_from_permutation()) == set(expected_result)


def test_find_min_of_max_xor_differential_between_permutation_and_key_schedule():
    mzn = MznXorDifferentialModelARXOptimized(SPECK4)
    result = mzn.find_min_of_max_xor_differential_between_permutation_and_key_schedule(
        fixed_values=fixed_variables_32_64, solver_name=CPSAT
    )
    assert result["total_weight"] == 5


def test_only_the_last_intermediate_solution_is_optimal():
    """
    Goal: of the intermediate solutions of a search for the lowest weight, only the last is OPTIMAL_SOLUTION, in both
    status (MiniZinc's status in this model) and solver_status; before, each solution had the status of the run.
    """
    solutions = MznXorDifferentialModelARXOptimized._set_statuses([{}, {}], Status.OPTIMAL_SOLUTION)
    assert [solution["status"] for solution in solutions] == ["SATISFIED", "OPTIMAL_SOLUTION"]
    assert [solution["solver_status"] for solution in solutions] == ["SATISFIED", "OPTIMAL_SOLUTION"]
    assert MznXorDifferentialModelARXOptimized._set_statuses({}, Status.SATISFIED) == {
        "status": "SATISFIED",
        "solver_status": "SATISFIED",
    }
