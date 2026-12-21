import itertools

from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
from claasp.cipher_modules.models.sat.solvers import CADICAL_EXT
from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.ciphers.permutations.chacha_permutation import ROUND_MODE_HALF, ChachaPermutation
from claasp.name_mappings import INPUT_PLAINTEXT, SATISFIABLE


def test_differential_linear_trail_with_a_windowed_probabilistic_middle_part_4_rounds_chacha(benchmark):
    """
    Goal: the SAT differential-linear model finds the 4-round ChaCha differential-linear trail of [BGGMP2023]_
    (Bellini, Gerault, Grados, Makarim, Peyrin, *Fully Automated Differential-Linear Attacks against ARX Ciphers*,
    ePrint 2023/181), with the windowed probabilistic truncated model in the middle part.

    Method: ChaCha in half rounds (8 half rounds = 4 rounds): half rounds 0-1 are the differential part, half round 2
    the windowed probabilistic truncated middle part, half rounds 3-7 the linear part. The input difference, the truncated
    difference after the middle part and the output mask of the paper are fixed, and the search asks for a trail of
    weight at most 60.

    How to reproduce: from the root of the repository, with CaDiCaL (``cadical``) on the ``PATH``, run
    ``pytest -v tests/benchmark/sat_differential_linear_model_test.py``. It takes about 3 minutes and needs about
    17 GB of memory, almost all of it to build the SAT model (with the whole trail fixed it still takes as long), so
    it is a benchmark and not a unit test; a 6-round Speck case in
    ``tests/unit/cipher_modules/models/sat/sat_models/sat_differential_linear_test.py`` tests the same model in under
    a second. The weight of the trail found depends on the solver: CaDiCaL 1.5.3 gives 13, Kissat 4.0.4 gives 11.
    """
    chacha = ChachaPermutation(number_of_rounds=8, round_mode=ROUND_MODE_HALF)
    top_part_components = []
    middle_part_components = []
    bottom_part_components = []
    for round_number in range(2):
        top_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(2, 3):
        middle_part_components.append(chacha.components_in_round(round_number))
    for round_number in range(3, 8):
        bottom_part_components.append(chacha.components_in_round(round_number))

    middle_part_components = list(itertools.chain(*middle_part_components))
    bottom_part_components = list(itertools.chain(*bottom_part_components))

    middle_part_components = [component.id for component in middle_part_components]
    bottom_part_components = [component.id for component in bottom_part_components]

    state_size = 512
    initial_state_positions = [0] * state_size
    initial_state_positions[508] = 1

    plaintext = set_fixed_variables(
        component_id=INPUT_PLAINTEXT,
        constraint_type="equal",
        bit_positions=list(range(state_size)),
        bit_values=integer_to_bit_list(
            0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000,
            state_size,
            "big",
        ),
    )

    intermediate_output_2_24_string = "0000000000000000000000000000000000000000000000000000000000000000001000000010000000000?10000000100000010000000000000000000000000000000000010000000000000000000000?100000000000100000000000000000000000100000000000100000000000100001000100010001000100010001000100000001000000010001000000010000000000000000000000000010000000000000000000000?1000000000001000000000000000100000001000000000001000000000000000000000000000000000000000?100000001000100000001000000000000000000000000001000000000000000000000011000000000001000000"
    intermediate_output_2_24_position_values = []
    for intermediate_output_2_24_char in intermediate_output_2_24_string:
        if intermediate_output_2_24_char == "?":
            intermediate_output_2_24_position_values.append(2)
        else:
            intermediate_output_2_24_position_values.append(int(intermediate_output_2_24_char))

    intermediate_output_2_24 = set_fixed_variables(
        component_id="intermediate_output_2_24",
        constraint_type="equal",
        bit_positions=list(range(state_size)),
        bit_values=intermediate_output_2_24_position_values,
    )

    ciphertext = set_fixed_variables(
        component_id="cipher_output_7_24",
        constraint_type="equal",
        bit_positions=list(range(state_size)),
        bit_values=integer_to_bit_list(
            0x00000001000000000000000101010181000080800000000000000000000800800000100000000101000000010000000000000000000000010100000100000101,
            state_size,
            "big",
        ),
    )

    component_model_list = {
        "middle_part_components": middle_part_components,
        "bottom_part_components": bottom_part_components,
    }

    sat_heterogeneous_model = SatDifferentialLinearModel(
        chacha, component_model_list, middle_part_model="sat_windowed_probabilistic_truncated_xor_differential_constraints"
    )

    trail = benchmark.pedantic(
        sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight,
        kwargs=dict(
            weight=60,
            fixed_values=[plaintext, ciphertext, intermediate_output_2_24],
            solver_name=CADICAL_EXT,
            num_unknown_vars=8,
            unknown_window_size_configuration={
                "max_number_of_sequences_window_size_0": 80,
                "max_number_of_sequences_window_size_1": 25,
                "max_number_of_sequences_window_size_2": 190,
            },
        ),
        rounds=1,
        iterations=1,
    )
    assert trail["status"] == SATISFIABLE
    assert trail["total_weight"] <= 60
