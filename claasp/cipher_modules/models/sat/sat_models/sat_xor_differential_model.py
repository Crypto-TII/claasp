# ****************************************************************************
# Copyright 2023 Technology Innovation Institute
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
# ****************************************************************************

import time
from copy import deepcopy
from functools import partial
from math import log2, pow

from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.sat_trail_search_model import SatTrailSearchModel
from claasp.cipher_modules.models.sat.sat_models.sat_cipher_model import SatCipherModel
from claasp.cipher_modules.models.sat.utils.utils import _cms_satisfiability_checker
from claasp.cipher_modules.models.utils import (
    AllTrailsSearchLog,
    get_single_key_scenario_format_for_fixed_values,
    hex_to_bitlist,
    is_satisfiable,
    join_and_sanitize_strings,
    set_component_solution,
    set_fixed_variables,
)
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INPUT_KEY,
    INPUT_PLAINTEXT,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SBOX,
    WORD_OPERATION,
    XOR_DIFFERENTIAL,
)


class SatXorDifferentialModel(SatTrailSearchModel):
    def __init__(self, cipher, counter="sequential", compact=False):
        self._window_size_by_component_id_values = None
        self._window_size_by_round_values = None
        self._window_size_full_window_vars = None
        self._window_size_number_of_full_window = None
        self._window_size_full_window_operator = None
        self._window_size_weight_pr_vars = -1
        super().__init__(cipher, counter, compact)

    def build_xor_differential_trail_model(self, weight=-1, fixed_variables=[]):
        """
        Build the model for the search of XOR DIFFERENTIAL trails.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); a specific weight. If set to a non-negative integer, bounds
          the XOR trail weight
        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format

        .. SEEALSO::

            :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=22)
            sage: sat = SatXorDifferentialModel(speck)
            sage: sat.build_xor_differential_trail_model()
        """
        variables = []
        self._variables_list = []
        if not fixed_variables:
            fixed_variables = get_single_key_scenario_format_for_fixed_values(self._cipher)
        constraints = SatModel.fix_variables_value_constraints(fixed_variables)
        self._model_constraints = constraints
        component_types = (
            CONSTANT,
            INTERMEDIATE_OUTPUT,
            CIPHER_OUTPUT,
            LINEAR_LAYER,
            PERMUTATION_COMPONENT,
            SBOX,
            MIX_COLUMN,
            WORD_OPERATION,
        )
        operation_types = ("AND", "MODADD", "MODSUB", "NOT", "OR", "ROTATE", "SHIFT", "XOR")

        for component in self._cipher.all_components():
            operation = component.description[0]
            if component.type not in component_types or (
                WORD_OPERATION == component.type and operation not in operation_types
            ):
                raise ValueError(f"{component.id} not yet implemented")
            else:
                variables, constraints = component.sat_xor_differential_propagation_constraints(self)

            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        if weight != -1:
            variables, constraints = self.weight_constraints(weight)
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        if self._window_size_full_window_vars is not None:
            self._variables_list.extend(self._window_size_full_window_vars)

            if self._window_size_number_of_full_window == 0:
                self._variables_list.extend([])
                self._model_constraints.extend([f"-{variable}" for variable in self._window_size_full_window_vars])
                return

            if self._window_size_full_window_operator == "at_least":
                all_ones_dummy_variables, all_ones_constraints = self._sequential_counter_algorithm(
                    self._window_size_full_window_vars,
                    self._window_size_number_of_full_window - 1,
                    "dummy_all_ones_at_least",
                    greater_or_equal=True,
                )
            elif self._window_size_full_window_operator == "at_most":
                all_ones_dummy_variables, all_ones_constraints = self._sequential_counter_algorithm(
                    self._window_size_full_window_vars,
                    self._window_size_number_of_full_window,
                    "dummy_all_ones_at_most",
                    greater_or_equal=False,
                )
            elif self._window_size_full_window_operator == "exactly":
                all_ones_dummy_variables1, all_ones_constraints1 = self._sequential_counter_algorithm(
                    self._window_size_full_window_vars,
                    self._window_size_number_of_full_window,
                    "dummy_all_ones_at_least",
                    greater_or_equal=True,
                )
                all_ones_dummy_variables2, all_ones_constraints2 = self._sequential_counter_algorithm(
                    self._window_size_full_window_vars,
                    self._window_size_number_of_full_window,
                    "dummy_all_ones_at_most",
                    greater_or_equal=False,
                )
                all_ones_dummy_variables = all_ones_dummy_variables1 + all_ones_dummy_variables2
                all_ones_constraints = all_ones_constraints1 + all_ones_constraints2
            else:
                raise ValueError(f"Unknown operator {self._window_size_full_window_operator}")

            self._variables_list.extend(all_ones_dummy_variables)
            self._model_constraints.extend(all_ones_constraints)

    def build_xor_differential_trail_and_checker_model_at_intermediate_output_level(
        self, weight=-1, fixed_variables=[]
    ):
        """
        Build the XOR differential trail model together with a checker model for the intermediate output level.

        The checker model verifies that there is at least one message pair satisfying the found trail at every
        intermediate output.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); a specific weight. If set to a non-negative integer, bounds
          the XOR trail weight
        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format

        .. SEEALSO::

            :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=22)
            sage: sat = SatXorDifferentialModel(speck)
            sage: sat.build_xor_differential_trail_and_checker_model_at_intermediate_output_level()
        """
        self.build_xor_differential_trail_model(weight, fixed_variables)
        internal_cipher = deepcopy(self._cipher)
        internal_cipher.convert_to_compound_xor_cipher()
        sat = SatCipherModel(internal_cipher)
        sat.build_cipher_model()
        self._variables_list.extend(sat._variables_list)
        self._model_constraints.extend(sat._model_constraints)

    def _constraints_to_negate_solution(self, solution):
        """
        Return a string with constraints to prevent the model from rediscovering a given solution.

        INPUT:

        - ``solution`` -- **differential trail**; the trail that should be avoided

        """
        literals = []
        for input_, bit_len in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            value_to_avoid = int(solution["components_values"][input_]["value"], base=16)
            minus = ["-" * (value_to_avoid >> i & 1) for i in reversed(range(bit_len))]
            literals.extend([f"{minus[i]}{input_}_{i}" for i in range(bit_len)])
        for component in self._cipher.all_components():
            bit_len = component.output_bit_size
            if component.type == SBOX or (
                component.type == WORD_OPERATION
                and component.description[0] in ("AND", "MODADD", "MODSUB", "OR", "SHIFT_BY_VARIABLE_AMOUNT")
            ):
                value_to_avoid = int(solution["components_values"][component.id]["value"], base=16)
                minus = ["-" * (value_to_avoid >> i & 1) for i in reversed(range(bit_len))]
                literals.extend([f"{minus[i]}{component.id}_{i}" for i in range(bit_len)])
        return " ".join(literals)

    def find_all_xor_differential_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, options=None, log=False
    ):
        """
        Return a list of solutions containing all the XOR differential trails having the ``fixed_weight`` weight.

        By default, the search is set in the single-key setting.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight to be fixed
        - ``fixed_values`` -- **list** (default: `[]`); they can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_find_all_xor_differential_trails_with_fixed_weight_<fixed_weight>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per run of the solver, i.e. one per trail as soon as it is
          found, and a final line with the number of trails; each trail is also saved, as JSON on a single line, in
          the file of the same name ending with ``.jsonl``
          (see :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trails = sat.find_all_xor_differential_trails_with_fixed_weight(9)
            sage: len(trails) == 2
            True

            # related-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64
            ....: )
            sage: trails = sat.find_all_xor_differential_trails_with_fixed_weight(2, fixed_values=[key])
            sage: len(trails) == 2
            True
        """
        log_file_name = (
            f"{self._cipher}__sat_find_all_xor_differential_trails_with_fixed_weight_{fixed_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        with AllTrailsSearchLog(
            log_file_name,
            self.cipher_id,
            XOR_DIFFERENTIAL,
            solver_name,
            options,
            fixed_values,
            fixed_weight,
            fixed_weight,
            log,
        ) as trails_log:
            return self._find_all_xor_differential_trails_with_fixed_weight(
                fixed_weight, fixed_values, solver_name, options, trails_log
            )

    def _find_all_xor_differential_trails_with_fixed_weight(
        self, fixed_weight, fixed_values, solver_name, options, trails_log
    ):
        """
        Return a list of solutions containing all the XOR differential trails having the ``fixed_weight`` weight.

        It is the search of :py:meth:`~SatXorDifferentialModel.find_all_xor_differential_trails_with_fixed_weight`:
        each run of the solver is saved by ``trails_log``, an
        :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`, which writes nothing if it is disabled.
        """
        start_building_time = time.time()
        self.build_xor_differential_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        if self._counter == self._sequential_counter:
            hw_variables = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]
            if fixed_weight > len(hw_variables):
                return []
            if fixed_weight == len(hw_variables):
                self._model_constraints.extend(hw_variables)
            else:
                self._sequential_counter_greater_or_equal(fixed_weight, "dummy_hw_1")
        end_building_time = time.time()
        trails_log.start_step(fixed_weight)
        solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name, options=options)
        trails_log.save_step(solution)
        solutions_list = []
        while is_satisfiable(solution):
            solution["building_time_seconds"] = end_building_time - start_building_time
            solution["test_name"] = "find_all_xor_differential_trails_with_fixed_weight"
            solutions_list.append(solution)
            new_constraint = self._constraints_to_negate_solution(solution)
            self._model_constraints.append(new_constraint)
            trails_log.start_step(fixed_weight)
            solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name, options=options)
            trails_log.save_step(solution)

        return solutions_list

    def find_all_xor_differential_trails_with_weight_at_most(
        self, max_weight, min_weight=0, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, options=None, log=False
    ):
        """
        Return a list of solutions.

        By default, the search is set in the single-key setting.
        The list contains all the XOR differential trails having the weight lying in the interval
        ``[min_weight, max_weight]``, sorted by weight. With the sequential counter (the default), they are all
        searched in a single model, in which the weight is bounded by ``min_weight`` and ``max_weight``, so that only
        the last run of the solver proves that no other trail exists; with the parallel counter, which can only fix
        the weight to a single value, they are searched weight by weight.

        INPUT:

        - ``max_weight`` -- **integer**; the weight at which the search stops
        - ``min_weight`` -- **integer** (default: `0`); the weight from which to start the search
        - ``fixed_values`` -- **list** (default: `[]`); they can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_find_all_xor_differential_trails_with_weight_at_most_<max_weight>_min_weight_<min_weight>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per run of the solver, i.e. one per trail as soon as it is
          found, and a final line with the number of trails; each trail is also saved, as JSON on a single line, in
          the file of the same name ending with ``.jsonl``
          (see :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trails = sat.find_all_xor_differential_trails_with_weight_at_most(10, 9)
            sage: len(trails) == 28
            True

            # related-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64
            ....: )
            sage: trails = sat.find_all_xor_differential_trails_with_weight_at_most(3, 2, fixed_values=[key])
            sage: len(trails) == 9
            True
        """
        log_file_name = (
            f"{self._cipher}__sat_find_all_xor_differential_trails_with_weight_at_most_{max_weight}"
            f"_min_weight_{min_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solutions_list = []
        with AllTrailsSearchLog(
            log_file_name,
            self.cipher_id,
            XOR_DIFFERENTIAL,
            solver_name,
            options,
            fixed_values,
            min_weight,
            max_weight,
            log,
        ) as trails_log:
            for solution in self._find_all_xor_differential_trails_with_weight_between(
                min_weight, max_weight, fixed_values, solver_name, options, trails_log
            ):
                solution["test_name"] = "find_all_xor_differential_trails_with_weight_at_most"
                solutions_list.append(solution)
        solutions_list.sort(key=lambda solution: solution["total_weight"])

        return solutions_list

    def _fixed_component_constraints(self, plaintext, ciphertext):
        """
        Return a list of variables to fix plaintext to ``plaintext``, ciphertext to ``ciphertext`` and key to 0.

        INPUT:

        - ``plaintext`` -- **string**; hexadecimal representation of plaintext to be fixed
        - ``ciphertext`` -- **string**; hexadecimal representation of ciphertext to be fixed

        """
        fixed_variables = []

        bits = hex_to_bitlist(plaintext)
        if INPUT_PLAINTEXT not in self._cipher.inputs:
            raise ValueError(f"missing {INPUT_PLAINTEXT} in _cipher.inputs")
        expected_size = self._cipher.inputs_bit_size[self._cipher.inputs.index(INPUT_PLAINTEXT)]
        if len(bits) != expected_size:
            raise ValueError("Plaintext size mismatch")
        plaintext_fix = set_fixed_variables(
            component_id="plaintext",
            constraint_type="equal",
            bit_positions=range(len(bits)),
            bit_values=bits,
        )
        fixed_variables.append(plaintext_fix)

        if INPUT_KEY not in self._cipher.inputs:
            raise ValueError(f"missing {INPUT_KEY} in _cipher.inputs")
        input_size = self._cipher.inputs_bit_size[self._cipher.inputs.index(INPUT_KEY)]
        key_fix = set_fixed_variables(INPUT_KEY, "equal", range(input_size), [0] * input_size)
        fixed_variables.append(key_fix)

        bits = hex_to_bitlist(ciphertext)
        expected_size = self._cipher.output_bit_size
        if len(bits) != expected_size:
            raise ValueError("Ciphertext size mismatch")
        ciphertext_fix = set_fixed_variables(
            component_id=self._cipher.all_components_ids()[-1],
            constraint_type="equal",
            bit_positions=range(len(bits)),
            bit_values=bits,
        )
        fixed_variables.append(ciphertext_fix)

        return fixed_variables

    def _find_all_xor_differential_trails_with_weight_between(
        self, min_weight, max_weight, fixed_values, solver_name, options, trails_log=None
    ):
        """
        Yield all the XOR differential trails having the weight lying in the interval ``[min_weight, max_weight]``.

        Each trail is yielded as soon as it is found, with its ``building_time_seconds``, and is then excluded from the
        model. With the sequential counter, a single model bounds the weight between ``min_weight`` and
        ``max_weight``, and the solver runs until it finds no other trail. The parallel counter can only fix the
        weight to a single value, so, with it, the trails are searched in the same way for each weight in turn, in
        increasing order.

        INPUT:

        - ``min_weight`` -- **integer**; the lowest weight of the trails
        - ``max_weight`` -- **integer**; the highest weight of the trails
        - ``fixed_values`` -- **list**; they can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string**; the name of the solver
        - ``options`` -- **list of strings**; additional settings for the chosen solver, or `None`
        - ``trails_log`` -- **AllTrailsSearchLog** (default: `None`); if given, it saves each run of the solver (see
          :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)
        """
        if self._counter == self._sequential_counter:
            weight_intervals = [(min_weight, max_weight)]
        else:
            weight_intervals = [(weight, weight) for weight in range(min_weight, max_weight + 1)]
        for lower_weight, upper_weight in weight_intervals:
            start_building_time = time.time()
            self.build_xor_differential_trail_model(weight=upper_weight, fixed_variables=fixed_values)
            if lower_weight > 0 and self._counter == self._sequential_counter:
                self._sequential_counter_greater_or_equal(lower_weight, "dummy_hw_1")
            end_building_time = time.time()
            while True:
                if trails_log is not None:
                    trails_log.start_step(lower_weight, upper_weight)
                solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name, options=options)
                if trails_log is not None:
                    trails_log.save_step(solution)
                if not is_satisfiable(solution):
                    break
                solution["building_time_seconds"] = end_building_time - start_building_time
                yield solution
                new_constraint = self._constraints_to_negate_solution(solution)
                self._model_constraints.append(new_constraint)

    def estimate_xor_differential_weight(
        self,
        input_difference,
        output_difference,
        upper_weight,
        lower_weight=None,
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        log=False,
    ):
        """
        Return the aggregated differential weight and the XOR differential trails within [lower_weight, upper_weight].

        The aggregated weight accounts for every trail found whose weight lies between ``lower_weight`` and
        ``upper_weight``. By default, the search is set in the single-key setting. If the search does not have any
        solution the function will return (None, []). With the sequential counter, all the trails are searched in a
        single model; with the parallel counter, they are searched weight by weight.

        INPUT:

        - ``input_difference`` -- **string**; hexadecimal representation of the plaintext difference of the trails
        - ``output_difference`` -- **string**; hexadecimal representation of the ciphertext difference of the trails
        - ``upper_weight`` -- **integer**; the maximum weight of trails that can be found
        - ``lower_weight`` -- **integer**; the minimum weight of trails that can be found
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings**; additional settings for the chosen solver
        - ``log`` -- **boolean**; the flag to save intermediate values

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
            sage: ublock = UblockBlockCipher(number_of_rounds=3)
            sage: sat = SatXorDifferentialModel(ublock)
            sage: weight, trails = sat.estimate_xor_differential_weight(
            ....:     input_difference='0x04400000000000000044400000000000',
            ....:     output_difference='0x00044004444404004400444044400040',
            ....:     upper_weight=31
            ....: )
            sage: weight == 25.7146 and len(trails) == 8
            True
        """

        assert lower_weight is None or lower_weight <= upper_weight, "lower_weight must be <= upper_weight"

        def weights_dictionary(solutions_list):
            d = {}  # key is the weight as float and value is the number of occurrences observed
            for trail in solutions_list:
                w = int(trail["total_weight"])
                d[w] = d.get(w, 0) + 1

            return dict(sorted(d.items()))

        def calculate_cumulative_weight(weights_dict):
            cumulative_probability = 0
            for w in weights_dict.keys():
                cumulative_probability += weights_dict[w] * pow(2, -w)

            weight = None
            if cumulative_probability > 0:
                weight = round(-log2(cumulative_probability), 4)

            return weight

        def create_file_names():
            geq = lower_weight if lower_weight is not None else 0
            cipher_info = (
                f"{self._cipher}_{input_difference}_{output_difference}__geq{geq}_leq{upper_weight}"
                f"__{solver_name}solver{join_and_sanitize_strings(options)}"
            )
            file_path_trails = f"estimate_sat_xor_differential_weight__trails__{cipher_info}.log"
            file_path_prob = f"estimate_sat_xor_differential_weight__{cipher_info}.log"
            return file_path_trails, file_path_prob

        def save_log(solutions_list):
            file_path_trails, file_path_prob = create_file_names()
            with open(file_path_trails, "a") as f:
                f.write(f"{str(solutions_list[-1])}\n")

            weights_dict = weights_dictionary(solutions_list)
            weight = calculate_cumulative_weight(weights_dict)
            with open(file_path_prob, "w") as f:
                f.write(f"{weight}\t{str(weights_dict)}\n")

        def clear_log():
            file_path_trails, file_path_prob = create_file_names()
            with open(file_path_trails, "w") as f:
                f.write("")
            with open(file_path_prob, "w") as f:
                f.write("")

        if log:
            clear_log()
        fixed_variables = self._fixed_component_constraints(input_difference, output_difference)
        solutions_list = []
        for solution in self._find_all_xor_differential_trails_with_weight_between(
            lower_weight or 0, upper_weight, fixed_variables, solver_name, options
        ):
            solution["test_name"] = "estimate_xor_differential_weight"
            solutions_list.append(solution)
            if log:
                save_log(solutions_list)

        weights_dict = weights_dictionary(solutions_list)
        weight = calculate_cumulative_weight(weights_dict)
        return weight, solutions_list

    def find_lowest_weight_xor_differential_trail(
        self,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=None,
        log=False,
        search_from="below",
    ):
        """
        Return the solution representing a trail with the lowest weight.

        By default, the search is set in the single-key setting.

        .. NOTE::

            There could be more than one trail with the lowest weight. In order to find all the lowest weight trail,
            run :py:meth:`~SatXorDifferentialModel.find_all_xor_differential_trails_with_fixed_weight`.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **integer** (default: `None`); the meaning depends on ``search_from``:

          * ``below``: the first weight to be searched (`0` if `None`), i.e. a known lower bound for the
            lowest weight. Use it to resume a search: if a trail is found at ``start_weight`` itself, it is only
            guaranteed to have weight at most ``start_weight``
          * ``above``: an upper bound for the weight of the first trail (no bound if `None`), i.e. a weight
            above the lowest one. If no trail of weight at most ``start_weight`` exists, the UNSATISFIABLE
            solution is returned

        - ``log`` -- **boolean** (default: `False`); if ``True``, after each searched weight, append to the file
          ``<cipher_id>__sat_find_lowest_weight_xor_differential_trail_from_below__<solver_name>solver[_<options>].log``
          a line describing the search, then the lower bound proved so far, the time spent and the expected time
          of the next weight, and finally the conclusion of the search; the estimates of the next 10 weights are
          kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`). When
          searching from above, the file is
          ``<cipher_id>__sat_find_lowest_weight_xor_differential_trail_from_above__<solver_name>solver[_<options>].log``
          and it contains a line describing the search and one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``
        - ``search_from`` -- **string** (default: `below`); the search strategy:

          * ``below``: weights are tried in increasing order, starting from ``start_weight``, until a trail is found
          * ``above``: a first trail of weight at most ``start_weight`` is found, then trails of lower and lower
            weight are searched, until none is found ([BBDG+2026]_, Section 3.3; see
            :py:meth:`~SatXorDifferentialModel.find_xor_differential_trail_down_to_weight`).
            Each step gives an upper bound, so stopping the search early still provides a trail

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trail = sat.find_lowest_weight_xor_differential_trail()
            sage: trail['total_weight']
            9.0

            # search from above
            sage: trail = sat.find_lowest_weight_xor_differential_trail(search_from="above")
            sage: trail['total_weight']
            9.0

            # search from above, starting from a trail of weight at most 12
            sage: trail = sat.find_lowest_weight_xor_differential_trail(search_from="above", start_weight=12)
            sage: trail['total_weight']
            9.0

            # related-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64
            ....: )
            sage: trail = sat.find_lowest_weight_xor_differential_trail(fixed_values=[key])
            sage: trail['total_weight']
            1.0
        """
        if search_from not in ("below", "above"):
            raise ValueError("search_from must be 'below' or 'above'")
        log_file_name = (
            f"{self._cipher}__sat_find_lowest_weight_xor_differential_trail_from_{search_from}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        build_model = partial(self.build_xor_differential_trail_model, fixed_variables=fixed_values)
        if search_from == "above":
            solution = self._search_trail_down_to_weight(
                build_model, XOR_DIFFERENTIAL, 0, start_weight, log_file_name, solver_name, options, log, fixed_values
            )
        else:
            solution = self._search_trail_up_from_weight(
                build_model, XOR_DIFFERENTIAL, start_weight, log_file_name, solver_name, options, log, fixed_values
            )
        solution["test_name"] = "find_lowest_weight_xor_differential_trail"

        return solution

    def find_xor_differential_trail_down_to_weight(
        self,
        end_weight,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=None,
        log=False,
    ):
        """
        Return the lowest weight trail found by a search from above, stopping at ``end_weight``.

        This is the search from above of [BBDG+2026]_, Section 3.3.

        First, a trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`).
        Then, as long as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of
        the last trail minus 1 is searched. Therefore, the returned solution is:

        * a trail of weight at most ``end_weight``, if it exists (not necessarily the lowest weight one)
        * the lowest weight trail, otherwise
        * the UNSATISFIABLE solution (``total_weight`` is `None`), if no trail of weight at most ``start_weight``
          exists

        With ``end_weight=0`` the search finds the lowest weight trail, as
        :py:meth:`~SatXorDifferentialModel.find_lowest_weight_xor_differential_trail` with ``search_from="above"``.
        By default, the search is set in the single-key setting.

        INPUT:

        - ``end_weight`` -- **integer**; the search stops as soon as a trail of weight at most ``end_weight`` is found
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **integer** (default: `None`); an upper bound for the weight of the first trail. If
          `None`, the first trail is searched without any weight bound
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_find_xor_differential_trail_down_to_weight_<end_weight>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trail = sat.find_xor_differential_trail_down_to_weight(0)
            sage: trail['total_weight']
            9.0

            # stop as soon as a trail of weight at most 12 is found
            sage: trail = sat.find_xor_differential_trail_down_to_weight(12)
            sage: 9 <= trail['total_weight'] <= 12
            True

            # no trail of weight at most 8 exists
            sage: trail = sat.find_xor_differential_trail_down_to_weight(0, start_weight=8)
            sage: trail['status'], trail['total_weight']
            ('UNSATISFIABLE', None)
        """
        log_file_name = (
            f"{self._cipher}__sat_find_xor_differential_trail_down_to_weight_{end_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(self.build_xor_differential_trail_model, fixed_variables=fixed_values),
            XOR_DIFFERENTIAL,
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            options,
            log,
            fixed_values,
        )
        solution["test_name"] = "find_xor_differential_trail_down_to_weight"

        return solution

    def search_xor_differential_trail_down_to_weight(
        self,
        end_weight,
        timeout_per_run_in_seconds,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=None,
        log=False,
    ):
        """
        Return the lowest weight trail found by a search from above in which each solver run is cut off after
        ``timeout_per_run_in_seconds`` seconds, stopping at ``end_weight``.

        This is the time-based cutoff heuristic of [BBDG+2026]_, Section 3.3.1.

        First, a trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`).
        Then, as long as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of
        the last trail minus 1 is searched, as in
        :py:meth:`~SatXorDifferentialModel.find_xor_differential_trail_down_to_weight`.

        Each run of the solver is cut off after ``timeout_per_run_in_seconds`` seconds of wall-clock time, the time
        starting again at each run, i.e. after each trail found: the solver is stopped, with all the processes it
        started, and the search stops. This turns the exact search into a heuristic: it returns the best trail found
        in the time given, without proving it to be the lowest weight one.

        The ``status`` of the returned solution is SATISFIABLE if a trail was found, UNSATISFIABLE if no trail of
        weight at most ``start_weight`` exists, and UNKNOWN (with ``unknown_reason`` ``'timeout'``, and no trail) if
        the first run was cut off. Its ``solver_status`` tells whether the trail is proved to have the lowest weight:

        * ``OPTIMAL_SOLUTION``: the solver found no lighter trail, or the trail has weight `0`
        * ``SATISFIED``: not proved, since a run was cut off or the search stopped at ``end_weight``
        * ``UNSATISFIABLE`` or ``UNKNOWN``, as ``status``, when there is no trail

        If the solver fails after a trail was found (e.g. it crashed, or was killed for lack of memory), the search
        stops and returns the best trail found, with ``solver_status`` ``SATISFIED`` and the error in
        ``solver_error``, instead of raising it.

        Only the external solvers (those ending with ``_EXT``) can be cut off. The time and memory of a run cut off
        are not reported by the solver: its time is the wall-clock time and its memory is counted as `0`.

        INPUT:

        - ``end_weight`` -- **integer**; the search stops as soon as a trail of weight at most ``end_weight`` is found
        - ``timeout_per_run_in_seconds`` -- **number**; the wall-clock time after which each run of the solver is cut
          off; the whole search may take much longer
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver, an external one
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **integer** (default: `None`); an upper bound for the weight of the first trail. If
          `None`, the first trail is searched without any weight bound
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_search_xor_differential_trail_down_to_weight_<end_weight>``
          ``_timeout_per_run_<timeout_per_run_in_seconds>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trail = sat.search_xor_differential_trail_down_to_weight(
            ....:     0, timeout_per_run_in_seconds=60, solver_name="KISSAT_EXT")
            sage: trail['status'], trail['solver_status'], trail['total_weight']
            ('SATISFIABLE', 'OPTIMAL_SOLUTION', 9.0)

            # stopped at a trail of weight at most 12: not proved to have the lowest weight
            sage: trail = sat.search_xor_differential_trail_down_to_weight(
            ....:     12, timeout_per_run_in_seconds=60, solver_name="KISSAT_EXT")
            sage: trail['status'], trail['solver_status'], 9 <= trail['total_weight'] <= 12
            ('SATISFIABLE', 'SATISFIED', True)
        """
        log_file_name = (
            f"{self._cipher}__sat_search_xor_differential_trail_down_to_weight_{end_weight}"
            f"_timeout_per_run_{timeout_per_run_in_seconds}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(self.build_xor_differential_trail_model, fixed_variables=fixed_values),
            XOR_DIFFERENTIAL,
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            options,
            log,
            fixed_values,
            timeout_per_run_in_seconds=timeout_per_run_in_seconds,
        )
        solution["test_name"] = "search_xor_differential_trail_down_to_weight"

        return solution

    def find_lowest_weight_xor_differential_trail_with_matsui_bounds(
        self,
        matsui_bounds,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=0,
        log=False,
    ):
        r"""
        Return the solution representing a trail with the lowest weight, using Matsui's bounding conditions.

        It is the same search as :py:meth:`~SatXorDifferentialModel.find_lowest_weight_xor_differential_trail`
        (weights are tried in increasing order until a trail is found), where the weight constraints are replaced by
        Matsui's bounding conditions [SWW2021]_: knowing the lowest weights `B_1, \ldots, B_{r-1}` of
        `1, \ldots, r - 1` rounds, every window of consecutive rounds `p, \ldots, q` of a trail of weight at most
        `W` weighs at most `W - B_{p-1} - B_{r-q}`. These clauses do not remove any trail of weight at most `W`,
        but they let the solver discard partial trails much earlier (see
        :py:mod:`~claasp.cipher_modules.models.sat.utils.matsui_bounds` for the encoding). Moreover, the search
        starts from ``max(start_weight, max(B_a + B_{r-a}))``, since no trail can weigh less.

        The propagation constraints are the ones of
        :py:meth:`~SatXorDifferentialModel.build_xor_differential_trail_model`, which is not modified.

        .. WARNING::

            The result is the lowest weight trail only if the bounds are correct, i.e. if any `\ell` consecutive
            rounds of the cipher weigh at least `B_\ell`. This holds if the rounds are identical and if the bounds
            are the lowest weights of `\ell` rounds in the same setting as the search (e.g. single-key bounds for a
            single-key search). With wrong bounds, trails may be missed and a heavier trail may be returned.
            The bounds can be computed round by round, as in the examples below.

            Do not use a cipher returned by :py:meth:`~claasp.cipher.Cipher.get_partial_cipher`: it keeps the
            components of all the rounds of the original cipher (e.g. its key schedule), so the windows would not be
            on the rounds of the partial cipher. Build the cipher with the wanted number of rounds instead.

        INPUT:

        - ``matsui_bounds`` -- **list of integers**; ``matsui_bounds[l - 1]`` is the lowest weight `B_l` of `l`
          rounds, for `l = 1, \ldots, r - 1`; further entries are ignored
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **integer** (default: `0`); the first weight to be searched, if larger than the lower
          bound given by ``matsui_bounds``
        - ``log`` -- **boolean** (default: `False`); if ``True``, after each searched weight, append to the file
          ``<cipher_id>__sat_find_lowest_weight_xor_differential_trail_with_matsui_bounds__<solver_name>solver[_<options>].log``
          a line describing the search, then the lower bound proved so far, the time spent and the expected time
          of the next weight, and finally the conclusion of the search; the estimates of the next 10 weights are
          kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`)

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # the lowest weights of 1, 2, 3 and 4 rounds of Speck32 are 0, 1, 3 and 5
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds([0, 1, 3, 5])
            sage: trail['total_weight']
            9.0

            # unknown bounds: compute them round by round, each search using the lowest weights found by the
            # previous ones (this is the strategy of [SWW2021]_)
            sage: from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
            sage: matsui_bounds = []
            sage: for number_of_rounds in range(1, 5):
            ....:     present = PresentBlockCipher(number_of_rounds=number_of_rounds)
            ....:     sat = SatXorDifferentialModel(present)
            ....:     trail = sat.find_lowest_weight_xor_differential_trail_with_matsui_bounds(
            ....:         matsui_bounds, solver_name="KISSAT_EXT"
            ....:     )
            ....:     matsui_bounds.append(int(trail['total_weight']))
            sage: matsui_bounds
            [2, 4, 8, 12]
        """
        log_file_name = (
            f"{self._cipher}__sat_find_lowest_weight_xor_differential_trail_with_matsui_bounds"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._find_lowest_weight_trail_with_matsui_bounds(
            matsui_bounds,
            lambda: self.build_xor_differential_trail_model(fixed_variables=fixed_values),
            XOR_DIFFERENTIAL,
            log_file_name,
            solver_name,
            options,
            start_weight,
            log,
            fixed_values,
        )
        solution["test_name"] = "find_lowest_weight_xor_differential_trail_with_matsui_bounds"

        return solution

    def _component_propagation_variables(self, component):
        """Return the variables of the XOR differential propagation constraints of ``component``."""
        variables, _ = component.sat_xor_differential_propagation_constraints(self)

        return variables

    def find_one_xor_differential_trail(
        self, fixed_values=[], lower_bound=None, upper_bound=None, solver_name=solvers.SOLVER_DEFAULT, options=None
    ):
        """
        Return the solution representing a XOR differential trail.

        The weight of the trail found lies in ``[lower_bound, upper_bound]``. When ``lower_bound`` is `None`, no
        lower bound is enforced. When ``upper_bound`` is `None`, it defaults to the minimum of the cipher input
        sizes. With the parallel counter the weight is always fixed to exactly ``upper_bound``, so a ``lower_bound``,
        when given, must then be equal to ``upper_bound``.

        By default, the search is set in the single-key setting.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``lower_bound`` -- **integer** (default: `None`); the lower bound for the weight. If `None`, no lower
          bound is enforced
        - ``upper_bound`` -- **integer** (default: `None`); the upper bound for the weight. If `None`, it defaults
          to the minimum of the cipher input sizes
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list[str]** (default: `None`); list for solver options when it is external

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorDifferentialModel(speck)
            sage: trail = sat.find_one_xor_differential_trail(lower_bound=3, upper_bound=3)
            sage: trail['total_weight']
            3.0

            # related-key setting
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64
            ....: )
            sage: trail = sat.find_one_xor_differential_trail(fixed_values=[key], lower_bound=3, upper_bound=3)
            sage: trail['total_weight']
            3.0
        """
        if upper_bound is None:
            upper_bound = min(self._cipher.inputs_bit_size)
        if lower_bound is not None and lower_bound > upper_bound:
            raise ValueError("lower_bound must be <= upper_bound")
        if self._counter == self._parallel_counter and lower_bound is not None and lower_bound != upper_bound:
            raise ValueError("No search allowed using different bounds and parallel counter.")

        start_building_time = time.time()
        self.build_xor_differential_trail_model(weight=upper_bound, fixed_variables=fixed_values)
        if lower_bound is not None and self._counter == self._sequential_counter:
            self._sequential_counter_greater_or_equal(lower_bound, "dummy_hw_1")
        end_building_time = time.time()
        solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name, options=options)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_differential_trail"

        return solution

    def get_xor_differential_trail_checker(self):
        """
        Return a function deciding whether an XOR differential trail is compatible with given component values.

        The model is built with no bound on the weight and no default fixed values, replacing any earlier build,
        and loaded once into CryptoMiniSat (``pycryptosat``). Each call of the returned function solves it with the
        given values as assumptions, which hold for that call only.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, rotation_alpha=3, rotation_beta=1,
            ....:                          number_of_rounds=4)
            sage: has_trail = SatXorDifferentialModel(speck).get_xor_differential_trail_checker()
            sage: output_id = speck.all_components_ids()[-1]
            sage: has_trail({"plaintext": 0x01, "key": 0, output_id: 0x01})
            False
            sage: has_trail({"plaintext": 0x01, "key": 0, output_id: 0x02})
            True
        """
        # x OR NOT x: constrains nothing, and keeps the build from adding its defaults (key difference 0,
        # plaintext difference nonzero)
        self.build_xor_differential_trail_model(
            weight=-1, fixed_variables=[set_fixed_variables(INPUT_PLAINTEXT, "not_equal", [0, 0], [0, 1])]
        )
        return _cms_satisfiability_checker(self.model_constraints, self.fix_variables_value_constraints, self._cipher)

    def _parse_solver_output(self, variable2value):
        out_suffix = ""
        components_solutions = self._get_cipher_inputs_components_solutions(out_suffix, variable2value)
        total_weight = 0
        for component in self._cipher.all_components():
            hex_value = self._get_component_hex_value(component, out_suffix, variable2value)
            weight = self.calculate_component_weight(component, out_suffix, variable2value)
            component_solution = set_component_solution(hex_value, weight)
            components_solutions[f"{component.id}{out_suffix}"] = component_solution
            total_weight += weight

        return components_solutions, total_weight

    def set_window_size_heuristic_by_round(
        self, window_size_by_round_values, number_of_full_windows=None, full_window_operator="at_least"
    ):
        if not self._cipher.is_arx():
            raise TypeError("Cipher is not ARX. Window Size Heuristic is only supported for ARX ciphers.")
        self._window_size_by_round_values = window_size_by_round_values
        if number_of_full_windows is not None:
            self._window_size_full_window_vars = []
            self._window_size_number_of_full_window = number_of_full_windows
            self._window_size_full_window_operator = full_window_operator

    def set_window_size_heuristic_by_component_id(
        self, window_size_by_component_id_values, number_of_full_windows=None, full_window_operator="at_least"
    ):
        if not self._cipher.is_arx():
            raise TypeError("Cipher is not ARX. Window Size Heuristic is only supported for ARX ciphers.")
        self._window_size_by_component_id_values = window_size_by_component_id_values
        if number_of_full_windows is not None:
            self._window_size_full_window_vars = []
            self._window_size_number_of_full_window = number_of_full_windows
            self._window_size_full_window_operator = full_window_operator

    @property
    def window_size_weight_pr_vars(self):
        return self._window_size_weight_pr_vars

    @window_size_weight_pr_vars.setter
    def window_size_weight_pr_vars(self, window_size_weight_pr_vars):
        self._window_size_weight_pr_vars = window_size_weight_pr_vars

    @property
    def window_size_number_of_full_window(self):
        return self._window_size_number_of_full_window

    @property
    def window_size_full_window_vars(self):
        return self._window_size_full_window_vars

    @property
    def window_size_by_round_values(self):
        return self._window_size_by_round_values

    @window_size_by_round_values.setter
    def window_size_by_round_values(self, window_size_by_round_values):
        self._window_size_by_round_values = window_size_by_round_values

    @property
    def window_size_by_component_id_values(self):
        return self._window_size_by_component_id_values
