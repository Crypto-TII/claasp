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
from functools import partial

from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_model import SatModel
from claasp.cipher_modules.models.sat.sat_trail_search_model import SatTrailSearchModel
from claasp.cipher_modules.models.sat.sat_models.sat_bitwise_deterministic_truncated_xor_differential_model import (
    SatBitwiseDeterministicTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_windowed_probabilistic_truncated_xor_differential_model import (
    SatWindowedProbabilisticTruncatedXorDifferentialModel,
)
from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
from claasp.cipher_modules.models.sat.utils import constants
from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.sat.utils.utils import (
    _generate_component_model_types,
    _update_component_model_types_for_linear_components,
    _update_component_model_types_for_truncated_components,
)
from claasp.cipher_modules.models.utils import (
    get_bit_bindings,
    join_and_sanitize_strings,
    set_component_solution,
)
from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT, INPUT_TWEAK


class SatDifferentialLinearModel(SatTrailSearchModel):
    """
    Model that combines concrete XOR differential model with bitwise deterministic truncated differential model
    and linear model to create a differential-linear model.
    """

    def __init__(
        self,
        cipher,
        list_of_components,
        middle_part_model="sat_bitwise_deterministic_truncated_xor_differential_constraints",
    ):
        """
        Initializes the model with cipher and components.

        INPUT:
        - ``cipher`` -- **object**; The cipher model used in the SAT-based differential trail search.
        - ``dict_of_components`` -- **dict**; Dictionary mapping component IDs to their respective models and types.
        """
        middle_part_components = list_of_components["middle_part_components"]
        bottom_part_components = list_of_components["bottom_part_components"]
        middle_part_component_ids = []

        for component in middle_part_components:
            middle_part_component_ids.append(component)
        bottom_part_component_ids = []
        for component in bottom_part_components:
            bottom_part_component_ids.append(component)

        component_model_types = _generate_component_model_types(cipher)
        _update_component_model_types_for_truncated_components(
            component_model_types, middle_part_component_ids, middle_part_model
        )
        _update_component_model_types_for_linear_components(component_model_types, bottom_part_component_ids)

        self.dict_of_components = component_model_types
        self.regular_components = self._get_components_by_type("sat_xor_differential_propagation_constraints")

        model_types = {component["model_type"] for component in self.dict_of_components}

        truncated_model_types = [
            item
            for item in model_types
            if item != "sat_xor_differential_propagation_constraints"
            and item != "sat_xor_linear_mask_propagation_constraints"
        ]

        allow_truncated_models_types = [
            "sat_windowed_probabilistic_truncated_xor_differential_constraints",
            "sat_bitwise_deterministic_truncated_xor_differential_constraints",
        ]

        if (
            len(truncated_model_types + allow_truncated_models_types) == 0
            or len(truncated_model_types + allow_truncated_models_types) == 2
        ):
            raise ValueError(f"Model types should be one of {allow_truncated_models_types}")

        self.truncated_model_type = truncated_model_types[0]
        self.truncated_components = self._get_components_by_type(self.truncated_model_type)

        self.linear_components = self._get_components_by_type("sat_xor_linear_mask_propagation_constraints")
        self.bit_bindings, self.bit_bindings_for_intermediate_output = get_bit_bindings(cipher, "_".join)
        super().__init__(cipher, "sequential", False)

    def _get_components_by_type(self, model_type):
        """
        Retrieves components based on their model type.

        INPUT:
        - ``model_type`` -- **str**; The model type to filter components.

        RETURN:
        - **list**; A list of components of the specified type.
        """
        return [component for component in self.dict_of_components if component["model_type"] == model_type]

    def _get_regular_xor_differential_components_in_border(self):
        """
        Retrieves regular components that are connected to truncated components (border components).

        RETURN:
        - **list**; A list of regular components at the border.
        """
        regular_component_ids = {item["component_id"] for item in self.regular_components}
        border_components = []

        for truncated_component in self.truncated_components:
            component_obj = self.cipher.component_from_id(truncated_component["component_id"])
            for input_id in component_obj.input_id_links:
                if input_id in regular_component_ids:
                    border_components.append(input_id)

        return list(set(border_components))

    def _get_truncated_xor_differential_components_in_border(self):
        """
        Retrieves truncated components that are connected to linear components (border components).

        RETURN:
        - **list**; A list of truncated components at the border.
        """
        truncated_component_ids = {item["component_id"] for item in self.truncated_components}
        border_components = []
        for linear_component in self.linear_components:
            component_obj = self.cipher.component_from_id(linear_component["component_id"])
            for input_id in component_obj.input_id_links:
                if input_id in truncated_component_ids:
                    border_components.append(input_id)

        return list(set(border_components))

    def _get_connecting_constraints(self):
        """
        Adds constraints for connecting regular, truncated, and linear components.
        """

        def get_component_output_bit_size(component_identifier):
            component_output_bit_size = 0
            if component_identifier not in (INPUT_KEY, INPUT_PLAINTEXT, INPUT_TWEAK):
                component = self.cipher.component_from_id(component_identifier)
                component_output_bit_size = component.output_bit_size
            else:
                for cipher_index, cipher_input in enumerate(self._cipher.inputs):
                    if component_identifier == cipher_input:
                        component_output_bit_size = self._cipher.inputs_bit_size[cipher_index]
                        break
            return component_output_bit_size

        def is_any_string_in_list_substring_of_string(string, string_list):
            # Check if any string in the list is a substring of the given string
            return any(s in string for s in string_list)

        border_components = self._get_regular_xor_differential_components_in_border()
        border_components += self._cipher.inputs
        for component_id in border_components:
            output_bit_size = get_component_output_bit_size(component_id)
            for idx in range(output_bit_size):
                constraints = sat_utils.get_cnf_bitwise_truncate_constraints(
                    f"{component_id}_{idx}", f"{component_id}_{idx}_0", f"{component_id}_{idx}_1"
                )
                self._model_constraints.extend(constraints)
                self._variables_list.extend(
                    [f"{component_id}_{idx}", f"{component_id}_{idx}_0", f"{component_id}_{idx}_1"]
                )

        border_components = self._get_truncated_xor_differential_components_in_border()

        linear_component_ids = [item["component_id"] for item in self.linear_components]

        for component_id in border_components:
            component = self.cipher.component_from_id(component_id)
            for idx in range(component.output_bit_size):
                truncated_component = f"{component_id}_{idx}_o"
                component_successors = self.bit_bindings[truncated_component]
                for component_successor in component_successors:
                    length_component_successor = len(component_successor)
                    component_successor_id = component_successor[: length_component_successor - 2]

                    if is_any_string_in_list_substring_of_string(component_successor_id, linear_component_ids):
                        constraints = sat_utils.get_cnf_truncated_linear_constraints(
                            component_successor, f"{component_id}_{idx}_0"
                        )
                        self._model_constraints.extend(constraints)
                        self._variables_list.extend([component_successor, f"{component_id}_{idx}_0"])

    def _build_weight_constraints(self, weight):
        """
        Builds weight constraints for the model based on the specified weight.

        INPUT:
        - ``weight`` -- **int**; The weight to constrain the search. If set to 0, the hardware variables are negated.

        RETURN:
        - **tuple**; A tuple containing a list of variables and a list of constraints.
        """

        hw_variables = [var_id for var_id in self._variables_list if var_id.startswith("hw_")]

        linear_component_ids = [linear_component["component_id"] for linear_component in self.linear_components]
        hw_linear_variables = []
        for linear_component_id in linear_component_ids:
            for hw_variable in hw_variables:
                if linear_component_id in hw_variable:
                    hw_linear_variables.append(hw_variable)
        hw_variables.extend(list(dict.fromkeys(hw_linear_variables)))
        if weight == 0:
            return [], [f"-{var}" for var in hw_variables]

        return self._counter(hw_variables, weight)

    def _build_unknown_variable_constraints(self, num_unknowns):
        """
        Adds constraints for limiting the number of unknown variables.

        INPUT:
        - ``num_unknowns`` -- **int**; The number of unknown variables allowed.

        RETURN:
        - **tuple**; A tuple containing a list of variables and a list of constraints.
        """
        border_components = self._get_truncated_xor_differential_components_in_border()
        minimize_vars = []
        for border_component in border_components:
            output_id = border_component
            minimize_vars.extend(
                [bit_id for bit_id in self._variables_list if bit_id.startswith(output_id) and bit_id.endswith("_0")]
            )
        return self._sequential_counter(minimize_vars, num_unknowns, "dummy_id_unknown")

    def build_xor_differential_linear_model(
        self,
        weight=-1,
        num_unknown_vars=None,
        unknown_window_size_configuration=None,
        fixed_variables=None,
    ):
        """
        Constructs a model to search for differential-linear trails.
        This model is a combination of the concrete XOR differential model, the bitwise truncated deterministic model,
        and the linear XOR differential model.

        INPUT:
        - ``weight`` -- **integer** (default: `-1`); specifies the maximum probability weight. If set to a non-negative
        integer, it constrains the search to trails with the fixed probability weight.
        - ``number_of_unknown_variables`` -- **int** (default: None); specifies the upper limit on the number of unknown
        variables allowed in the differential trail.
        - ``fixed_variables`` -- **list** (default: None); the variables to be fixed in standard format, as for
        :py:meth:`fix_variables_value_constraints`. If ``None``, no variable is fixed.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=6)
            sage: component_model_types = []
            sage: middle_part_components = []
            sage: bottom_part_components = []
            sage: for round_number in range(2, 3):
            ....:     middle_part_components += [component.id for component in speck.components_in_round(round_number)]
            sage: for round_number in range(3, 6):
            ....:     bottom_part_components += [component.id for component in speck.components_in_round(round_number)]
            sage: component_model_list = {
            ....:     'middle_part_components': middle_part_components,
            ....:     'bottom_part_components': bottom_part_components
            ....: }
            sage: sat = SatDifferentialLinearModel(speck, component_model_list)
            sage: sat.build_xor_differential_linear_model()
            ...
        """
        self.build_generic_sat_model_from_dictionary(self.dict_of_components)
        constraints = SatXorLinearModel.branch_xor_linear_constraints(self.bit_bindings)
        self._model_constraints.extend(constraints)

        if num_unknown_vars is not None:
            variables, constraints = self._build_unknown_variable_constraints(num_unknown_vars)
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        if weight != -1:
            variables, constraints = self._build_weight_constraints(weight)
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        if unknown_window_size_configuration is not None:
            variables, constraints = (
                SatWindowedProbabilisticTruncatedXorDifferentialModel.unknown_window_size_configuration_constraints(
                    unknown_window_size_configuration,
                    variables_list=self._variables_list,
                    cardinality_constraint_method=self._counter,
                )
            )
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        self._get_connecting_constraints()

        if fixed_variables is not None:
            self._model_constraints.extend(
                self.fix_variables_value_constraints(
                    fixed_variables, self.regular_components, self.truncated_components, self.linear_components
                )
            )

    @staticmethod
    def fix_variables_value_constraints(
        fixed_variables, regular_components=None, truncated_components=None, linear_components=None
    ):
        """
        Imposes fixed value constraints on variables within differential, truncated, and linear components.

        INPUT:
        - ``fixed_variables`` -- **list** (default: `[]`); specifies a list of variables that should be fixed to specific values. Each entry in the list should be a dictionary representing constraints for specific components, written in the CLAASP constraining syntax.
        - ``regular_components`` -- **list** (default: None); list of regular components.
        - ``truncated_components`` -- **list** (default: None); list of truncated components.
        - ``linear_components`` -- **list** (default: None); list of linear components.

        RETURN:
        - **list**; A list of constraints for the model.
        """
        truncated_vars = []
        regular_vars = []
        linear_vars = []

        for var in fixed_variables:
            component_id = var["component_id"]

            if component_id in [comp["component_id"] for comp in regular_components] and 2 in var["bit_values"]:
                raise ValueError("The fixed value in a regular XOR differential component cannot be 2")

            if component_id in [comp["component_id"] for comp in truncated_components]:
                truncated_vars.append(var)
            elif component_id in [comp["component_id"] for comp in linear_components]:
                linear_vars.append(var)
            elif component_id in [comp["component_id"] for comp in regular_components]:
                regular_vars.append(var)
            else:
                regular_vars.append(var)

        regular_constraints = SatModel.fix_variables_value_constraints(regular_vars)
        truncated_constraints = SatBitwiseDeterministicTruncatedXorDifferentialModel.fix_variables_value_constraints(
            truncated_vars
        )
        linear_constraints = SatXorLinearModel.fix_variables_value_xor_linear_constraints(linear_vars)

        return regular_constraints + truncated_constraints + linear_constraints

    def _parse_solver_output(self, variable2value):
        """
        Parses the solver's output and returns component solutions and total weight. The total weight is the sum of the
        probability weight of the top part (differential part) and the correlation weight of the bottom part (linear part).
        Note that the weight of the middle part is deterministic.

        INPUT:
        - ``variable2value`` -- **dict**; mapping of solver's variables to their values.

        RETURN:
        - **tuple**; a tuple containing the dictionary of component solutions and the total weight.
        """
        components_solutions = self._get_cipher_inputs_components_solutions("", variable2value)
        total_weight_diff = 0
        total_weight_lin = 0

        for component in self._cipher.all_components():
            if component.id in [d["component_id"] for d in self.regular_components]:
                hex_value = self._get_component_hex_value(component, "", variable2value)
                weight = self.calculate_component_weight(component, "", variable2value)
                components_solutions[component.id] = set_component_solution(hex_value, weight)
                total_weight_diff += weight

            elif component.id in [d["component_id"] for d in self.truncated_components]:
                value = self._get_component_value_double_ids(component, variable2value)
                components_solutions[component.id] = set_component_solution(value, weight=0)

            elif component.id in [d["component_id"] for d in self.linear_components]:
                hex_value = self._get_component_hex_value(component, constants.OUTPUT_BIT_ID_SUFFIX, variable2value)
                weight = self.calculate_component_weight(component, constants.OUTPUT_BIT_ID_SUFFIX, variable2value)
                total_weight_lin += weight
                components_solutions[component.id] = set_component_solution(hex_value, weight)

        return components_solutions, total_weight_diff + 2 * total_weight_lin

    def _sequential_counter_greater_or_equal(self, weight, dummy_id):
        hw_variables = [var_id for var_id in self._variables_list if var_id.startswith("hw_")]

        linear_component_ids = [linear_component["component_id"] for linear_component in self.linear_components]
        hw_linear_variables = []
        for linear_component_id in linear_component_ids:
            for hw_variable in hw_variables:
                if linear_component_id in hw_variable:
                    hw_linear_variables.append(hw_variable)
        hw_variables.extend(list(dict.fromkeys(hw_linear_variables)))
        variables, constraints = self._sequential_counter_algorithm(hw_variables, weight, dummy_id, greater_or_equal=True)
        self._variables_list.extend(variables)
        self._model_constraints.extend(constraints)

    def find_one_differential_linear_trail_with_fixed_weight(
        self,
        weight,
        num_unknown_vars=None,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        unknown_window_size_configuration=None,
        options=None,
    ):
        """
        Finds one XOR differential-linear trail with a fixed weight. The weight must be the sum of the probability weight
        of the top part (differential part) and the correlation weight of the bottom part (linear part).

        INPUT:

        - ``weight`` -- **int**; Maximum probability weight for the regular XOR differential part.
        - ``num_unknown_vars`` -- **int** (default: None); Upper limit on the number of unknown variables allowed.
        - ``fixed_values`` -- **list** (default: `[]`); specifies a list of variables that should be fixed to specific values. Each entry in the list should be a dictionary representing constraints for specific components, written in the CLAASP constraining syntax.
        - ``solver_name`` -- **str** (default: ``solvers.SOLVER_DEFAULT``); The name of the SAT solver to use.

        RETURN:

        - **dict**; Solution returned by the solver, including the trail and additional information.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: import itertools
            sage: speck = SpeckBlockCipher(number_of_rounds=6)
            sage: middle_part_components = []
            sage: bottom_part_components = []
            sage: for round_number in range(2, 3):
            ....:     middle_part_components.append(speck.components_in_round(round_number))
            sage: for round_number in range(3, 6):
            ....:     bottom_part_components.append(speck.components_in_round(round_number))
            sage: middle_part_components = list(itertools.chain(*middle_part_components))
            sage: bottom_part_components = list(itertools.chain(*bottom_part_components))
            sage: middle_part_components = [component.id for component in middle_part_components]
            sage: bottom_part_components = [component.id for component in bottom_part_components]
            sage: plaintext = set_fixed_variables(
            ....:     component_id='plaintext',
            ....:     constraint_type='equal',
            ....:     bit_positions=range(32),
            ....:     bit_values=integer_to_bit_list(0x05020402, 32, 'big')
            ....: )
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=(0,) * 64
            ....: )
            sage: ciphertext_difference = set_fixed_variables(
            ....:     component_id='cipher_output_5_12',
            ....:     constraint_type='equal',
            ....:     bit_positions=range(32),
            ....:     bit_values=integer_to_bit_list(0x00040004, 32, 'big')
            ....: )
            sage: component_model_list = {
            ....:     'middle_part_components': middle_part_components,
            ....:     'bottom_part_components': bottom_part_components
            ....: }
            sage: sat_heterogeneous_model = SatDifferentialLinearModel(speck, component_model_list)
            sage: trail = sat_heterogeneous_model.find_one_differential_linear_trail_with_fixed_weight(
            ....:     weight=10,
            ....:     fixed_values=[key, plaintext, ciphertext_difference],
            ....:     solver_name="CADICAL_EXT",
            ....:     num_unknown_vars=2
            ....: )
            sage: trail["total_weight"] == 10
            True
        """
        start_time = time.time()

        self.build_xor_differential_linear_model(
            weight, num_unknown_vars, unknown_window_size_configuration, fixed_variables=fixed_values
        )
        if self._counter == self._sequential_counter:
            self._sequential_counter_greater_or_equal(weight, "dummy_hw_1")

        solution = self.solve("XOR_DIFFERENTIAL_LINEAR_MODEL", solver_name=solver_name, options=options)
        solution["building_time_seconds"] = time.time() - start_time
        solution["test_name"] = "find_one_differential_linear_trail_with_fixed_weight"

        return solution

    def find_lowest_weight_xor_differential_linear_trail(
        self,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        num_unknown_vars=1,
        options=None,
        start_weight=None,
        log=False,
        search_from="below",
    ):
        """
        Finds the differential-linear trail with the lowest weight.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); specifies a list of variables that should be fixed to specific values. Each entry in the list should be a dictionary representing constraints for specific components, written in the CLAASP constraining syntax.
        - ``solver_name`` -- **str** (default: ``solvers.SOLVER_DEFAULT``); The SAT solver to use.
        - ``num_unknown_vars`` -- **int** (default: 1); number of unknown variables in the output of the middle round
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **int** (default: `None`); the meaning depends on ``search_from``:

          * ``below``: the first weight to be searched (`0` if `None`), i.e. a known lower bound for the
            lowest weight. Use it to resume a search: if a trail is found at ``start_weight`` itself, it is only
            guaranteed to have weight at most ``start_weight``
          * ``above``: an upper bound for the weight of the first trail (no bound if `None`), i.e. a weight
            above the lowest one. If no trail of weight at most ``start_weight`` exists, the UNSATISFIABLE
            solution is returned

        - ``log`` -- **bool** (default: False); if ``True``, after each searched weight, append to the file
          ``<cipher_id>__sat_find_lowest_weight_xor_differential_linear_trail_from_below__<solver_name>solver``
          ``[_<options>].log`` a line describing the search, then the lower bound proved so far, the time spent and
          the expected time of the next weight, and finally the conclusion of the search; the estimates of the
          next 10 weights are kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`).
          When searching from above, the file is
          ``<cipher_id>__sat_find_lowest_weight_xor_differential_linear_trail_from_above__<solver_name>solver``
          ``[_<options>].log`` and it contains a line describing the search and one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``
        - ``search_from`` -- **str** (default: `below`); the search strategy:

          * ``below``: weights are tried in increasing order, starting from ``start_weight``, until a trail is found
          * ``above``: a first trail of weight at most ``start_weight`` is found, then trails of lower and lower
            weight are searched, until none is found ([BBDG+2026]_, Section 3.3; see
            :py:meth:`~SatDifferentialLinearModel.find_xor_differential_linear_trail_down_to_weight`).
            Each step gives an upper bound, so stopping the search early still provides a trail

        RETURN:

        - **dict**; Solution with the trail and metadata (weight, time, memory usage).

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=6)
            sage: component_model_list = {
            ....:     'middle_part_components': [component.id for component in speck.components_in_round(2)],
            ....:     'bottom_part_components': [
            ....:         component.id
            ....:         for round_number in range(3, 6)
            ....:         for component in speck.components_in_round(round_number)
            ....:     ]
            ....: }
            sage: plaintext = set_fixed_variables('plaintext', 'not_equal', range(32), (0,) * 32)
            sage: key = set_fixed_variables('key', 'equal', range(64), (0,) * 64)
            sage: ciphertext_difference = set_fixed_variables('cipher_output_5_12', 'not_equal', range(32), (0,) * 32)
            sage: sat = SatDifferentialLinearModel(speck, component_model_list)
            sage: trail = sat.find_lowest_weight_xor_differential_linear_trail(
            ....:     fixed_values=[key, plaintext, ciphertext_difference],
            ....:     solver_name="CADICAL_EXT",
            ....:     num_unknown_vars=2,
            ....: )
            sage: trail['total_weight']
            10.0

            # search from above, starting from a trail of weight at most 12
            sage: trail = sat.find_lowest_weight_xor_differential_linear_trail(
            ....:     fixed_values=[key, plaintext, ciphertext_difference],
            ....:     solver_name="CADICAL_EXT",
            ....:     num_unknown_vars=2,
            ....:     start_weight=12,
            ....:     search_from="above",
            ....: )
            sage: trail['total_weight']
            10.0
        """
        if search_from not in ("below", "above"):
            raise ValueError("search_from must be 'below' or 'above'")
        log_file_name = (
            f"{self._cipher}__sat_find_lowest_weight_xor_differential_linear_trail_from_{search_from}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        build_model = partial(
            self.build_xor_differential_linear_model, num_unknown_vars=num_unknown_vars, fixed_variables=fixed_values
        )
        if search_from == "above":
            solution = self._search_trail_down_to_weight(
                build_model,
                "XOR_DIFFERENTIAL_LINEAR_MODEL",
                0,
                start_weight,
                log_file_name,
                solver_name,
                options,
                log,
                fixed_values,
            )
        else:
            solution = self._search_trail_up_from_weight(
                build_model,
                "XOR_DIFFERENTIAL_LINEAR_MODEL",
                start_weight,
                log_file_name,
                solver_name,
                options,
                log,
                fixed_values,
            )
        solution["test_name"] = "find_lowest_weight_xor_differential_linear_trail"

        return solution

    def find_xor_differential_linear_trail_down_to_weight(
        self,
        end_weight,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        num_unknown_vars=1,
        options=None,
        start_weight=None,
        log=False,
    ):
        """
        Return the lowest weight differential-linear trail found by a search from above, stopping at ``end_weight``.

        This is the search from above of [BBDG+2026]_, Section 3.3.

        First, a trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`).
        Then, as long as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of
        the last trail minus 1 is searched. Therefore, the returned solution is:

        * a trail of weight at most ``end_weight``, if it exists (not necessarily the lowest weight one)
        * the lowest weight trail, otherwise
        * the UNSATISFIABLE solution (``total_weight`` is `None`), if no trail of weight at most ``start_weight``
          exists

        With ``end_weight=0`` the search finds the lowest weight trail, as
        :py:meth:`~SatDifferentialLinearModel.find_lowest_weight_xor_differential_linear_trail` with
        ``search_from="above"``.

        INPUT:

        - ``end_weight`` -- **int**; the search stops as soon as a trail of weight at most ``end_weight`` is found
        - ``fixed_values`` -- **list** (default: `[]`); specifies a list of variables that should be fixed to specific
          values. Each entry in the list should be a dictionary representing constraints for specific components,
          written in the CLAASP constraining syntax.
        - ``solver_name`` -- **str** (default: ``solvers.SOLVER_DEFAULT``); The SAT solver to use.
        - ``num_unknown_vars`` -- **int** (default: 1); number of unknown variables in the output of the middle round
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **int** (default: `None`); an upper bound for the weight of the first trail. If `None`,
          the first trail is searched without any weight bound
        - ``log`` -- **bool** (default: False); if ``True``, append to the file
          ``<cipher_id>__sat_find_xor_differential_linear_trail_down_to_weight_<end_weight>__<solver_name>solver``
          ``[_<options>].log`` a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        RETURN:

        - **dict**; Solution with the trail and metadata (weight, time, memory usage).

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=6)
            sage: component_model_list = {
            ....:     'middle_part_components': [component.id for component in speck.components_in_round(2)],
            ....:     'bottom_part_components': [
            ....:         component.id
            ....:         for round_number in range(3, 6)
            ....:         for component in speck.components_in_round(round_number)
            ....:     ]
            ....: }
            sage: plaintext = set_fixed_variables('plaintext', 'not_equal', range(32), (0,) * 32)
            sage: key = set_fixed_variables('key', 'equal', range(64), (0,) * 64)
            sage: ciphertext_difference = set_fixed_variables('cipher_output_5_12', 'not_equal', range(32), (0,) * 32)
            sage: sat = SatDifferentialLinearModel(speck, component_model_list)
            sage: fixed_values = [key, plaintext, ciphertext_difference]
            sage: trail = sat.find_xor_differential_linear_trail_down_to_weight(
            ....:     0, fixed_values=fixed_values, solver_name="CADICAL_EXT", num_unknown_vars=2
            ....: )
            sage: trail['total_weight']
            10.0

            # no trail of weight at most 9 exists
            sage: trail = sat.find_xor_differential_linear_trail_down_to_weight(
            ....:     0, fixed_values=fixed_values, solver_name="CADICAL_EXT", num_unknown_vars=2, start_weight=9
            ....: )
            sage: trail['status'], trail['total_weight']
            ('UNSATISFIABLE', None)
        """
        log_file_name = (
            f"{self._cipher}__sat_find_xor_differential_linear_trail_down_to_weight_{end_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(
                self.build_xor_differential_linear_model,
                num_unknown_vars=num_unknown_vars,
                fixed_variables=fixed_values,
            ),
            "XOR_DIFFERENTIAL_LINEAR_MODEL",
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            options,
            log,
            fixed_values,
        )
        solution["test_name"] = "find_xor_differential_linear_trail_down_to_weight"

        return solution

    def search_xor_differential_linear_trail_down_to_weight(
        self,
        end_weight,
        timeout_per_run_in_seconds,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        num_unknown_vars=1,
        options=None,
        start_weight=None,
        log=False,
    ):
        """
        Return the lowest weight differential-linear trail found by a search from above in which each solver run is
        cut off after ``timeout_per_run_in_seconds`` seconds, stopping at ``end_weight``.

        This is the time-based cutoff heuristic of [BBDG+2026]_, Section 3.3.1.

        First, a trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`).
        Then, as long as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of
        the last trail minus 1 is searched, as in
        :py:meth:`~SatDifferentialLinearModel.find_xor_differential_linear_trail_down_to_weight`.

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
        - ``num_unknown_vars`` -- **integer** (default: `1`); number of unknown variables in the output of the middle
          round
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **integer** (default: `None`); an upper bound for the weight of the first trail. If
          `None`, the first trail is searched without any weight bound
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_search_xor_differential_linear_trail_down_to_weight_<end_weight>``
          ``_timeout_per_run_<timeout_per_run_in_seconds>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_differential_linear_model import SatDifferentialLinearModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=6)
            sage: component_model_list = {
            ....:     'middle_part_components': [component.id for component in speck.components_in_round(2)],
            ....:     'bottom_part_components': [
            ....:         component.id
            ....:         for round_number in range(3, 6)
            ....:         for component in speck.components_in_round(round_number)
            ....:     ]
            ....: }
            sage: plaintext = set_fixed_variables('plaintext', 'not_equal', range(32), (0,) * 32)
            sage: key = set_fixed_variables('key', 'equal', range(64), (0,) * 64)
            sage: ciphertext_difference = set_fixed_variables('cipher_output_5_12', 'not_equal', range(32), (0,) * 32)
            sage: sat = SatDifferentialLinearModel(speck, component_model_list)
            sage: trail = sat.search_xor_differential_linear_trail_down_to_weight(
            ....:     0, timeout_per_run_in_seconds=60, fixed_values=[key, plaintext, ciphertext_difference],
            ....:     solver_name="CADICAL_EXT", num_unknown_vars=2)
            sage: trail['status'], trail['solver_status'], trail['total_weight']
            ('SATISFIABLE', 'OPTIMAL_SOLUTION', 10.0)
        """
        log_file_name = (
            f"{self._cipher}__sat_search_xor_differential_linear_trail_down_to_weight_{end_weight}"
            f"_timeout_per_run_{timeout_per_run_in_seconds}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(
                self.build_xor_differential_linear_model,
                num_unknown_vars=num_unknown_vars,
                fixed_variables=fixed_values,
            ),
            "XOR_DIFFERENTIAL_LINEAR_MODEL",
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            options,
            log,
            fixed_values,
            timeout_per_run_in_seconds=timeout_per_run_in_seconds,
        )
        solution["test_name"] = "search_xor_differential_linear_trail_down_to_weight"

        return solution

    @property
    def cipher(self):
        """
        Returns the cipher instance associated with the model.

        RETURN:
        - **object**; The cipher object being used in this model.
        """
        return self._cipher
