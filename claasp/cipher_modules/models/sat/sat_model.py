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


"""
SAT model of Cipher.

.. _sat-standard:

SAT standard of Cipher
------------------------------------

The target of this class is to build, solve and retrieve the solution of a SAT
CNF representing some attacks on ciphers, e.g. the generic cipher inversion or
the search for XOR differential trails (for SMT CNFs see the correspondent
module). The internal format for SAT CNF clauses follows 3 rules:

    * every variable is a string with no spaces nor dashes;
    * if a literal is a negation of a variable, a dash is prepended to the variable;
    * the separator for literals is a space.

This module only handles the internal format. The translation in DIMACS
standard is performed whenever a solution method is called (e.g. ``solve``,
``find_lowest_weight_xor_differential_trail``, ...).

.. _sat-solvers:

SAT Solvers
-----------

This module is able to use many different SAT solvers.

For any further information, refer to the file
:py:mod:`claasp.cipher_modules.models.sat.solvers.py` and to the section
:ref:`Available SAT solvers`.

**REMARK**: in order to be compliant with the library, the Most Significant Bit
(MSB) is indexed by 0. Be careful whenever inspecting the code or, as well, a
CNF.
"""

import copy
import math
import time
import tracemalloc
import uuid

from sage.sat.solvers.satsolver import SAT

from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.utils import utils
from claasp.cipher_modules.models.sat.utils.matsui_bounds import matsui_lower_bound, matsui_weight_constraints
from claasp.cipher_modules.models.utils import (
    TrailSearchInterruptionLog,
    convert_solver_solution_to_dictionary,
    save_trail_lower_bounds_and_time_estimates,
    save_trail_search_conclusion,
    save_trail_search_header,
    save_trail_upper_bounds_and_times,
    set_component_solution,
    trail_search_result_from_above,
)
from claasp.editor import is_fixed_rotate_component, replace_bit_reordering_components_as_direct_wiring
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SBOX,
    UNSATISFIABLE,
    WORD_OPERATION,
)


class SatModel:
    def __init__(self, cipher, counter="sequential", compact=False):
        """
        Initialise the sat model.

        INPUT:

        - ``cipher`` -- **Cipher object**; an instance of the cipher.
        - ``counter`` -- **string** (default: `sequential`)
        - ``compact`` -- **boolean** (default: False); set to True for using a simplified cipher where fixed
            rotations and permutation-only steps are inlined into downstream wiring
        """
        # inline rotations and permutation-only steps (if any)
        internal_cipher = copy.deepcopy(cipher)
        if compact:
            internal_cipher = replace_bit_reordering_components_as_direct_wiring(
                internal_cipher,
                lambda component: component.type in {PERMUTATION_COMPONENT, LINEAR_LAYER}
                or is_fixed_rotate_component(component),
            )

        # set the counter to fix the weight
        if counter == "sequential":
            self._counter = self._sequential_counter
        else:
            self._counter = self._parallel_counter

        self._cipher = internal_cipher
        self._variables_list = []
        self._model_constraints = []
        self._sboxes_ddt_templates = {}
        self._sboxes_lat_templates = {}

    def _add_clauses_to_solver(self, numerical_cnf, solver):
        """
        Add clauses to the (internal) SAT solver.

        It has been separated from the :py:meth:`~SatModel._solve_with_sage_sat_solver`
        because it needs to be overwritten in every model.
        """
        for clause in numerical_cnf:
            solver.add_clause([int(literal) for literal in clause.split()])

    def _component_propagation_variables(self, component):
        """
        Return the variables of the propagation constraints of ``component`` in the model.

        It must be overwritten by the models searching trails with Matsui's bounding conditions.
        """
        raise NotImplementedError("The propagation variables of the components are not defined for this model.")

    def _find_lowest_weight_trail_with_matsui_bounds(
        self,
        matsui_bounds,
        build_propagation_model,
        model_type,
        log_file_name,
        solver_name,
        options,
        start_weight,
        log,
        fixed_values=(),
    ):
        """
        Return the solution representing a trail with the lowest weight, using Matsui's bounding conditions.

        It is the common part of the searches with Matsui's bounding conditions of the models (see e.g.
        :py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.find_lowest_weight_xor_differential_trail_with_matsui_bounds`):
        ``build_propagation_model`` is a function without arguments building the model without weight constraints,
        which is built only once, since the propagation constraints do not depend on the weight. Then, the weights
        are tried in increasing order, starting from the lower bound given by ``matsui_bounds`` (or from
        ``start_weight`` if larger), each time replacing only the weight constraints.

        If ``log`` is ``True``, a line describing the search (with ``fixed_values``) is appended to ``log_file_name``
        before the first step, then one line per step and a final line with the conclusion (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`).
 If the search is
        interrupted by SIGINT or SIGTERM, the final line says so (see
        :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).
        """
        number_of_rounds = self._cipher.number_of_rounds
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                model_type,
                "below with Matsui bounds",
                solver_name,
                options,
                fixed_values,
                start_weight=start_weight or None,
            )
        searched_weights, search_times = [], []
        lower_bound = matsui_lower_bound(matsui_bounds, number_of_rounds)
        current_weight = max(start_weight, lower_bound)
        total_time = 0
        max_memory = 0
        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            if lower_bound > 0:
                interruption_log.set_result(f"lower bound {lower_bound}")
            start_building_time = time.time()
            build_propagation_model()
            hw_variables_by_round = self._hw_variables_by_round()
            propagation_variables = self._variables_list
            propagation_constraints = self._model_constraints
            propagation_building_time = time.time() - start_building_time
            while True:
                interruption_log.start_step(current_weight)
                start_building_time = time.time()
                variables, constraints = matsui_weight_constraints(hw_variables_by_round, current_weight, matsui_bounds)
                self._variables_list = propagation_variables + variables
                self._model_constraints = propagation_constraints + constraints
                end_building_time = time.time()
                solution = self.solve(model_type, solver_name=solver_name, options=options)
                end_solving_time = time.time()
                solution["building_time_seconds"] = propagation_building_time + end_building_time - start_building_time
                total_time += solution["solving_time_seconds"]
                max_memory = max((max_memory, solution["memory_megabytes"]))
                if log:
                    searched_weights.append(current_weight)
                    search_times.append(end_solving_time - end_building_time)
                    save_trail_lower_bounds_and_time_estimates(
                        log_file_name,
                        solution,
                        searched_weights,
                        search_times,
                        end_solving_time - search_start_time,
                        lower_bound,
                    )
                if solution["total_weight"] is not None:
                    break
                interruption_log.set_result(f"no trail <={current_weight}")
                current_weight += 1
        solution["solving_time_seconds"] = total_time
        solution["memory_megabytes"] = max_memory

        return solution

    def _search_trail_up_from_weight(
        self, build_model, model_type, start_weight, log_file_name, solver_name, options, log, fixed_values=()
    ):
        """
        Return the lowest weight trail found by a search from below, starting from ``start_weight``.

        It is the common part of the searches from below of the models (see e.g.
        :py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.find_lowest_weight_xor_differential_trail`):
        ``build_model`` is a function building the model for a given weight bound. The weights are tried in
        increasing order, starting from ``start_weight`` (`0` if `None`), until a trail is found.

        If ``log`` is ``True``, a line describing the search (with ``fixed_values``) is appended to ``log_file_name``
        before the first step, then one line per step and a final line with the conclusion (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`).
 If the search is
        interrupted by SIGINT or SIGTERM, the final line says so (see
        :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).
        """
        searched_weights, search_times = [], []
        current_weight = 0 if start_weight is None else start_weight
        total_time = 0
        max_memory = 0
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                model_type,
                "below",
                solver_name,
                options,
                fixed_values,
                start_weight=start_weight or None,
            )
        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            while True:
                interruption_log.start_step(current_weight)
                start_building_time = time.time()
                build_model(current_weight)
                end_building_time = time.time()
                solution = self.solve(model_type, solver_name=solver_name, options=options)
                end_solving_time = time.time()
                solution["building_time_seconds"] = end_building_time - start_building_time
                total_time += solution["solving_time_seconds"]
                max_memory = max(max_memory, solution["memory_megabytes"])
                if log:
                    searched_weights.append(current_weight)
                    search_times.append(end_solving_time - end_building_time)
                    save_trail_lower_bounds_and_time_estimates(
                        log_file_name, solution, searched_weights, search_times, end_solving_time - search_start_time
                    )
                if solution["total_weight"] is not None:
                    break
                interruption_log.set_result(f"no trail <={current_weight}")
                current_weight += 1
        solution["solving_time_seconds"] = total_time
        solution["memory_megabytes"] = max_memory

        return solution

    def _search_trail_down_to_weight(
        self, build_model, model_type, end_weight, start_weight, log_file_name, solver_name, options, log, fixed_values
    ):
        """
        Return the lowest weight trail found by a search from above, stopping at ``end_weight``.

        It is the common part of the searches from above of the models (see e.g.
        :py:meth:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model.SatXorDifferentialModel.search_xor_differential_trail_down_to_weight`):
        ``build_model`` is a function building the model for a given weight bound (`-1` meaning no bound). First, a
        trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`). Then, as long
        as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of the last trail
        minus 1 is searched. The search stops when the solver finds no trail, returning the last trail found, or when
        a trail of weight at most ``end_weight`` is found, returning it.

        If no trail of weight at most ``start_weight`` exists, the UNSATISFIABLE solution is returned.

        If ``log`` is ``True``, a line describing the search (with ``fixed_values``) is appended to ``log_file_name``
        before the first step, then one line per step (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`) and a final line with the
        conclusion (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_search_conclusion`).
 If the search is
        interrupted by SIGINT or SIGTERM, the final line says so (see
        :py:class:`~claasp.cipher_modules.models.utils.TrailSearchInterruptionLog`).
        """
        if end_weight < 0:
            raise ValueError("end_weight must be non-negative")
        if start_weight is not None and start_weight < end_weight:
            raise ValueError("start_weight must be greater than or equal to end_weight")

        total_time = 0
        max_memory = 0
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                model_type,
                "above",
                solver_name,
                options,
                fixed_values,
                start_weight=start_weight,
                end_weight=end_weight,
            )

        def search_weight_at_most(weight):
            nonlocal total_time, max_memory
            interruption_log.start_step(weight)
            start_building_time = time.time()
            build_model(-1 if weight is None else weight)
            end_building_time = time.time()
            solution = self.solve(model_type, solver_name=solver_name, options=options)
            end_solving_time = time.time()
            solution["building_time_seconds"] = end_building_time - start_building_time
            total_time += solution["solving_time_seconds"]
            max_memory = max(max_memory, solution["memory_megabytes"])
            if log:
                save_trail_upper_bounds_and_times(
                    log_file_name,
                    solution,
                    weight,
                    end_solving_time - end_building_time,
                    end_solving_time - search_start_time,
                )
            if solution["total_weight"] is not None:
                interruption_log.set_result(trail_search_result_from_above(solution))
            return solution

        searched_weight = start_weight
        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            best_solution = solution = search_weight_at_most(searched_weight)
            while (
                solution["total_weight"] is not None
                and solution["total_weight"] > end_weight
                and searched_weight != 0
            ):
                searched_weight = max(int(solution["total_weight"]) - 1, 0)
                solution = search_weight_at_most(searched_weight)
                if solution["total_weight"] is not None:
                    best_solution = solution
        if log:
            outcome, reason = self._search_from_above_conclusion(
                best_solution, solution, searched_weight, start_weight, end_weight
            )
            save_trail_search_conclusion(
                log_file_name, outcome, reason, best_solution, time.time() - search_start_time
            )
        best_solution["solving_time_seconds"] = total_time
        best_solution["memory_megabytes"] = max_memory

        return best_solution

    @staticmethod
    def _search_from_above_conclusion(best_solution, last_solution, searched_weight, start_weight, end_weight):
        """
        Return the outcome and the reason of the conclusion of a search from above (see
        :py:func:`~claasp.cipher_modules.models.utils.save_trail_search_conclusion`).

        ``last_solution`` is the solution of the last step, ``searched_weight`` its weight bound.
        """
        if best_solution["total_weight"] is None:
            bound_text = "no trail" if start_weight is None else f"no trail <={start_weight}"
            if best_solution["status"] == UNSATISFIABLE:
                return "UNSAT", bound_text
            return "STOPPED", f"{best_solution['status']} at the first step"
        best_weight = best_solution["total_weight"]
        if best_weight == 0:
            return "OPTIMAL", "weight 0"
        if last_solution["total_weight"] is not None:
            return "END", f"<= end {end_weight}"
        if last_solution["status"] == UNSATISFIABLE:
            return "OPTIMAL", f"no trail <={searched_weight}"
        return "STOPPED", f"{last_solution['status']} at <={searched_weight}"

    def _get_cipher_inputs_components_solutions(self, out_suffix, variable2value):
        components_solutions = {}
        for cipher_input, bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            value = 0
            for i in range(bit_size):
                value <<= 1
                if f"{cipher_input}_{i}{out_suffix}" in variable2value:
                    value ^= variable2value[f"{cipher_input}_{i}{out_suffix}"]
            hex_digits = bit_size // 4 + (bit_size % 4 != 0)
            hex_value = f"{value:#0{hex_digits + 2}x}"
            component_solution = set_component_solution(hex_value)
            components_solutions[cipher_input] = component_solution

        return components_solutions

    def _get_cipher_inputs_components_solutions_double_ids(self, variable2value):
        components_solutions = {}
        for cipher_input, bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            values = []
            for i in range(bit_size):
                value = 0
                if f"{cipher_input}_{i}_0" in variable2value:
                    value ^= variable2value[f"{cipher_input}_{i}_0"] << 1
                if f"{cipher_input}_{i}_1" in variable2value:
                    value ^= variable2value[f"{cipher_input}_{i}_1"]
                values.append(f"{value}")
            component_solution = set_component_solution("".join(values).replace("2", "?").replace("3", "?"))
            components_solutions[cipher_input] = component_solution

        return components_solutions

    def _get_component_hex_value(self, component, out_suffix, variable2value):
        output_bit_size = component.output_bit_size
        value = 0
        for i in range(output_bit_size):
            value <<= 1
            if f"{component.id}_{i}{out_suffix}" in variable2value:
                value ^= variable2value[f"{component.id}_{i}{out_suffix}"]
            hex_digits = output_bit_size // 4 + (output_bit_size % 4 != 0)
            hex_value = f"{value:#0{hex_digits + 2}x}"

        return hex_value

    def _get_component_value_double_ids(self, component, variable2value):
        output_bit_size = component.output_bit_size
        values = []
        for i in range(output_bit_size):
            variable_value = 0
            if f"{component.id}_{i}_0" in variable2value:
                variable_value ^= variable2value[f"{component.id}_{i}_0"] << 1
            if f"{component.id}_{i}_1" in variable2value:
                variable_value ^= variable2value[f"{component.id}_{i}_1"]
            values.append(f"{variable_value}")
        value = "".join(values).replace("2", "?").replace("3", "?")

        return value

    def _get_solver_solution_parsed(self, variables, values):
        variable_to_value = {variable: 0 if values[i][0] == "-" else 1 for i, variable in enumerate(variables)}

        return variable_to_value

    def _hw_variables_by_round(self):
        """
        Return the weight variables (those starting with ``hw_``) of the current model, grouped by round.

        The round of a weight variable is the round of the component producing it: the propagation constraints of
        each component are computed again to get its variables, so that the building methods are not modified.
        """
        hw_variables_by_round = []
        found = set()
        for round_number in range(self._cipher.number_of_rounds):
            round_hw_variables = []
            for component in self._cipher.rounds.round_at(round_number).components:
                for variable in self._component_propagation_variables(component):
                    if variable.startswith("hw_") and variable not in found:
                        round_hw_variables.append(variable)
                        found.add(variable)
            hw_variables_by_round.append(round_hw_variables)
        model_hw_variables = {variable for variable in self._variables_list if variable.startswith("hw_")}
        if found != model_hw_variables:
            raise ValueError("The weight variables of the model do not match the ones of its components.")

        return hw_variables_by_round

    def _parallel_counter(self, hw_list, weight):
        """
        No references.

        Extend the list of variables representing the weight until the cardinality is the lowest possible power of 2.
        Then, create constraints representing parallel addition of them. The ID of the word representing the result
        will be always <r_0_0>, i.e. the bits are <r_0_0_0>, <r_0_0_1>, <r_0_0_2>, ...
        """
        # adding dummy variables and building the first part (i.e. summing couple of bits)
        variables = []
        constraints = []
        num_of_orders = math.ceil(math.log2(len(hw_list)))
        dummy_list = [f"dummy_hw_{i}" for i in range(len(hw_list), 2**num_of_orders)]
        variables.extend(dummy_list)
        hw_list.extend(dummy_list)
        constraints.extend(f"-{d}" for d in dummy_list)
        for i in range(0, 2**num_of_orders, 2):
            variables.append(f"r_{num_of_orders - 1}_{i // 2}_0")
            variables.append(f"r_{num_of_orders - 1}_{i // 2}_1")
            constraints.extend(
                utils.cnf_and(f"r_{num_of_orders - 1}_{i // 2}_0", (f"{hw_list[i]}", f"{hw_list[i + 1]}"))
            )
            constraints.extend(
                utils.cnf_xor(f"r_{num_of_orders - 1}_{i // 2}_1", [f"{hw_list[i]}", f"{hw_list[i + 1]}"])
            )
        # recursively summing couple words
        series = num_of_orders - 2
        for i in range(2, num_of_orders + 1):
            for j in range(0, 2**num_of_orders, 2**i):
                # carries computed as usual (remember the library convention: MSB indexed by 0)
                for k in range(0, i - 1):
                    variables.append(f"c_{series}_{j // (2**i)}_{k}")
                    constraints.extend(
                        utils.cnf_carry(
                            f"c_{series}_{j // (2**i)}_{k}",
                            f"r_{series + 1}_{j // (2 ** (i - 1))}_{k}",
                            f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{k}",
                            f"c_{series}_{j // (2**i)}_{k + 1}",
                        )
                    )
                # the carry for the tens is the first not null
                variables.append(f"c_{series}_{j // (2**i)}_{i - 1}")
                constraints.extend(
                    utils.cnf_and(
                        f"c_{series}_{j // (2**i)}_{i - 1}",
                        [
                            f"r_{series + 1}_{j // (2 ** (i - 1))}_{i - 1}",
                            f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{i - 1}",
                        ],
                    )
                )
                # first bit of the result (MSB) is simply the carry of the previous MSBs
                variables.append(f"r_{series}_{j // (2**i)}_0")
                constraints.extend(utils.cnf_equivalent([f"r_{series}_{j // (2**i)}_0", f"c_{series}_{j // (2**i)}_0"]))
                # remaining bits of the result except the last one are as usual
                for k in range(1, i):
                    variables.append(f"r_{series}_{j // (2**i)}_{k}")
                    constraints.extend(
                        utils.cnf_xor(
                            f"r_{series}_{j // (2**i)}_{k}",
                            [
                                f"r_{series + 1}_{j // (2 ** (i - 1))}_{k - 1}",
                                f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{k - 1}",
                                f"c_{series}_{j // (2**i)}_{k}",
                            ],
                        )
                    )
                # last bit of the result (LSB)
                variables.append(f"r_{series}_{j // (2**i)}_{i}")
                constraints.extend(
                    utils.cnf_xor(
                        f"r_{series}_{j // (2**i)}_{i}",
                        [
                            f"r_{series + 1}_{j // (2 ** (i - 1))}_{i - 1}",
                            f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{i - 1}",
                        ],
                    )
                )
            series -= 1
        # bit length of hamming weight, needed to fix weight when building the model
        bit_length_of_hw = num_of_orders + 1
        minus_signs = ["-" * (int(bit) ^ 1) for bit in f"{weight:0{bit_length_of_hw}b}"]
        constraints.extend([f"{minus_signs[i]}r_0_0_{i}" for i in range(bit_length_of_hw)])

        return variables, constraints

    def _sequential_counter_algorithm(self, hw_list, weight, dummy_id, greater_or_equal=False):
        n = len(hw_list)
        if greater_or_equal:
            weight = n - weight
            minus = ""
        else:
            minus = "-"
        dummy_variables = [[f"{dummy_id}_{i}_{j}" for j in range(weight)] for i in range(n - 1)]
        constraints = [f"{minus}{hw_list[0]} {dummy_variables[0][0]}"]
        constraints.extend([f"-{dummy_variables[0][j]}" for j in range(1, weight)])
        for i in range(1, n - 1):
            constraints.append(f"{minus}{hw_list[i]} {dummy_variables[i][0]}")
            constraints.append(f"-{dummy_variables[i - 1][0]} {dummy_variables[i][0]}")
            constraints.extend(
                [
                    f"{minus}{hw_list[i]} -{dummy_variables[i - 1][j - 1]} {dummy_variables[i][j]}"
                    for j in range(1, weight)
                ]
            )
            constraints.extend([f"-{dummy_variables[i - 1][j]} {dummy_variables[i][j]}" for j in range(1, weight)])
            constraints.append(f"{minus}{hw_list[i]} -{dummy_variables[i - 1][weight - 1]}")
        constraints.append(f"{minus}{hw_list[n - 1]} -{dummy_variables[n - 2][weight - 1]}")
        dummy_variables = [d for dummy_list in dummy_variables for d in dummy_list]

        return dummy_variables, constraints

    def _sequential_counter(self, hw_list, weight, dummy_id="dummy_hw_0"):
        return self._sequential_counter_algorithm(hw_list, weight, dummy_id)

    def _sequential_counter_greater_or_equal(self, weight, dummy_id):
        hw_list = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]
        variables, constraints = self._sequential_counter_algorithm(hw_list, weight, dummy_id, greater_or_equal=True)
        self._variables_list.extend(variables)
        self._model_constraints.extend(constraints)

    def _solve_with_external_sat_solver(self, model_type, solver_name, options, host=None, env_vars_string=""):
        solver_specs = [specs for specs in solvers.SAT_SOLVERS_EXTERNAL if specs["solver_name"] == solver_name.upper()][
            0
        ]
        if host and (not solver_specs["keywords"]["is_dimacs_compliant"]):
            raise ValueError(f"{solver_name} not supported.")

        # creating the dimacs
        variables, numerical_cnf = utils.create_numerical_cnf(self._model_constraints)
        dimacs = utils.numerical_cnf_to_dimacs(variables, numerical_cnf)

        # running the SAT solver
        file_id = f"{uuid.uuid4()}"
        if host is not None:
            status, sat_time, sat_memory, values = utils.run_sat_solver(
                solver_specs, options, dimacs, host, env_vars_string
            )
        else:
            if solver_specs["keywords"]["is_dimacs_compliant"]:
                status, sat_time, sat_memory, values = utils.run_sat_solver(solver_specs, options, dimacs)
            elif solver_specs["solver_name"] == solvers.MINISAT_EXT:
                input_file = f"{self.cipher_id}_{file_id}_sat_input.cnf"
                output_file = f"{self.cipher_id}_{file_id}_sat_output.cnf"
                status, sat_time, sat_memory, values = utils.run_minisat(
                    solver_specs, options, dimacs, input_file, output_file
                )
            elif solver_specs["solver_name"] == solvers.PARKISSAT_EXT:
                input_file = f"{self.cipher_id}_{file_id}_sat_input.cnf"
                status, sat_time, sat_memory, values = utils.run_parkissat(solver_specs, options, dimacs, input_file)
            elif solver_specs["solver_name"] == solvers.MALLOB_EXT:
                input_file = f"{self.cipher_id}_{file_id}_sat_input.cnf"
                status, sat_time, sat_memory, values = utils.run_mallob(solver_specs, options, dimacs, input_file)
            elif solver_specs["solver_name"] == solvers.YICES_SAT_EXT:
                input_file = f"{self.cipher_id}_{file_id}_sat_input.cnf"
                status, sat_time, sat_memory, values = utils.run_yices(solver_specs, options, dimacs, input_file)

        # parsing the solution
        if status == "SATISFIABLE":
            variable_to_value = self._get_solver_solution_parsed(variables, values)
            component_to_fields, total_weight = self._parse_solver_output(variable_to_value)
        else:
            component_to_fields, total_weight = {}, None

        if total_weight is not None:
            total_weight = float(total_weight)
        solution = convert_solver_solution_to_dictionary(
            self._cipher, model_type, solver_name, sat_time, sat_memory, component_to_fields, total_weight
        )
        solution["status"] = status

        return solution

    def _solve_with_sage_sat_solver(self, model_type, solver_name):
        variable_to_number, numerical_cnf = utils.create_numerical_cnf(self._model_constraints)
        solver = SAT(solver=solver_name)
        self._add_clauses_to_solver(numerical_cnf, solver)
        start_time = time.time()
        tracemalloc.start()
        values = solver()
        sat_memory = tracemalloc.get_traced_memory()[1] / 10**6
        tracemalloc.stop()
        sat_time = time.time() - start_time
        if values:
            values = [f"{v - 1}" for v in values[1:]]
            variable_to_value = self._get_solver_solution_parsed(variable_to_number, values)
            component_to_fields, total_weight = self._parse_solver_output(variable_to_value)
            status = "SATISFIABLE"
        else:
            component_to_fields, total_weight = {}, None
            status = "UNSATISFIABLE"
        if total_weight is not None:
            total_weight = float(total_weight)
        solution = convert_solver_solution_to_dictionary(
            self._cipher, model_type, solver_name, sat_time, sat_memory, component_to_fields, total_weight
        )
        solution["status"] = status

        return solution

    @staticmethod
    def fix_variables_value_constraints(fixed_variables=[]):
        """
        Return lists of variables and clauses for fixing variables in CIPHER model.

        .. SEEALSO::

            :ref:`sat-standard` for the format.

        INPUT:

        - ``fixed_variables`` -- **list** (default: `[]`); variables in default format

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_model import SatModel
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatModel(speck)
            sage: fixed_variables = [{
            ....:    'component_id': 'plaintext',
            ....:    'constraint_type': 'equal',
            ....:    'bit_positions': [0, 1, 2, 3],
            ....:    'bit_values': [1, 0, 1, 1]
            ....: }, {
            ....:    'component_id': 'ciphertext',
            ....:    'constraint_type': 'not_equal',
            ....:    'bit_positions': [0, 1, 2, 3],
            ....:    'bit_values': [1, 1, 1, 0]
            ....: }]
            sage: SatModel.fix_variables_value_constraints(fixed_variables)
            ['plaintext_0',
             '-plaintext_1',
             'plaintext_2',
             'plaintext_3',
             '-ciphertext_0 -ciphertext_1 -ciphertext_2 ciphertext_3']
        """
        constraints = []

        for variable in fixed_variables:
            if variable["bit_values"][0] not in [0,1]:
                variables_values = []
                for v in variable["bit_values"]:
                    variables_values.extend([(v[0], i) for i in v[1]])

                component_id = variable["component_id"]
                is_equal = variable["constraint_type"] == "equal"
                bit_positions = variable["bit_positions"]
                bit_values = variable["bit_values"]
                variables_ids = []
                if is_equal:
                    for position, value in zip(bit_positions, variables_values):
                        constraints.extend(utils.cnf_equivalent(
                            [f"{component_id}_{position}", f"{value[0]}_{value[1]}"]
                        ))
                else:
                    for position, value in zip(bit_positions, variables_values):
                        constraints.extend(utils.cnf_xor(
                            f"{component_id}_fix_{position}", [f"{component_id}_{position}", f"{value[0]}_{value[1]}"]
                        ))
                    constraints.append(" ".join(f"{component_id}_fix_{position}" for position in bit_positions))

            else:
                component_id = variable["component_id"]
                is_equal = variable["constraint_type"] == "equal"
                bit_positions = variable["bit_positions"]
                bit_values = variable["bit_values"]
                variables_ids = []
                for position, value in zip(bit_positions, bit_values):
                    is_negative = "-" * (value ^ is_equal)
                    variables_ids.append(f"{is_negative}{component_id}_{position}")
                if is_equal:
                    constraints.extend(variables_ids)
                else:
                    constraints.append(" ".join(variables_ids))

        return constraints

    def calculate_component_weight(self, component, out_suffix, output_values_dict):
        weight = 0
        if (
            "MODSUB" in component.description
            or "MODADD" in component.description
            or "AND" in component.description
            or "OR" in component.description
            or SBOX in component.type
        ):
            weight = sum(
                [output_values_dict[f"hw_{component.id}_{i}{out_suffix}"] for i in range(component.output_bit_size)]
            )
        return weight

    def solver_names(self, verbose=False):
        """
        Return a list of available SAT solvers.

        INPUT:

        - ``verbose`` -- **boolean** (default: `False`); if True, include additional solver information

        OUTPUT:

        A list of dictionaries containing solver information. Each dictionary contains:
        - ``solver_brand_name``: The full name of the solver
        - ``solver_name``: The identifier used to call the solver
        - ``keywords``: (only if verbose=True) Additional configuration details

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_model import SatModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher()
            sage: sat = SatModel(speck)
            sage: solvers = sat.solver_names()
            sage: len(solvers) > 0
            True
            sage: 'solver_name' in solvers[0]
            True
            sage: 'solver_brand_name' in solvers[0]
            True
        """
        solver_names = []

        keys = ['solver_brand_name', 'solver_name']
        for solver in solvers.SAT_SOLVERS_INTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        if verbose:
            keys = ['solver_brand_name', 'solver_name', 'keywords']

        for solver in solvers.SAT_SOLVERS_EXTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        return solver_names

    def solve(self, model_type, solver_name=solvers.SOLVER_DEFAULT, options=None):
        """
        Return the solution of the model using the ``solver_name`` SAT solver.

        .. NOTE::

            Two types of solvers can be chosen: external or internal. In the following list of inputs, allowed SAT
            solvers are listed. Those ending with ``_sage`` will not create a subprocess nor additional files and will
            work completely embedded in Sage. Remaining solvers are allowed, but they need to be installed in the
            system.

        INPUT:

        - ``model_type`` -- **string**; the model for which we want a solution. Available values are:

          * ``'cipher'``
          * ``'xor_differential'``
          * ``'xor_linear'``
        - ``solver_name`` -- **string** (default: `cryptominisat`); the name of the solver

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_cipher_model import SatCipherModel
            sage: from claasp.ciphers.block_ciphers.tea_block_cipher import TeaBlockCipher
            sage: tea = TeaBlockCipher(number_of_rounds=32)
            sage: sat = SatCipherModel(tea)
            sage: sat.build_cipher_model()
            sage: sat.solve('cipher') # random
            {'cipher_id': 'tea_p64_k128_o64_r32',
             'model_type': 'tea_p64_k128_o64_r32',
             'solver_name': 'CRYPTOMINISAT_EXT',
             ...
              'intermediate_output_31_15': {'value': '8ca8d5de0906f08e', 'weight': 0, 'sign': 1},
              'cipher_output_31_16': {'value': '8ca8d5de0906f08e', 'weight': 0, 'sign': 1}},
             'total_weight': 0,
             'status': 'SATISFIABLE'}}
        """
        if options is None:
            options = []
        if solver_name.endswith("_EXT"):
            solution = self._solve_with_external_sat_solver(model_type, solver_name, options)
        else:
            if options:
                raise ValueError("Options not allowed for SageMath solvers.")
            solution = self._solve_with_sage_sat_solver(model_type, solver_name)

        return solution

    def weight_constraints(self, weight):
        """
        Return lists of variables and constraints that fix the total weight of the trail to a specific value.

        INPUT:

        - ``weight`` -- **integer**; the total weight of the trail

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorDifferentialModel(speck)
            sage: sat.build_xor_differential_trail_model()
            sage: sat.weight_constraints(7)
            (['dummy_hw_0_0_0',
              'dummy_hw_0_0_1',
              'dummy_hw_0_0_2',
              ...
              '-dummy_hw_0_77_6 dummy_hw_0_78_6',
              '-hw_modadd_2_7_14 -dummy_hw_0_77_6',
              '-hw_modadd_2_7_15 -dummy_hw_0_78_6'])
        """
        hw_list = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]
        if weight == 0:
            return [], [f"-{variable}" for variable in hw_list]

        return self._counter(hw_list, weight)

    def build_generic_sat_model_from_dictionary(self, component_and_model_types):
        self._variables_list = []
        self._model_constraints = []
        component_types = (
            CIPHER_OUTPUT,
            CONSTANT,
            INTERMEDIATE_OUTPUT,
            LINEAR_LAYER,
            MIX_COLUMN,
            PERMUTATION_COMPONENT,
            SBOX,
            WORD_OPERATION,
        )
        operation_types = ("AND", "MODADD", "MODSUB", "NOT", "OR", "ROTATE", "SHIFT", "SHIFT_BY_VARIABLE_AMOUNT", "XOR")

        for component_and_model_type in component_and_model_types:
            component = component_and_model_type["component_object"]
            model_type = component_and_model_type["model_type"]
            operation = component.description[0]
            if component.type not in component_types or (
                WORD_OPERATION == component.type and operation not in operation_types
            ):
                print(f"{component.id} not yet implemented")
            else:
                sat_xor_differential_propagation_constraints = getattr(component, model_type)
                if model_type in (
                    "sat_bitwise_deterministic_truncated_xor_differential_constraints",
                    "sat_semi_deterministic_truncated_xor_differential_constraints",
                ):
                    variables, constraints = sat_xor_differential_propagation_constraints()
                else:
                    variables, constraints = sat_xor_differential_propagation_constraints(self)
                self._model_constraints.extend(constraints)
                self._variables_list.extend(variables)

    @property
    def cipher_id(self):
        return self._cipher.id

    @property
    def model_constraints(self):
        """
        Return the generated SAT clauses.

        Raise ``ValueError`` if no model has been generated yet.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_model import SatModel
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: sat = SatModel(speck)
            sage: sat.model_constraints
            Traceback (most recent call last):
            ...
            ValueError: No model generated

            sage: from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_differential_model import SatXorDifferentialModel
            sage: sat = SatXorDifferentialModel(SboxCipher())
            sage: sat.build_xor_differential_trail_model()
            sage: sat.model_constraints
            ['plaintext_0 plaintext_1 plaintext_2 plaintext_3',
            '-plaintext_3 sbox_0_0_3',
            'plaintext_3 -sbox_0_0_3',
            '-plaintext_2 sbox_0_0_2',
            'plaintext_2 -sbox_0_0_2',
            '-plaintext_1 sbox_0_0_1',
            'plaintext_1 -sbox_0_0_1',
            '-plaintext_0 sbox_0_0_0',
            'plaintext_0 -sbox_0_0_0',
            '-hw_sbox_0_0_3',
            '-hw_sbox_0_0_2',
            '-hw_sbox_0_0_1',
            '-hw_sbox_0_0_0',
            'cipher_output_0_1_0 -sbox_0_0_0',
            'sbox_0_0_0 -cipher_output_0_1_0',
            'cipher_output_0_1_1 -sbox_0_0_1',
            'sbox_0_0_1 -cipher_output_0_1_1',
            'cipher_output_0_1_2 -sbox_0_0_2',
            'sbox_0_0_2 -cipher_output_0_1_2',
            'cipher_output_0_1_3 -sbox_0_0_3',
            'sbox_0_0_3 -cipher_output_0_1_3']
            
            sage: from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_cipher_model import SatCipherModel
            sage: sat = SatCipherModel(SboxCipher())
            sage: sat.build_cipher_model()
            sage: len(sat.model_constraints) > 0
            True
        """
        if not self._model_constraints:
            raise ValueError("No model generated")
        return self._model_constraints

    @property
    def sboxes_ddt_templates(self):
        return self._sboxes_ddt_templates

    @property
    def sboxes_lat_templates(self):
        return self._sboxes_lat_templates
