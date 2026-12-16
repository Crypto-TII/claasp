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

from claasp.cipher_modules.models.smt import solvers
from claasp.cipher_modules.models.smt.smt_model import SmtModel
from claasp.cipher_modules.models.smt.utils import constants, utils
from claasp.cipher_modules.models.utils import (
    TrailSearchInterruptionLog,
    get_single_key_scenario_format_for_fixed_values,
    save_trail_lower_bounds_and_time_estimates,
    save_trail_search_header,
    set_component_solution,
)
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SBOX,
    WORD_OPERATION,
    XOR_DIFFERENTIAL,
)


class SmtXorDifferentialModel(SmtModel):
    def __init__(self, cipher, counter="sequential"):
        super().__init__(cipher, counter)

    def build_xor_differential_trail_model(self, weight=-1, fixed_variables=[]):
        """
        Build the model for the search of xor differential trails.

        Unsupported components raise :class:`NotImplementedError`. They are
        never silently omitted or replaced by the preceding component's
        constraints. No solver is called by this method.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); if set to non-negative integer, fixes the xor trail search to a
          specific weight
        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format, as
          returned by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=1)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: smt.build_xor_differential_trail_model()

        Reject an unsupported feedback-register component explicitly::

            sage: from claasp.ciphers.single_component_ciphers.fsr_cipher import FsrCipher
            sage: cipher = FsrCipher(register_size=2, description=[[[2, [[0]]]], 1])
            sage: SmtXorDifferentialModel(cipher).build_xor_differential_trail_model()
            Traceback (most recent call last):
            ...
            NotImplementedError: Unsupported SMT XOR-differential component fsr_0_0 (fsr).
        """
        self._variables_list = []
        if fixed_variables == []:
            fixed_variables = get_single_key_scenario_format_for_fixed_values(self._cipher)
        constraints = self.fix_variables_value_constraints(fixed_variables)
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
        self._model_constraints = constraints

        for component in self._cipher.all_components():
            operation = component.description[0]
            if component.type not in component_types or (
                WORD_OPERATION == component.type and operation not in operation_types
            ):
                raise NotImplementedError(
                    f"Unsupported SMT XOR-differential component {component.id} ({component.type})."
                )
            variables, constraints = component.smt_xor_differential_propagation_constraints(self)

            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        if weight != -1:
            variables, constraints = self.weight_constraints(weight)
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        self._variables_list.extend(self.cipher_input_variables())
        self._declarations_builder()
        self._model_constraints = (
            constants.MODEL_PREFIX + self._declarations + self._model_constraints + constants.MODEL_SUFFIX
        )

    def find_all_xor_differential_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return a list of solutions containing all the XOR differential trails having the ``fixed_weight`` weight.

        By default, the search is set in the single-key setting.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight to be fixed
        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: trails = smt.find_all_xor_differential_trails_with_fixed_weight(9)
            sage: len(trails)
            2

            # related-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64)
            sage: trails = smt.find_all_xor_differential_trails_with_fixed_weight(2, fixed_values=[key])
            sage: len(trails)
            2
        """
        start_building_time = time.time()
        self.build_xor_differential_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        if self._counter == self._sequential_counter:
            hw_variables = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]
            if fixed_weight > len(hw_variables):
                return []
            if fixed_weight == len(hw_variables):
                self._model_constraints = (
                    self._model_constraints[: -len(constants.MODEL_SUFFIX)]
                    + [utils.smt_assert(variable) for variable in hw_variables]
                    + constants.MODEL_SUFFIX
                )
            else:
                self._sequential_counter_greater_or_equal(fixed_weight, "dummy_hw_1")
        end_building_time = time.time()
        solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solutions_list = []
        while solution["total_weight"] is not None:
            solutions_list.append(solution)
            clause = utils.smt_or(self._get_solution_exclusion_operands(solution))
            self._model_constraints = (
                self._model_constraints[: -len(constants.MODEL_SUFFIX)]
                + [utils.smt_assert(clause)]
                + constants.MODEL_SUFFIX
            )
            solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name)
            solution["building_time_seconds"] = end_building_time - start_building_time
            solution["test_name"] = "find_all_xor_differential_trails_with_fixed_weight"
        return solutions_list

    def find_all_xor_differential_trails_with_weight_at_most(
        self, max_weight, min_weight=0, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return a list of solutions.

        By default, the search is set in the single-key setting.
        The list contains all the XOR differential trails having the weight lying in the interval
        ``[min_weight, max_weight]``.

        INPUT:

        - ``max_weight`` -- **integer**; the maximum weight at which the search stops
        - ``min_weight`` -- **integer** (default: 0); the minimum weight from which to start the search
        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: trails = smt.find_all_xor_differential_trails_with_weight_at_most(10, 9)
            sage: len(trails)
            28

            # related-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64)
            sage: trails = smt.find_all_xor_differential_trails_with_weight_at_most(3, 2, fixed_values=[key])
            sage: len(trails)
            9
        """
        solutions_list = []
        for weight in range(min_weight, max_weight + 1):
            solutions = self.find_all_xor_differential_trails_with_fixed_weight(
                weight, fixed_values=fixed_values, solver_name=solver_name
            )
            for solution in solutions:
                solution["test_name"] = "find_all_xor_differential_trails_with_weight_at_most"
            solutions_list.extend(solutions)

        return solutions_list

    def find_lowest_weight_xor_differential_trail(
        self, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, start_weight=0, log=False
    ):
        """
        Return the solution representing a trail with the lowest weight.

        By default, the search is set in the single-key setting.

        .. NOTE::

            There could be more than one trail with the lowest weight. In order to find all the lowest weight trail,
            run :py:meth:`~SmtXorDifferentialModel.find_all_xor_differential_trails_with_fixed_weight`.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`
        - ``start_weight`` -- **integer** (default: `0`); the first weight to be searched. Use it to resume a search
          from a known lower bound: if a trail is found at ``start_weight`` itself, it is only guaranteed to have weight
          at most ``start_weight``
        - ``log`` -- **boolean** (default: `False`); if ``True``, after each searched weight, append to the file
          ``<cipher_id>__smt_find_lowest_weight_xor_differential_trail_from_below__<solver_name>solver.log``
          a line describing the search, then the lower bound proved so far, the time spent and the expected time
          of the next weight, and finally the conclusion of the search; the estimates of the next 10 weights are
          kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`)

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: trail = smt.find_lowest_weight_xor_differential_trail()
            sage: trail['total_weight']
            9.0

            # related-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64)
            sage: trail = smt.find_lowest_weight_xor_differential_trail(fixed_values=[key])
            sage: trail['total_weight']
            1.0
        """
        log_file_name = (
            f"{self._cipher}__smt_find_lowest_weight_xor_differential_trail_from_below__{solver_name}solver.log"
        )
        searched_weights, search_times = [], []
        current_weight = start_weight
        total_time = 0
        max_memory = 0
        search_start_time = time.time()
        if log:
            save_trail_search_header(
                log_file_name,
                self.cipher_id,
                XOR_DIFFERENTIAL,
                "below",
                solver_name,
                None,
                fixed_values,
                start_weight=start_weight or None,
            )
        with TrailSearchInterruptionLog(log_file_name, search_start_time, log) as interruption_log:
            while True:
                interruption_log.start_step(current_weight)
                start_building_time = time.time()
                self.build_xor_differential_trail_model(weight=current_weight, fixed_variables=fixed_values)
                end_building_time = time.time()
                solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name)
                end_solving_time = time.time()
                solution["building_time_seconds"] = end_building_time - start_building_time
                total_time += solution["solving_time_seconds"]
                max_memory = max((max_memory, solution["memory_megabytes"]))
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
        solution["test_name"] = "find_lowest_weight_xor_differential_trail"

        return solution

    def find_one_xor_differential_trail(
        self, fixed_values=[], lower_bound=None, upper_bound=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return the solution representing a XOR differential trail.

        The weight of the trail found lies in ``[lower_bound, upper_bound]``. When ``lower_bound`` is `None`, no
        lower bound is enforced. When ``upper_bound`` is `None`, it defaults to the minimum of the cipher input
        sizes. With the parallel counter the weight is always fixed to exactly ``upper_bound``, so a ``lower_bound``,
        when given, must then be equal to ``upper_bound``.

        By default, the search is set in the single-key setting. The solution probability is almost always lower
        than the one of a random guess of the longest input.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``lower_bound`` -- **integer** (default: `None`); the lower bound for the weight. If `None`, no lower
          bound is enforced
        - ``upper_bound`` -- **integer** (default: `None`); the upper bound for the weight. If `None`, it defaults
          to the minimum of the cipher input sizes
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`

        EXAMPLES::

            # single-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: trail = smt.find_one_xor_differential_trail(lower_bound=3, upper_bound=3)
            sage: trail['total_weight']
            3.0

            # related-key setting
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: key = set_fixed_variables(
            ....:     component_id='key',
            ....:     constraint_type='not_equal',
            ....:     bit_positions=range(64),
            ....:     bit_values=[0]*64)
            sage: trail = smt.find_one_xor_differential_trail(fixed_values=[key], lower_bound=3, upper_bound=3)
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
        solution = self.solve(XOR_DIFFERENTIAL, solver_name=solver_name)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_differential_trail"

        return solution

    def get_operands(self, solution):
        """
        Return the SMT-LIB literals negating every cipher-input bit of ``solution``.

        Used by :py:meth:`~SmtXorDifferentialModel.find_all_xor_differential_trails_with_fixed_weight` to start
        building the clause that excludes an already-found trail before searching for the next one.

        INPUT:

        - ``solution`` -- **dictionary**; a trail found with
          :py:meth:`~SmtXorDifferentialModel.find_all_xor_differential_trails_with_fixed_weight`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: trail = smt.find_one_xor_differential_trail()
            sage: len(smt.get_operands(trail)) == sum(speck.inputs_bit_size)
            True
        """
        operands = []
        for input_, bit_len in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            value_to_avoid = int(solution["components_values"][input_]["value"], base=16)
            operands.extend(
                [
                    utils.smt_not(f"{input_}_{j}") if value_to_avoid >> (bit_len - 1 - j) & 1 else f"{input_}_{j}"
                    for j in range(bit_len)
                ]
            )
        return operands

    def _get_solution_exclusion_operands(self, solution):
        """
        Return the operands of the clause excluding ``solution`` from the next searches.

        Used by :py:meth:`~find_all_xor_differential_trails_with_fixed_weight`: besides the cipher-input
        bits returned by :py:meth:`~get_operands`, the clause negates the output bits of every S-box and non-linear
        word operation.

        INPUT:

        - ``solution`` -- **dict**; a solution as returned by :py:meth:`~SmtModel.solve`
        """
        operands = self.get_operands(solution)
        for component in self._cipher.all_components():
            bit_len = component.output_bit_size
            is_word_operation = component.type == WORD_OPERATION and component.description[0] in (
                "AND",
                "MODADD",
                "MODSUB",
                "OR",
                "SHIFT_BY_VARIABLE_AMOUNT",
            )
            if component.type == SBOX or is_word_operation:
                value_to_avoid = int(solution["components_values"][component.id]["value"], base=16)
                operands.extend(
                    [
                        utils.smt_not(f"{component.id}_{j}")
                        if value_to_avoid >> (bit_len - 1 - j) & 1
                        else f"{component.id}_{j}"
                        for j in range(bit_len)
                    ]
                )

        return operands

    def _parse_solver_output(self, variable2value):
        """
        Return the per-component solution values and the total weight from a raw solver assignment.

        Used by :py:meth:`~SmtModel.solve` to turn the solver's variable assignment into the
        ``components_values``/``total_weight`` pair stored in the returned solution dictionary.

        INPUT:

        - ``variable2value`` -- **dict**; maps every SMT variable name to its `0`/`1` value found by the solver
        """
        out_suffix = ""
        components_solutions = self._get_cipher_inputs_components_solutions(out_suffix, variable2value)
        total_weight = 0
        for component in self._cipher.all_components():
            hex_value = utils.get_component_hex_value(component, out_suffix, variable2value)
            weight = self.calculate_component_weight(component, out_suffix, variable2value)
            component_solution = set_component_solution(hex_value, weight)
            components_solutions[f"{component.id}{out_suffix}"] = component_solution
            total_weight += weight

        return components_solutions, total_weight
