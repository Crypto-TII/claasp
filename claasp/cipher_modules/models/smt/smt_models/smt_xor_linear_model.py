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

from claasp.cipher_modules.models.smt import solvers
from claasp.cipher_modules.models.smt.smt_trail_search_model import SmtTrailSearchModel
from claasp.cipher_modules.models.smt.utils import constants, utils
from claasp.cipher_modules.models.smt.utils.constants import INPUT_BIT_ID_SUFFIX, OUTPUT_BIT_ID_SUFFIX
from claasp.cipher_modules.models.utils import (
    AllTrailsSearchLog,
    get_bit_bindings,
    get_single_key_scenario_format_for_fixed_values,
    is_satisfiable,
    set_component_solution,
)
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INPUT_KEY,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SBOX,
    WORD_OPERATION,
    XOR_LINEAR,
)


class SmtXorLinearModel(SmtTrailSearchModel):
    def __init__(self, cipher, counter="sequential"):
        """
        Initialise the XOR linear SMT model.

        In addition to :py:meth:`~SmtModel.__init__`, it computes the branch bit bindings consumed by
        :py:meth:`~SmtXorLinearModel.branch_xor_linear_constraints`.

        INPUT:

        - ``cipher`` -- **Cipher object**; an instance of the cipher
        - ``counter`` -- **string** (default: `sequential`)
        """
        super().__init__(cipher, counter)
        self.bit_bindings, self.bit_bindings_for_intermediate_output = get_bit_bindings(cipher, "_".join)

    def branch_xor_linear_constraints(self):
        """
        Return a variable list and SMT-LIB list asserts for branch in XOR LINEAR model.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: smt.branch_xor_linear_constraints()
            ['(assert (not (xor plaintext_0_o rot_0_0_0_i)))',
             '(assert (not (xor plaintext_1_o rot_0_0_1_i)))',
             ...
             '(assert (not (xor xor_2_10_14_o cipher_output_2_12_30_i)))',
             '(assert (not (xor xor_2_10_15_o cipher_output_2_12_31_i)))']
        """
        return [
            utils.smt_assert(utils.smt_not(utils.smt_xor([output_bit] + input_bits)))
            for output_bit, input_bits in self.bit_bindings.items()
        ]

    def build_xor_linear_trail_model(self, weight=-1, fixed_variables=[]):
        """
        Build the model for the search of xor linear trails.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); if set to non-negative integer, fixes the xor trail search to a
          specific weight
        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format, as
          returned by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: speck = SpeckBlockCipher(number_of_rounds=1)
            sage: smt = SmtXorLinearModel(speck)
            sage: smt.build_xor_linear_trail_model()
        """
        self._variables_list = []
        variables = []
        if INPUT_KEY not in [variable["component_id"] for variable in fixed_variables]:
            self._cipher = self._cipher.remove_key_schedule()
            self.bit_bindings, self.bit_bindings_for_intermediate_output = get_bit_bindings(self._cipher, "_".join)
        if fixed_variables == []:
            fixed_variables = get_single_key_scenario_format_for_fixed_values(self._cipher)
        constraints = self.fix_variables_value_xor_linear_constraints(fixed_variables)
        self._model_constraints = constraints

        for component in self._cipher.all_components():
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
            operation = component.description[0]
            operation_types = ("AND", "MODADD", "NOT", "ROTATE", "SHIFT", "XOR", "OR", "MODSUB")
            if component.type in component_types and (component.type != WORD_OPERATION or operation in operation_types):
                variables, constraints = component.smt_xor_linear_mask_propagation_constraints(self)
            else:
                print(f"{component.id} not yet implemented")

            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        constraints = self.branch_xor_linear_constraints()
        self._model_constraints.extend(constraints)

        if weight != -1:
            variables, constraints = self.weight_xor_linear_constraints(weight)
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        self._variables_list.extend(self.cipher_input_xor_linear_variables())
        self._declarations_builder()
        self._model_constraints = (
            constants.MODEL_PREFIX + self._declarations + self._model_constraints + constants.MODEL_SUFFIX
        )

    def cipher_input_xor_linear_variables(self):
        """
        Return the list of input variables.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: smt.cipher_input_xor_linear_variables()
            ['plaintext_0_o',
             'plaintext_1_o',
             ...
             'key_62_o',
             'key_63_o']
        """
        out_suffix = constants.OUTPUT_BIT_ID_SUFFIX
        cipher_input_bit_ids = [
            f"{input_id}_{j}{out_suffix}"
            for input_id, size in zip(self._cipher.inputs, self._cipher.inputs_bit_size)
            for j in range(size)
        ]

        return cipher_input_bit_ids

    def find_all_xor_linear_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, log=False
    ):
        """
        Return a list of solutions containing all the XOR linear trails having weight equal to ``fixed_weight``.

        By default, the search removes the key schedule, if any.
        By default, the weight corresponds to the negative base-2 logarithm of the correlation of the trail.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight to be fixed
        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__smt_find_all_xor_linear_trails_with_fixed_weight_<fixed_weight>__<solver_name>solver.log``
          a line describing the search, then one line per run of the solver, i.e. one per trail as soon as it is
          found, and a final line with the number of trails; each trail is also saved, as JSON on a single line, in
          the file of the same name ending with ``.jsonl``
          (see :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: trails = smt.find_all_xor_linear_trails_with_fixed_weight(1)
            sage: len(trails)
            4

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
            sage: smt = SmtXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(16)), [0] * 16)
            sage: trails = smt.find_all_xor_linear_trails_with_fixed_weight(2, fixed_values=[key]) # long
            sage: len(trails)
            8
        """
        log_file_name = (
            f"{self._cipher}__smt_find_all_xor_linear_trails_with_fixed_weight_{fixed_weight}__{solver_name}solver.log"
        )
        with AllTrailsSearchLog(
            log_file_name, self.cipher_id, XOR_LINEAR, solver_name, None, fixed_values, fixed_weight, fixed_weight, log
        ) as trails_log:
            return self._find_all_xor_linear_trails_with_fixed_weight(
                fixed_weight, fixed_values, solver_name, trails_log
            )

    def _find_all_xor_linear_trails_with_fixed_weight(self, fixed_weight, fixed_values, solver_name, trails_log):
        """
        Return a list of solutions containing all the XOR linear trails having the ``fixed_weight`` weight.

        It is the search of :py:meth:`~SmtXorLinearModel.find_all_xor_linear_trails_with_fixed_weight`, which also
        :py:meth:`~SmtXorLinearModel.find_all_xor_linear_trails_with_weight_at_most` runs for each weight: each run of
        the solver is saved by ``trails_log``, an :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`,
        which writes nothing if it is disabled.
        """
        start_building_time = time.time()
        self.build_xor_linear_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        if self._counter == self._sequential_counter:
            self._sequential_counter_greater_or_equal(fixed_weight, "dummy_hw_1")
        end_building_time = time.time()
        trails_log.start_step(fixed_weight)
        solution = self.solve(XOR_LINEAR, solver_name=solver_name)
        trails_log.save_step(solution)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solutions_list = []
        while is_satisfiable(solution):
            solutions_list.append(solution)
            operands = []
            for component in solution["components_values"]:
                value_as_hex_string = solution["components_values"][component]["value"]
                value_to_avoid = int(value_as_hex_string, base=16)
                bit_len = (len(value_as_hex_string) - 2) * 4
                if CONSTANT in component and component.endswith(INPUT_BIT_ID_SUFFIX):
                    continue
                elif component.endswith(INPUT_BIT_ID_SUFFIX) or component.endswith(OUTPUT_BIT_ID_SUFFIX):
                    component_id = component[:-2]
                    suffix = component[-2:]
                else:
                    component_id = component
                    suffix = OUTPUT_BIT_ID_SUFFIX
                operands.extend(
                    [
                        utils.smt_not(f"{component_id}_{j}{suffix}")
                        if value_to_avoid >> (bit_len - 1 - j) & 1
                        else f"{component_id}_{j}{suffix}"
                        for j in range(bit_len)
                    ]
                )
            clause = utils.smt_or(operands)
            self._model_constraints = (
                self._model_constraints[: -len(constants.MODEL_SUFFIX)]
                + [utils.smt_assert(clause)]
                + constants.MODEL_SUFFIX
            )
            trails_log.start_step(fixed_weight)
            solution = self.solve(XOR_LINEAR, solver_name=solver_name)
            trails_log.save_step(solution)
            solution["building_time_seconds"] = end_building_time - start_building_time
            solution["test_name"] = "find_all_xor_linear_trails_with_fixed_weight"

        return solutions_list

    def find_all_xor_linear_trails_with_weight_at_most(
        self, min_weight, max_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, log=False
    ):
        """
        Return a list of solutions.

        By default, the search removes the key schedule, if any.
        The list contains all the XOR linear trails having the weight lying in the interval
        ``[min_weight, max_weight]``.

        INPUT:

        - ``min_weight`` -- **integer**; the weight from which to start the search
        - ``max_weight`` -- **integer**; the weight at which the search stops
        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__smt_find_all_xor_linear_trails_with_weight_at_most_<max_weight>_min_weight_<min_weight>__<solver_name>solver.log``
          a line describing the search, then one line per run of the solver, i.e. one per trail as soon as it is
          found, and a final line with the number of trails; each trail is also saved, as JSON on a single line, in
          the file of the same name ending with ``.jsonl``
          (see :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: trails = smt.find_all_xor_linear_trails_with_weight_at_most(0, 2) # long # doctest: +SKIP
            sage: len(trails) # doctest: +SKIP
            187

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
            sage: smt = SmtXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(16)), [0] * 16)
            sage: trails = smt.find_all_xor_linear_trails_with_weight_at_most(0, 3, fixed_values=[key])
            sage: len(trails)
            73
        """
        log_file_name = (
            f"{self._cipher}__smt_find_all_xor_linear_trails_with_weight_at_most_{max_weight}_min_weight_{min_weight}"
            f"__{solver_name}solver.log"
        )
        solutions_list = []
        with AllTrailsSearchLog(
            log_file_name, self.cipher_id, XOR_LINEAR, solver_name, None, fixed_values, min_weight, max_weight, log
        ) as trails_log:
            for weight in range(min_weight, max_weight + 1):
                solutions = self._find_all_xor_linear_trails_with_fixed_weight(
                    weight, fixed_values, solver_name, trails_log
                )
                for solution in solutions:
                    solution["test_name"] = "find_all_xor_linear_trails_with_weight_at_most"
                solutions_list.extend(solutions)

        return solutions_list

    def find_lowest_weight_xor_linear_trail(
        self, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, start_weight=None, log=False, search_from="below"
    ):
        """
        Return the solution representing a XOR LINEAR trail with the lowest possible weight.

        By default, the search removes the key schedule, if any.
        By default, the weight corresponds to the negative base-2 logarithm of the correlation of the trail.

        .. NOTE::

            There could be more than one trail with the lowest weight. In order to find all the lowest weight trail,
            run :py:meth:`~find_all_xor_linear_trails_with_fixed_weight`

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`
        - ``start_weight`` -- **integer** (default: `None`); the meaning depends on ``search_from``:

          * ``below``: the first weight to be searched (`0` if `None`), i.e. a known lower bound for the
            lowest weight. Use it to resume a search: if a trail is found at ``start_weight`` itself, it is only
            guaranteed to have weight at most ``start_weight``
          * ``above``: an upper bound for the weight of the first trail (no bound if `None`), i.e. a weight
            above the lowest one. If no trail of weight at most ``start_weight`` exists, the UNSATISFIABLE
            solution is returned

        - ``log`` -- **boolean** (default: `False`); if ``True``, after each searched weight, append to the file
          ``<cipher_id>__smt_find_lowest_weight_xor_linear_trail_from_below__<solver_name>solver.log``
          a line describing the search, then the lower bound proved so far, the time spent and the expected time
          of the next weight, and finally the conclusion of the search; the estimates of the next 10 weights are
          kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`). When
          searching from above, the file is
          ``<cipher_id>__smt_find_lowest_weight_xor_linear_trail_from_above__<solver_name>solver.log``
          and it contains a line describing the search and one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``
        - ``search_from`` -- **string** (default: `below`); the search strategy:

          * ``below``: weights are tried in increasing order, starting from ``start_weight``, until a trail is found
          * ``above``: a first trail of weight at most ``start_weight`` is found, then trails of lower and lower
            weight are searched, until none is found ([BBDG+2026]_, Section 3.3; see
            :py:meth:`~SmtXorLinearModel.find_xor_linear_trail_down_to_weight`).
            Each step gives an upper bound, so stopping the search early still provides a trail. It needs the
            sequential counter

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: trail = smt.find_lowest_weight_xor_linear_trail(solver_name='Z3_EXT')
            sage: trail['total_weight']
            1.0

            # search from above
            sage: trail = smt.find_lowest_weight_xor_linear_trail(solver_name='Z3_EXT', search_from="above")
            sage: trail['total_weight']
            1.0

            # search from above, starting from a trail of weight at most 4
            sage: trail = smt.find_lowest_weight_xor_linear_trail(
            ....:     solver_name='Z3_EXT', search_from="above", start_weight=4)
            sage: trail['total_weight']
            1.0

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=4)
            sage: smt = SmtXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(32)), [0] * 32)
            sage: trail = smt.find_lowest_weight_xor_linear_trail(fixed_values=[key], solver_name='Z3_EXT')
            sage: trail['total_weight']
            3.0
        """
        if search_from not in ("below", "above"):
            raise ValueError("search_from must be 'below' or 'above'")
        log_file_name = (
            f"{self._cipher}__smt_find_lowest_weight_xor_linear_trail_from_{search_from}__{solver_name}solver.log"
        )
        build_model = partial(self.build_xor_linear_trail_model, fixed_variables=fixed_values)
        if search_from == "above":
            solution = self._search_trail_down_to_weight(
                build_model, XOR_LINEAR, 0, start_weight, log_file_name, solver_name, log, fixed_values
            )
        else:
            solution = self._search_trail_up_from_weight(
                build_model, XOR_LINEAR, start_weight, log_file_name, solver_name, log, fixed_values
            )
        solution["test_name"] = "find_lowest_weight_xor_linear_trail"

        return solution

    def find_xor_linear_trail_down_to_weight(
        self, end_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, start_weight=None, log=False
    ):
        """
        Return the lowest weight XOR linear trail found by a search from above, stopping at ``end_weight``.

        This is the search from above of [BBDG+2026]_, Section 3.3.

        First, a trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`).
        Then, as long as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of
        the last trail minus 1 is searched. Therefore, the returned solution is:

        * a trail of weight at most ``end_weight``, if it exists (not necessarily the lowest weight one)
        * the lowest weight trail, otherwise
        * the UNSATISFIABLE solution (``total_weight`` is `None`), if no trail of weight at most ``start_weight``
          exists

        With ``end_weight=0`` the search finds the lowest weight trail, as
        :py:meth:`~SmtXorLinearModel.find_lowest_weight_xor_linear_trail` with ``search_from="above"``.
        By default, the search removes the key schedule, if any. The model must use the sequential counter (the
        default), which bounds the weight: the parallel counter fixes it exactly and raises ``ValueError``.

        INPUT:

        - ``end_weight`` -- **integer**; the search stops as soon as a trail of weight at most ``end_weight`` is found
        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`
        - ``start_weight`` -- **integer** (default: `None`); an upper bound for the weight of the first trail. If
          `None`, the first trail is searched without any weight bound
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__smt_find_xor_linear_trail_down_to_weight_<end_weight>__<solver_name>solver.log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: smt = SmtXorLinearModel(speck)
            sage: trail = smt.find_xor_linear_trail_down_to_weight(0, solver_name='Z3_EXT')
            sage: trail['total_weight']
            3.0

            # no trail of weight at most 2 exists
            sage: trail = smt.find_xor_linear_trail_down_to_weight(0, solver_name='Z3_EXT', start_weight=2)
            sage: trail['status'], trail['total_weight']
            ('UNSATISFIABLE', None)
        """
        log_file_name = (
            f"{self._cipher}__smt_find_xor_linear_trail_down_to_weight_{end_weight}__{solver_name}solver.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(self.build_xor_linear_trail_model, fixed_variables=fixed_values),
            XOR_LINEAR,
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            log,
            fixed_values,
        )
        solution["test_name"] = "find_xor_linear_trail_down_to_weight"

        return solution

    def search_xor_linear_trail_down_to_weight(
        self,
        end_weight,
        timeout_per_run_in_seconds,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        start_weight=None,
        log=False,
    ):
        """
        Return the lowest weight XOR linear trail found by a search from above in which each solver run is cut off
        after ``timeout_per_run_in_seconds`` seconds, stopping at ``end_weight``.

        This is the time-based cutoff heuristic of [BBDG+2026]_, Section 3.3.1: the search of
        :py:meth:`~SmtXorLinearModel.find_xor_linear_trail_down_to_weight`, where each run of the solver is cut off
        and the search stops at the first run cut off, as in
        :py:meth:`~claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model.SmtXorDifferentialModel.search_xor_differential_trail_down_to_weight`,
        which describes the ``status`` and ``solver_status`` of the returned solution.

        INPUT:

        - ``end_weight`` -- **integer**; the search stops as soon as a trail of weight at most ``end_weight`` is found
        - ``timeout_per_run_in_seconds`` -- **number**; the wall-clock time after which each run of the solver is cut
          off; the whole search may take much longer
        - ``fixed_values`` -- **list** (default: `[]`); the variables to be fixed in standard format, as returned
          by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver, one of those listed in
          :ref:`smt-solvers`
        - ``start_weight`` -- **integer** (default: `None`); an upper bound for the weight of the first trail. If
          `None`, the first trail is searched without any weight bound
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__smt_search_xor_linear_trail_down_to_weight_<end_weight>``
          ``_timeout_per_run_<timeout_per_run_in_seconds>__<solver_name>solver.log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: smt = SmtXorLinearModel(speck)
            sage: trail = smt.search_xor_linear_trail_down_to_weight(
            ....:     0, timeout_per_run_in_seconds=60, solver_name="Z3_EXT")
            sage: trail['status'], trail['solver_status'], trail['total_weight']
            ('SATISFIABLE', 'OPTIMAL_SOLUTION', 3.0)
        """
        log_file_name = (
            f"{self._cipher}__smt_search_xor_linear_trail_down_to_weight_{end_weight}"
            f"_timeout_per_run_{timeout_per_run_in_seconds}__{solver_name}solver.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(self.build_xor_linear_trail_model, fixed_variables=fixed_values),
            XOR_LINEAR,
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            log,
            fixed_values,
            timeout_per_run_in_seconds=timeout_per_run_in_seconds,
        )
        solution["test_name"] = "search_xor_linear_trail_down_to_weight"

        return solution

    def find_one_xor_linear_trail(
        self, fixed_values=[], lower_bound=None, upper_bound=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return the solution representing a XOR linear trail.

        By default, the search removes the key schedule, if any, and the weight corresponds to the negative
        base-2 logarithm of the correlation of the trail. The solution probability is almost always lower than
        the one of a random guess of the longest input.

        The weight of the trail found lies in ``[lower_bound, upper_bound]``. When ``lower_bound`` is `None`, no
        lower bound is enforced. When ``upper_bound`` is `None`, it defaults to the minimum of the cipher input
        sizes. With the parallel counter the weight is always fixed to exactly ``upper_bound``, so a ``lower_bound``,
        when given, must then be equal to ``upper_bound``.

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

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: trail = smt.find_one_xor_linear_trail(lower_bound=7, upper_bound=7)
            sage: trail['total_weight']
            7.0

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
            sage: smt = SmtXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(16)), [0] * 16)
            sage: trail = smt.find_one_xor_linear_trail(fixed_values=[key], lower_bound=3, upper_bound=3)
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
        self.build_xor_linear_trail_model(weight=upper_bound, fixed_variables=fixed_values)
        if lower_bound is not None and self._counter == self._sequential_counter:
            self._sequential_counter_greater_or_equal(lower_bound, "dummy_hw_1")
        end_building_time = time.time()
        solution = self.solve(XOR_LINEAR, solver_name=solver_name)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_linear_trail"

        return solution

    def fix_variables_value_xor_linear_constraints(self, fixed_variables=[]):
        """
        Return a variable list and SMT-LIB list asserts for fixing variables in XOR LINEAR model.

        INPUT:

        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format, as
          returned by :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: fixed_variables = [set_fixed_variables(
            ....:     'plaintext', 'equal', range(4), integer_to_bit_list(5, 4, 'big')
            ....: )]
            sage: smt.fix_variables_value_xor_linear_constraints(fixed_variables)
            ['(assert (not plaintext_0_o))',
             '(assert plaintext_1_o)',
             '(assert (not plaintext_2_o))',
             '(assert plaintext_3_o)']
            sage: fixed_variables = [set_fixed_variables(
            ....:     'plaintext', 'not_equal', range(4), integer_to_bit_list(5, 4, 'big')
            ....: )]
            sage: smt.fix_variables_value_xor_linear_constraints(fixed_variables)
            ['(assert (or plaintext_0_o (not plaintext_1_o) plaintext_2_o (not plaintext_3_o)))']
        """
        constraints = []
        out_suffix = constants.OUTPUT_BIT_ID_SUFFIX
        for component in fixed_variables:
            component_id = component["component_id"]
            bit_positions = component["bit_positions"]
            bit_values = component["bit_values"]

            if component["constraint_type"] not in ("equal", "not_equal"):
                raise ValueError("constraint type not defined or misspelled.")

            if component["constraint_type"] == "equal":
                self.update_constraints_for_equal_type(bit_positions, bit_values, component_id, constraints, out_suffix)
            else:
                self.update_constraints_for_not_equal_type(
                    bit_positions, bit_values, component_id, constraints, out_suffix
                )

        return constraints

    def weight_xor_linear_constraints(self, weight):
        """
        Return a list of variables and a list of SMT-LIB asserts fixing the trail weight to ``weight``.

        Thin alias of :py:meth:`~SmtModel.weight_constraints`, used by
        :py:meth:`~SmtXorLinearModel.build_xor_linear_trail_model` to keep the XOR-linear model's constraint
        naming consistent with the XOR-differential one.

        INPUT:

        - ``weight`` -- **integer**; the weight to fix the trail to

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_linear_model import SmtXorLinearModel
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorLinearModel(speck)
            sage: smt.build_xor_linear_trail_model()
            sage: variables, constraints = smt.weight_xor_linear_constraints(1)
            sage: variables == smt.weight_constraints(1)[0]
            True
        """
        return self.weight_constraints(weight)

    def _parse_solver_output(self, variable2value):
        """
        Return the per-component solution values and the total weight from a raw solver assignment.

        Used by :py:meth:`~SmtModel.solve` to turn the solver's variable assignment into the
        ``components_values``/``total_weight`` pair stored in the returned solution dictionary.

        INPUT:

        - ``variable2value`` -- **dict**; maps every SMT variable name to its `0`/`1` value found by the solver
        """
        out_suffix = constants.OUTPUT_BIT_ID_SUFFIX
        in_suffix = constants.INPUT_BIT_ID_SUFFIX
        components_solutions = self._get_cipher_inputs_components_solutions(out_suffix, variable2value)
        total_weight = 0
        for component in self._cipher.all_components():
            hex_solution = utils.get_component_hex_value(component, out_suffix, variable2value)
            weight = self.calculate_component_weight(component, out_suffix, variable2value)
            component_solution = set_component_solution(hex_solution, weight, 1)
            components_solutions[f"{component.id}{out_suffix}"] = component_solution
            total_weight += weight

            input_hex_value = utils.get_component_hex_value(component, in_suffix, variable2value)
            component_solution = set_component_solution(input_hex_value, 0, 1)
            components_solutions[f"{component.id}{in_suffix}"] = component_solution

        return components_solutions, total_weight
