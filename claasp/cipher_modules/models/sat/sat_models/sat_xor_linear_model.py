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
from claasp.cipher_modules.models.sat.sat_trail_search_model import SatTrailSearchModel
from claasp.cipher_modules.models.sat.utils import constants, utils
from claasp.cipher_modules.models.sat.utils.constants import INPUT_BIT_ID_SUFFIX, OUTPUT_BIT_ID_SUFFIX
from claasp.cipher_modules.models.utils import (
    AllTrailsSearchLog,
    get_bit_bindings,
    get_single_key_scenario_format_for_fixed_values,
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
    XOR_LINEAR,
)


class SatXorLinearModel(SatTrailSearchModel):
    def __init__(self, cipher, counter="sequential", compact=False):
        super().__init__(cipher, counter, compact)
        self.bit_bindings, self.bit_bindings_for_intermediate_output = get_bit_bindings(cipher, "_".join)

    @staticmethod
    def branch_xor_linear_constraints(bindings):
        """
        Return lists of variables and clauses for branch in XOR LINEAR model.

        .. SEEALSO::

            :ref:`sat-standard` for the format

        INPUT:

        - ``bindings`` -- **dict**; maps each output bit identifier to the list of input bit identifiers it is
          bound to, as returned by :py:func:`~cipher_modules.models.utils.get_bit_bindings`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorLinearModel(speck)
            sage: SatXorLinearModel.branch_xor_linear_constraints(sat.bit_bindings)
            ['-plaintext_0_o rot_0_0_0_i',
             'plaintext_0_o -rot_0_0_0_i',
             '-plaintext_1_o rot_0_0_1_i',
             ...
             'xor_2_10_14_o -cipher_output_2_12_30_i',
             '-xor_2_10_15_o cipher_output_2_12_31_i',
             'xor_2_10_15_o -cipher_output_2_12_31_i']
        """
        constraints = []
        for output_bit, input_bits in bindings.items():
            constraints.extend(utils.cnf_xor(output_bit, input_bits))

        return constraints

    def build_xor_linear_trail_model(self, weight=-1, fixed_variables=[]):
        """
        Build the model for the search of XOR LINEAR trails.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); a specific weight. If set to a non-negative integer, bounds
          the XOR linear trail weight
        - ``fixed_variables`` -- **list** (default: `[]`); the variables to be fixed in standard format

        .. SEEALSO::

            :py:meth:`~cipher_modules.models.utils.set_fixed_variables`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=22)
            sage: sat = SatXorLinearModel(speck)
            sage: sat.build_xor_linear_trail_model()
        """
        self._variables_list = []
        variables = []
        if INPUT_KEY not in [variable["component_id"] for variable in fixed_variables]:
            self._cipher = self._cipher.remove_key_schedule()
            self.bit_bindings, self.bit_bindings_for_intermediate_output = get_bit_bindings(self._cipher, "_".join)
        if fixed_variables == []:
            fixed_variables = get_single_key_scenario_format_for_fixed_values(self._cipher)
        constraints = SatXorLinearModel.fix_variables_value_xor_linear_constraints(fixed_variables)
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
        operation_types = ("AND", "MODADD", "NOT", "ROTATE", "SHIFT", "XOR", "OR", "MODSUB")

        for component in self._cipher.all_components():
            operation = component.description[0]
            if component.type in component_types and (component.type != WORD_OPERATION or operation in operation_types):
                variables, constraints = component.sat_xor_linear_mask_propagation_constraints(self)
            else:
                print(f"{component.id} not yet implemented")

            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

        constraints = SatXorLinearModel.branch_xor_linear_constraints(self.bit_bindings)
        self._model_constraints.extend(constraints)

        if weight != -1:
            variables, constraints = self.weight_xor_linear_constraints(weight)
            self._variables_list.extend(variables)
            self._model_constraints.extend(constraints)

    def find_all_xor_linear_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, options=None, log=False
    ):
        """
        Return a list of solutions containing all the XOR linear trails having weight equal to ``fixed_weight``.

        By default, the search removes the key schedule, if any.
        By default, the weight corresponds to the negative base-2 logarithm of the correlation of the trail.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight to be fixed
        - ``fixed_values`` -- **list** (default: `[]`); they can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_find_all_xor_linear_trails_with_fixed_weight_<fixed_weight>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per run of the solver, i.e. one per trail as soon as it is
          found, and a final line with the number of trails; each trail is also saved, as JSON on a single line, in
          the file of the same name ending with ``.jsonl``
          (see :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorLinearModel(speck)
            sage: trails = sat.find_all_xor_linear_trails_with_fixed_weight(1)
            sage: len(trails) == 4
            True

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
            sage: sat = SatXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(16)), [0] * 16)
            sage: trails = sat.find_all_xor_linear_trails_with_fixed_weight(2, fixed_values=[key])
            sage: len(trails) == 8
            True
        """
        log_file_name = (
            f"{self._cipher}__sat_find_all_xor_linear_trails_with_fixed_weight_{fixed_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        with AllTrailsSearchLog(
            log_file_name,
            self.cipher_id,
            XOR_LINEAR,
            solver_name,
            options,
            fixed_values,
            fixed_weight,
            fixed_weight,
            log,
        ) as trails_log:
            return self._find_all_xor_linear_trails_with_fixed_weight(
                fixed_weight, fixed_values, solver_name, options, trails_log
            )

    def _find_all_xor_linear_trails_with_fixed_weight(
        self, fixed_weight, fixed_values, solver_name, options, trails_log
    ):
        """
        Return a list of solutions containing all the XOR linear trails having weight equal to ``fixed_weight``.

        It is the search of :py:meth:`~SatXorLinearModel.find_all_xor_linear_trails_with_fixed_weight`, which also
        :py:meth:`~SatXorLinearModel.find_all_xor_linear_trails_with_weight_at_most` runs for each weight: each run of
        the solver is saved by ``trails_log``, an :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`,
        which writes nothing if it is disabled.
        """
        start_building_time = time.time()
        self.build_xor_linear_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        if self._counter == self._sequential_counter:
            self._sequential_counter_greater_or_equal(fixed_weight, "dummy_hw_1")
        end_building_time = time.time()
        trails_log.start_step(fixed_weight)
        solution = self.solve(XOR_LINEAR, solver_name=solver_name, options=options)
        trails_log.save_step(solution)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solutions_list = []
        while is_satisfiable(solution):
            solutions_list.append(solution)
            literals = []
            for component in solution["components_values"]:
                value_as_hex_string = solution["components_values"][component]["value"]
                value_to_avoid = int(value_as_hex_string, base=16)
                bit_len = (len(value_as_hex_string) - 2) * 4
                minus = ["-" * (value_to_avoid >> i & 1) for i in reversed(range(bit_len))]
                if CONSTANT in component and component.endswith(INPUT_BIT_ID_SUFFIX):
                    continue
                elif component.endswith(INPUT_BIT_ID_SUFFIX) or component.endswith(OUTPUT_BIT_ID_SUFFIX):
                    component_id = component[:-2]
                    suffix = component[-2:]
                else:
                    component_id = component
                    suffix = OUTPUT_BIT_ID_SUFFIX
                literals.extend([f"{minus[i]}{component_id}_{i}{suffix}" for i in range(bit_len)])
            self._model_constraints.append(" ".join(literals))
            trails_log.start_step(fixed_weight)
            solution = self.solve(XOR_LINEAR, solver_name=solver_name, options=options)
            trails_log.save_step(solution)
            solution["building_time_seconds"] = end_building_time - start_building_time
            solution["test_name"] = "find_all_xor_linear_trails_with_fixed_weight"
        return solutions_list

    def find_all_xor_linear_trails_with_weight_at_most(
        self, min_weight, max_weight, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT, options=None, log=False
    ):
        """
        Return a list of solutions.

        By default, the search removes the key schedule, if any.
        The list contains all the XOR linear trails having the weight lying in the interval
        ``[min_weight, max_weight]``.

        INPUT:

        - ``min_weight`` -- **integer**; the weight from which to start the search
        - ``max_weight`` -- **integer**; the weight at which the search stops
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_find_all_xor_linear_trails_with_weight_at_most_<max_weight>_min_weight_<min_weight>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per run of the solver, i.e. one per trail as soon as it is
          found, and a final line with the number of trails; each trail is also saved, as JSON on a single line, in
          the file of the same name ending with ``.jsonl``
          (see :py:class:`~claasp.cipher_modules.models.utils.AllTrailsSearchLog`)

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorLinearModel(speck)
            sage: trails = sat.find_all_xor_linear_trails_with_weight_at_most(0, 2) # long
            sage: len(trails) == 187
            True

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
            sage: sat = SatXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(16)), [0] * 16)
            sage: trails = sat.find_all_xor_linear_trails_with_weight_at_most(0, 3, fixed_values=[key]) # long
            sage: len(trails) == 73
            True
        """
        log_file_name = (
            f"{self._cipher}__sat_find_all_xor_linear_trails_with_weight_at_most_{max_weight}_min_weight_{min_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solutions_list = []
        with AllTrailsSearchLog(
            log_file_name, self.cipher_id, XOR_LINEAR, solver_name, options, fixed_values, min_weight, max_weight, log
        ) as trails_log:
            for weight in range(min_weight, max_weight + 1):
                solutions = self._find_all_xor_linear_trails_with_fixed_weight(
                    weight, fixed_values, solver_name, options, trails_log
                )
                for solution in solutions:
                    solution["test_name"] = "find_all_xor_linear_trails_with_weight_at_most"
                solutions_list.extend(solutions)

        return solutions_list

    def find_lowest_weight_xor_linear_trail(
        self,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=None,
        log=False,
        search_from="below",
    ):
        """
        Return the solution representing a XOR linear trail with the lowest possible weight.

        By default, the search removes the key schedule, if any.
        By default, the weight corresponds to the negative base-2 logarithm of the correlation of the trail.

        .. NOTE::

            There could be more than one trail with the lowest weight. In order to find all the lowest weight trail,
            run :py:meth:`~SatXorLinearModel.find_all_xor_linear_trails_with_fixed_weight`.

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
          ``<cipher_id>__sat_find_lowest_weight_xor_linear_trail_from_below__<solver_name>solver[_<options>].log``
          a line describing the search, then the lower bound proved so far, the time spent and the expected time
          of the next weight, and finally the conclusion of the search; the estimates of the next 10 weights are
          kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`). When
          searching from above, the file is
          ``<cipher_id>__sat_find_lowest_weight_xor_linear_trail_from_above__<solver_name>solver[_<options>].log``
          and it contains a line describing the search and one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``
        - ``search_from`` -- **string** (default: `below`); the search strategy:

          * ``below``: weights are tried in increasing order, starting from ``start_weight``, until a trail is found
          * ``above``: a first trail of weight at most ``start_weight`` is found, then trails of lower and lower
            weight are searched, until none is found ([BBDG+2026]_, Section 3.3; see
            :py:meth:`~SatXorLinearModel.find_xor_linear_trail_down_to_weight`).
            Each step gives an upper bound, so stopping the search early still provides a trail

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorLinearModel(speck)
            sage: trail = sat.find_lowest_weight_xor_linear_trail()
            sage: trail['total_weight']
            1.0

            # search from above
            sage: trail = sat.find_lowest_weight_xor_linear_trail(search_from="above")
            sage: trail['total_weight']
            1.0

            # search from above, starting from a trail of weight at most 4
            sage: trail = sat.find_lowest_weight_xor_linear_trail(search_from="above", start_weight=4)
            sage: trail['total_weight']
            1.0

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=16, key_bit_size=32, number_of_rounds=4)
            sage: sat = SatXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(32)), [0] * 32)
            sage: trail = sat.find_lowest_weight_xor_linear_trail(fixed_values=[key])
            sage: trail['total_weight']
            3.0
        """
        if search_from not in ("below", "above"):
            raise ValueError("search_from must be 'below' or 'above'")
        log_file_name = (
            f"{self._cipher}__sat_find_lowest_weight_xor_linear_trail_from_{search_from}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        build_model = partial(self.build_xor_linear_trail_model, fixed_variables=fixed_values)
        if search_from == "above":
            solution = self._search_trail_down_to_weight(
                build_model, XOR_LINEAR, 0, start_weight, log_file_name, solver_name, options, log, fixed_values
            )
        else:
            solution = self._search_trail_up_from_weight(
                build_model, XOR_LINEAR, start_weight, log_file_name, solver_name, options, log, fixed_values
            )
        solution["test_name"] = "find_lowest_weight_xor_linear_trail"

        return solution

    def find_xor_linear_trail_down_to_weight(
        self,
        end_weight,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=None,
        log=False,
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
        :py:meth:`~SatXorLinearModel.find_lowest_weight_xor_linear_trail` with ``search_from="above"``.
        By default, the search removes the key schedule, if any.

        INPUT:

        - ``end_weight`` -- **integer**; the search stops as soon as a trail of weight at most ``end_weight`` is found
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list of strings** (default: `None`); additional settings for the chosen solver
        - ``start_weight`` -- **integer** (default: `None`); an upper bound for the weight of the first trail. If
          `None`, the first trail is searched without any weight bound
        - ``log`` -- **boolean** (default: `False`); if ``True``, append to the file
          ``<cipher_id>__sat_find_xor_linear_trail_down_to_weight_<end_weight>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: sat = SatXorLinearModel(speck)
            sage: trail = sat.find_xor_linear_trail_down_to_weight(0)
            sage: trail['total_weight']
            3.0

            # no trail of weight at most 2 exists
            sage: trail = sat.find_xor_linear_trail_down_to_weight(0, start_weight=2)
            sage: trail['status'], trail['total_weight']
            ('UNSATISFIABLE', None)
        """
        log_file_name = (
            f"{self._cipher}__sat_find_xor_linear_trail_down_to_weight_{end_weight}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(self.build_xor_linear_trail_model, fixed_variables=fixed_values),
            XOR_LINEAR,
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            options,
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
        options=None,
        start_weight=None,
        log=False,
    ):
        """
        Return the lowest weight XOR linear trail found by a search from above in which each solver run is cut off after
        ``timeout_per_run_in_seconds`` seconds, stopping at ``end_weight``.

        This is the time-based cutoff heuristic of [BBDG+2026]_, Section 3.3.1.

        First, a trail of weight at most ``start_weight`` is searched (any trail, if ``start_weight`` is `None`).
        Then, as long as the last trail found weighs more than ``end_weight``, a trail of weight at most the weight of
        the last trail minus 1 is searched, as in
        :py:meth:`~SatXorLinearModel.find_xor_linear_trail_down_to_weight`.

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
          ``<cipher_id>__sat_search_xor_linear_trail_down_to_weight_<end_weight>``
          ``_timeout_per_run_<timeout_per_run_in_seconds>__<solver_name>solver[_<options>].log``
          a line describing the search, then one line per searched weight bound (see
          :py:func:`~claasp.cipher_modules.models.utils.save_trail_upper_bounds_and_times`)
          and a final line with the conclusion of the search; the best trail found so far is also saved, as JSON,
          in the file of the same name ending with ``.best.json``

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: sat = SatXorLinearModel(speck)
            sage: trail = sat.search_xor_linear_trail_down_to_weight(
            ....:     0, timeout_per_run_in_seconds=60, solver_name="KISSAT_EXT")
            sage: trail['status'], trail['solver_status'], trail['total_weight']
            ('SATISFIABLE', 'OPTIMAL_SOLUTION', 3.0)
        """
        log_file_name = (
            f"{self._cipher}__sat_search_xor_linear_trail_down_to_weight_{end_weight}"
            f"_timeout_per_run_{timeout_per_run_in_seconds}"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._search_trail_down_to_weight(
            partial(self.build_xor_linear_trail_model, fixed_variables=fixed_values),
            XOR_LINEAR,
            end_weight,
            start_weight,
            log_file_name,
            solver_name,
            options,
            log,
            fixed_values,
            timeout_per_run_in_seconds=timeout_per_run_in_seconds,
        )
        solution["test_name"] = "search_xor_linear_trail_down_to_weight"

        return solution

    def find_lowest_weight_xor_linear_trail_with_matsui_bounds(
        self,
        matsui_bounds,
        fixed_values=[],
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=0,
        log=False,
    ):
        r"""
        Return the solution representing a XOR linear trail with the lowest weight, using Matsui's bounding conditions.

        It is the same search as :py:meth:`~SatXorLinearModel.find_lowest_weight_xor_linear_trail` (weights are tried
        in increasing order until a trail is found), where the weight constraints are replaced by Matsui's bounding
        conditions [SWW2021]_: knowing the lowest weights `B_1, \ldots, B_{r-1}` of `1, \ldots, r - 1` rounds, every
        window of consecutive rounds `p, \ldots, q` of a trail of weight at most `W` weighs at most
        `W - B_{p-1} - B_{r-q}`. These clauses do not remove any trail of weight at most `W`, but they let the solver
        discard partial trails much earlier (see :py:mod:`~claasp.cipher_modules.models.sat.utils.matsui_bounds` for
        the encoding). Moreover, the search starts from ``max(start_weight, max(B_a + B_{r-a}))``, since no trail can
        weigh less.

        As in :py:meth:`~SatXorLinearModel.find_lowest_weight_xor_linear_trail`, the search removes the key schedule,
        unless the key is fixed in ``fixed_values``, and the weight corresponds to the negative base-2 logarithm of
        the correlation of the trail. The propagation constraints are the ones of
        :py:meth:`~SatXorLinearModel.build_xor_linear_trail_model`, which is not modified.

        .. WARNING::

            The result is the lowest weight trail only if the bounds are correct, i.e. if any `\ell` consecutive
            rounds of the cipher weigh at least `B_\ell`. This holds if the rounds are identical and if the bounds
            are the lowest weights of `\ell` rounds in the same setting as the search (e.g. bounds computed without
            the key schedule for a search without the key schedule). With wrong bounds, trails may be missed and a
            heavier trail may be returned. The bounds can be computed round by round, as in the examples below.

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
          ``<cipher_id>__sat_find_lowest_weight_xor_linear_trail_with_matsui_bounds__<solver_name>solver[_<options>].log``
          a line describing the search, then the lower bound proved so far, the time spent and the expected time
          of the next weight, and finally the conclusion of the search; the estimates of the next 10 weights are
          kept up to date in a ``.forecast`` file
          (see :py:func:`~claasp.cipher_modules.models.utils.save_trail_lower_bounds_and_time_estimates`)

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            # the lowest weights of 1, ..., 6 rounds of Speck32 are 0, 0, 1, 3, 5 and 7
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=7)
            sage: sat = SatXorLinearModel(speck)
            sage: trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds([0, 0, 1, 3, 5, 7])
            sage: trail['total_weight']
            9.0

            # unknown bounds: compute them round by round, each search using the lowest weights found by the
            # previous ones (this is the strategy of [SWW2021]_)
            sage: from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
            sage: matsui_bounds = []
            sage: for number_of_rounds in range(1, 5):
            ....:     present = PresentBlockCipher(number_of_rounds=number_of_rounds)
            ....:     sat = SatXorLinearModel(present)
            ....:     trail = sat.find_lowest_weight_xor_linear_trail_with_matsui_bounds(
            ....:         matsui_bounds, solver_name="KISSAT_EXT"
            ....:     )
            ....:     matsui_bounds.append(int(trail['total_weight']))
            sage: matsui_bounds
            [1, 2, 4, 6]
        """
        log_file_name = (
            f"{self._cipher}__sat_find_lowest_weight_xor_linear_trail_with_matsui_bounds"
            f"__{solver_name}solver{join_and_sanitize_strings(options)}.log"
        )
        solution = self._find_lowest_weight_trail_with_matsui_bounds(
            matsui_bounds,
            lambda: self.build_xor_linear_trail_model(fixed_variables=fixed_values),
            XOR_LINEAR,
            log_file_name,
            solver_name,
            options,
            start_weight,
            log,
            fixed_values,
        )
        solution["test_name"] = "find_lowest_weight_xor_linear_trail_with_matsui_bounds"

        return solution

    def _component_propagation_variables(self, component):
        """Return the variables of the XOR linear mask propagation constraints of ``component``."""
        variables, _ = component.sat_xor_linear_mask_propagation_constraints(self)

        return variables

    def find_one_xor_linear_trail(
        self, fixed_values=[], lower_bound=None, upper_bound=None, solver_name=solvers.SOLVER_DEFAULT, options=None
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

        - ``fixed_values`` -- **list** (default: `[]`); they can be created using ``set_fixed_variables`` method
        - ``lower_bound`` -- **integer** (default: `None`); the lower bound for the weight. If `None`, no lower
          bound is enforced
        - ``upper_bound`` -- **integer** (default: `None`); the upper bound for the weight. If `None`, it defaults
          to the minimum of the cipher input sizes
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the name of the solver
        - ``options`` -- **list[str]** (default: `None`); list for solver options when it is external

        .. SEEALSO::

            :ref:`sat-solvers`

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorLinearModel(speck)
            sage: trail = sat.find_one_xor_linear_trail(lower_bound=7, upper_bound=7)
            sage: trail['total_weight']
            7.0

            # including the key schedule in the model
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=4)
            sage: sat = SatXorLinearModel(speck)
            sage: key = set_fixed_variables('key', 'not_equal', list(range(16)), [0] * 16)
            sage: trail = sat.find_one_xor_linear_trail(fixed_values=[key], lower_bound=3, upper_bound=3)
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
        solution = self.solve(XOR_LINEAR, solver_name=solver_name, options=options)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_linear_trail"

        return solution

    @staticmethod
    def fix_variables_value_xor_linear_constraints(fixed_variables=[]):
        """
        Return lists of variables and clauses for fixing variables in XOR LINEAR model.

        .. SEEALSO::

            :ref:`sat-standard` for the format

        INPUT:

        - ``fixed_variables`` -- **list** (default: `[]`); variables in default format

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: sat = SatXorLinearModel(speck)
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
            sage: SatXorLinearModel.fix_variables_value_xor_linear_constraints(fixed_variables)
            ['plaintext_0_o',
             '-plaintext_1_o',
             'plaintext_2_o',
             'plaintext_3_o',
             '-ciphertext_0_o -ciphertext_1_o -ciphertext_2_o ciphertext_3_o']
        """
        constraints = []
        out_suffix = constants.OUTPUT_BIT_ID_SUFFIX
        for variable in fixed_variables:
            component_id = variable["component_id"]
            is_equal = variable["constraint_type"] == "equal"
            bit_positions = variable["bit_positions"]
            bit_values = variable["bit_values"]
            variables_ids = []
            for position, value in zip(bit_positions, bit_values):
                is_negative = "-" * (value ^ is_equal)
                variables_ids.append(f"{is_negative}{component_id}_{position}{out_suffix}")
            if is_equal:
                constraints.extend(variables_ids)
            else:
                constraints.append(" ".join(variables_ids))

        return constraints

    def get_xor_linear_trail_checker(self):
        """
        Return a function deciding whether an XOR linear trail is compatible with given component masks.

        The model is built with no bound on the weight and no default fixed values, replacing any earlier build,
        and loaded once into CryptoMiniSat (``pycryptosat``). Each call of the returned function solves it with the
        given masks as assumptions, which hold for that call only. As in every linear build without a fixed key
        mask, the key schedule is replaced by independent round keys.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_linear_model import SatXorLinearModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, rotation_alpha=3, rotation_beta=1,
            ....:                          number_of_rounds=4)
            sage: has_trail = SatXorLinearModel(speck).get_xor_linear_trail_checker()
            sage: output_id = speck.all_components_ids()[-1]
            sage: has_trail({"plaintext": 0x80, output_id: 0x01})
            False
            sage: has_trail({"plaintext": 0x01, output_id: 0x02})
            True
        """
        # x OR NOT x: constrains nothing, and keeps the build from adding its default (plaintext mask nonzero)
        self.build_xor_linear_trail_model(
            weight=-1, fixed_variables=[set_fixed_variables(INPUT_PLAINTEXT, "not_equal", [0, 0], [0, 1])]
        )
        return utils._cms_satisfiability_checker(
            self.model_constraints, self.fix_variables_value_xor_linear_constraints, self._cipher
        )

    def weight_xor_linear_constraints(self, weight):
        return self.weight_constraints(weight)

    def _parse_solver_output(self, variable2value):
        out_suffix = constants.OUTPUT_BIT_ID_SUFFIX
        in_suffix = constants.INPUT_BIT_ID_SUFFIX
        components_solutions = self._get_cipher_inputs_components_solutions(out_suffix, variable2value)
        total_weight = 0
        for component in self._cipher.all_components():
            hex_solution = self._get_component_hex_value(component, out_suffix, variable2value)
            weight = self.calculate_component_weight(component, out_suffix, variable2value)
            component_solution = set_component_solution(hex_solution, weight)
            components_solutions[f"{component.id}{out_suffix}"] = component_solution
            total_weight += weight

            input_hex_value = self._get_component_hex_value(component, in_suffix, variable2value)
            component_solution = set_component_solution(input_hex_value, 0)
            components_solutions[f"{component.id}{in_suffix}"] = component_solution

        return components_solutions, total_weight
