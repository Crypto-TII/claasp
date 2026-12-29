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
SMT model of Cipher.

.. _smt-solvers:

SMT standard of Cipher
------------------------------------

The target of this class is to build, solve and retrieve the solution of an SMT
CNF representing some attacks on ciphers, e.g. the generic cipher inversion or
the search for XOR differential trails (for SAT CNFs see the correspondent
class :py:class:`Sat Model <cipher_modules.models.sat.sat_model>`). SMT-LIB is the chosen
standard.

This module is able to use many different SMT solvers.

For any further information, refer to the file
:py:mod:`claasp.cipher_modules.models.smt.solvers.py` and to the section
:ref:`Available SMT solvers`.
"""

import math
import re

from claasp.cipher_modules.models.candidate_validation import CandidateValidationMixin
from claasp.cipher_modules.models.sat.utils.utils import SolverCutOff
from claasp.cipher_modules.models.smt import solvers
from claasp.cipher_modules.models.smt.utils import constants, utils
from claasp.cipher_modules.models.utils import (
    convert_solver_solution_to_dictionary,
    is_satisfiable,
    set_component_solution,
)
from claasp.name_mappings import SATISFIABLE, SBOX, UNKNOWN, UNSATISFIABLE


class SmtModel(CandidateValidationMixin):
    def __init__(self, cipher, counter="sequential"):
        self._validation_cipher = cipher
        self._cipher = cipher
        self._variables_list = []
        self._model_constraints = []
        self._declarations = []
        self._sample_clauses = []
        self._sboxes_ddt_templates = {}
        self._sboxes_lat_templates = {}

        # set the counter to fix the weight
        if counter == "sequential":
            self._counter = self._sequential_counter
        else:
            self._counter = self._parallel_counter

    def _declarations_builder(self):
        self._declarations = [f"(declare-const {variable} Bool)" for variable in self._variables_list]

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

    def _parallel_counter(self, hw_list, weight):
        """
        No references.

        Extend the list of variables representing the weight until the cardinality is the lowest possible power of 2.

        Then, create constraints representing parallel addition of them.

        The ID of the word representing the result will be always <r_0_0>, i.e.
        the bits are <r_0_0_0>, <r_0_0_1>, <r_0_0_2>, ...
        """
        # adding dummy variables and building the first part (i.e. summing couple of bits)
        variables = []
        constraints = []
        num_of_orders = math.ceil(math.log2(len(hw_list)))
        dummy_list = [f"dummy_hw_{i}" for i in range(len(hw_list), 2**num_of_orders)]
        variables.extend(dummy_list)
        hw_list.extend(dummy_list)
        constraints.extend(utils.smt_assert(utils.smt_not(dummy)) for dummy in dummy_list)
        for i in range(0, 2**num_of_orders, 2):
            variables.append(f"r_{num_of_orders - 1}_{i // 2}_0")
            variables.append(f"r_{num_of_orders - 1}_{i // 2}_1")
            carry = utils.smt_and((f"{hw_list[i]}", f"{hw_list[i + 1]}"))
            equation = utils.smt_equivalent((f"r_{num_of_orders - 1}_{i // 2}_0", carry))
            constraints.append(utils.smt_assert(equation))
            result = utils.smt_xor((f"{hw_list[i]}", f"{hw_list[i + 1]}"))
            equation = utils.smt_equivalent((f"r_{num_of_orders - 1}_{i // 2}_1", result))
            constraints.append(utils.smt_assert(equation))

        # recursively adding couple words
        series = num_of_orders - 2
        for i in range(2, num_of_orders + 1):
            for j in range(0, 2**num_of_orders, 2**i):
                # carries computed as usual (remember the library convention: MSB indexed by 0)
                for k in range(0, i - 1):
                    variables.append(f"c_{series}_{j // (2**i)}_{k}")
                    carry = utils.smt_carry(
                        f"r_{series + 1}_{j // (2 ** (i - 1))}_{k}",
                        f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{k}",
                        f"c_{series}_{j // (2**i)}_{k + 1}",
                    )
                    equation = utils.smt_equivalent((f"c_{series}_{j // (2**i)}_{k}", carry))
                    constraints.append(utils.smt_assert(equation))
                # the carry for the tens is the first not null
                variables.append(f"c_{series}_{j // (2**i)}_{i - 1}")
                carry = utils.smt_and(
                    (
                        f"r_{series + 1}_{j // (2 ** (i - 1))}_{i - 1}",
                        f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{i - 1}",
                    )
                )
                equation = utils.smt_equivalent((f"c_{series}_{j // (2**i)}_{i - 1}", carry))
                constraints.append(utils.smt_assert(equation))
                # first bit of the result (MSB) is simply the carry of the previous MSBs
                variables.append(f"r_{series}_{j // (2**i)}_0")
                equation = utils.smt_equivalent((f"r_{series}_{j // (2**i)}_0", f"c_{series}_{j // (2**i)}_0"))
                constraints.append(utils.smt_assert(equation))
                # remaining bits of the result except the last one are as usual
                for k in range(1, i):
                    variables.append(f"r_{series}_{j // (2**i)}_{k}")
                    result = utils.smt_xor(
                        (
                            f"r_{series + 1}_{j // (2 ** (i - 1))}_{k - 1}",
                            f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{k - 1}",
                            f"c_{series}_{j // (2**i)}_{k}",
                        )
                    )
                    equation = utils.smt_equivalent((f"r_{series}_{j // (2**i)}_{k}", result))
                    constraints.append(utils.smt_assert(equation))
                # last bit of the result (LSB)
                variables.append(f"r_{series}_{j // (2**i)}_{i}")
                result = utils.smt_xor(
                    (
                        f"r_{series + 1}_{j // (2 ** (i - 1))}_{i - 1}",
                        f"r_{series + 1}_{j // (2 ** (i - 1)) + 1}_{i - 1}",
                    )
                )
                equation = utils.smt_equivalent((f"r_{series}_{j // (2**i)}_{i}", result))
                constraints.append(utils.smt_assert(equation))
            series -= 1

        # the bit length of hamming weight, needed to fix weight when building the model
        bit_length_of_hw = num_of_orders + 1
        constraints.extend(
            utils.smt_assert(f"r_0_0_{i}")
            if weight >> (bit_length_of_hw - 1 - i) & 1
            else utils.smt_assert(utils.smt_not(f"r_0_0_{i}"))
            for i in range(bit_length_of_hw)
        )

        return variables, constraints

    def _sequential_counter_algorithm(self, hw_list, weight, dummy_id, greater_or_equal=False):
        n = len(hw_list)
        if greater_or_equal:
            weight = n - weight
            hw_list = [utils.smt_not(id_) for id_ in hw_list]
        # From here on, the constraint is "at most ``weight`` of the n formulae in hw_list are true", the formulae
        # being the variables, or their negations for greater_or_equal.
        # The encoding below needs n >= 2 and 1 <= weight <= n - 1; the other limits need no counter:
        # - a limit below 0 (e.g. at least w > n) makes the model unsatisfiable;
        if weight < 0:
            return [], [utils.smt_assert("false")]
        # - a limit of n or more (at most w >= n, or at least w <= 0) adds nothing;
        if weight >= n:
            return [], []
        # - a limit of 0 (at most 0, or at least n) makes every formula false.
        if weight == 0:
            return [], [utils.smt_assert(utils.smt_not(formula)) for formula in hw_list]
        dummy_variables = [[f"{dummy_id}_{i}_{j}" for j in range(weight)] for i in range(n - 1)]
        constraints = [utils.smt_assert(utils.smt_implies(hw_list[0], dummy_variables[0][0]))]
        for j in range(1, weight):
            constraints.append(utils.smt_assert(utils.smt_not(dummy_variables[0][j])))
        for i in range(1, n - 1):
            constraints.append(utils.smt_assert(utils.smt_implies(hw_list[i], dummy_variables[i][0])))
            constraints.append(utils.smt_assert(utils.smt_implies(dummy_variables[i - 1][0], dummy_variables[i][0])))
            for j in range(1, weight):
                antecedent = utils.smt_and((hw_list[i], dummy_variables[i - 1][j - 1]))
                constraints.append(utils.smt_assert(utils.smt_implies(antecedent, dummy_variables[i][j])))
                constraints.append(
                    utils.smt_assert(utils.smt_implies(dummy_variables[i - 1][j], dummy_variables[i][j]))
                )
            opposite_dummy = utils.smt_not(dummy_variables[i - 1][weight - 1])
            constraints.append(utils.smt_assert(utils.smt_implies(hw_list[i], opposite_dummy)))
        opposite_dummy = utils.smt_not(dummy_variables[n - 2][weight - 1])
        constraints.append(utils.smt_assert(utils.smt_implies(hw_list[n - 1], opposite_dummy)))
        dummy_variables = [d for dummy_list in dummy_variables for d in dummy_list]

        return dummy_variables, constraints

    def _sequential_counter(self, hw_list, weight):
        return self._sequential_counter_algorithm(hw_list, weight, "dummy_hw_0")

    def _sequential_counter_greater_or_equal(self, weight, dummy_id):
        hw_list = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]
        variables, constraints = self._sequential_counter_algorithm(hw_list, weight, dummy_id, greater_or_equal=True)
        number_of_declarations = len(self._variables_list)
        formulae = self._model_constraints[
            len(constants.MODEL_PREFIX) + number_of_declarations : -len(constants.MODEL_SUFFIX)
        ]
        self._variables_list.extend(variables)
        self._declarations_builder()
        formulae.extend(constraints)
        self._model_constraints = constants.MODEL_PREFIX + self._declarations + formulae + constants.MODEL_SUFFIX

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

    def cipher_input_variables(self):
        """
        Return the list of input variables.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_model import SmtModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtModel(speck)
            sage: smt.cipher_input_variables()
            ['plaintext_0',
             'plaintext_1',
             ...
             'key_62',
             'key_63']
        """
        cipher_input_bit_ids = [
            f"{input_id}_{j}"
            for input_id, size in zip(self._cipher.inputs, self._cipher.inputs_bit_size)
            for j in range(size)
        ]

        return cipher_input_bit_ids

    def fix_variables_value_constraints(self, fixed_variables=[]):
        """
        Return a list of SMT-LIB asserts for fixing variables in CIPHER and XOR DIFFERENTIAL model.

        INPUT:

        - ``fixed_variables`` -- **list** (default: `[]`); variables in default format

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_model import SmtModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtModel(speck)
            sage: smt.fix_variables_value_constraints([set_fixed_variables('plaintext', 'equal', range(4), integer_to_bit_list(5, 4, 'big'))])
            ['(assert (not plaintext_0))',
             '(assert plaintext_1)',
             '(assert (not plaintext_2))',
             '(assert plaintext_3)']
            sage: smt.fix_variables_value_constraints([set_fixed_variables('plaintext', 'not_equal', range(4), integer_to_bit_list(5, 4, 'big'))])
            ['(assert (or plaintext_0 (not plaintext_1) plaintext_2 (not plaintext_3)))']
        """
        constraints = []
        for component in fixed_variables:
            component_id = component["component_id"]
            bit_positions = component["bit_positions"]
            bit_values = component["bit_values"]

            if component["constraint_type"] not in ["equal", "not_equal"]:
                raise ValueError("constraint type not defined or misspelled.")

            if component["constraint_type"] == "equal":
                self.update_constraints_for_equal_type(bit_positions, bit_values, component_id, constraints)
            elif component["constraint_type"] == "not_equal":
                self.update_constraints_for_not_equal_type(bit_positions, bit_values, component_id, constraints)

        return constraints

    def get_xor_probability_constraints(self, bit_ids, template):
        constraints = []
        for clause in template:
            literals = []
            for value in clause:
                literal = bit_ids[value[1]]
                if value[0]:
                    literal = utils.smt_not(literal)
                literals.append(literal)
            constraints.append(utils.smt_assert(utils.smt_or(literals)))

        return constraints

    def update_constraints_for_equal_type(self, bit_positions, bit_values, component_id, constraints, out_suffix=""):
        for i, position in enumerate(bit_positions):
            if bit_values[i]:
                constraint = f"{component_id}_{position}{out_suffix}"
            else:
                constraint = utils.smt_not(f"{component_id}_{position}{out_suffix}")
            constraints.append(utils.smt_assert(constraint))

    def update_constraints_for_not_equal_type(
        self, bit_positions, bit_values, component_id, constraints, out_suffix=""
    ):
        literals = []
        for i, position in enumerate(bit_positions):
            if bit_values[i]:
                literals.append(utils.smt_not(f"{component_id}_{position}{out_suffix}"))
            else:
                literals.append(f"{component_id}_{position}{out_suffix}")
        constraints.append(utils.smt_assert(utils.smt_or(literals)))

    def solver_names(self, verbose=False):
        """
        Return a list of available SMT solvers.

        INPUT:

        - ``verbose`` -- **boolean** (default: `False`); if True, include additional solver information

        OUTPUT:

        A list of dictionaries containing solver information. Each dictionary contains:
        - ``solver_brand_name``: The full name of the solver
        - ``solver_name``: The identifier used to call the solver
        - ``keywords``: (only if verbose=True) Additional configuration details

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_model import SmtModel
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher()
            sage: smt = SmtModel(speck)
            sage: solvers = smt.solver_names()
            sage: len(solvers) > 0
            True
            sage: 'solver_name' in solvers[0]
            True
            sage: 'solver_brand_name' in solvers[0]
            True
        """
        solver_names = []

        keys = ['solver_brand_name', 'solver_name']
        for solver in solvers.SMT_SOLVERS_INTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        if verbose:
            keys = ['solver_brand_name', 'solver_name', 'keywords']

        for solver in solvers.SMT_SOLVERS_EXTERNAL:
            solver_names.append({key: solver[key] for key in keys})
        return solver_names

    def solve(self, model_type, solver_name=solvers.SOLVER_DEFAULT, allow_unknown=False, timeout_in_seconds=None):
        """
        Return the solution of the model using the ``solver_name`` SMT solver.

        INPUT:

        - ``model_type`` -- **string**; the model for which we want a solution. Available values are:

          * ``'cipher'``
          * ``'xor_differential'``
          * ``'xor_linear'``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver
        - ``allow_unknown`` -- **boolean** (default: `False`); what to do when the solver stops before deciding (it
          answers ``unknown``): if `True`, return a solution whose status is ``UNKNOWN``, without values and weight,
          and with the ``unknown_reason`` ``'solver'`` (the solver stopped by itself) or ``'timeout'`` (the solver
          was cut off, see ``timeout_in_seconds``); otherwise raise ``SolverInconclusiveError``, as the searches need
          an exact answer
        - ``timeout_in_seconds`` -- **number** (default: `None`); if given, the solver is cut off when it is still
          running after this wall-clock time: it is stopped, with all the processes it started (SIGTERM, then SIGKILL
          if it is still running a second later), and its answer is UNKNOWN. A solver cut off reports nothing: its
          time is the wall-clock time and its memory is counted as `0`. The solver runs in a session of its own: it
          is also stopped if the run is interrupted by Ctrl+C, or by SIGTERM inside the trail searches, but not if
          Python itself is killed (e.g. by SIGTERM outside the trail searches, or by SIGKILL), in which case the
          solver keeps running until it decides

        .. SEEALSO::

            :ref:`smt-solvers`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: smt = SmtXorDifferentialModel(speck)
            sage: smt.build_xor_differential_trail_model()
            sage: solution = smt.solve('xor_differential', solver_name='Z3_EXT')
            sage: solution['solver_name'], solution['status']
            ('Z3_EXT', 'SATISFIABLE')

            # the solver is cut off if it is still running after 60 seconds
            sage: solution = smt.solve('xor_differential', solver_name='Z3_EXT', timeout_in_seconds=60)
            sage: solution['status']
            'SATISFIABLE'
        """
        if timeout_in_seconds is not None and timeout_in_seconds <= 0:
            raise ValueError("timeout_in_seconds must be positive")
        solver_specs = [specs for specs in solvers.SMT_SOLVERS_EXTERNAL if specs["solver_name"] == solver_name.upper()][
            0
        ]
        solver_name = solver_specs["solver_name"]
        smt_input = "\n".join(self._model_constraints) + "\n"
        unknown_reason = "solver"
        try:
            answer, solve_time, memory, solver_output = utils.run_smt_solver(
                solver_specs, smt_input, timeout_in_seconds
            )
        except SolverCutOff as cut_off:
            # a solver cut off reports nothing: its memory is unknown, counted as 0
            answer, solve_time, memory, solver_output = "unknown", cut_off.elapsed_time, 0, ""
            unknown_reason = "timeout"
        if answer == "sat":
            pattern = re.compile(r"\(define-fun\s+(\w+)\s+\(\)\s+(?:Bool\s+)?(true|false)\s*\)")
            variable2value = {
                variable: int(value == "true") for variable, value in pattern.findall(solver_output)
            }
            component2attributes, total_weight = self._parse_solver_output(variable2value)
            status = SATISFIABLE
        else:
            component2attributes, total_weight = {}, None
            status = UNSATISFIABLE if answer == "unsat" else UNKNOWN
        if total_weight is not None:
            total_weight = float(total_weight)

        solution = convert_solver_solution_to_dictionary(
            self._cipher, model_type, solver_name, solve_time, memory, component2attributes, total_weight
        )
        solution["status"] = status
        if status == UNKNOWN:
            solution["unknown_reason"] = unknown_reason
            if not allow_unknown:
                is_satisfiable(solution)  # raises SolverInconclusiveError

        return solution

    def weight_constraints(self, weight):
        """
        Return a variable list and SMT-LIB list asserts representing the fixing of the total weight to the input value.

        INPUT:

        - ``weight`` -- **integer**; represents the total weight of the trail
        """
        hw_list = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]
        if weight == 0:
            return [], [utils.smt_assert(utils.smt_not(variable)) for variable in hw_list]

        return self._counter(hw_list, weight)

    @property
    def cipher_id(self):
        return self._cipher.id

    @property
    def model_constraints(self):
        """
        Return the model specified by ``model_type``.

        If the key refers to one of the available solver, Otherwise will raise a KeyError exception.

        INPUT:

        - ``model_type`` -- **string**; the model to retrieve

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_model import SmtModel
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: smt = SmtModel(speck)
            sage: smt.model_constraints()
            Traceback (most recent call last):
            ...
            ValueError: No model generated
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
