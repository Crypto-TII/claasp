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


from claasp.cipher_modules.models.milp.utils.generate_inequalities_for_and_operation_2_input_bits import (
    and_inequalities,
    and_LAT,
)
from claasp.cipher_modules.models.sat.utils import constants
from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import (
    and_quasidifferential_bit_relation,
    cnf_template_from_predicate,
    instantiate_template,
)
from claasp.cipher_modules.models.smt.utils import utils as smt_utils
from claasp.component import Component
from claasp.input import Input
from claasp.name_mappings import WORD_OPERATION


class MultiInputNonlinearLogicalOperator(Component):
    """
    Construct a generic multi-input non-linear logical operator component.


    INPUT:

    - ``current_round_number`` -- **integer**; round index where the component is created. ``0`` is valid.
    - ``current_round_number_of_components`` -- **integer**; index of the component inside the round. ``0`` is valid.
    - ``input_id_links`` -- **list**; input component identifiers (usually strings). Must align with ``input_bit_positions``.
    - ``input_bit_positions`` -- **list**; bit positions for each input identifier (list of lists). Must align with ``input_id_links``.
    - ``output_bit_size`` -- **integer**; output size in bits. ``0`` is valid only when supported by the component semantics.
    - ``operation`` -- **string**; operation name used to build the component description/id (for example ``'and'``).

    NOTE:

        The number of operands is automatically inferred as
        ``sum(len(p) for p in input_bit_positions) / output_bit_size``.
        For example, two input groups of 2 bits each with ``output_bit_size=2`` give a 2-input operation;
        three input groups of 2 bits each give a 3-input operation.

    EXAMPLES::

        sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
        sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['a', 'b'], [[0, 1], [0, 1]], 2, 'and')
        sage: print(component.id)
        and_0_0
        sage: print(component.type)
        word_operation
        sage: print(component.description)
        ['AND', 2]
        sage: component3 = MultiInputNonlinearLogicalOperator(0, 1, ['a', 'b', 'c'], [[0, 1], [0, 1], [0, 1]], 2, 'and')
        sage: print(component3.description)  # 6 total bits / output_bit_size 2 = 3 operands
        ['AND', 3]
    """

    def __init__(
        self,
        current_round_number,
        current_round_number_of_components,
        input_id_links,
        input_bit_positions,
        output_bit_size,
        operation,
    ):
        component_id = f"{operation}_{current_round_number}_{current_round_number_of_components}"
        component_type = WORD_OPERATION
        input_len = sum(map(len, input_bit_positions))
        description = [operation.upper(), int(input_len / output_bit_size)]
        component_input = Input(input_len, input_id_links, input_bit_positions)
        super().__init__(component_id, component_type, component_input, output_bit_size, description)

    def cms_constraints(self):
        """
        Return a list of variables and a list of clauses for AND operation in CMS CIPHER model.

        This method support AND operation using more than two operands.

        .. SEEALSO::

            :ref:`sat-standard` for the format.

        INPUT:

        - None

        TESTS:

            This class is a generic base class. The actual behavior of ``cms_constraints``
            is exercised in concrete subclasses that implement ``sat_constraints``.
        """
        return self.sat_constraints()

    def cms_xor_differential_propagation_constraints(self, model=None):
        return self.sat_xor_differential_propagation_constraints(model)

    def cms_xor_linear_mask_propagation_constraints(self, model=None):
        return self.sat_xor_linear_mask_propagation_constraints(model)

    def cp_deterministic_truncated_xor_differential_constraints(self):
        r"""
        Return lists of declarations and constraints for a multi-input nonlinear logical operator
        in the CP deterministic truncated XOR differential model.

        This method contains standalone base-class logic and is therefore documented with a
        direct instantiation of ``MultiInputNonlinearLogicalOperator``.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.cp_deterministic_truncated_xor_differential_constraints()
            ([],
             ['constraint if input1[0] == 0 /\\ input2[0] == 0 then and_0_0[0] = 0 else and_0_0[0] = 2 endif;',
              'constraint if input1[1] == 0 /\\ input2[1] == 0 then and_0_0[1] = 0 else and_0_0[1] = 2 endif;'])
        """
        cp_declarations = []
        all_inputs = []
        for id_link, bit_positions in zip(self.input_id_links, self.input_bit_positions):
            all_inputs.extend([f"{id_link}[{position}]" for position in bit_positions])
        cp_constraints = []
        for i in range(self.output_bit_size):
            operation = " == 0 /\\ ".join(all_inputs[i :: self.output_bit_size])
            cp_constraint = f"constraint if {operation} == 0 then {self.id}[{i}] = 0 else {self.id}[{i}] = 2 endif;"
            cp_constraints.append(cp_constraint)

        return cp_declarations, cp_constraints

    def cp_deterministic_truncated_xor_differential_trail_constraints(self):
        return self.cp_deterministic_truncated_xor_differential_constraints()

    def cp_wordwise_deterministic_truncated_xor_differential_constraints(self, model):
        r"""
        Return lists of declarations and constraints for a multi-input nonlinear logical operator
        for CP wordwise deterministic truncated XOR differential.

        This is for the deterministic truncated xor differential trail search.

        TESTING NOTE:

            This method contains real base-class logic but only depends on the model's
            ``word_size`` attribute. The doctest therefore uses a minimal dummy model
            instead of a full cipher-backed instantiation.

        INPUT:

        - ``model`` -- **model object**; a model instance

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: class DummyModel:
            ....:     word_size = 2
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.cp_wordwise_deterministic_truncated_xor_differential_constraints(DummyModel())[:1]
            ([],)
        """
        cp_declarations = []
        all_inputs_value = []
        all_inputs_active = []
        numadd = self.description[1]
        word_size = model.word_size
        for id_link, bit_positions in zip(self.input_id_links, self.input_bit_positions):
            all_inputs_value.extend(
                [
                    f"{id_link}_value[{bit_positions[j * word_size] // word_size}]"
                    for j in range(len(bit_positions) // word_size)
                ]
            )
            all_inputs_active.extend(
                [
                    f"{id_link}_active[{bit_positions[j * word_size] // word_size}]"
                    for j in range(len(bit_positions) // word_size)
                ]
            )
        input_len = len(all_inputs_value) // numadd
        cp_constraints = []
        for i in range(input_len):
            operation = " == 0 /\\ ".join(all_inputs_active[i::input_len])
            new_constraint = (
                f"constraint if {operation} == 0 then {self.id}_active[{i}] = 0 "
                f"/\\ {self.id}_value[{i}] = 0 else {self.id}_active[{i}] = 3 "
                f"/\\ {self.id}_value[{i}] = -2 endif;"
            )
            cp_constraints.append(new_constraint)

        return cp_declarations, cp_constraints

    def cp_xor_differential_propagation_constraints(self, model):
        """
        Return lists of declarations and constraints for the probability of a multi-input nonlinear
        logical operator in the CP XOR differential model.

        .. NOTE::

            For the operators represented by this base class (currently ``AND`` and ``OR``),
            the same DDT table is used. This is why the generated MiniZinc constraint names
            still reference ``and{num_add}inputs_DDT``.

        TESTING NOTE:

            This method contains real base-class logic but only depends on the model's
            ``c`` counter and ``component_and_probability`` dictionary. The doctest uses a
            minimal dummy model rather than a full cipher/model integration setup.

        INPUT:

        - ``model`` -- **model object**; a model instance

        OUTPUT: declaration and constraint lists. ``model.component_and_probability``
        records the same zero-based probability indices used by the constraints;
        ``model.c`` advances past the allocated entries.

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: class DummyModel:
            ....:     def __init__(self):
            ....:         self.c = 0
            ....:         self.component_and_probability = {}
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: model = DummyModel()
            sage: component.cp_xor_differential_propagation_constraints(model)
            ([],
             ['constraint table([input1[0]]++[input2[0]]++[and_0_0[0]]++[p[0]],and2inputs_DDT);',
              'constraint table([input1[1]]++[input2[1]]++[and_0_0[1]]++[p[1]],and2inputs_DDT);'])
            sage: model.component_and_probability[component.id]
            [0, 1]
        """
        num_add = self.description[1]
        all_inputs = []
        for id_link, bit_positions in zip(self.input_id_links, self.input_bit_positions):
            all_inputs.extend([f"{id_link}[{position}]" for position in bit_positions])
        input_len = len(all_inputs) // num_add
        cp_declarations = []
        cp_constraints = []
        probability = []
        for i in range(self.output_bit_size):
            inputs = "++".join(f"[{all_inputs[i + input_len * j]}]" for j in range(num_add))
            cp_constraint = f"constraint table({inputs}++[{self.id}[{i}]]++[p[{model.c}]],and{num_add}inputs_DDT);"
            cp_constraints.append(cp_constraint)
            probability.append(model.c)
            model.c += 1
        model.component_and_probability[self.id] = probability

        return cp_declarations, cp_constraints

    def cp_xor_differential_propagation_constraints_boomerang(self, model):
        """Return declarations and constraints for an AND in a boomerang arm.

        INPUT: ``model`` -- a :class:`MznHadipourBoomerangModel` instance.

        OUTPUT: a pair of MiniZinc string lists. Side-specific DDT weights
        follow the ordinary XOR differential model, in hundredths of a bit.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel
            sage: model = MznHadipourBoomerangModel(SimonBlockCipher(number_of_rounds=3), dict(top_part_number_of_rounds=1, middle_part_number_of_rounds=1, bottom_part_number_of_rounds=1))
            sage: component = next(c for c in model.cipher.all_components() if c.id.startswith('upper_and_'))
            sage: declarations, constraints = component.cp_xor_differential_propagation_constraints_boomerang(model)
            sage: any('upper_p[' in constraint for constraint in constraints)
            True
        """
        return model._arm_differential_constraints(self)

    def generic_sign_linear_constraints(self, inputs, outputs):
        """AND component and OR component override this method."""
        pass

    def get_word_operation_sign(self, sign, solution):
        output_id_link = self.id
        input_int = int(solution["components_values"][f"{output_id_link}_i"]["value"], 16)
        output_int = int(solution["components_values"][f"{output_id_link}_o"]["value"], 16)
        inputs = [int(digit) for digit in format(input_int, f"0{self.input_bit_size}b")]
        outputs = [int(digit) for digit in format(output_int, f"0{self.output_bit_size}b")]
        component_sign = self.generic_sign_linear_constraints(inputs, outputs)
        sign = sign * component_sign
        solution["components_values"][f"{output_id_link}_o"]["sign"] = component_sign
        solution["components_values"][output_id_link] = solution["components_values"][f"{output_id_link}_o"]
        del solution["components_values"][f"{output_id_link}_o"]
        del solution["components_values"][f"{output_id_link}_i"]

        return sign

    def milp_twoterms_xor_linear_probability_constraints(
        self, binary_variable, integer_variable, input_vars, output_vars, chunk_number
    ):
        """
        Return a variables list and a constraints list to compute the probability for AND component, for two inputs for MILP xor linear probability.

        .. NOTE::

            AND is seen as a 2x1 S-box, as described in 3.1 of https://eprint.iacr.org/2014/973.pdf
            https://eprint.iacr.org/2020/290.pdf

        INPUT:

        - ``binary_variable`` -- **boolean MIPVariable object**
        - ``integer_variable`` -- **integer MIPVariable object**
        - ``input_vars`` -- **list**
        - ``output_vars`` -- **list**
        - ``chunk_number`` -- **integer**
        """
        x = binary_variable
        p = integer_variable
        variables = [(f"x[{var}]", x[var]) for var in input_vars + output_vars]
        constraints = []
        inequalities = and_LAT()

        for ineq in inequalities:
            for i, output_var in enumerate(output_vars):
                tmp = x[input_vars[i]] * ineq[1]
                tmp += x[input_vars[i + len(output_vars)]] * ineq[2]
                tmp += x[output_var] * ineq[3]
                tmp += ineq[0]
                constraints.append(tmp >= 0)

        constraints.append(
            p[f"{self.id}_and_probability{chunk_number}"] == sum(x[output_var] for output_var in output_vars)
        )

        return variables, constraints

    def milp_xor_differential_propagation_constraints(self, model):
        """
        Return lists of variables and constraints modeling a multi-input nonlinear logical operator
        for MILP XOR differential probability.

        .. NOTE::

            The constraints are extracted from https://eprint.iacr.org/2020/632.pdf
            The probability is extracted from https://www.iacr.org/archive/fse2014/85400194/85400194.pdf
            Results checked from https://eprint.iacr.org/2021/213.pdf

        TESTING NOTE:

                The base class owns this constraint-generation logic. The doctest keeps the
                setup minimal by using a small dummy MILP model backed by ``MixedIntegerLinearProgram``
                instead of constructing a full cipher-specific model instance.

        INPUT:

        - ``model`` -- **model object**; a model instance

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: from sage.numerical.mip import MixedIntegerLinearProgram
            sage: class DummyMilp:
            ....:     def __init__(self):
            ....:         self._model = MixedIntegerLinearProgram(maximization=False, solver='GLPK')
            ....:         self.binary_variable = self._model.new_variable(binary=True)
            ....:         self.integer_variable = self._model.new_variable(integer=True, nonnegative=True)
            ....:         self.non_linear_component_id = []
            ....:         self.weight_precision = 2
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: variables, constraints = component.milp_xor_differential_propagation_constraints(DummyMilp())
            sage: variables[:1]
            [('x[input1_0]', x_0)]
            sage: len(constraints) > 0
            True
        """
        x = model.binary_variable
        p = model.integer_variable
        input_vars, output_vars = self._get_input_output_variables()
        variables = [(f"x[{var}]", x[var]) for var in input_vars + output_vars]
        constraints = []
        component_id = self.id
        model.non_linear_component_id.append(component_id)
        inequalities = and_inequalities()
        for ineq in inequalities:
            for i, output_var in enumerate(output_vars):
                tmp = 0
                for number_of_chunk in range(self.description[1]):
                    tmp += x[input_vars[i + number_of_chunk * len(output_vars)]] * ineq[number_of_chunk + 1]
                tmp += x[output_var] * ineq[self.description[1] + 1]
                tmp += x[f"{component_id}_and_{i}"] * ineq[self.description[1] + 2]
                tmp += ineq[0]
                constraints.append(tmp >= 0)
        constraints.append(
            p[component_id + "_probability"]
            == (10**model.weight_precision) * sum(x[component_id + "_and_" + str(i)] for i in range(len(output_vars)))
        )
        result = variables, constraints

        return result

    def milp_xor_linear_mask_propagation_constraints(self, model):
        """
        Return lists of variables and constraints to compute the probability for a multi-input
        nonlinear logical operator for MILP XOR linear probability.

        .. NOTE::

            The operators represented by this base class are modeled through the same
            underlying AND-based LAT inequalities. See 3.1 of
            https://eprint.iacr.org/2014/973.pdf
            Also see https://eprint.iacr.org/2020/290.pdf

        TESTING NOTE:

            The base class owns this logic, but the method needs a few MILP services.
            The doctest therefore uses a small dummy MILP model rather than a full
            cipher-backed integration setup.

        INPUT:

        - ``model`` -- **model object**; a model instance

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: from sage.numerical.mip import MixedIntegerLinearProgram
            sage: class DummyMilp:
            ....:     def __init__(self):
            ....:         self._model = MixedIntegerLinearProgram(maximization=False, solver='GLPK')
            ....:         self.binary_variable = self._model.new_variable(binary=True)
            ....:         self.integer_variable = self._model.new_variable(integer=True, nonnegative=True)
            ....:         self.non_linear_component_id = []
            ....:         self.weight_precision = 2
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: variables, constraints = component.milp_xor_linear_mask_propagation_constraints(DummyMilp())
            sage: variables[:1]
            [('x[and_0_0_0_i]', x_0)]
            sage: len(constraints) > 0
            True
        """
        binary_variable = model.binary_variable
        integer_variable = model.integer_variable
        non_linear_component_id = model.non_linear_component_id
        p = integer_variable
        input_vars, output_vars = self._get_independent_input_output_variables()
        output_bit_size = self.output_bit_size
        component_id = self.id
        non_linear_component_id.append(component_id)
        number_of_inputs = self.description[1]
        variables = []
        constraints = []
        if number_of_inputs == 2:
            variables, constraints = self.milp_twoterms_xor_linear_probability_constraints(
                binary_variable, integer_variable, input_vars, output_vars, 0
            )
            constraints.append(
                p[component_id + "_probability"]
                == (10**model.weight_precision) * p[component_id + "_and_probability" + str(0)]
            )

        elif number_of_inputs > 2:
            temp_output_vars = [[f"{var}_temp_and_{i}" for var in output_vars] for i in range(number_of_inputs - 2)]
            variables, constraints = self.milp_twoterms_xor_linear_probability_constraints(
                binary_variable, integer_variable, input_vars[: 2 * output_bit_size], temp_output_vars[0], 0
            )
            for i in range(1, number_of_inputs - 2):
                temp_output_vars.extend([[f"{var}_temp_and_{i}" for var in output_vars]])
                temp_variables, temp_constraints = self.milp_twoterms_xor_linear_probability_constraints(
                    binary_variable,
                    integer_variable,
                    input_vars[(i + 1) * output_bit_size : (i + 2) * output_bit_size] + temp_output_vars[i - 1],
                    temp_output_vars[i],
                    i,
                )
                variables.extend(temp_variables)
                constraints.extend(temp_constraints)

            temp_variables, temp_constraints = self.milp_twoterms_xor_linear_probability_constraints(
                binary_variable,
                integer_variable,
                input_vars[(number_of_inputs - 1) * output_bit_size : number_of_inputs * output_bit_size]
                + temp_output_vars[number_of_inputs - 3],
                output_vars,
                number_of_inputs - 2,
            )
            variables.extend(temp_variables)
            constraints.extend(temp_constraints)
            constraints.append(
                p[component_id + "_probability"]
                == (10**model.weight_precision)
                * sum(p[component_id + "_and_probability" + str(i)] for i in range(number_of_inputs - 1))
            )
        result = variables, constraints

        return result

    def sat_bitwise_deterministic_truncated_xor_differential_constraints(self):
        """
        Return a list of variables and a list of clauses representing AND/OR for SAT DETERMINISTIC TRUNCATED XOR DIFFERENTIAL model

        .. SEEALSO::

            :ref:`sat-standard` for the format.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.sat_bitwise_deterministic_truncated_xor_differential_constraints()[:1]
            (['and_0_0_0_0', 'and_0_0_1_0', 'and_0_0_0_1', 'and_0_0_1_1'],)
        """
        in_ids_0, in_ids_1 = self._generate_input_double_ids()
        out_ids_0, out_ids_1 = self._generate_output_double_ids()
        constraints = []
        for i in range(self.output_bit_size):
            constraints.extend([f"{out_ids_0[i]} -{in_id}" for in_id in in_ids_0[i :: self.output_bit_size]])
            constraints.extend([f"{out_ids_0[i]} -{in_id}" for in_id in in_ids_1[i :: self.output_bit_size]])
            constraints.append(f"{out_ids_0[i]} -{out_ids_1[i]}")
            clause = f"{' '.join(in_ids_0[i :: self.output_bit_size])} {' '.join(in_ids_1[i :: self.output_bit_size])} -{out_ids_0[i]}"
            constraints.append(clause)

        return out_ids_0 + out_ids_1, constraints

    def sat_xor_differential_propagation_constraints(self, model=None):
        """
        Return a list of variables and a list of clauses representing AND/OR for SAT XOR DIFFERENTIAL model

        .. SEEALSO::

            :ref:`sat-standard` for the format, [ALLW2014]_ for the algorithm.

        .. WARNING::

            This method heavily relies on the fact that the AND operation is always performed using two operands.

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.sat_xor_differential_propagation_constraints()[:1]
            (['and_0_0_0', 'and_0_0_1', 'hw_and_0_0_0', 'hw_and_0_0_1'],)
        """
        input_bit_ids = self._generate_input_ids()
        lhs_input_bit_ids = input_bit_ids[: self.output_bit_size]
        rhs_input_bit_ids = input_bit_ids[self.output_bit_size :]
        output_bit_ids = self._generate_output_ids()
        hw_bit_ids = [f"hw_{output_bit_id}" for output_bit_id in output_bit_ids]
        constraints = []
        for lhs_input_bit_id, rhs_input_bit_id, output_bit_id, hw_bit_id in zip(
            lhs_input_bit_ids, rhs_input_bit_ids, output_bit_ids, hw_bit_ids
        ):
            constraints.extend(
                sat_utils.cnf_and_differential(lhs_input_bit_id, rhs_input_bit_id, output_bit_id, hw_bit_id)
            )

        return output_bit_ids + hw_bit_ids, constraints

    def sat_xor_linear_mask_propagation_constraints(self, model=None):
        """
        Return a list of variables and a list of clauses representing AND/OR for SAT XOR LINEAR model

        .. SEEALSO::

            :ref:`sat-standard` for the format.

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.sat_xor_linear_mask_propagation_constraints()[:1]
            (['and_0_0_0_i', 'and_0_0_1_i', 'and_0_0_2_i', 'and_0_0_3_i', 'and_0_0_0_o', 'and_0_0_1_o', 'hw_and_0_0_0_o', 'hw_and_0_0_1_o'],)
        """
        input_bit_ids = self._generate_component_input_ids()
        lhs_input_bit_ids = input_bit_ids[: self.output_bit_size]
        rhs_input_bit_ids = input_bit_ids[self.output_bit_size :]
        output_bit_ids = self._generate_output_ids(suffix=constants.OUTPUT_BIT_ID_SUFFIX)
        hw_bit_ids = [f"hw_{output_bit_id}" for output_bit_id in output_bit_ids]
        constraints = []
        for lhs_input_bit_id, rhs_input_bit_id, output_bit_id, hw_bit_id in zip(
            lhs_input_bit_ids, rhs_input_bit_ids, output_bit_ids, hw_bit_ids
        ):
            constraints.extend(sat_utils.cnf_and_linear(lhs_input_bit_id, rhs_input_bit_id, output_bit_id, hw_bit_id))

        return input_bit_ids + output_bit_ids + hw_bit_ids, constraints

    def smt_xor_differential_propagation_constraints(self, model=None):
        """
        Return a variable list and SMT-LIB list asserts representing AND/OR for SMT XOR DIFFERENTIAL model

        .. SEEALSO::

            The algorithm can be found in [ALLW2014]_.

        .. WARNING::

            This method heavily relies on the fact that the AND operation is always performed using two operands.

        INPUT:

        - ``model`` -- **model object** (default: `None`); a model instance

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.smt_xor_differential_propagation_constraints()[:1]
            (['and_0_0_0', 'and_0_0_1', 'hw_and_0_0_0', 'hw_and_0_0_1'],)
        """
        input_bit_ids = self._generate_input_ids()
        lhs_input_bit_ids = input_bit_ids[: self.output_bit_size]
        rhs_input_bit_ids = input_bit_ids[self.output_bit_size :]
        output_bit_ids = self._generate_output_ids()
        hw_bit_ids = [f"hw_{output_bit_id}" for output_bit_id in output_bit_ids]
        constraints = []
        for lhs_input_bit_id, rhs_input_bit_id, output_bit_id, hw_bit_id in zip(
            lhs_input_bit_ids, rhs_input_bit_ids, output_bit_ids, hw_bit_ids
        ):
            minterm_0 = smt_utils.smt_and(
                (
                    smt_utils.smt_not(lhs_input_bit_id),
                    smt_utils.smt_not(rhs_input_bit_id),
                    smt_utils.smt_not(output_bit_id),
                    smt_utils.smt_not(hw_bit_id),
                )
            )
            minterm_1 = smt_utils.smt_and((lhs_input_bit_id, hw_bit_id))
            minterm_2 = smt_utils.smt_and((rhs_input_bit_id, hw_bit_id))
            sop = smt_utils.smt_or((minterm_0, minterm_1, minterm_2))
            constraints.append(smt_utils.smt_assert(sop))
        result = output_bit_ids + hw_bit_ids, constraints

        return result

    def smt_xor_linear_mask_propagation_constraints(self, model=None):
        """
        Return a variable list and SMT-LIB list asserts representing AND/OR for SMT XOR LINEAR model

        INPUT:

        - ``model`` -- **model object** (default: `None`); a model instance

        EXAMPLES::

            sage: from claasp.components.multi_input_non_linear_logical_operator_component import MultiInputNonlinearLogicalOperator
            sage: component = MultiInputNonlinearLogicalOperator(0, 0, ['input1', 'input2'], [[0, 1], [0, 1]], 2, 'and')
            sage: component.smt_xor_linear_mask_propagation_constraints()[:1]
            (['and_0_0_0_i', 'and_0_0_1_i', 'and_0_0_2_i', 'and_0_0_3_i', 'and_0_0_0_o', 'and_0_0_1_o', 'hw_and_0_0_0_o', 'hw_and_0_0_1_o'],)
        """
        input_bit_ids = self._generate_component_input_ids()
        lhs_input_bit_ids = input_bit_ids[: self.output_bit_size]
        rhs_input_bit_ids = input_bit_ids[self.output_bit_size :]
        output_bit_ids = self._generate_output_ids(suffix=constants.OUTPUT_BIT_ID_SUFFIX)
        hw_bit_ids = [f"hw_{output_bit_id}" for output_bit_id in output_bit_ids]
        constraints = []
        for lhs_input_bit_id, rhs_input_bit_id, output_bit_id, hw_bit_id in zip(
            lhs_input_bit_ids, rhs_input_bit_ids, output_bit_ids, hw_bit_ids
        ):
            minterm_0 = smt_utils.smt_and(
                (
                    smt_utils.smt_not(lhs_input_bit_id),
                    smt_utils.smt_not(rhs_input_bit_id),
                    smt_utils.smt_not(output_bit_id),
                    smt_utils.smt_not(hw_bit_id),
                )
            )
            minterm_1 = smt_utils.smt_and((output_bit_id, hw_bit_id))
            sop = smt_utils.smt_or((minterm_0, minterm_1))
            constraints.append(smt_utils.smt_assert(sop))

        return input_bit_ids + output_bit_ids + hw_bit_ids, constraints

    def smt_xor_quasidifferential_propagation_constraints(
            self,
            model,
        ):
            """
            Return SMT constraints for quasidifferential propagation of a
            bitwise nonlinear logical operator (AND, OR).

            AND is covered by Theorem 5.1 of Beyne & Rijmen. OR is AND
            conjugated by complementation (``x1 | x2 = ~(~x1 & ~x2)``), and
            since complementation leaves XOR differences unchanged, OR's
            validity conditions and the ABSOLUTE VALUES of its QDT
            coefficients -- hence its WEIGHT -- are IDENTICAL to AND's.
            The two operations therefore share these constraints verbatim.

            Only the SIGN differs, by the translation factors of Theorem
            3.2 (4): per bit a factor ``(-1)^(u + v + w)`` for OR. The sign
            is not encoded here -- it never affects the weight-based search
            -- but applied in post-processing by
            ``SmtXorQuasidifferentialModel.compute_trail_sign``, which
            dispatches on the operation.

            This was established by exhaustive brute force of Equation (4)
            on the 1-bit case (all 64 combinations: same validity, same
            absolute value, sign ratio exactly ``(-1)^(u+v+w)``), and
            cross-checked at word level over 200000 random 4-bit vectors
            (8403 valid transitions, 0 mismatches).

            Only 2 operands are supported: Theorem 5.1 is stated for a
            single pairwise operation, so an n > 2 version would need its
            own derivation. This raises ``NotImplementedError`` rather than
            guessing; ``build_xor_quasidifferential_trail_model`` catches
            that and skips the component with a clear message.

            Per bit i (``a_i``, ``b_i`` -> ``c_i``; masks ``u_i``, ``v_i``
            on the inputs and ``w_i`` on the output):

                c_i => (a_i or b_i)
                (u_i or v_i) => (a_i or b_i or w_i)
                (a_i and u_i) xor (b_i and v_i) == (c_i and w_i)

            with local weight ``(a_i or b_i or w_i)``: Theorem 5.1's
            ``wt(a|b) + wt(w & ~a & ~b)`` reduces to this single per-bit OR,
            the two terms being mutually exclusive at each bit position.

            INPUT:

            - ``model`` -- **model object**; a model instance

            EXAMPLES::

                sage: from claasp.ciphers.single_component_ciphers.and_cipher import AndCipher
                sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
                sage: cipher = AndCipher(word_bit_size=2, number_of_inputs=2)
                sage: and_component = cipher.component_from_id('and_0_0')
                sage: variables, constraints = and_component.smt_xor_quasidifferential_propagation_constraints(SmtXorQuasidifferentialModel(cipher))
                sage: variables
                ['and_0_0_0', 'and_0_0_1', 'qdt_and_0_0_0', 'qdt_and_0_0_1', 'hw_qdt_and_0_0_0', 'hw_qdt_and_0_0_1']
                sage: len(constraints)
                8
                sage: constraints[0]
                '(assert (=> and_0_0_0 (or plaintext_0 key_0)))'
                sage: constraints[3]
                '(assert (= hw_qdt_and_0_0_0 (or plaintext_0 key_0 qdt_and_0_0_0)))'

            OR inherits this method unchanged: same constraints, and only the sign,
            applied by the model after solving, differs.
            """

            num_operands = self.description[1]

            if num_operands != 2:
                raise NotImplementedError(
                    f"{self.id}: quasidifferential propagation for "
                    f"{self.description[0]} is only implemented for 2 operands "
                    f"(Theorem 5.1 of Beyne & Rijmen); got {num_operands}."
                )

            word_size = self.output_bit_size

            input_bit_ids = self._generate_input_ids()
            output_bit_ids = self._generate_output_ids()

            qdt_input_bit_ids = model._qdt_input_bit_ids(self)
            qdt_output_bit_ids = [f"qdt_{bit_id}" for bit_id in output_bit_ids]

            a_ids = input_bit_ids[:word_size]
            b_ids = input_bit_ids[word_size:]
            c_ids = output_bit_ids

            u_ids = qdt_input_bit_ids[:word_size]
            v_ids = qdt_input_bit_ids[word_size:]
            w_ids = qdt_output_bit_ids

            weight_bit_ids = [f"hw_qdt_{self.id}_{i}" for i in range(word_size)]

            constraints = []

            for i in range(word_size):

                a, b, c = a_ids[i], b_ids[i], c_ids[i]
                u, v, w = u_ids[i], v_ids[i], w_ids[i]

                validity_1 = smt_utils.smt_implies(c, smt_utils.smt_or([a, b]))
                constraints.append(smt_utils.smt_assert(validity_1))

                validity_2 = smt_utils.smt_implies(
                    smt_utils.smt_or([u, v]),
                    smt_utils.smt_or([a, b, w]),
                )
                constraints.append(smt_utils.smt_assert(validity_2))

                validity_3 = smt_utils.smt_equivalent(
                    [
                        smt_utils.smt_xor(
                            [
                                smt_utils.smt_and([a, u]),
                                smt_utils.smt_and([b, v]),
                            ]
                        ),
                        smt_utils.smt_and([c, w]),
                    ]
                )
                constraints.append(smt_utils.smt_assert(validity_3))

                weight_definition = smt_utils.smt_equivalent(
                    [
                        weight_bit_ids[i],
                        smt_utils.smt_or([a, b, w]),
                    ]
                )
                constraints.append(smt_utils.smt_assert(weight_definition))

            variables = output_bit_ids + qdt_output_bit_ids + weight_bit_ids

            return (
                variables,
                constraints,
            )

    def sat_xor_quasidifferential_propagation_constraints(self, model):
        """
        Return the variables and clauses of a bitwise AND or OR for the SAT XOR quasidifferential model.

        Each bit ``(a, b -> c; u, v, w)`` follows Theorem 5.1 of [BR2022]_, with local weight ``a or b or w``: see
        ``and_quasidifferential_bit_relation``. Its clauses are the relation minimized with Espresso. OR has the same
        conditions and weight as AND; only its sign differs, and ``compute_trail_sign`` applies it. Only 2 operands
        are supported.

        INPUT:

        - ``model`` -- **model object**; a ``SatXorQuasidifferentialModel`` instance

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: simon = SimonBlockCipher(number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(simon)
            sage: variables, clauses = simon.component_from_id('and_0_4').sat_xor_quasidifferential_propagation_constraints(sat)
            sage: variables[32]
            'hw_qdt_and_0_4_0'
        """
        num_operands = self.description[1]
        if num_operands != 2:
            raise NotImplementedError(
                f"{self.id}: quasidifferential propagation for "
                f"{self.description[0]} is only implemented for 2 operands "
                f"(Theorem 5.1 of Beyne & Rijmen); got {num_operands}."
            )
        word_size = self.output_bit_size
        input_bit_ids = self._generate_input_ids()
        output_bit_ids = self._generate_output_ids()
        qdt_input_bit_ids = model._qdt_input_bit_ids(self)
        qdt_output_bit_ids = [f"qdt_{bit_id}" for bit_id in output_bit_ids]
        weight_bit_ids = [f"hw_qdt_{self.id}_{i}" for i in range(word_size)]
        template = cnf_template_from_predicate(7, and_quasidifferential_bit_relation)
        constraints = []
        for i in range(word_size):
            bit_ids = (
                input_bit_ids[i],
                input_bit_ids[word_size + i],
                output_bit_ids[i],
                qdt_input_bit_ids[i],
                qdt_input_bit_ids[word_size + i],
                qdt_output_bit_ids[i],
                weight_bit_ids[i],
            )
            constraints.extend(instantiate_template(template, bit_ids))

        return output_bit_ids + qdt_output_bit_ids + weight_bit_ids, constraints
