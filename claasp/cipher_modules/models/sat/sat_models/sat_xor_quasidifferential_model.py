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
from collections import defaultdict
from fractions import Fraction

from claasp.cipher_modules.models.sat import solvers
from claasp.cipher_modules.models.sat.sat_trail_search_model import SatTrailSearchModel
from claasp.cipher_modules.models.sat.utils import utils as sat_utils
from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import cnf_xor_chain, value_literals
from claasp.cipher_modules.models.utils import (
    get_single_key_scenario_format_for_fixed_values,
    is_satisfiable,
    set_component_solution,
)
from claasp.cipher_modules.models.xor_quasidifferential import XorQuasidifferentialMixin
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SATISFIABLE,
    SBOX,
    WORD_OPERATION,
    XOR_QUASIDIFFERENTIAL,
)


class SatXorQuasidifferentialModel(XorQuasidifferentialMixin, SatTrailSearchModel):
    """
    SAT model of the XOR quasidifferential trails of a cipher [BR2022]_.

    It is the SAT counterpart of
    :py:class:`~claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model.SmtXorQuasidifferentialModel`
    and finds the same trails: a characteristic together with a MASK on every intermediate state. Theorem, Definition
    and Equation numbers quoted in this module refer to [BR2022]_.

    Summing the signed correlation of the trails of one differential gives its probability for a FIXED key
    (Theorem 4.1), which can differ substantially from the probability averaged over all keys that a differential
    characteristic gives. The trail whose masks are all zero IS the differential characteristic, with the same
    weight, so the lowest weight found here always equals the one the differential model finds.

    The deterministic quasidifferential trails of a characteristic, those of its own weight, form a vector space, so a
    basis of d of them gives the sum of all 2^d for any key ([BNS2026]_). ``estimate_fixed_key_probability`` with
    ``use_trail_basis=True`` uses such bases and lists only the heavier trails;
    ``estimate_fixed_key_probability_distribution`` uses only the bases and returns ``{probability: share of keys}``.

    ``find_key_independent_xor_differential`` searches for a differential whose probability is the same for every
    key, checking each candidate of ``list_xor_differentials`` with ``check_xor_differential_key_dependence``.

    The weight is bounded with the sequential counter. The S-box transitions are clause templates minimized with
    Espresso, which must be on the ``PATH``.

    INPUT:

    - ``cipher`` -- **Cipher object**; the cipher to model

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
        sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
        sage: sat.cipher_id
        'speck_p32_k64_o32_r2'
    """

    default_solver_name = solvers.SOLVER_DEFAULT

    def __init__(self, cipher):
        """
        Build the model, and map once which components read each wire bit.

        INPUT:

        - ``cipher`` -- **Cipher object**; the cipher to model

        EXAMPLES:

        Bit 16 of the plaintext of Speck is read by two components, so it is a fork::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: sat._wire_consumers[('plaintext', 16)]
            [('modadd_0_1', 0), ('rot_0_3', 0)]
        """
        super().__init__(cipher, counter="sequential")
        # The QDT of each S-box, by str(description), read back to compute the sign of a solved trail.
        self.sboxes_qdt_matrices = {}

        # The input and output difference of each S-box, once a characteristic is given: {sbox_id: (a, b)}. An
        # S-box appears here only if the characteristic decides both of its differences. An S-box whose differences
        # are not decided writes out its full table.
        self.sbox_differences = {}

        # Which components read each wire bit. A consumer is recorded once per READ, not once per component: see
        # _component_wire_reads.
        self._wire_consumers = defaultdict(list)
        for component in self._cipher.all_components():
            for source_id, position, read_index in self._component_wire_reads(component):
                self._wire_consumers[(source_id, position)].append((component.id, read_index))

    def build_xor_quasidifferential_trail_model(self, weight=-1, fixed_variables=[]):
        """
        Build the SAT model of the quasidifferential trails.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); bound the total weight to at most this value. ``-1`` leaves it
          unbounded.
        - ``fixed_variables`` -- **list** (default: `[]`); DIFFERENCE constraints, built with
          ``set_fixed_variables``. Masks are fixed with the ``fixed_masks`` arguments of the searches.

        EXAMPLES:

        A wire read by two components gets one branch mask per reader, tied to the source by an XOR::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: sat.build_xor_quasidifferential_trail_model()
            sage: any('qdt_plaintext_16_to_modadd_0_1' in clause for clause in sat.model_constraints)
            True
        """
        self._variables_list = []

        if fixed_variables == []:
            fixed_variables = get_single_key_scenario_format_for_fixed_values(self._cipher)

        constraints = self.fix_variables_value_constraints(fixed_variables)

        # Work out each S-box's input and output difference from the values the caller already fixed. The S-box can
        # then leave every transition that disagrees with them out of the model, nearly all of them.
        self.sbox_differences = self._sbox_differences_from(self._known_differences(fixed_variables))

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
        operation_types = ("AND", "MODADD", "MODSUB", "NOT", "OR", "ROTATE", "SHIFT", "XOR")

        for component in self._cipher.all_components():
            operation = component.description[0]
            if component.type not in component_types or (
                component.type == WORD_OPERATION and operation not in operation_types
            ):
                print(f"{component.id} not yet implemented")
                continue
            try:
                variables, component_constraints = component.sat_xor_quasidifferential_propagation_constraints(self)
            except NotImplementedError:
                print(f"{component.id} not yet implemented")
                continue
            self._variables_list.extend(variables)
            constraints.extend(component_constraints)

        if weight != -1:
            counter_variables, weight_constraints = self.weight_constraints(weight)
            self._variables_list.extend(counter_variables)
            constraints.extend(weight_constraints)

        fork_variables, fork_constraints = self._fork_constraints()
        self._variables_list.extend(fork_variables)
        constraints.extend(fork_constraints)
        constraints.extend(self._unread_input_mask_constraints())
        constraints.extend(self._terminal_tap_mask_constraints())
        for input_id, bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            self._variables_list.extend(f"{input_id}_{position}" for position in range(bit_size))
            self._variables_list.extend(f"qdt_{input_id}_{position}" for position in range(bit_size))
        self._model_constraints = constraints

    # ------------------------------------------------------------------ #
    #  Differences the fixed values decide (solver independent)          #
    # ------------------------------------------------------------------ #

    # ------------------------------------------------------------------ #
    #  Weights                                                            #
    # ------------------------------------------------------------------ #

    def _constrain_weight_exactly(self, weight):
        """
        Turn the bound "total weight <= ``weight``" of the model into "total weight == ``weight``".

        The sequential counter of :py:class:`~claasp.cipher_modules.models.sat.sat_model.SatModel` already handles
        the edge cases: "at least all of them" fixes every indicator, and more than there are makes the model
        unsatisfiable.

        INPUT:

        - ``weight`` -- **integer**; the exact total weight

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: sat.build_xor_quasidifferential_trail_model(weight=100)
            sage: sat._constrain_weight_exactly(100)
            sage: sat._model_constraints[-2:]
            ['dummy_hw_1_false', '-dummy_hw_1_false']
        """
        self._sequential_counter_greater_or_equal(weight, "dummy_hw_1")

    # ------------------------------------------------------------------ #
    #  Wires, forks and masks                                             #
    # ------------------------------------------------------------------ #

    def _fork_constraints(self):
        """
        Return the fork variables and clauses: the source mask is the XOR of the branch masks.

        This is the dual of the XOR-of-differences rule at a join point (Theorem 3.2 on the copy map
        ``F(x) = (x, x)``).

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: variables, clauses = sat._fork_constraints()
            sage: len(variables), len(clauses)
            (272, 640)
        """
        variables = []
        constraints = []
        for (source_id, position), consumers in self._wire_consumers.items():
            if len(consumers) <= 1:
                continue
            source = f"qdt_{source_id}_{position}"
            branches = [
                self._branch_mask_id(source_id, position, consumer_id, read_index)
                for consumer_id, read_index in consumers
            ]
            variables.extend(branches)
            chain_variables, clauses = cnf_xor_chain(source, branches, f"fork_{source_id}_{position}")
            variables.extend(chain_variables)
            constraints.extend(clauses)

        return variables, constraints

    def _unread_input_mask_constraints(self):
        """
        Force to zero the mask of every cipher-input bit that no component reads.

        Such a bit does not influence the cipher, so a trail with a non-zero mask on it has correlation zero.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: clauses = sat._unread_input_mask_constraints()
            sage: len(clauses), clauses[0]
            (12, '-qdt_key_0')
        """
        constraints = []
        for input_id, bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            for position in range(bit_size):
                if not self._wire_consumers.get((input_id, position)):
                    constraints.append(f"-qdt_{input_id}_{position}")

        return constraints

    def _terminal_tap_mask_constraints(self):
        """
        Force to zero the masks of the internal output bits that no component reads.

        An unread bit is not a coordinate of the function being analyzed, and a free mask on it creates spurious
        trails. The CipherOutput is left out: its bits ARE coordinates of the output of the cipher, and their masks
        are the boundary masks of Theorem 4.1, pinned through ``fixed_masks``.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=2))
            sage: clauses = sat._terminal_tap_mask_constraints()
            sage: '-qdt_intermediate_output_0_5_0' in clauses
            True
        """
        constraints = []
        for component in self._cipher.all_components():
            if component.type == CIPHER_OUTPUT:
                continue
            constraints.extend(
                f"-qdt_{component.id}_{position}"
                for position in range(component.output_bit_size)
                if not self._wire_consumers.get((component.id, position))
            )

        return constraints

    def _bit_moving_propagation_constraints(self, component, mask_pairs):
        """
        Return the variables and clauses of a component that only moves, copies or drops bits.

        These are NOT, Permutation, Rotate and Shift. The difference goes through the component's own differential
        clauses. Each ``(output, input)`` entry of ``mask_pairs`` ties output mask bit ``output`` to input mask bit
        ``input``; an entry ``(None, input)`` forces that input mask bit to zero, because the map discards the bit.

        INPUT:

        - ``component`` -- **Component object**; a NOT, Permutation, Rotate or Shift component
        - ``mask_pairs`` -- **list**; the ``(output, input)`` position pairs tying the masks

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = RotateCipher(bit_size=2, rotation_amount=1)
            sage: sat = SatXorQuasidifferentialModel(cipher)
            sage: sat._bit_moving_propagation_constraints(cipher.component_from_id('rot_0_0'), [(0, 1), (1, 0)])[1][-4:]
            ['qdt_rot_0_0_0 -qdt_plaintext_1',
             'qdt_plaintext_1 -qdt_rot_0_0_0',
             'qdt_rot_0_0_1 -qdt_plaintext_0',
             'qdt_plaintext_0 -qdt_rot_0_0_1']
        """
        output_bit_ids, diff_constraints = component.sat_xor_differential_propagation_constraints(self)
        qdt_input_bit_ids = self._qdt_input_bit_ids(component)
        qdt_output_bit_ids = [f"qdt_{bit_id}" for bit_id in output_bit_ids]
        mask_constraints = []
        for output_position, input_position in mask_pairs:
            input_mask = qdt_input_bit_ids[input_position]
            if output_position is None:
                mask_constraints.append(f"-{input_mask}")
            else:
                mask_constraints.extend(sat_utils.cnf_equivalent([qdt_output_bit_ids[output_position], input_mask]))

        return output_bit_ids + qdt_output_bit_ids, diff_constraints + mask_constraints

    # ------------------------------------------------------------------ #
    #  Searches                                                           #
    # ------------------------------------------------------------------ #

    def find_one_xor_quasidifferential_trail(
        self, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT, options=None
    ):
        """
        Return one quasidifferential trail, of any weight.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, ``{'component_id', 'bit_positions',
          'bit_values'}`` dictionaries
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver
        - ``options`` -- **list** (default: `None`); options of the external solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SimonBlockCipher(number_of_rounds=2))
            sage: sat.find_one_xor_quasidifferential_trail()['status']
            'SATISFIABLE'
        """
        start_building_time = time.time()
        self.build_xor_quasidifferential_trail_model(fixed_variables=fixed_values)
        self._apply_fixed_masks(fixed_masks)
        end_building_time = time.time()
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name, options=options)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_quasidifferential_trail"

        return solution

    def find_one_xor_quasidifferential_trail_with_fixed_weight(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT, options=None
    ):
        """
        Return one quasidifferential trail of weight exactly ``fixed_weight``.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight of the trail
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver
        - ``options`` -- **list** (default: `None`); options of the external solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: sat.find_one_xor_quasidifferential_trail_with_fixed_weight(2)['total_weight']
            2.0
        """
        start_building_time = time.time()
        self.build_xor_quasidifferential_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        self._constrain_weight_exactly(fixed_weight)
        self._apply_fixed_masks(fixed_masks)
        end_building_time = time.time()
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name, options=options)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_quasidifferential_trail_with_fixed_weight"

        return solution

    def find_lowest_weight_xor_quasidifferential_trail(
        self,
        fixed_values=[],
        fixed_masks=None,
        solver_name=solvers.SOLVER_DEFAULT,
        options=None,
        start_weight=None,
        log=False,
    ):
        """
        Return a quasidifferential trail of the lowest weight, trying the weights in increasing order.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver
        - ``options`` -- **list** (default: `None`); options of the external solver
        - ``start_weight`` -- **integer** (default: `None`); the first weight tried, 0 if ``None``
        - ``log`` -- **boolean** (default: `False`); write the progress of the search to a log file

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=3))
            sage: sat.find_lowest_weight_xor_quasidifferential_trail()['total_weight']
            3.0
        """
        log_file_name = (
            f"{self._cipher}__sat_find_lowest_weight_xor_quasidifferential_trail_from_below__{solver_name}solver.log"
        )

        def build_model(weight):
            self.build_xor_quasidifferential_trail_model(weight=weight, fixed_variables=fixed_values)
            self._apply_fixed_masks(fixed_masks)

        solution = self._search_trail_up_from_weight(
            build_model, XOR_QUASIDIFFERENTIAL, start_weight, log_file_name, solver_name, options, log, fixed_values
        )
        solution["test_name"] = "find_lowest_weight_xor_quasidifferential_trail"

        return solution

    @staticmethod
    def _excluding_literals(variable_prefix, values, bit_len):
        """
        Return the literals, one per bit, each true when that bit differs from ``values``, difference then mask.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._excluding_literals('x', {'value': '0x2', 'mask': '0x1'}, 2)
            ['-x_0', 'x_1', 'qdt_x_0', '-qdt_x_1']
        """
        literals = []
        for prefix, value in (
            (variable_prefix, int(values["value"], 16)),
            (f"qdt_{variable_prefix}", int(values.get("mask", "0x0"), 16)),
        ):
            # Excluding a value means forcing its complement, bit by bit.
            complement = value ^ ((1 << bit_len) - 1)
            literals.extend(value_literals([f"{prefix}_{j}" for j in range(bit_len)], complement))

        return literals

    def _blocking_clause(self, solution):
        """
        Return the clause excluding ``solution`` from the next searches.

        A trail is decided by the cipher inputs and, at each non-linear component, by its output difference and
        mask and the masks it reads. Excluding those, and not the whole assignment, keeps the auxiliary variables of
        the weight counter from listing one trail many times.
        """
        operands = self._qdt_get_operands(solution)
        assignment = solution["qdt_variable_assignment"]
        for component in self._cipher.all_components():
            if self._is_nonlinear_component(component):
                operands.extend(
                    self._excluding_literals(
                        component.id, solution["components_values"][component.id], component.output_bit_size
                    )
                )
                operands.extend(
                    f"-{bit_id}" if assignment.get(bit_id, 0) else bit_id
                    for bit_id in self._qdt_input_bit_ids(component)
                )

        return " ".join(operands)

    # ------------------------------------------------------------------ #
    #  Bases of deterministic trails [BNS2026]_                           #
    # ------------------------------------------------------------------ #

    def find_deterministic_xor_quasidifferential_trail_basis(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return a basis of the deterministic quasidifferential trails of a characteristic of weight ``fixed_weight``.

        The deterministic trails of a characteristic, those of its own weight, form a vector space ([BNS2026]_).
        The characteristic is the trail with zero masks; each further solver call finds a trail outside the span of
        those already found, until none is left. The signs and key masks of the basis give one linear equation in the
        key bits per trail: the probability of the characteristic is ``2^(d - weight)`` for the keys solving them
        and 0 for the others.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight of the characteristic
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints deciding the characteristic
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, the boundary masks if ``None``
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver

        OUTPUT:

        - **dictionary**; with keys ``status``, ``characteristic``, ``trails``, ``dimension``, ``key_equations``,
          ``key_rank``, ``weak_key_fraction`` and ``probability_in_class``. ``status`` is UNSATISFIABLE if no
          characteristic of weight ``fixed_weight`` satisfies ``fixed_values`` with zero masks, which gives
          probability 0 to every key: then ``characteristic`` is ``None``, there are no trails and
          ``probability_in_class`` is 0

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(speck)
            sage: fixed_values = [set_fixed_variables('plaintext', 'equal', range(8), integer_to_bit_list(0x08, 8, 'big')),
            ....:                 set_fixed_variables('key', 'equal', range(16), (0,) * 16)]
            sage: basis = sat.find_deterministic_xor_quasidifferential_trail_basis(0, fixed_values=fixed_values)
            sage: basis['dimension'], basis['weak_key_fraction']
            (0, Fraction(1, 1))
        """
        if fixed_masks is None:
            fixed_masks = self.boundary_masks()

        self.build_xor_quasidifferential_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        self._constrain_weight_exactly(fixed_weight)
        self._apply_fixed_masks(fixed_masks)
        model = list(self._model_constraints)
        mask_ids = self._mask_ids()

        self._model_constraints = model + [f"-{mask_id}" for mask_id in mask_ids]
        characteristic = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        if not is_satisfiable(characteristic):
            return self._basis_without_characteristic()

        model += [bit if value else f"-{bit}" for bit, value in self._difference_bits(characteristic)]
        key_input_names = self._key_inputs()
        trails = []
        key_equations = []
        leading_bits = set()

        while len(leading_bits) < len(mask_ids):
            # Outside the span: zero on the leading bit of every trail found, non-zero elsewhere.
            outside_span = [f"-{mask_ids[bit]}" for bit in leading_bits]
            others = [mask_id for bit, mask_id in enumerate(mask_ids) if bit not in leading_bits]
            outside_span.append(" ".join(others))
            self._model_constraints = model + outside_span
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
            if not is_satisfiable(solution):
                break
            masks = solution["qdt_variable_assignment"]
            leading_bits.add(max(bit for bit, mask_id in enumerate(mask_ids) if masks.get(mask_id, 0)))
            record = self._trail_record(solution, key_input_names, 0)
            key_equations.append((record["key_mask"], int(record["sign"] == -1)))
            trails.append(solution)

        key_rank, solvable = self._gf2_rank(key_equations)

        return {
            "status": SATISFIABLE,
            "characteristic": characteristic,
            "trails": trails,
            "dimension": len(trails),
            "key_equations": key_equations,
            "key_rank": key_rank,
            "weak_key_fraction": Fraction(1, 2**key_rank) if solvable else Fraction(0),
            "probability_in_class": 2.0 ** (len(trails) - int(fixed_weight)) if solvable else 0.0,
        }

    def estimate_fixed_key_probability_distribution(
        self, max_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return the bases of the characteristics of a differential and its distribution ``{probability: share of keys}``.

        Only the deterministic trails of the characteristics of weight at most ``max_weight`` are counted.

        INPUT:

        - ``max_weight`` -- **integer**; the highest weight of the characteristics
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, usually the input and output
          differences
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, the boundary masks if ``None``
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(speck)
            sage: fixed_values = [set_fixed_variables('plaintext', 'equal', range(8), integer_to_bit_list(0x08, 8, 'big')),
            ....:                 set_fixed_variables('key', 'equal', range(16), (0,) * 16)]
            sage: result = sat.estimate_fixed_key_probability_distribution(0, fixed_values=fixed_values)
            sage: result['distribution']
            {1.0: Fraction(1, 1)}
        """
        if fixed_masks is None:
            fixed_masks = self.boundary_masks()
        bases = [
            self._basis_of(characteristic, fixed_masks, solver_name)
            for characteristic in self._characteristics(max_weight, fixed_values, solver_name)
        ]

        return {"bases": bases, "distribution": self.combine_deterministic_xor_quasidifferential_trail_bases(bases)}

    def _characteristics(self, max_weight, fixed_values, solver_name, limit=None):
        # Every characteristic of weight at most ``max_weight``, the trails with zero masks, or the first ``limit``.
        self.build_xor_quasidifferential_trail_model(weight=max_weight, fixed_variables=fixed_values)
        model = self._model_constraints + [f"-{mask_id}" for mask_id in self._mask_ids()]
        characteristics = []
        self._model_constraints = list(model)
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        while is_satisfiable(solution):
            characteristics.append(solution)
            if limit is not None and len(characteristics) >= limit:
                break
            model.append(self._blocking_clause(solution))
            self._model_constraints = list(model)
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        return characteristics

    def _endpoint_exclusion(self, ends):
        """
        Return the clause ruling out one differential: at least one bit of its ends differs from these.

        INPUT:

        - ``ends`` -- **list**; the ``(id, bit size, difference)`` of the ends to rule out, every cipher input and
          the output, as ``_differential_ends`` returns them

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: ends = [('plaintext', 6, 0x3f), ('key', 6, 0x00), ('cipher_output_0_6', 6, 0x00)]
            sage: literals = sat._endpoint_exclusion(ends).split()
            sage: len(literals), literals[0], literals[6], literals[-1]
            (18, '-plaintext_0', 'key_0', 'cipher_output_0_6_5')

        Ruling out 0x3f -> 0x00 under a zero key difference asks for a zero somewhere in the input difference or a
        one somewhere in the key or the output difference, which is every other differential.
        """
        literals = []
        for id_, bit_size, value in ends:
            complement = value ^ ((1 << bit_size) - 1)
            literals.extend(value_literals([f"{id_}_{position}" for position in range(bit_size)], complement))

        return " ".join(literals)

    def _characteristic_at_weight(self, weight, fixed_values, exclusions, solver_name):
        """
        Return a characteristic of exactly ``weight``, and whether that weight is above anything the cipher reaches.

        INPUT:

        - ``weight`` -- **integer**; the exact weight
        - ``fixed_values`` -- **list**; difference constraints, built with ``set_fixed_variables``
        - ``exclusions`` -- **list**; clauses ruling out the ends already seen, from ``_endpoint_exclusion``
        - ``solver_name`` -- **string**; the SAT solver

        EXAMPLES:

        The two S-boxes of one round of ToySPN1 have six weight indicators between them, so no weight above six is
        reachable::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import get_single_key_scenario_format_for_fixed_values
            sage: toyspn = ToySPN1(number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(toyspn)
            sage: fixed_values = get_single_key_scenario_format_for_fixed_values(toyspn)
            sage: characteristic, exhausted = sat._characteristic_at_weight(2, fixed_values, [], 'KISSAT_EXT')
            sage: characteristic['total_weight'], exhausted
            (2.0, False)
            sage: sat._characteristic_at_weight(7, fixed_values, [], 'KISSAT_EXT')
            (None, True)
        """
        self.build_xor_quasidifferential_trail_model(weight=weight, fixed_variables=fixed_values)
        if weight > len([variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]):
            return None, True

        # The build bounds the total weight; at weight 0 the bound is already an equality.
        if weight > 0:
            self._constrain_weight_exactly(weight)
        self._model_constraints.extend(f"-{mask_id}" for mask_id in self._mask_ids())
        self._model_constraints.extend(exclusions)
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        return (solution if is_satisfiable(solution) else None), False

    def _apply_fixed_masks(self, fixed_masks):
        self._model_constraints.extend(self._build_fixed_mask_constraints(fixed_masks or []))

    def _solutions_at_weight(
        self,
        weight,
        fixed_values,
        fixed_masks,
        solver_name,
        max_trails_per_weight,
        timeout_per_weight,
        suggest_basis=False,
    ):
        """
        Return every trail of weight exactly ``weight``, and whether the listing stopped early.
        """
        start_building_time = time.time()
        self.build_xor_quasidifferential_trail_model(weight=weight, fixed_variables=fixed_values)
        self._constrain_weight_exactly(weight)
        self._apply_fixed_masks(fixed_masks)
        building_time = time.time() - start_building_time
        mask_ids = self._mask_ids()
        trails_per_characteristic = {}
        solutions = []
        started_at = time.time()
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        while is_satisfiable(solution):
            solution["building_time_seconds"] = building_time
            solutions.append(solution)
            if suggest_basis and self._count_trail_and_hint(solution, weight, mask_ids, trails_per_characteristic):
                suggest_basis = False
            if max_trails_per_weight is not None and len(solutions) >= max_trails_per_weight:
                return solutions, True
            if timeout_per_weight is not None and time.time() - started_at >= timeout_per_weight:
                return solutions, True
            self._model_constraints.append(self._blocking_clause(solution))
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        return solutions, False

    def _build_fixed_mask_constraints(self, fixed_masks):
        """
        Return the unit clauses of the mask constraints ``fixed_masks``.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: sat._build_fixed_mask_constraints([{'component_id': 'plaintext', 'bit_positions': [0, 1], 'bit_values': [1, 0]}])
            ['qdt_plaintext_0', '-qdt_plaintext_1']
        """
        constraints = []
        for entry in fixed_masks:
            for position, value in zip(entry["bit_positions"], entry["bit_values"]):
                variable_name = f"qdt_{entry['component_id']}_{position}"
                constraints.append(variable_name if value else f"-{variable_name}")

        return constraints

    # ------------------------------------------------------------------ #
    #  Solving and parsing                                                #
    # ------------------------------------------------------------------ #

    def solve(
        self, model_type, solver_name=solvers.SOLVER_DEFAULT, options=None, allow_unknown=False, timeout_in_seconds=None
    ):
        """
        Solve the model, and keep in the solution the whole assignment, under ``qdt_variable_assignment``.

        The masks of the branches of the forked wires are not component outputs, so the sign computation and the
        blocking clauses read them from that assignment.

        INPUT:

        - ``model_type`` -- **string**; the model type, ``XOR_QUASIDIFFERENTIAL``
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver
        - ``options`` -- **list** (default: `None`); options of the external solver
        - ``allow_unknown`` -- **boolean** (default: `False`); return an inconclusive answer instead of raising
        - ``timeout_in_seconds`` -- **number** (default: `None`); cut the external solver off after this time

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.name_mappings import XOR_QUASIDIFFERENTIAL
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: sat.build_xor_quasidifferential_trail_model(weight=2)
            sage: solution = sat.solve(XOR_QUASIDIFFERENTIAL)
            sage: 'qdt_plaintext_16_to_modadd_0_1' in solution['qdt_variable_assignment']
            True
        """
        self._variable2value = {}
        solution = super().solve(
            model_type,
            solver_name=solver_name,
            options=options,
            allow_unknown=allow_unknown,
            timeout_in_seconds=timeout_in_seconds,
        )
        if solution["status"] == SATISFIABLE:
            solution["qdt_variable_assignment"] = dict(self._variable2value)
        else:
            solution["qdt_variable_assignment"] = {}

        return solution

    def _parse_solver_output(self, variable2value):
        self._variable2value = variable2value
        out_suffix = ""
        components_solutions = self._get_cipher_inputs_components_solutions(out_suffix, variable2value)
        for input_id, bit_len in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            if input_id in components_solutions:
                components_solutions[input_id]["mask"] = self._mask_hex_value(input_id, bit_len, variable2value)

        total_weight = 0
        for component in self._cipher.all_components():
            hex_value = self._get_component_hex_value(component, out_suffix, variable2value)
            weight = self.calculate_component_weight(component, out_suffix, variable2value)
            component_solution = set_component_solution(hex_value, weight)
            component_solution["mask"] = self._mask_hex_value(component.id, component.output_bit_size, variable2value)
            components_solutions[f"{component.id}{out_suffix}"] = component_solution
            total_weight += weight

        return components_solutions, total_weight

    # ------------------------------------------------------------------ #
    #  Trail sign (post-processing of a solved trail)                     #
    # ------------------------------------------------------------------ #
    #
    # The search finds trails and their WEIGHT (-log2|correlation|). The SIGN of the correlation is computed after
    # solving, from the solved differences and masks. Per Definition 4.1 the correlation of a trail is the PRODUCT of
    # the local coefficients of its components, so the sign is the product of their local signs. Only SBOX, AND, OR,
    # MODADD, MODSUB, NOT and CONSTANT contribute a sign other than +1.
