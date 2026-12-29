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

from claasp.cipher_modules.models.smt import solvers
from claasp.cipher_modules.models.smt.smt_model import SmtModel
from claasp.cipher_modules.models.smt.utils import constants, utils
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


class SmtXorQuasidifferentialModel(XorQuasidifferentialMixin, SmtModel):
    """
    SMT model of the XOR quasidifferential trails of a cipher [BR2022]_.

    Theorem, Definition and Equation numbers quoted in this module refer to [BR2022]_.

    Where ``SmtXorDifferentialModel`` searches differential characteristics, and so reports a
    probability averaged over all keys, this model searches quasidifferential trails: a
    characteristic together with a MASK on every intermediate state. Summing the signed correlation
    of the trails of one differential gives its probability for a FIXED key (Theorem 4.1), which can
    differ substantially from the average.

    The trail whose masks are all zero IS the differential characteristic, with the same weight, so
    the lowest weight found here always equals the one the differential model finds.

    The deterministic quasidifferential trails of a characteristic, those of its own weight, form a
    vector space, so a basis of d of them gives the sum of all 2^d for any key ([BNS2026]_).
    ``estimate_fixed_key_probability`` with ``use_trail_basis=True`` uses such bases and lists only
    the heavier trails; ``estimate_fixed_key_probability_distribution`` uses only the bases and
    returns ``{probability: share of keys}``.

    Those methods answer about a differential the caller already has.
    ``find_key_independent_xor_differential`` goes the other way: it searches the cipher for a
    differential whose probability is the same for every key, checking each candidate of
    ``list_xor_differentials`` as soon as it is found and stopping at the first independent one. A
    differential is a pair of differences and its probability is the sum over every characteristic
    joining them, so ``check_xor_differential_key_dependence`` decides over that whole cluster by
    default and over one characteristic only when asked to.

    INPUT:

    - ``cipher`` -- **Cipher object**; the cipher to model
    - ``counter`` -- **string** (default: `sequential`); the weight counter to use. ``"parallel"``
      is not supported, as in ``SmtXorDifferentialModel``.

    EXAMPLES::

        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
        sage: speck = SpeckBlockCipher(number_of_rounds=2)
        sage: smt = SmtXorQuasidifferentialModel(speck)
        sage: smt.cipher_id
        'speck_p32_k64_o32_r2'
    """

    default_solver_name = solvers.SOLVER_DEFAULT

    def __init__(self, cipher, counter="sequential"):
        """
        Build the model, and map once which components read each wire bit.

        INPUT:

        - ``cipher`` -- **Cipher object**; the cipher to model
        - ``counter`` -- **string** (default: `sequential`); the weight counter to use

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))

        Bit 16 of the plaintext is read by two components, so it is a fork:

            sage: smt._wire_consumers[('plaintext', 16)]
            [('modadd_0_1', 0), ('rot_0_3', 0)]
        """
        super().__init__(cipher, counter)
        self.sboxes_qdt_templates = {}
        self.sboxes_qdt_matrices = {}

        # The input and output difference of each S-box, once a characteristic is given: {sbox_id:
        # (a, b)}. An S-box appears here only if the characteristic decides both of its differences.
        # An S-box whose differences are not decided is left out, and writes out its full table.
        self.sbox_differences = {}

        # Which components read each wire bit. A consumer is recorded
        # once per READ, not once per component: see _component_wire_reads.
        self._wire_consumers = defaultdict(list)

        for component in cipher.all_components():
            for source_id, position, read_index in self._component_wire_reads(component):
                self._wire_consumers[(source_id, position)].append((component.id, read_index))

    def build_xor_quasidifferential_trail_model(self, weight=-1, fixed_variables=[]):
        """
        Build the SMT model of the quasidifferential trails.

        INPUT:

        - ``weight`` -- **integer** (default: `-1`); bound the total weight to at most this value.
          ``-1`` leaves it unbounded.
        - ``fixed_variables`` -- **list** (default: `[]`); DIFFERENCE constraints, built with
          ``set_fixed_variables``. Masks cannot be fixed this way: see
          ``estimate_fixed_key_probability``.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=2)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: smt.build_xor_quasidifferential_trail_model()
            sage: smt.model_constraints[0]
            '(set-option :print-success false)'

        A wire read by two components gets one branch mask per reader, tied to the source by an XOR:

            sage: any('qdt_plaintext_16_to_modadd_0_1' in constraint
            ....:     for constraint in smt.model_constraints)
            True
        """
        self._variables_list = []

        if fixed_variables == []:
            fixed_variables = get_single_key_scenario_format_for_fixed_values(self._cipher)

        constraints = self.fix_variables_value_constraints(fixed_variables)

        # Work out each S-box's input and output difference from the values the caller already
        # fixed. The S-box can then leave every transition that disagrees with them out of the
        # model, nearly all of them, instead of writing them down for the solver to rule out one by
        # one.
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
                variables, component_constraints = component.smt_xor_quasidifferential_propagation_constraints(self)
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
        self._variables_list.extend(self.cipher_input_variables())
        self._variables_list.extend(f"qdt_{variable_name}" for variable_name in self.cipher_input_variables())
        self._declarations_builder()
        self._model_constraints = constants.MODEL_PREFIX + self._declarations + constraints + constants.MODEL_SUFFIX

    def _qdt_weight_constraints(self, weight_variables, weight):
        """
        Thermometer encoding of ``weight``: the first ``weight`` indicators true, the others false.

        INPUT:

        - ``weight_variables`` -- **list**; the local weight indicators of a component
        - ``weight`` -- **integer**; the local weight to encode

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._qdt_weight_constraints(['hw_0', 'hw_1', 'hw_2'], 2)
            ['hw_0', 'hw_1', '(not hw_2)']
        """
        return [variable if i < weight else utils.smt_not(variable) for i, variable in enumerate(weight_variables)]

    @staticmethod
    def get_qdt_transitions(weights):
        """
        Flatten a QDT weight table into explicit transitions.

        INPUT:

        - ``weights`` -- **dictionary**; a weight table, as built by ``generate_weight_tables``:
          ``weights[(b, a)][weight_loss]`` is the list of the ``(v, u)`` mask pairs of the
          differential ``a -> b`` having that weight loss. A differential mapping to ``None`` has a
          coefficient that is not a power of two and yields no transition

        OUTPUT:

        - **list**; one dictionary per transition, with keys ``"a"``, ``"u"``, ``"b"``, ``"v"`` and
          ``"weight"``

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: weights = {(0x2, 0x1): {1: [(0x3, 0x4)]}, (0x5, 0x1): None}
            sage: SmtXorQuasidifferentialModel.get_qdt_transitions(weights)
            [{'a': 1, 'b': 2, 'u': 4, 'v': 3, 'weight': 1}]
        """
        transitions = []

        for (b, a), weight_dict in weights.items():
            if weight_dict is None:
                continue

            for weight_loss, mask_pairs in weight_dict.items():
                for v, u in mask_pairs:
                    transitions.append({"a": a, "u": u, "b": b, "v": v, "weight": weight_loss})

        return transitions

    def _fork_constraints(self):
        """
        Return the fork constraints: the source mask is the XOR of the branch masks.

        This is the dual of the XOR-of-differences rule at a join point.

        Verified against Equation (4) on the copy map F(x) = (x, x): over all 3-bit combinations,
        512 transitions have a nonzero coefficient, and ALL of them satisfy u = v1 xor v2, while
        only 8 satisfy u = v1 = v2. Sharing one variable among consumers -- which is what the plain
        qdt_ naming does -- imposes the latter, a constraint 64 times too strong.

        Forks are the normal structure of a cipher, not an edge case: Speck has 96 forked wires at
        two rounds and 320 at six, RECTANGLE 172 at a single round.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: variables, constraints = smt._fork_constraints()
            sage: len(constraints), len(variables)
            (96, 256)
            sage: constraints[0]
            '(assert (= qdt_plaintext_16 (xor qdt_plaintext_16_to_modadd_0_1 qdt_plaintext_16_to_rot_0_3)))'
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
            equation = utils.smt_equivalent([source, utils.smt_xor(branches)])
            constraints.append(utils.smt_assert(equation))

        return variables, constraints

    def _unread_input_mask_constraints(self):
        """
        Force to zero the mask of every cipher-input bit that no component reads.

        Such a bit does not influence the cipher, so a trail carrying a non-zero mask on it has
        correlation zero -- it is not a trail. Leaving the variable free is also expensive: nothing
        in the model constrains it, yet ``_qdt_get_operands`` puts every primary-input mask bit into
        the blocking clause, so each of its 2^k assignments would be enumerated as a distinct trail
        and summed again by ``estimate_fixed_key_probability``. Speck 8/16 at one round has 12 such
        bits, Speck 32/64 at two rounds has 32.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: constraints = SmtXorQuasidifferentialModel(speck)._unread_input_mask_constraints()
            sage: len(constraints), constraints[0]
            (12, '(assert (not qdt_key_0))')
        """
        constraints = []

        for input_id, bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            for position in range(bit_size):
                if self._wire_consumers.get((input_id, position)):
                    continue

                constraints.append(utils.smt_assert(utils.smt_not(f"qdt_{input_id}_{position}")))

        return constraints

    def _terminal_tap_mask_constraints(self):
        """
        Force to zero masks of internal output bits that no component reads.

        This applies bit by bit, including partly consumed key-state outputs and
        ordinary internal components. An unread bit is not a coordinate of the
        function being analyzed. Allowing its mask to remain free creates
        spurious key masks and can make a signed probability sum exceed one.

        An entirely unread IntermediateOutput is an observation point -- it exposes a wire without consuming it -- and is
        not a coordinate of the function the trail describes. Theorem 3.2's copy rule still hands it
        a fork branch, though (the source mask is the XOR of ALL branches), and leaving that branch
        free lets the solver push arbitrary mask into the tap, decoupling a producer's
        Theorem-constrained output mask from what the next round reads. On 2-round Speck that admits
        a spurious weight-2 trail whose sign cancels the genuine one, turning a fixed-key
        probability of 2^-2 into 0.

        CipherOutput is deliberately NOT included: its bits ARE coordinates of the cipher's output
        -- in Speck the round output is read by the next round AND exposed, a genuine fan-out -- and
        their masks are the boundary masks of Theorem 4.1, which the caller pins through
        ``fixed_masks``. An IntermediateOutput that some component does read is likewise a real wire
        in the data path and keeps a free mask.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: constraints = SmtXorQuasidifferentialModel(speck)._terminal_tap_mask_constraints()
            sage: len(constraints), constraints[0]
            (4, '(assert (not qdt_intermediate_output_0_5_0))')
        """
        constraints = []

        for component in self._cipher.all_components():
            if component.type == CIPHER_OUTPUT:
                continue
            constraints.extend(
                utils.smt_assert(utils.smt_not(f"qdt_{component.id}_{position}"))
                for position in range(component.output_bit_size)
                if not self._wire_consumers.get((component.id, position))
            )

        return constraints

    def _bit_moving_propagation_constraints(self, component, mask_pairs):
        """
        Return the constraints of a component that only moves, copies or drops bits.

        These are NOT, Permutation, Rotate and Shift.

        The difference goes through the component's own differential constraints. On the mask side,
        each ``(output, input)`` entry of ``mask_pairs`` ties output mask bit ``output`` to input
        mask bit ``input``; an entry ``(None, input)`` forces that input mask bit to zero, because
        the map discards the bit. Entries are emitted in the order given.

        INPUT:

        - ``component`` -- **Component object**; a NOT, Permutation, Rotate or Shift component
        - ``mask_pairs`` -- **list**; the ``(output, input)`` position pairs tying the masks

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = RotateCipher(bit_size=2, rotation_amount=1)
            sage: rotate = cipher.component_from_id('rot_0_0')
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: variables, constraints = smt._bit_moving_propagation_constraints(rotate, [(0, 1), (1, 0)])
            sage: constraints
            ['(assert (= rot_0_0_0 plaintext_1))',
             '(assert (= rot_0_0_1 plaintext_0))',
             '(assert (= qdt_rot_0_0_0 qdt_plaintext_1))',
             '(assert (= qdt_rot_0_0_1 qdt_plaintext_0))']

        An input bit the map discards gets a zero mask:

            sage: smt._bit_moving_propagation_constraints(rotate, [(0, 1), (None, 0)])[1][-1]
            '(assert (not qdt_plaintext_0))'
        """
        output_bit_ids, diff_constraints = component.smt_xor_differential_propagation_constraints(self)
        qdt_input_bit_ids = self._qdt_input_bit_ids(component)
        qdt_output_bit_ids = [f"qdt_{bit_id}" for bit_id in output_bit_ids]
        mask_constraints = []

        for output_position, input_position in mask_pairs:
            input_mask = qdt_input_bit_ids[input_position]

            if output_position is None:
                mask_constraints.append(utils.smt_assert(utils.smt_not(input_mask)))
            else:
                equation = utils.smt_equivalent([qdt_output_bit_ids[output_position], input_mask])
                mask_constraints.append(utils.smt_assert(equation))

        return output_bit_ids + qdt_output_bit_ids, diff_constraints + mask_constraints

    def _constrain_weight_exactly(self, weight):
        """
        Turn the bound on the total weight into an equality.

        The "total weight <= weight" bound that ``weight_constraints`` imposes becomes "total weight
        == weight", for any weight, including the two the sequential counter cannot express.

        ``_sequential_counter_greater_or_equal`` rewrites "at least w" as "at most n - w" over the
        negated indicators, so w == n makes its inner dimension zero and it raises ``IndexError`` --
        which is reachable through the public API: on 8-bit Speck at one round the model has few
        enough ``hw_`` indicators that asking for weight 4 crashes. Both edge cases have an exact,
        cheap encoding:

        - ``weight == n``: "at least all of them" is just all of them;
        - ``weight > n``: no assignment has that weight, so the model is unsatisfiable and should
          say so rather than raise.

        INPUT:

        - ``weight`` -- **integer**; the exact total weight

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.smt.utils import constants
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=1)
            sage: len([variable for variable in smt._variables_list if variable.startswith('hw_')])
            4

        Asking for more weight than there are indicators makes the model unsatisfiable instead of
        raising:

            sage: smt._constrain_weight_exactly(5)
            sage: smt._model_constraints[-len(constants.MODEL_SUFFIX) - 1]
            '(assert false)'
        """
        hw_list = [variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]

        if weight > len(hw_list):
            extra = [utils.smt_assert("false")]
        elif weight == len(hw_list):
            extra = [utils.smt_assert(variable_id) for variable_id in hw_list]
        else:
            if self._counter == self._sequential_counter:
                self._sequential_counter_greater_or_equal(weight, "dummy_hw_1")
            return

        self._model_constraints = (
            self._model_constraints[: -len(constants.MODEL_SUFFIX)] + extra + constants.MODEL_SUFFIX
        )

    def find_one_xor_quasidifferential_trail(
        self, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Find one XOR quasidifferential trail.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables``
          method
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, which ``fixed_values``
          cannot express, in the format described in ``estimate_fixed_key_probability``; see
          ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: trail = smt.find_one_xor_quasidifferential_trail()
            sage: trail['total_weight'] >= 0
            True

        Every component reports a mask next to its difference:

            sage: 'mask' in trail['components_values']['cipher_output_0_6']
            True
        """
        start_building_time = time.time()
        self.build_xor_quasidifferential_trail_model(fixed_variables=fixed_values)
        self._apply_fixed_masks(fixed_masks)
        end_building_time = time.time()
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_quasidifferential_trail"
        return solution

    def find_one_xor_quasidifferential_trail_with_fixed_weight(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Find one XOR quasidifferential trail with a fixed total weight loss.

        INPUT:

        - ``fixed_weight`` -- **integer**; the total weight of the trail
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables``
          method
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, which ``fixed_values``
          cannot express, in the format described in ``estimate_fixed_key_probability``; see
          ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: trail = smt.find_one_xor_quasidifferential_trail_with_fixed_weight(3)
            sage: trail['total_weight']
            3.0
        """
        start_building_time = time.time()
        self.build_xor_quasidifferential_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        self._constrain_weight_exactly(fixed_weight)
        self._apply_fixed_masks(fixed_masks)
        end_building_time = time.time()
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        solution["building_time_seconds"] = end_building_time - start_building_time
        solution["test_name"] = "find_one_xor_quasidifferential_trail_with_fixed_weight"
        return solution

    def find_lowest_weight_xor_quasidifferential_trail(
        self, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return a quasidifferential trail with the lowest total weight loss.

        Mirrors SmtXorDifferentialModel.find_lowest_weight_xor_differential_trail: increases the
        weight bound from 0 until a solution is found.

        INPUT:

        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables``
          method
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, which ``fixed_values``
          cannot express, in the format described in ``estimate_fixed_key_probability``; see
          ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=5)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: trail = smt.find_lowest_weight_xor_quasidifferential_trail()
            sage: trail['total_weight']
            9.0

        This is the weight ``SmtXorDifferentialModel`` reports for the same cipher, and it must be:
        the lowest-weight trail is the one with all masks zero, which is the differential
        characteristic itself.
        """
        current_weight = 0
        start_building_time = time.time()
        self.build_xor_quasidifferential_trail_model(weight=current_weight, fixed_variables=fixed_values)
        self._apply_fixed_masks(fixed_masks)
        end_building_time = time.time()
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        solution["building_time_seconds"] = end_building_time - start_building_time
        total_time = solution["solving_time_seconds"]
        max_memory = solution["memory_megabytes"]

        while not is_satisfiable(solution):
            current_weight += 1
            start_building_time = time.time()
            self.build_xor_quasidifferential_trail_model(weight=current_weight, fixed_variables=fixed_values)
            self._apply_fixed_masks(fixed_masks)
            end_building_time = time.time()
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
            solution["building_time_seconds"] = end_building_time - start_building_time
            total_time += solution["solving_time_seconds"]
            max_memory = max((max_memory, solution["memory_megabytes"]))

        solution["solving_time_seconds"] = total_time
        solution["memory_megabytes"] = max_memory
        solution["test_name"] = "find_lowest_weight_xor_quasidifferential_trail"
        return solution

    @staticmethod
    def _excluding_literals(variable_prefix, values, bit_len):
        """
        Return the blocking-clause literals that exclude a difference and a mask.

        They exclude the difference and the mask recorded in ``values`` on the ``bit_len`` bits
        named ``<variable_prefix>_<j>`` and ``qdt_<variable_prefix>_<j>``, most significant bit
        first.

        INPUT:

        - ``variable_prefix`` -- **string**; the id whose bits are named
        - ``values`` -- **dictionary**; a component solution, with a ``value`` and, optionally, a
          ``mask`` entry
        - ``bit_len`` -- **integer**; the bit size of ``variable_prefix``

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._excluding_literals('x', {'value': '0x2', 'mask': '0x1'}, 2)
            ['(not x_0)', 'x_1', 'qdt_x_0', '(not qdt_x_1)']
        """
        literals = []

        for prefix, value in (
            (variable_prefix, int(values["value"], 16)),
            (f"qdt_{variable_prefix}", int(values.get("mask", "0x0"), 16)),
        ):
            # Excluding a value means forcing its complement, bit by bit.
            complement = value ^ ((1 << bit_len) - 1)
            literals.extend(
                SmtXorQuasidifferentialModel._value_literals([f"{prefix}_{j}" for j in range(bit_len)], complement)
            )

        return literals

    @staticmethod
    def _value_literals(bit_ids, value):
        """
        Return the literals forcing ``bit_ids`` to spell ``value``, most significant bit first.

        INPUT:

        - ``bit_ids`` -- **list**; the variable names, most significant bit first
        - ``value`` -- **integer**; the value to spell

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._value_literals(['x_0', 'x_1', 'x_2'], 5)
            ['x_0', '(not x_1)', 'x_2']
        """
        size = len(bit_ids)
        return [
            bit_id if (value >> (size - 1 - index)) & 1 else utils.smt_not(bit_id)
            for index, bit_id in enumerate(bit_ids)
        ]

    def _blocking_clause_operands(self, solution):
        """
        Return the literals of a blocking clause excluding exactly the trail in ``solution``.

        They are the primary input boundary (difference AND mask, via ``_qdt_get_operands``), every
        nonlinear component's own difference and mask, and the masks on its inputs.

        The differences follow forwards from the inputs and the outputs of the nonlinear components.
        The masks follow backwards, from the consumers of each wire: a linear component's input mask
        from its output mask, a forked wire's mask from the masks of its branches, a nonlinear
        component's input masks from nothing, since they are free. Without them, two trails that
        differ only in how the masks of a forked wire are split between its consumers would be
        taken for one: in Simon, where both operands of the bitwise-and are rotations of the same
        word, every trail whose operand masks cancel on that word would be lost.

        INPUT:

        - ``solution`` -- **dictionary**; a solution returned by ``solve``

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: len(smt._blocking_clause_operands(solution))
            64

        The 48 literals of the primary inputs, plus difference and mask of the one 4-bit modular
        addition and the masks of its two 4-bit inputs.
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
                    utils.smt_not(bit_id) if assignment.get(bit_id, False) else bit_id
                    for bit_id in self._qdt_input_bit_ids(component)
                )

        return operands

    def find_deterministic_xor_quasidifferential_trail_basis(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return a basis of the deterministic trails of one characteristic, and its weak-key class.

        The deterministic trails, those of the characteristic's own weight w, form a vector space,
        so a basis of d of them stands for all 2^d ([BR2022]_, Theorem 4.2 (1); [BNS2026]_,
        Section 3.1). It costs d + 2 solver calls (the characteristic, d trails, a last empty one):
        each new trail has a zero mask on the leading bit of every trail found so far and a
        non-zero mask elsewhere, so it lies outside their span, and none is left exactly when the
        span is complete.

        A basis trail with key mask m and sign s gives the key equation m . k = 1 if s = -1, else 0.
        For keys solving every equation the 2^d trails add up to 2^(d - w), an estimate of the
        characteristic's probability since heavier trails are left out; for every other key they
        cancel and the probability is exactly zero ([BR2022]_, Theorem 4.2 (2)). The differences
        come from the trail with all masks zero, so the basis belongs to that one characteristic.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight of the characteristic (above it the trails are
          not a vector space)
        - ``fixed_values`` -- **list** (default: `[]`); the differences of the characteristic, built
          with ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); the boundary masks, which must be zero; with
          ``None`` they come from ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        Returns a dict with:

        - ``"status"``: SATISFIABLE, or UNSATISFIABLE if no characteristic of weight ``fixed_weight``
          satisfies ``fixed_values`` with zero masks, which gives probability 0 to every key: then
          ``"characteristic"`` is ``None``, there are no trails and ``"probability_in_class"`` is 0;
        - ``"characteristic"``: the trail with all masks zero;
        - ``"trails"``: the basis, one solution per trail;
        - ``"dimension"``: d, the number of basis trails;
        - ``"key_equations"``: one ``(key_mask, value)`` pair per basis trail;
        - ``"key_rank"``: the rank of the key equations;
        - ``"weak_key_fraction"``: the share of keys solving them, 2^-key_rank, or 0 if no key does;
        - ``"probability_in_class"``: 2^(d - w) for those keys, or 0 if no key solves them.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT
            sage: toyspn = ToySPN1(number_of_rounds=2)
            sage: differences = {INPUT_PLAINTEXT: 0x09, 'intermediate_output_0_5': 0x3d, 'cipher_output_1_6': 0x29}
            sage: fixed_values = [set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6)] + [
            ....:     set_fixed_variables(component_id, 'equal', range(6), integer_to_bit_list(difference, 6, 'big'))
            ....:     for component_id, difference in differences.items()]
            sage: smt = SmtXorQuasidifferentialModel(toyspn)
            sage: basis = smt.find_deterministic_xor_quasidifferential_trail_basis(8, fixed_values=fixed_values)
            sage: basis['dimension'], basis['key_rank'], basis['weak_key_fraction'], basis['probability_in_class']
            (3, 3, Fraction(1, 8), 0.03125)

        The 2^3 trails of this weight-8 characteristic come from 5 solver calls, and give 2^-5 to one
        key in 8 and 0 to the others.
        """
        if fixed_masks is None:
            fixed_masks = self.boundary_masks()

        self.build_xor_quasidifferential_trail_model(weight=fixed_weight, fixed_variables=fixed_values)
        self._constrain_weight_exactly(fixed_weight)
        self._apply_fixed_masks(fixed_masks)
        model = self._model_constraints[: -len(constants.MODEL_SUFFIX)]
        mask_ids = self._mask_ids()

        self._model_constraints = (
            model + [utils.smt_assert(utils.smt_not(mask_id)) for mask_id in mask_ids] + constants.MODEL_SUFFIX
        )
        characteristic = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        if not is_satisfiable(characteristic):
            return self._basis_without_characteristic()

        model += [
            utils.smt_assert(bit if value else utils.smt_not(bit))
            for bit, value in self._difference_bits(characteristic)
        ]

        key_input_names = self._key_inputs()
        trails = []
        key_equations = []
        leading_bits = set()

        while len(leading_bits) < len(mask_ids):
            outside_span = [utils.smt_assert(utils.smt_not(mask_ids[bit])) for bit in leading_bits]
            others = [mask_id for bit, mask_id in enumerate(mask_ids) if bit not in leading_bits]
            outside_span.append(utils.smt_assert(utils.smt_or(others)))
            self._model_constraints = model + outside_span + constants.MODEL_SUFFIX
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
        Return how the fixed-key probability of a differential spreads over the keys ([BNS2026]_).

        Each characteristic of weight at most ``max_weight`` gets a basis of its deterministic trails
        (``find_deterministic_xor_quasidifferential_trail_basis``), and their weak-key classes are
        joined by ``combine_deterministic_xor_quasidifferential_trail_bases``, at a cost of
        2^(number of characteristics). Heavier trails are left out, so this is an estimate, and a
        probability 0 means 0 from the characteristics found. For one key with the heavier trails
        too, use ``estimate_fixed_key_probability``.

        INPUT:

        - ``max_weight`` -- **integer**; the highest weight of a characteristic
        - ``fixed_values`` -- **list** (default: `[]`); the differential, built with
          ``set_fixed_variables``: the input and output differences, and the key difference
        - ``fixed_masks`` -- **list** (default: `None`); the boundary masks, which must be zero; with
          ``None`` they come from ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        Returns a dict with:

        - ``"bases"``: the result of ``find_deterministic_xor_quasidifferential_trail_basis`` for
          each characteristic;
        - ``"distribution"``: a dict from each probability to the share of keys that get it.

        EXAMPLES:

        The differential 0x09 -> 0x29 over two rounds of ToySPN1 has four characteristics of weight
        8, each worth 2^-5 to its own eighth of the keys::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT
            sage: toyspn = ToySPN1(number_of_rounds=2)
            sage: fixed_values = [
            ....:     set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6),
            ....:     set_fixed_variables(INPUT_PLAINTEXT, 'equal', range(6), integer_to_bit_list(0x09, 6, 'big')),
            ....:     set_fixed_variables('cipher_output_1_6', 'equal', range(6), integer_to_bit_list(0x29, 6, 'big'))]
            sage: smt = SmtXorQuasidifferentialModel(toyspn)
            sage: result = smt.estimate_fixed_key_probability_distribution(8, fixed_values=fixed_values)
            sage: [(basis['dimension'], basis['weak_key_fraction']) for basis in result['bases']]
            [(3, Fraction(1, 8)), (3, Fraction(1, 8)), (3, Fraction(1, 8)), (3, Fraction(1, 8))]
            sage: result['distribution']
            {0.0: Fraction(23, 32), 0.03125: Fraction(1, 8), 0.0625: Fraction(1, 8), 0.125: Fraction(1, 32)}

        Counting over all 64 plaintexts for each of the 64 keys gives the same distribution, while
        the average over the keys is 4 * 2^-8 = 2^-6 for this differential.

        The estimate is not always exact. Over three rounds, 0x04 -> 0x14 has one characteristic of
        weight 6 with d = 1, so the basis gives 2^-5 to the 32 keys of its class. Counting gives 0
        to 8 of them, 2^-5 to 16 and 2^-4 to 8, because of four trails of weight 7 that the basis
        leaves out.
        """
        bases = [
            self._basis_of(characteristic, fixed_masks, solver_name)
            for characteristic in self._characteristics(max_weight, fixed_values, solver_name)
        ]
        return {"bases": bases, "distribution": self.combine_deterministic_xor_quasidifferential_trail_bases(bases)}

    def _characteristics(self, max_weight, fixed_values, solver_name, limit=None):
        """
        Return every characteristic of weight at most ``max_weight``, one solver call each.

        A characteristic is a trail whose masks are all zero.

        INPUT:

        - ``max_weight`` -- **integer**; the highest weight of a characteristic
        - ``fixed_values`` -- **list**; can be created using ``set_fixed_variables`` method
        - ``solver_name`` -- **string**; the name of the solver
        - ``limit`` -- **integer** (default: `None`); stop after this many characteristics. A caller
          cannot tell a list of exactly ``limit`` characteristics from a list cut short, the same way
          ``estimate_fixed_key_probability`` reports a weight truncated whenever a bound stopped it:
          telling the two apart would take the very solver call the bound was there to avoid

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT
            sage: fixed_values = [
            ....:     set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6),
            ....:     set_fixed_variables(INPUT_PLAINTEXT, 'equal', range(6), integer_to_bit_list(0x09, 6, 'big')),
            ....:     set_fixed_variables('cipher_output_1_6', 'equal', range(6), integer_to_bit_list(0x29, 6, 'big'))]
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
            sage: [c['total_weight'] for c in smt._characteristics(8, fixed_values, 'Z3_EXT')]
            [8.0, 8.0, 8.0, 8.0]
            sage: len(smt._characteristics(8, fixed_values, 'Z3_EXT', limit=2))
            2
        """
        self.build_xor_quasidifferential_trail_model(weight=max_weight, fixed_variables=fixed_values)
        model = self._model_constraints[: -len(constants.MODEL_SUFFIX)] + [
            utils.smt_assert(utils.smt_not(mask_id)) for mask_id in self._mask_ids()
        ]
        characteristics = []
        self._model_constraints = model + constants.MODEL_SUFFIX
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        while is_satisfiable(solution):
            characteristics.append(solution)

            if limit is not None and len(characteristics) >= limit:
                break

            model.append(utils.smt_assert(utils.smt_or(self._blocking_clause_operands(solution))))
            self._model_constraints = model + constants.MODEL_SUFFIX
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        return characteristics

    def _endpoint_exclusion(self, ends):
        """
        Return the assertion ruling out one differential, leaving every other one in the model.

        It is the clause asking for at least one bit of the ends to differ from these, so a search
        that carries it keeps the weight it is at and returns the next differential.

        INPUT:

        - ``ends`` -- **list**; the ``(id, bit size, difference)`` of the ends to rule out, every
          cipher input and the output, as ``_differential_ends`` returns them

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: ends = [('plaintext', 6, 0x3f), ('key', 6, 0x00), ('cipher_output_0_6', 6, 0x00)]
            sage: exclusion = smt._endpoint_exclusion(ends)
            sage: exclusion.startswith('(assert (or (not plaintext_0) (not plaintext_1)')
            True
            sage: exclusion.count('(not plaintext_'), exclusion.count(' key_'), exclusion.count('cipher_output_0_6_')
            (6, 6, 6)

        Ruling out 0x3f -> 0x00 under a zero key difference asks for a zero somewhere in the input
        difference or a one somewhere in the key or the output difference, which is every other
        differential.
        """
        literals = []

        for id_, bit_size, value in ends:
            complement = value ^ ((1 << bit_size) - 1)
            literals.extend(self._value_literals([f"{id_}_{position}" for position in range(bit_size)], complement))

        return utils.smt_assert(utils.smt_or(literals))

    def _characteristic_at_weight(self, weight, fixed_values, exclusions, solver_name):
        """
        Return a characteristic of exactly ``weight``, and whether that weight is even reachable.

        A characteristic is a trail with every mask zero, so this is the model's own differential
        search: no second model is involved, and the solution comes back with the masks already in
        it, ready for ``check_xor_differential_key_dependence``.

        INPUT:

        - ``weight`` -- **integer**; the exact weight
        - ``fixed_values`` -- **list**; difference constraints, built with ``set_fixed_variables``
        - ``exclusions`` -- **list**; assertions ruling out the ends already seen, from
          ``_endpoint_exclusion``
        - ``solver_name`` -- **string**; the name of the solver

        Returns ``(characteristic or None, whether the weight is above anything the cipher can
        reach)``: past that point no higher weight can be reached either, and the search stops
        instead of rebuilding the model for each of them.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import get_single_key_scenario_format_for_fixed_values
            sage: toyspn = ToySPN1(number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(toyspn)
            sage: fixed_values = get_single_key_scenario_format_for_fixed_values(toyspn)
            sage: characteristic, exhausted = smt._characteristic_at_weight(2, fixed_values, [], 'Z3_EXT')
            sage: characteristic['total_weight'], exhausted
            (2.0, False)

        Ruling those ends out leaves the rest of the weight-2 differentials, so the next solution is a
        different one:

            sage: ends = [characteristic['components_values'][id_]['value']
            ....:     for id_, _ in smt._differential_endpoints()]
            sage: excluded = [smt._endpoint_exclusion(smt._differential_ends(characteristic))]
            sage: other, _ = smt._characteristic_at_weight(2, fixed_values, excluded, 'Z3_EXT')
            sage: [other['components_values'][id_]['value'] for id_, _ in smt._differential_endpoints()] == ends
            False

        The two S-boxes of this round write six ``hw_`` indicators between them, so no weight above
        six is reachable and the search is told to stop rather than try the next one:

            sage: smt._characteristic_at_weight(7, fixed_values, [], 'Z3_EXT')
            (None, True)
        """
        self.build_xor_quasidifferential_trail_model(weight=weight, fixed_variables=fixed_values)

        if weight > len([variable_id for variable_id in self._variables_list if variable_id.startswith("hw_")]):
            return None, True

        # The build bounds the total weight by weight; turning that into an equality is what puts the
        # candidates in order of weight. At weight 0 the bound is already an equality.
        if weight > 0:
            self._constrain_weight_exactly(weight)

        self._model_constraints = (
            self._model_constraints[: -len(constants.MODEL_SUFFIX)]
            + [utils.smt_assert(utils.smt_not(mask_id)) for mask_id in self._mask_ids()]
            + list(exclusions)
            + constants.MODEL_SUFFIX
        )
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        return (solution if is_satisfiable(solution) else None), False

    def _apply_fixed_masks(self, fixed_masks):
        """
        Add the ``fixed_masks`` assertions to the model just built.

        Mask bits need their own assertions, on the ``qdt_`` variables.

        INPUT:

        - ``fixed_masks`` -- **list**; mask constraints, in the format described in
          ``estimate_fixed_key_probability``. ``None`` or ``[]`` leaves the model as it is

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.smt.utils import constants
            sage: smt = SmtXorQuasidifferentialModel(XorCipher(word_bit_size=2, number_of_inputs=2))
            sage: smt.build_xor_quasidifferential_trail_model()
            sage: smt._apply_fixed_masks([{'component_id': 'plaintext', 'bit_positions': [0], 'bit_values': [1]}])
            sage: smt.model_constraints[-len(constants.MODEL_SUFFIX) - 1]
            '(assert qdt_plaintext_0)'
        """
        mask_constraints = self._build_fixed_mask_constraints(fixed_masks or [])

        if mask_constraints:
            self._model_constraints = (
                self._model_constraints[: -len(constants.MODEL_SUFFIX)] + mask_constraints + constants.MODEL_SUFFIX
            )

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
        Return every trail of exactly ``weight``, and whether a bound cut the enumeration short.

        The build-and-enumerate loop lives here, rather than delegating to
        find_all_xor_quasidifferential_trails_with_weight_at_most, so that fixed_masks can be
        injected into the model after each rebuild -- set_fixed_variables cannot express a mask.

        INPUT:

        - ``weight`` -- **integer**; the total weight of the trails
        - ``fixed_values`` -- **list**; can be created using ``set_fixed_variables`` method
        - ``fixed_masks`` -- **list**; mask constraints, as in ``estimate_fixed_key_probability``
        - ``solver_name`` -- **string**; the name of the solver
        - ``max_trails_per_weight`` -- **integer**; stop after this many trails, or ``None``
        - ``timeout_per_weight`` -- **integer**; stop after this many seconds, or ``None``
        - ``suggest_basis`` -- **boolean** (default: `False`); print a hint once a characteristic of
          weight ``weight`` has ``BASIS_HINT_TRAILS`` trails here, i.e. at least that many
          deterministic trails

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.smt import solvers
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: model = SmtXorQuasidifferentialModel(speck)
            sage: solutions, truncated = model._solutions_at_weight(0, [], [], solvers.SOLVER_DEFAULT, None, None)
            sage: len(solutions), truncated
            (96, False)

        A bound stops the enumeration, and says so:

            sage: solutions, truncated = model._solutions_at_weight(0, [], [], solvers.SOLVER_DEFAULT, 5, None)
            sage: len(solutions), truncated
            (5, True)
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

            clause = utils.smt_or(self._blocking_clause_operands(solution))
            self._model_constraints = (
                self._model_constraints[: -len(constants.MODEL_SUFFIX)]
                + [utils.smt_assert(clause)]
                + constants.MODEL_SUFFIX
            )
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        return solutions, False

    def _build_fixed_mask_constraints(self, fixed_masks):
        """
        Turn a ``fixed_masks`` list into SMT assertions on the ``qdt_`` mask variables.

        The format of ``fixed_masks`` is described in ``estimate_fixed_key_probability``.

        This is the mask-side counterpart of fix_variables_value_constraints, kept local to this
        file rather than extending that shared method (which is used by the differential, linear and
        other models).

        INPUT:

        - ``fixed_masks`` -- **list**; mask constraints, as in ``estimate_fixed_key_probability``

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._build_fixed_mask_constraints([
            ....:     {'component_id': 'plaintext', 'bit_positions': range(2), 'bit_values': [1, 0]}
            ....: ])
            ['(assert qdt_plaintext_0)', '(assert (not qdt_plaintext_1))']
        """
        constraints = []

        for entry in fixed_masks:
            component_id = entry["component_id"]
            bit_positions = entry["bit_positions"]
            bit_values = entry["bit_values"]

            for position, value in zip(bit_positions, bit_values):
                variable_name = f"qdt_{component_id}_{position}"

                if value:
                    constraints.append(utils.smt_assert(variable_name))
                else:
                    constraints.append(utils.smt_assert(utils.smt_not(variable_name)))

        return constraints

    def solve(self, model_type, solver_name=solvers.SOLVER_DEFAULT, allow_unknown=False, timeout_in_seconds=None):
        """
        Solve, and attach the raw variable assignment to the solution.

        Branch masks on forked wires belong to no component, so they have no ``components_values``
        entry and ``compute_trail_sign`` has to read them from the assignment. Keeping that
        assignment on the model alone makes the sign of a STORED solution wrong: every later
        ``solve`` overwrites the single slot, so ``compute_trail_sign(solutions[0])`` would pair
        trail 0's differences with the last trail's masks. Carrying it on the solution makes the
        argument mean what its name says.

        INPUT:

        - ``model_type`` -- **string**; the model to solve, ``'xor_quasidifferential'``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver
        - ``allow_unknown`` -- **boolean** (default: `False`); as in :py:meth:`SmtModel.solve`
        - ``timeout_in_seconds`` -- **number** (default: `None`); as in :py:meth:`SmtModel.solve`

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: solution['total_weight']
            0.0

        The raw assignment travels with the solution, so the sign of a stored trail stays its own:

            sage: 'qdt_variable_assignment' in solution
            True
        """
        solution = super().solve(
            model_type, solver_name=solver_name, allow_unknown=allow_unknown, timeout_in_seconds=timeout_in_seconds
        )

        if solution["status"] == SATISFIABLE:
            solution["qdt_variable_assignment"] = dict(getattr(self, "_variable2value", {}))
        else:
            solution["qdt_variable_assignment"] = {}

        return solution

    def _parse_solver_output(self, variable2value):
        """
        Parse the solver output.

        The ordinary component value contains the XOR difference. The QDT masks are recorded
        alongside it (under the "mask" key of each component's solution) so that callers -- notably
        the blocking-clause logic in find_all_xor_quasidifferential_trails_with_fixed_weight -- can
        distinguish trails that share the same differences but differ in their masks.

        The raw assignment is kept on the model as well: branch masks on forked wires belong to no
        component, so they have no ``components_values`` entry and ``_read_component_input_mask``
        has to read them from here.

        INPUT:

        - ``variable2value`` -- **dictionary**; the solver assignment, from variable name to value

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: components, weight = smt._parse_solver_output(solution['qdt_variable_assignment'])
            sage: weight, 'mask' in components['plaintext']
            (0, True)
        """
        self._variable2value = variable2value
        out_suffix = ""
        components_solutions = self._get_cipher_inputs_components_solutions(out_suffix, variable2value)

        # The cipher-input entries built by _get_cipher_inputs_components_solutions only carry the
        # ordinary difference value; add their QDT mask value too, using the same
        # qdt_{input_id}_{position} naming used everywhere else in this model.
        for input_id, bit_len in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            if input_id not in components_solutions:
                continue

            components_solutions[input_id]["mask"] = self._mask_hex_value(input_id, bit_len, variable2value)

        total_weight = 0

        for component in self._cipher.all_components():
            hex_value = utils.get_component_hex_value(component, out_suffix, variable2value)
            mask_hex_value = self._mask_hex_value(component.id, component.output_bit_size, variable2value)
            weight = self.calculate_component_weight(component, out_suffix, variable2value)
            component_solution = set_component_solution(hex_value, weight)
            component_solution["mask"] = mask_hex_value
            components_solutions[f"{component.id}{out_suffix}"] = component_solution
            total_weight += weight

        return (components_solutions, total_weight)

    # TRAIL SIGN (post-processing on an already-solved trail)
    #
    # Everything above finds trails and their WEIGHT (-log2|correlation|). This section computes the
    # SIGN of the correlation for an already-solved trail, mirroring rectangle.py's compute_sign,
    # common.py's compute_sign_speck, and simon_32.py's correlation_sign_and -- but as pure Python
    # post-processing on a solved `solution` dict, exactly like those reference scripts do, rather
    # than as new SMT constraints (sign never affects the weight-based SAT search itself, only the
    # final numeric correlation once a trail is found).
    #
    # Per Definition 4.1, a trail's correlation is the PRODUCT of each component's local D^Fi
    # coefficient, so the sign is the product of each component's local sign. Only SBOX, AND, MODADD
    # (Theorem 5.1 / 5.2's proofs) and CONSTANT (Theorem 3.2 (4)'s chi_v(t) factor) contribute a
    # sign other than +1; every other currently-implemented component (XOR of data branches,
    # LinearLayer, Permutation, Rotate, MixColumn, CipherOutput, IntermediateOutput) is a pure
    # linear or identity map with a delta-function (always-nonnegative) correlation (Theorem 3.2
    # (5)), contributing +1.
