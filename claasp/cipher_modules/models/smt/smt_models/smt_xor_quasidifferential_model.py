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

import itertools
import time
from collections import Counter, defaultdict
from fractions import Fraction

from claasp.cipher_modules.models.smt import solvers
from claasp.cipher_modules.models.smt.smt_model import SmtModel
from claasp.cipher_modules.models.smt.utils import constants, utils
from claasp.cipher_modules.models.utils import (
    get_single_key_scenario_format_for_fixed_values,
    integer_to_bit_list,
    is_satisfiable,
    set_component_solution,
    set_fixed_variables,
)
from claasp.cipher_modules.models.xor_quasidifferential import XorQuasidifferentialMixin

from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INPUT_PLAINTEXT,
    INTERMEDIATE_OUTPUT,
    LINEAR_LAYER,
    MIX_COLUMN,
    PERMUTATION_COMPONENT,
    SATISFIABLE,
    SBOX,
    WORD_OPERATION,
    XOR_QUASIDIFFERENTIAL,
)


# Turning the key masks of a set of trails into a probability per key class costs one signed sum per
# class, 2^rank of them, so past this rank the verdict is left undecided instead of being paid for.
MAX_KEY_MASK_RANK = 20

# Which object a key-dependence verdict is about: the differential, every characteristic with the same
# two ends summed together, or one characteristic of it. A verdict on one is no verdict on the other.
DIFFERENTIAL_SCOPE = "differential"
CHARACTERISTIC_SCOPE = "characteristic"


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

    def _pinned_endpoints(self, characteristic):
        """
        Return the ``fixed_values`` fixing the two ends of a characteristic's differential, and only those.

        The cipher inputs -- the input difference and the key difference among them -- and the output
        difference are pinned, every difference in between is left free, so what the solver is asked
        for is the DIFFERENTIAL of the characteristic: every characteristic sharing its two ends, not
        just this one.

        INPUT:

        - ``characteristic`` -- **dictionary**; a trail with all masks zero, as ``_characteristics``
          or ``list_xor_differentials`` returns it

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
            sage: characteristic = smt._characteristics(8, fixed_values, 'Z3_EXT')[0]
            sage: [entry['component_id'] for entry in smt._pinned_endpoints(characteristic)]
            ['plaintext', 'key', 'cipher_output_1_6']

        Asking for the characteristics of weight at most 8 with those three fixed gives the four the
        differential 0x09 -> 0x29 is made of, while ``_pinned_differences`` leaves exactly one.
        """
        values = characteristic["components_values"]
        ends = list(zip(self._cipher.inputs, self._cipher.inputs_bit_size)) + [self._differential_endpoints()[1]]
        return [
            set_fixed_variables(
                id_, "equal", range(size), integer_to_bit_list(int(values[id_]["value"], 16), size, "big")
            )
            for id_, size in ends
        ]

    @staticmethod
    def _key_mask_basis(key_masks):
        """
        Return a basis of the key masks over GF(2), and the coordinates of each mask in it.

        The basis is in echelon form: one vector per pivot, highest pivot first. The coordinates are
        a list of bits per distinct mask, in the order of the basis, so the character of a mask on
        the key class where the basis vectors have parities ``b`` is ``(-1)^<coordinates, b>``.

        INPUT:

        - ``key_masks`` -- **list**; the key masks of some trails, as integers

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: basis, coordinates = SmtXorQuasidifferentialModel._key_mask_basis([0, 0b110, 0b011, 0b101])
            sage: [bin(vector) for vector in basis]
            ['0b110', '0b11']
            sage: coordinates[0b101], coordinates[0]
            ([1, 1], [0, 0])

        The three masks span a plane, so there are four key classes, and 0b101 = 0b110 + 0b011.
        """
        pivots = {}

        for mask in sorted({int(mask) for mask in key_masks} - {0}, reverse=True):
            row = mask

            while row:
                leading_bit = row.bit_length() - 1

                if leading_bit not in pivots:
                    pivots[leading_bit] = row
                    break

                row ^= pivots[leading_bit]

        basis = [pivots[leading_bit] for leading_bit in sorted(pivots, reverse=True)]
        coordinates = {}

        for mask in {int(mask) for mask in key_masks}:
            row, digits = mask, []

            for vector in basis:
                digit = row >> (vector.bit_length() - 1) & 1
                digits.append(digit)

                if digit:
                    row ^= vector

            coordinates[mask] = digits

        return basis, coordinates

    def key_dependence_of_quasidifferential_trails(self, trails, max_key_mask_rank=MAX_KEY_MASK_RANK):
        """
        Return how the probability that a set of trails sums to varies with the key.

        The trails are the ones ``estimate_fixed_key_probability`` returns with ``key=0``, which
        keeps every trail and records its ``"key_mask"``: that mask is what makes a trail's
        contribution depend on the key, through its character chi_u(k) = (-1)^<u, k>
        ([BR2022]_, Theorem 4.1). Two keys that give the same parity to every mask of the set give
        the differential the same probability, so the masks split the keys into 2^r classes, r being
        the rank of the masks, and one signed sum per class is the whole answer. A key bit outside
        every mask does not enter any sum, which is why only the rank counts and not the key size.

        The sums are reported as integers times 2^-``max_weight``, exactly as summed, so a
        probability of 0 for a class means the trails cancel there and not that they were rounded
        away.

        INPUT:

        - ``trails`` -- **list**; trail records with ``"sign"``, ``"weight"`` and ``"key_mask"``, as
          ``estimate_fixed_key_probability`` returns them with ``key=0``
        - ``max_key_mask_rank`` -- **integer** (default: `MAX_KEY_MASK_RANK`); give up on the
          distribution above this rank, since it costs 2^rank sums

        Returns a dict with:

        - ``"key_mask"``: the OR of every key mask, the key bits the trails read;
        - ``"key_bits"``: those bits as CLAASP indices (0 is the most significant bit of the key
          inputs joined in cipher-input order, the order ``_trail_record`` joins them in);
        - ``"key_mask_rank"``: r, the rank of the key masks, so 2^r key classes;
        - ``"max_weight"``: the highest trail weight, the one the sums are scaled by;
        - ``"average_probability"``: the sum over the trails with a zero key mask, which is the
          probability averaged over all keys;
        - ``"distribution"``: ``{probability: share of keys}``, or ``None`` above
          ``max_key_mask_rank``;
        - ``"key_dependent"``: whether the probability is not the same for every key, or ``None``
          above ``max_key_mask_rank``.

        EXAMPLES:

        Two trails of weight 7, one of them reading k0 + k1: the differential has probability 2^-6
        for half the keys and 0 for the other half, while the average is 2^-7::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
            sage: trails = [{'sign': 1, 'weight': 7, 'key_mask': 0}, {'sign': 1, 'weight': 7, 'key_mask': 0b11}]
            sage: dependence = smt.key_dependence_of_quasidifferential_trails(trails)
            sage: dependence['key_bits'], dependence['key_mask_rank'], dependence['key_dependent']
            ([4, 5], 1, True)
            sage: dependence['distribution']
            {0.0: Fraction(1, 2), 0.015625: Fraction(1, 2)}
            sage: dependence['average_probability']
            0.0078125

        With the sign of the masked trail flipped the two classes swap, and with no masked trail at
        all the probability is the same for every key::

            sage: trails[1]['sign'] = -1
            sage: smt.key_dependence_of_quasidifferential_trails(trails)['distribution']
            {0.0: Fraction(1, 2), 0.015625: Fraction(1, 2)}
            sage: smt.key_dependence_of_quasidifferential_trails(trails[:1])['key_dependent']
            False
        """
        if not trails:
            raise ValueError("no trails to classify: a differential with no trail has no probability to split")

        for trail in trails:
            # Every sum here scales a trail by a power of two, so a cipher whose quasidifferential
            # coefficients are not powers of two would be answered with a wrong number instead of a
            # refusal. float() first: round() is not defined on a Sage Integer, which is what a
            # weight written in a doctest or a Sage session is.
            weight = float(trail["weight"])

            if abs(weight - round(weight)) > 1e-9:
                raise ValueError(
                    f"a trail of weight {trail['weight']} does not have an integer weight, "
                    "which the signed sums over the key classes assume"
                )

        records = [
            (int(trail["sign"]), int(round(float(trail["weight"]))), int(trail["key_mask"])) for trail in trails
        ]
        max_weight = max(weight for _, weight, _ in records)
        involved = 0

        for _, _, key_mask in records:
            involved |= key_mask

        key_bit_size = sum(
            self._cipher.inputs_bit_size[self._cipher.inputs.index(input_id)] for input_id in self._key_inputs()
        )
        basis, coordinates = self._key_mask_basis([key_mask for _, _, key_mask in records])
        result = {
            "key_mask": involved,
            "key_bits": sorted(
                key_bit_size - 1 - position for position in range(key_bit_size) if involved >> position & 1
            ),
            "key_mask_rank": len(basis),
            "max_weight": max_weight,
            "average_probability": sum(
                sign * 2.0 ** (-weight) for sign, weight, key_mask in records if not key_mask
            ),
            "distribution": None,
            "key_dependent": None,
        }

        if len(basis) > max_key_mask_rank:
            return result

        # One class per parity vector of the basis, each holding the same share of the keys.
        counts = Counter()

        for parities in itertools.product((0, 1), repeat=len(basis)):
            counts[
                sum(
                    sign
                    * 2 ** (max_weight - weight)
                    * (-1) ** (sum(digit & parity for digit, parity in zip(coordinates[key_mask], parities)) & 1)
                    for sign, weight, key_mask in records
                )
            ] += 1

        classes = 1 << len(basis)
        result["distribution"] = {
            scaled * 2.0 ** (-max_weight): Fraction(count, classes) for scaled, count in sorted(counts.items())
        }
        result["key_dependent"] = len(counts) > 1
        return result

    def check_xor_differential_key_dependence(
        self,
        characteristic,
        extra_weight=0,
        below_weight=0,
        scope=DIFFERENTIAL_SCOPE,
        max_characteristics=None,
        fixed_masks=None,
        solver_name=solvers.SOLVER_DEFAULT,
        max_trails_per_weight=None,
        timeout_per_weight=None,
        max_key_mask_rank=MAX_KEY_MASK_RANK,
    ):
        """
        Say whether a differential has a key-independent probability.

        A differential is a pair (input difference, output difference) and its probability is the sum
        over EVERY characteristic joining the two, so one characteristic decides nothing about it:
        another characteristic with the same ends can carry key-masked trails, and a masked trail of
        one can cancel a masked trail of another. With the default ``scope="differential"`` the
        characteristic given is therefore read for its two ends only. Every characteristic of weight
        at most ``weight + extra_weight`` with those ends is enumerated, each one has its differences
        pinned and its quasidifferential trails listed by ``estimate_fixed_key_probability(key=0)``,
        and ``key_dependence_of_quasidifferential_trails`` splits the keys over the trails of the
        whole cluster at once. The sum of Theorem 4.1 is linear in the trails and no two
        characteristics share one, so the union is the differential's own sum ([BR2022]_).

        With ``extra_weight=0`` the cluster is complete: no trail of weight at most the
        characteristic's weight is left out, the lighter characteristics with the same ends included,
        so the verdict does not rest on the characteristic given being of the lowest weight.

        ``scope="characteristic"`` pins every difference of the characteristic given and decides
        about that characteristic alone, one trail enumeration instead of one per characteristic.
        That verdict does not carry over to the differential, in either direction.

        The verdict is one of three, not two: a window with no trail at all, or key masks of a rank
        too large to resolve, decide nothing, and ``"key_independent"`` is then ``None``. The window
        is also what the positive verdict is relative to: no trail with a key mask up to
        ``weight + extra_weight`` is an upper bound on the key dependence, not a proof that none
        exists, and a wider window can only add masked trails, never remove them.

        A probability of 0 in every key class is constant in the key, but it is an IMPOSSIBLE
        differential and not a distinguisher, so it is reported apart in ``"impossible"`` and
        ``find_key_independent_xor_differential`` does not return one as found. Like a positive
        verdict it holds over the window only -- trails above it can lift the sum off zero -- and
        both are left partial by ``"truncated"``.

        INPUT:

        - ``characteristic`` -- **dictionary**; a trail with all masks zero, as ``_characteristics``
          or ``list_xor_differentials`` returns it
        - ``extra_weight`` -- **integer** (default: `0`); how far above the characteristic's weight
          to enumerate trails
        - ``below_weight`` -- **integer** (default: `0`); how far below it to enumerate trails. Only
          useful with ``scope="characteristic"``, where the characteristic may not be of the lowest
          weight; the cluster of a differential already holds every lighter characteristic
        - ``scope`` -- **string** (default: `'differential'`); ``'differential'`` to decide about every
          characteristic with these two ends, ``'characteristic'`` to decide about this one alone
        - ``max_characteristics`` -- **integer** (default: `None`); stop the cluster after this many
          characteristics, which leaves a positive verdict partial exactly as a truncated weight does.
          ``None`` enumerates them all, which on a real cipher is what the cluster of a differential
          makes expensive
        - ``fixed_masks`` -- **list** (default: `None`); the boundary masks, which must be zero; with
          ``None`` they come from ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver
        - ``max_trails_per_weight`` -- **integer** (default: `None`); stop a weight after this many
          trails
        - ``timeout_per_weight`` -- **integer** (default: `None`); stop a weight after this many
          seconds
        - ``max_key_mask_rank`` -- **integer** (default: `MAX_KEY_MASK_RANK`); the rank above which
          the distribution is not computed. The masks of a cluster span more than those of one
          characteristic, so the differential scope reaches this bound sooner

        Returns a dict with:

        - ``"key_independent"``: ``True``, ``False``, or ``None`` when nothing was decided;
        - ``"impossible"``: whether the probability is 0 in every key class, which is
          key-independent and still no distinguisher;
        - ``"probability"``: the one probability every key gets, or ``None`` when the verdict is not
          positive;
        - ``"verdict"``: the verdict in words;
        - ``"scope"``: which object was decided, ``'differential'`` or ``'characteristic'``;
        - ``"characteristics"``: how many characteristics the trails came from;
        - ``"weight"`` and ``"window"``: the characteristic's weight and the weights enumerated;
        - ``"trails"``: every trail found, with its key mask;
        - ``"dependence"``: ``key_dependence_of_quasidifferential_trails``, or ``None`` with no
          trail;
        - ``"truncated"``: whether a bound cut a weight or the cluster short, which makes a negative
          verdict stand but leaves a positive one partial;
        - ``"truncated_characteristics"``: whether it was ``max_characteristics`` that cut.

        EXAMPLES:

        Over two rounds of ToySPN1 the differential 0x09 -> 0x29 depends on the key. It is made of
        four characteristics of weight 8 and all four are enumerated, 32 trails in all::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT
            sage: fixed_values = [
            ....:     set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6),
            ....:     set_fixed_variables(INPUT_PLAINTEXT, 'equal', range(6), integer_to_bit_list(0x09, 6, 'big')),
            ....:     set_fixed_variables('cipher_output_1_6', 'equal', range(6), integer_to_bit_list(0x29, 6, 'big'))]
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
            sage: characteristic = smt._characteristics(8, fixed_values, 'Z3_EXT')[0]
            sage: checked = smt.check_xor_differential_key_dependence(characteristic)
            sage: checked['key_independent'], checked['impossible'], checked['verdict']
            (False, False, 'the probability DEPENDS on the key')
            sage: checked['characteristics'], len(checked['trails'])
            (4, 32)
            sage: checked['dependence']['distribution']
            {0.0: Fraction(23, 32), 0.03125: Fraction(1, 8), 0.0625: Fraction(1, 8), 0.125: Fraction(1, 32)}

        That distribution is the one ``estimate_fixed_key_probability_distribution`` reaches by the
        other route, combining the weak-key classes of the four bases, and counting over all 64
        plaintexts for each of the 64 keys gives it too.

        One characteristic on its own is a smaller object with a distribution of its own -- eight
        deterministic trails, key masks of rank 3, 2^-5 to an eighth of the keys and 0 to the rest,
        2^-8 on average::

            sage: alone = smt.check_xor_differential_key_dependence(characteristic, scope='characteristic')
            sage: alone['characteristics'], len(alone['trails'])
            (1, 8)
            sage: alone['dependence']['key_mask_rank'], alone['dependence']['distribution']
            (3, {0.0: Fraction(7, 8), 0.03125: Fraction(1, 8)})
            sage: alone['dependence']['average_probability']
            0.00390625

        which is what ``find_deterministic_xor_quasidifferential_trail_basis`` reports for it as
        ``weak_key_fraction`` 1/8 and ``probability_in_class`` 2^-5. Both verdicts are negative here,
        but neither follows from the other.
        """
        if scope not in (DIFFERENTIAL_SCOPE, CHARACTERISTIC_SCOPE):
            raise ValueError(f"scope must be {DIFFERENTIAL_SCOPE!r} or {CHARACTERISTIC_SCOPE!r}, not {scope!r}")

        weight = int(round(float(characteristic["total_weight"])))
        window = [max(0, weight - below_weight), weight + extra_weight]

        if scope == CHARACTERISTIC_SCOPE:
            cluster, truncated_characteristics = [characteristic], False
        else:
            # The ends alone: every characteristic of the differential, this one included.
            cluster = self._characteristics(
                window[1], self._pinned_endpoints(characteristic), solver_name, limit=max_characteristics
            )
            truncated_characteristics = max_characteristics is not None and len(cluster) >= max_characteristics

        trails = []
        truncated = truncated_characteristics

        for member in cluster:
            # No trail of a characteristic weighs less than the characteristic, so the weights below
            # it would cost one unsatisfiable call each and return nothing.
            enumeration = self.estimate_fixed_key_probability(
                max_weight=window[1],
                min_weight=max(window[0], int(round(float(member["total_weight"])))),
                fixed_values=self._pinned_differences(member),
                fixed_masks=fixed_masks,
                solver_name=solver_name,
                key=0,
                max_trails_per_weight=max_trails_per_weight,
                timeout_per_weight=timeout_per_weight,
            )
            trails += enumeration["trails"]
            truncated = truncated or enumeration["truncated"]

        dependence = self.key_dependence_of_quasidifferential_trails(trails, max_key_mask_rank) if trails else None
        distribution = dependence["distribution"] if dependence else None
        # The keys of the distribution are integers scaled by 2^-max_weight, so a 0.0 among them is
        # an exact cancellation and not a rounding.
        impossible = bool(distribution) and not any(distribution)

        if dependence is None:
            key_independent, verdict = None, "no quasidifferential trail in the window, nothing decided"
        elif dependence["key_dependent"] is None:
            key_independent, verdict = (
                None,
                f"key masks of rank {dependence['key_mask_rank']} > {max_key_mask_rank}, "
                "distribution not computed, nothing decided",
            )
        elif dependence["key_dependent"]:
            key_independent, verdict = False, "the probability DEPENDS on the key"
        elif impossible:
            key_independent, verdict = (
                True,
                "the probability is 0 for every key: an impossible differential over this window, "
                "not a distinguisher",
            )
        elif not dependence["key_mask"]:
            key_independent, verdict = True, "no trail reads a key bit"
        else:
            key_independent, verdict = True, "key bits are read but the trails cancel out for every key"

        return {
            "key_independent": key_independent,
            "impossible": impossible,
            "probability": next(iter(distribution)) if key_independent and distribution else None,
            "verdict": verdict,
            "scope": scope,
            "characteristics": len(cluster),
            "weight": weight,
            "window": window,
            "trails": trails,
            "dependence": dependence,
            "truncated": truncated,
            "truncated_characteristics": truncated_characteristics,
        }

    def list_xor_differentials(
        self, count, min_weight=0, max_weight=None, fixed_values=[], solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return ``count`` differentials with distinct ends, by increasing weight.

        A differential is a pair (input difference, output difference), and here it comes with the
        characteristic of lowest weight joining them, so a caller can go on to
        ``check_xor_differential_key_dependence`` without solving again. Two characteristics with the
        same ends are the same differential, and only the first is reported.

        INPUT:

        - ``count`` -- **integer**; how many differentials to return
        - ``min_weight`` -- **integer** (default: `0`); the weight to start from. Useful where the
          lowest weight is 0 or 1 and those differentials are of no interest
        - ``max_weight`` -- **integer** (default: `None`); the weight to stop at; with ``None`` it
          is the block size times the number of rounds
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with
          ``set_fixed_variables``; the default is the single-key scenario, which fixes the key
          difference to zero and asks for a non-zero plaintext difference
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        Returns a list of dicts with ``"input_difference"``, ``"output_difference"``, ``"weight"``
        and ``"characteristic"``.

        EXAMPLES:

        One round of ToySPN1 activates a single 3-bit S-box, whose best transition has probability
        2^-2, so the lightest differentials weigh 2 and there are plenty of them::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: differentials = smt.list_xor_differentials(3)
            sage: [differential['weight'] for differential in differentials]
            [2, 2, 2]

        Which three of them the solver picks is its own business, but they are three different
        differentials, and each one comes with a characteristic of its own weight::

            sage: ends = [(d['input_difference'], d['output_difference']) for d in differentials]
            sage: len(set(ends)), [d['characteristic']['total_weight'] for d in differentials]
            (3, [2.0, 2.0, 2.0])
        """
        base = fixed_values or get_single_key_scenario_format_for_fixed_values(self._cipher)
        max_weight = self._differential_weight_ceiling(max_weight)
        (_, in_bits), (_, out_bits) = self._differential_endpoints()
        differentials = []
        exclusions = []
        weight = min_weight

        while len(differentials) < count:
            candidate = self._next_differential(weight, base, exclusions, max_weight, solver_name)

            if candidate is None:
                break

            characteristic, delta_in, delta_out, weight = candidate
            exclusions.append(self._endpoint_exclusion(delta_in, delta_out))
            differentials.append(
                {
                    "input_difference": self._hex_difference(delta_in, in_bits),
                    "output_difference": self._hex_difference(delta_out, out_bits),
                    "weight": weight,
                    "characteristic": characteristic,
                }
            )

        return differentials

    def find_key_independent_xor_differential(
        self,
        max_candidates=8,
        min_weight=0,
        max_weight=None,
        extra_weight=0,
        below_weight=0,
        scope=DIFFERENTIAL_SCOPE,
        max_characteristics=None,
        prefilter=False,
        candidates=None,
        fixed_values=[],
        fixed_masks=None,
        solver_name=solvers.SOLVER_DEFAULT,
        max_trails_per_weight=None,
        timeout_per_weight=None,
        max_key_mask_rank=MAX_KEY_MASK_RANK,
    ):
        """
        Search for a differential whose probability does not depend on the key, and stop at the first.

        The differentials of ``list_xor_differentials`` are not listed and then checked: each one is
        checked with ``check_xor_differential_key_dependence`` as soon as it is found, and the search
        goes on to the next only if that one came out key-dependent or undecided. So the cost is one
        key-dependence check per candidate up to the first independent differential, instead of one
        for every differential of a list fixed in advance.

        Each check is about the whole differential, every characteristic with those two ends summed
        together, which is the object whose probability an attacker relies on. That is one trail
        enumeration per characteristic of the cluster, so ``max_characteristics`` and ``prefilter``
        are there to keep it affordable.

        A differential whose probability is 0 for every key is constant in the key and still no
        distinguisher: those are not returned as found but collected in
        ``"impossible_differentials"``, with their trails kept, and the search carries on.

        Candidates come in order of increasing weight, which is the order in which they are the most
        constrained, so the early ones are the most likely to carry key-masked trails and the
        independent one usually sits a few places down. A run that reports nothing therefore says
        something about the ``max_candidates`` differentials it sampled, not about the cipher: with
        ``max_candidates`` small a negative result is not a result. What moves a negative is more
        candidates, never a wider window, which can only add masked trails.

        INPUT:

        - ``max_candidates`` -- **integer** (default: `8`); how many differentials to check
        - ``min_weight`` -- **integer** (default: `0`); the weight to start from
        - ``max_weight`` -- **integer** (default: `None`); the weight to stop at; with ``None`` it
          is the block size times the number of rounds
        - ``extra_weight`` -- **integer** (default: `0`); how far above a characteristic's weight to
          enumerate its trails
        - ``below_weight`` -- **integer** (default: `0`); how far below it to enumerate them
        - ``scope`` -- **string** (default: `'differential'`); what each verdict is about, see
          ``check_xor_differential_key_dependence``
        - ``max_characteristics`` -- **integer** (default: `None`); stop each candidate's cluster
          after this many characteristics
        - ``prefilter`` -- **boolean** (default: `False`); check a candidate on its own characteristic
          first and drop it at once if that comes out key-dependent, so that the cluster is only paid
          for where it can still end the search. The filter is one-sided on purpose: nothing is ever
          REPORTED from a single characteristic, but a candidate it discards might have been
          independent as a differential, where the masked trails of two characteristics cancel, so the
          search is no longer exhaustive over the candidates it sampled
        - ``candidates`` -- **list** (default: `None`); check these differentials instead of
          searching for them, as ``(input difference, output difference)`` or
          ``(input difference, output difference, weight)`` tuples of integers. Without a weight the
          lowest one with those ends is used. Handy for feeding in ends found by a faster
          enumeration, SAT's for instance
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with
          ``set_fixed_variables``; the default is the single-key scenario
        - ``fixed_masks`` -- **list** (default: `None`); the boundary masks, which must be zero; with
          ``None`` they come from ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver
        - ``max_trails_per_weight`` -- **integer** (default: `None`); stop a weight after this many
          trails
        - ``timeout_per_weight`` -- **integer** (default: `None`); stop a weight after this many
          seconds
        - ``max_key_mask_rank`` -- **integer** (default: `MAX_KEY_MASK_RANK`); the rank above which
          a distribution is not computed

        Returns a dict with:

        - ``"found"``: whether an independent differential came out;
        - ``"differential"``: its record, or ``None``;
        - ``"candidates"``: one record per differential checked, in the order they were checked,
          each one as ``check_xor_differential_key_dependence`` returns it with
          ``"input_difference"`` and ``"output_difference"`` added, and ``"trails"`` kept only for
          the one that was found and for the impossible ones;
        - ``"impossible_differentials"``: the candidates whose probability is 0 for every key;
        - ``"candidates_tried"``: how many were checked.

        EXAMPLES:

        Over one round of ToySPN1 the key is added before the only S-box layer, so it cannot change
        the probability of a differential and the very first candidate is independent::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: result = smt.find_key_independent_xor_differential(max_candidates=4)
            sage: result['found'], result['candidates_tried'], result['impossible_differentials']
            (True, 1, [])
            sage: differential = result['differential']
            sage: differential['weight'], differential['verdict'], differential['probability']
            (2, 'no trail reads a key bit', 0.25)
            sage: differential['characteristics'], len(differential['trails'])
            (1, 1)

        One round joins those two ends by a single characteristic, and with the plaintext mask pinned
        to zero the XOR with the key can only pass a zero mask on to the S-box, so that characteristic
        is the only trail and the probability is 2^-2 for every key.

        Ends found elsewhere are checked in the order they are given, which is what ``candidates``
        is for. Over two rounds, 0x09 -> 0x29 is the key-dependent differential of
        ``estimate_fixed_key_probability_distribution``, so a search that samples only that one comes
        back empty-handed::

            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))
            sage: result = smt.find_key_independent_xor_differential(candidates=[(0x09, 0x29, 8)])
            sage: result['found'], result['candidates_tried']
            (False, 1)
            sage: rejected = result['candidates'][0]
            sage: rejected['input_difference'], rejected['verdict'], rejected['characteristics']
            ('0x09', 'the probability DEPENDS on the key', 4)
        """
        base = fixed_values or get_single_key_scenario_format_for_fixed_values(self._cipher)
        max_weight = self._differential_weight_ceiling(max_weight)
        (_, in_bits), (_, out_bits) = self._differential_endpoints()
        settings = {
            "extra_weight": extra_weight,
            "below_weight": below_weight,
            "max_characteristics": max_characteristics,
            "fixed_masks": fixed_masks,
            "solver_name": solver_name,
            "max_trails_per_weight": max_trails_per_weight,
            "timeout_per_weight": timeout_per_weight,
            "max_key_mask_rank": max_key_mask_rank,
        }
        checked = []
        impossible = []
        exclusions = []
        weight = min_weight
        queue = list(candidates) if candidates is not None else None

        while len(checked) < max_candidates:
            if queue is None:
                candidate = self._next_differential(weight, base, exclusions, max_weight, solver_name)
            elif queue:
                candidate = self._differential_with_ends(*queue.pop(0), base, min_weight, max_weight, solver_name)
            else:
                break

            if candidate is None:
                if queue:
                    continue
                break

            characteristic, delta_in, delta_out, weight = candidate
            exclusions.append(self._endpoint_exclusion(delta_in, delta_out))
            record = self.check_xor_differential_key_dependence(
                characteristic, scope=CHARACTERISTIC_SCOPE if prefilter else scope, **settings
            )

            # The one characteristic is a filter and never an answer: a candidate it lets through is
            # decided again over the whole differential, which is the object the verdict is about.
            if prefilter and scope != CHARACTERISTIC_SCOPE and record["key_independent"]:
                record = self.check_xor_differential_key_dependence(characteristic, scope=scope, **settings)

            record["input_difference"] = self._hex_difference(delta_in, in_bits)
            record["output_difference"] = self._hex_difference(delta_out, out_bits)
            checked.append(record)

            if record["key_independent"] and not record["impossible"]:
                return {
                    "found": True,
                    "differential": record,
                    "candidates": checked,
                    "impossible_differentials": impossible,
                    "candidates_tried": len(checked),
                }

            if record["impossible"]:
                # A probability of 0 for every key is a result of its own, and its trails are what
                # shows the cancellation, so they are kept.
                impossible.append(record)
            else:
                # The trails of a rejected candidate are of no further use, and there is one list of
                # them per candidate.
                record["trails"] = []

        return {
            "found": False,
            "differential": None,
            "candidates": checked,
            "impossible_differentials": impossible,
            "candidates_tried": len(checked),
        }

    @staticmethod
    def _hex_difference(value, bit_size):
        """
        Return a difference as the hexadecimal string the rest of CLAASP writes it in.

        INPUT:

        - ``value`` -- **integer**; the difference
        - ``bit_size`` -- **integer**; the bit size of the wire it is on

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._hex_difference(0x9, 6), SmtXorQuasidifferentialModel._hex_difference(5, 32)
            ('0x09', '0x00000005')
        """
        return f"0x{value:0{(bit_size + 3) // 4}x}"

    def _differential_weight_ceiling(self, max_weight):
        """
        Return the weight a differential search stops at, from the ``max_weight`` given.

        With ``None`` it is the block size times the number of rounds, a bound well above any weight
        worth searching: the searches stop at ``max_candidates`` long before it.

        INPUT:

        - ``max_weight`` -- **integer**; the ceiling, or ``None`` for the default

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=3))
            sage: smt._differential_weight_ceiling(None), smt._differential_weight_ceiling(7)
            (96, 7)
        """
        if max_weight is not None:
            return max_weight

        return self._cipher.output_bit_size * max(1, self._cipher.number_of_rounds)

    def _differential_endpoints(self):
        """
        Return the ``(id, bit size)`` of the two ends of a differential.

        They are the plaintext and the cipher output, the wires an input and an output difference
        live on.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=2))._differential_endpoints()
            (('plaintext', 6), ('cipher_output_1_6', 6))
        """
        if INPUT_PLAINTEXT not in self._cipher.inputs:
            raise ValueError(
                f"{self._cipher.id}: a differential has no input difference to search for, "
                f"because this cipher has no {INPUT_PLAINTEXT!r} input (its inputs are {self._cipher.inputs})."
            )

        outputs = [component for component in self._cipher.all_components() if component.type == CIPHER_OUTPUT]

        if not outputs:
            raise ValueError(f"{self._cipher.id}: a differential has no output difference, this cipher has no output.")

        return (
            (INPUT_PLAINTEXT, self._cipher.inputs_bit_size[self._cipher.inputs.index(INPUT_PLAINTEXT)]),
            (outputs[-1].id, outputs[-1].output_bit_size),
        )

    def _endpoint_exclusion(self, delta_in, delta_out):
        """
        Return the assertion ruling out one differential, leaving every other one in the model.

        It is the clause asking for at least one bit of the two ends to differ from this pair, so a
        search that carries it keeps the weight it is at and returns the next pair of ends.

        INPUT:

        - ``delta_in`` -- **integer**; the input difference to rule out
        - ``delta_out`` -- **integer**; the output difference to rule out

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: exclusion = smt._endpoint_exclusion(0x3f, 0x00)
            sage: exclusion.startswith('(assert (or (not plaintext_0) (not plaintext_1)')
            True
            sage: exclusion.count('(not plaintext_'), exclusion.count('cipher_output_0_6_')
            (6, 6)

        Ruling out 0x3f -> 0x00 asks for a zero somewhere in the input difference or a one somewhere
        in the output difference, which is every other differential.
        """
        literals = []

        for (id_, bit_size), value in zip(self._differential_endpoints(), (delta_in, delta_out)):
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
            sage: excluded = [smt._endpoint_exclusion(*(int(value, 16) for value in ends))]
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

    def _next_differential(self, weight, fixed_values, exclusions, max_weight, solver_name):
        """
        Return the next differential from ``weight`` up, with its characteristic.

        The weight only ever goes up: at each one the ends already seen are ruled out by
        ``exclusions`` until the solver runs out of differentials there, and the next weight starts
        from the same list.

        INPUT:

        - ``weight`` -- **integer**; the weight to resume from
        - ``fixed_values`` -- **list**; difference constraints, built with ``set_fixed_variables``
        - ``exclusions`` -- **list**; assertions ruling out the ends already seen
        - ``max_weight`` -- **integer**; the weight to stop at
        - ``solver_name`` -- **string**; the name of the solver

        Returns ``(characteristic, input difference, output difference, weight)``, or ``None`` when
        no differential is left up to ``max_weight``.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import get_single_key_scenario_format_for_fixed_values
            sage: toyspn = ToySPN1(number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(toyspn)
            sage: fixed_values = get_single_key_scenario_format_for_fixed_values(toyspn)
            sage: characteristic, delta_in, _, weight = smt._next_differential(0, fixed_values, [], 12, 'Z3_EXT')
            sage: weight, characteristic['total_weight'], delta_in != 0
            (2, 2.0, True)

        Weights 0 and 1 hold no differential, and the search walks past them on its own.
        """
        while weight <= max_weight:
            characteristic, exhausted = self._characteristic_at_weight(weight, fixed_values, exclusions, solver_name)

            if exhausted:
                return None

            if characteristic is None:
                weight += 1
                continue

            values = characteristic["components_values"]
            (in_id, _), (out_id, _) = self._differential_endpoints()
            return characteristic, int(values[in_id]["value"], 16), int(values[out_id]["value"], 16), weight

        return None

    def _differential_with_ends(self, delta_in, delta_out, *rest):
        """
        Return the characteristic of a differential whose two ends are given.

        The ends are pinned and the weight is searched from below, so what comes back is a
        characteristic of the lowest weight joining them -- a far more constrained search than asking
        the solver for some differential at an exact weight. A weight given in ``rest`` is used as it
        is, which saves that search where the caller already knows it.

        INPUT:

        - ``delta_in`` -- **integer**; the input difference
        - ``delta_out`` -- **integer**; the output difference
        - ``rest`` -- the weight, if the caller has it, then ``fixed_values``, ``min_weight``,
          ``max_weight`` and ``solver_name``, as ``find_key_independent_xor_differential`` passes
          them on

        Returns the same ``(characteristic, input difference, output difference, weight)`` as
        ``_next_differential``, or ``None`` when no characteristic joins the two ends.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import get_single_key_scenario_format_for_fixed_values
            sage: toyspn = ToySPN1(number_of_rounds=2)
            sage: smt = SmtXorQuasidifferentialModel(toyspn)
            sage: fixed_values = get_single_key_scenario_format_for_fixed_values(toyspn)
            sage: _, _, _, weight = smt._differential_with_ends(0x09, 0x29, fixed_values, 4, 12, 'Z3_EXT')
            sage: weight
            8

        Weights 4 to 7 join no characteristic to those two ends, which is why
        ``estimate_fixed_key_probability_distribution`` finds four characteristics of weight 8 there
        and none below.
        """
        *given_weight, fixed_values, min_weight, max_weight, solver_name = rest
        endpoints = self._differential_endpoints()
        pinned = list(fixed_values) + [
            set_fixed_variables(id_, "equal", range(bit_size), integer_to_bit_list(value, bit_size, "big"))
            for (id_, bit_size), value in zip(endpoints, (delta_in, delta_out))
        ]

        if given_weight:
            characteristic, _ = self._characteristic_at_weight(given_weight[0], pinned, [], solver_name)
            return (characteristic, delta_in, delta_out, given_weight[0]) if characteristic else None

        found = self._next_differential(min_weight, pinned, [], max_weight, solver_name)
        return None if found is None else (found[0], delta_in, delta_out, found[3])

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

    def solve(self, model_type, solver_name=solvers.SOLVER_DEFAULT, allow_unknown=False):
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
        solution = super().solve(model_type, solver_name=solver_name, allow_unknown=allow_unknown)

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
