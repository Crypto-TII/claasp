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
    integer_to_bit_list,
    is_satisfiable,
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
    SATISFIABLE,
    SBOX,
    WORD_OPERATION,
    XOR_QUASIDIFFERENTIAL,
)

# The basis costs d + 3 solver calls per characteristic and listing 2^d, so from 2^d = 16 on the basis
# might be cheaper.
BASIS_HINT_TRAILS = 16


def _negated(literal):
    return literal[1:] if literal.startswith("-") else f"-{literal}"


class SatXorQuasidifferentialModel(SatTrailSearchModel):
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

    def _input_wires(self, component):
        """
        Return the source of each input bit of ``component``, in the order it reads them.

        Each source is a ``(source_id, bit_position)`` pair.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: sat = SatXorQuasidifferentialModel(cipher)
            sage: sat._input_wires(cipher.component_from_id('xor_0_0'))
            [('plaintext', 0), ('plaintext', 1), ('key', 0), ('key', 1)]
        """
        return [(source_id, position) for source_id, position, _ in self._component_wire_reads(component)]

    def _difference_bit_map(self, component):
        """
        Return which input bit each output bit of a bit-moving component copies.

        Entry ``i`` is the position in ``_input_wires`` that output bit ``i`` copies, or ``None`` if the component
        forces output bit ``i`` to zero, as a shift does. The whole result is ``None`` for a component that does more
        than move bits, an S-box above all.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = RotateCipher(bit_size=2, rotation_amount=1)
            sage: sat = SatXorQuasidifferentialModel(cipher)
            sage: sat._difference_bit_map(cipher.component_from_id('rot_0_0'))
            [1, 0]
        """
        positions = list(range(len(self._input_wires(component))))
        output_bit_size = component.output_bit_size

        if component.type in (CIPHER_OUTPUT, INTERMEDIATE_OUTPUT):
            return positions if len(positions) == output_bit_size else None
        if component.type == PERMUTATION_COMPONENT:
            return list(component._bit_perm())
        if component.type != WORD_OPERATION:
            return None

        operation = component.description[0]
        if operation == "NOT":
            # Theorem 3.2 (4): a translation leaves the difference alone.
            return positions if len(positions) == output_bit_size else None
        if operation == "ROTATE":
            rotation = component._rotation_amount()
            return positions[-rotation:] + positions[:-rotation]
        if operation == "SHIFT":
            return self._shift_bit_map(output_bit_size, component.description[1])

        return None

    @staticmethod
    def _shift_bit_map(output_bit_size, shift_amount):
        """
        Return which input bit each output bit of a shift copies, ``None`` for a bit the shift fills with zero.

        INPUT:

        - ``output_bit_size`` -- **integer**; the bit size of the shift
        - ``shift_amount`` -- **integer**; positive to the right, negative to the left

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._shift_bit_map(4, 1)
            [None, 0, 1, 2]
            sage: SatXorQuasidifferentialModel._shift_bit_map(4, -1)
            [1, 2, 3, None]
        """
        bit_map = [None] * output_bit_size
        if shift_amount < 0:
            shift_amount = -shift_amount
            for index in range(output_bit_size - shift_amount):
                bit_map[index] = shift_amount + index
        else:
            for index in range(output_bit_size - shift_amount):
                bit_map[shift_amount + index] = index

        return bit_map

    def _wire_bit(self, known, source_id, position):
        bits = known.get(source_id)

        return None if bits is None else bits[position]

    def _learn(self, known, id_, positions_and_bits):
        """
        Record the difference bits ``positions_and_bits`` of ``id_`` in ``known``; return whether anything is new.

        ``ValueError`` is raised if a bit contradicts one already known.
        """
        bits = known.setdefault(id_, [None] * self._bit_size_of(id_))
        changed = False
        for position, bit in positions_and_bits:
            if bit is None:
                continue
            if bits[position] is None:
                bits[position] = bit
                changed = True
            elif bits[position] != bit:
                raise ValueError(
                    f"{id_} bit {position}: the fixed values force both "
                    f"{bits[position]} and {bit}, so they contradict each other"
                )

        return changed

    def _propagate_forward(self, component, known):
        if component.type == CONSTANT:
            # A constant is the same in both members of the pair.
            return self._learn(known, component.id, [(position, 0) for position in range(component.output_bit_size)])

        wires = self._input_wires(component)
        input_bits = [self._wire_bit(known, source_id, position) for source_id, position in wires]
        output_bit_size = component.output_bit_size

        if component.type == WORD_OPERATION and component.description[0] == "XOR":
            learned = []
            for position in range(output_bit_size):
                operands = input_bits[position::output_bit_size]
                if None not in operands:
                    learned.append((position, sum(operands) % 2))
            return self._learn(known, component.id, learned)

        bit_map = self._difference_bit_map(component)
        if bit_map is None or None in input_bits:
            return False

        return self._learn(
            known,
            component.id,
            [(position, 0 if source is None else input_bits[source]) for position, source in enumerate(bit_map)],
        )

    def _propagate_backward(self, component, known):
        output_bits = known.get(component.id)
        if output_bits is None:
            return False

        wires = self._input_wires(component)
        if component.type == WORD_OPERATION and component.description[0] == "XOR":
            return self._xor_backward(component, wires, output_bits, known)

        bit_map = self._difference_bit_map(component)
        if bit_map is None:
            return False

        changed = False
        for position, source in enumerate(bit_map):
            if source is None or output_bits[position] is None:
                continue
            source_id, source_position = wires[source]
            changed |= self._learn(known, source_id, [(source_position, output_bits[position])])

        return changed

    def _xor_backward(self, component, wires, output_bits, known):
        # An output bit with exactly one unknown operand decides that operand.
        output_bit_size = component.output_bit_size
        changed = False
        for position in range(output_bit_size):
            if output_bits[position] is None:
                continue
            column = list(range(position, len(wires), output_bit_size))
            unknown = [index for index in column if self._wire_bit(known, *wires[index]) is None]
            if len(unknown) != 1:
                continue
            parity = output_bits[position]
            for index in column:
                if index != unknown[0]:
                    parity ^= self._wire_bit(known, *wires[index])
            source_id, source_position = wires[unknown[0]]
            changed |= self._learn(known, source_id, [(source_position, parity)])

        return changed

    def _known_differences(self, fixed_variables):
        """
        Return the difference bits the ``equal`` constraints of ``fixed_variables`` decide: ``{id: [bit or None]}``.

        The fixed values are the starting point. From there differences are pushed forward and backward through the
        components that only move or XOR bits, until nothing changes.

        INPUT:

        - ``fixed_variables`` -- **list**; the constraints, built with ``set_fixed_variables``

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: sat = SatXorQuasidifferentialModel(RotateCipher(bit_size=2, rotation_amount=1))
            sage: sat._known_differences([set_fixed_variables('plaintext', 'equal', [0, 1], [1, 0])])['rot_0_0']
            [0, 1]
        """
        known = {}
        cipher_ids = set(self._cipher.inputs) | {component.id for component in self._cipher.all_components()}
        for fixed in fixed_variables:
            if fixed.get("constraint_type") != "equal" or fixed["component_id"] not in cipher_ids:
                continue
            self._learn(
                known, fixed["component_id"], zip(fixed["bit_positions"], (int(bit) for bit in fixed["bit_values"]))
            )

        changed = True
        while changed:
            changed = False
            for component in self._cipher.all_components():
                changed |= self._propagate_forward(component, known)
                changed |= self._propagate_backward(component, known)

        return known

    def _sbox_differences_from(self, known):
        """
        Return ``{sbox_id: (a, b)}`` for the S-boxes whose input and output differences ``known`` decides fully.
        """
        differences = {}
        for component in self._cipher.all_components():
            if component.type != SBOX:
                continue
            output_bits = known.get(component.id)
            if output_bits is None or None in output_bits:
                continue
            input_bits = [
                self._wire_bit(known, source_id, position) for source_id, position in self._input_wires(component)
            ]
            if None in input_bits:
                continue
            differences[component.id] = (self._bits_to_integer(input_bits), self._bits_to_integer(output_bits))

        return differences

    @staticmethod
    def _bits_to_integer(bits):
        value = 0
        for bit in bits:
            value = (value << 1) | bit

        return value

    # ------------------------------------------------------------------ #
    #  Weights                                                            #
    # ------------------------------------------------------------------ #

    def _qdt_local_weight_variables(self, component, max_weight):
        """
        The local weight indicators ``hw_qdt_<component id>_<i>`` of a component.

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: SatXorQuasidifferentialModel(cipher)._qdt_local_weight_variables(cipher.component_from_id('xor_0_0'), 2)
            ['hw_qdt_xor_0_0_0', 'hw_qdt_xor_0_0_1']
        """
        return [f"hw_qdt_{component.id}_{i}" for i in range(int(max_weight))]

    def calculate_component_weight(self, component, out_suffix, output_values_dict):
        """
        Return the local quasidifferential weight of ``component``: the number of its true ``hw_qdt_`` indicators.

        A component without indicators (XOR, LinearLayer, ...) has weight 0.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``out_suffix`` -- **string**; the suffix of the output variables, unused here
        - ``output_values_dict`` -- **dictionary**; the solver assignment, from variable name to value

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: sat = SatXorQuasidifferentialModel(cipher)
            sage: sat.calculate_component_weight(cipher.component_from_id('xor_0_0'), '', {'hw_qdt_and_0_0_0': 1})
            0
        """
        prefix = f"hw_qdt_{component.id}_"

        return sum(value for variable, value in output_values_dict.items() if variable.startswith(prefix))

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

    @staticmethod
    def _component_wire_reads(component):
        """
        Yield ``(source_id, position, read_index)`` for every input bit a component reads.

        ``read_index`` counts how many times THIS component has already read THIS bit. A component may read the same
        wire bit more than once -- DES's expansion feeds 16 bits of ``permutation_0_0`` into both halves of
        ``xor_0_7`` -- and each read is a separate branch of the copy map, so each needs its own mask variable.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: list(SatXorQuasidifferentialModel._component_wire_reads(cipher.component_from_id('xor_0_0')))
            [('plaintext', 0, 0), ('plaintext', 1, 0), ('key', 0, 0), ('key', 1, 0)]
        """
        reads_so_far = defaultdict(int)
        for input_id, bit_positions in zip(component.input_id_links, component.input_bit_positions):
            for position in bit_positions:
                read_index = reads_so_far[(input_id, position)]
                reads_so_far[(input_id, position)] += 1
                yield input_id, position, read_index

    @staticmethod
    def _branch_mask_id(source_id, position, consumer_id, read_index):
        """
        Return the name of the branch mask of one read of a forked wire bit.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._branch_mask_id('plaintext', 16, 'modadd_0_1', 0)
            'qdt_plaintext_16_to_modadd_0_1'
            sage: SatXorQuasidifferentialModel._branch_mask_id('permutation_0_0', 63, 'xor_0_7', 1)
            'qdt_permutation_0_0_63_to_xor_0_7_read1'
        """
        suffix = "" if read_index == 0 else f"_read{read_index}"

        return f"qdt_{source_id}_{position}_to_{consumer_id}{suffix}"

    def qdt_input_bit_id(self, component, source_id, position, read_index=0):
        """
        Return the mask variable through which ``component`` reads a wire bit.

        A wire read exactly once keeps the shared name ``qdt_<source>_<position>``: the XOR of a single branch mask is
        that mask. A FORKED wire gets one variable per read, tied to the source by ``_fork_constraints``.

        INPUT:

        - ``component`` -- **Component object**; the component reading the bit
        - ``source_id`` -- **string**; the id of the wire's source
        - ``position`` -- **integer**; the bit position in ``source_id``
        - ``read_index`` -- **integer** (default: `0`); how many times ``component`` read the bit before

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=2)
            sage: sat = SatXorQuasidifferentialModel(speck)
            sage: sat.qdt_input_bit_id(speck.component_from_id('modadd_0_1'), 'plaintext', 16)
            'qdt_plaintext_16_to_modadd_0_1'
            sage: sat.qdt_input_bit_id(speck.component_from_id('rot_0_0'), 'plaintext', 0)
            'qdt_plaintext_0'
        """
        consumers = self._wire_consumers.get((source_id, position), ())
        if len(consumers) <= 1:
            return f"qdt_{source_id}_{position}"

        return self._branch_mask_id(source_id, position, component.id, read_index)

    def _qdt_input_bit_ids(self, component):
        """
        Return the mask variables of the inputs of ``component``, forked wires by their per-read branch variables.

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: SatXorQuasidifferentialModel(cipher)._qdt_input_bit_ids(cipher.component_from_id('xor_0_0'))
            ['qdt_plaintext_0', 'qdt_plaintext_1', 'qdt_key_0', 'qdt_key_1']
        """
        return [
            self.qdt_input_bit_id(component, input_id, position, read_index)
            for input_id, position, read_index in self._component_wire_reads(component)
        ]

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

    def _qdt_get_operands(self, solution):
        # The literals excluding the cipher-input differences and masks of ``solution``.
        operands = []
        for input_, bit_len in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            operands.extend(self._excluding_literals(input_, solution["components_values"][input_], bit_len))

        return operands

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

    def _is_nonlinear_component(self, component):
        if SBOX in component.type:
            return True
        if component.type == WORD_OPERATION and component.description[0] in ("AND", "MODADD", "MODSUB", "OR"):
            return True

        return False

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

    def find_all_xor_quasidifferential_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return all the quasidifferential trails of weight exactly ``fixed_weight``.

        INPUT:

        - ``fixed_weight`` -- **integer**; the weight of the trails
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(speck)
            sage: fixed_values = [set_fixed_variables('plaintext', 'equal', range(8), integer_to_bit_list(0x08, 8, 'big')),
            ....:                 set_fixed_variables('key', 'equal', range(16), (0,) * 16)]
            sage: len(sat.find_all_xor_quasidifferential_trails_with_fixed_weight(0, fixed_values=fixed_values))
            32
        """
        solutions, _ = self._solutions_at_weight(fixed_weight, fixed_values, fixed_masks or [], solver_name, None, None)
        for solution in solutions:
            solution["test_name"] = "find_all_xor_quasidifferential_trails_with_fixed_weight"

        return solutions

    def find_all_xor_quasidifferential_trails_with_weight_at_most(
        self, max_weight, min_weight=0, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return all the quasidifferential trails of weight between ``min_weight`` and ``max_weight``.

        INPUT:

        - ``max_weight`` -- **integer**; the highest weight
        - ``min_weight`` -- **integer** (default: `0`); the lowest weight
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, built with ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(speck)
            sage: fixed_values = [set_fixed_variables('plaintext', 'equal', range(8), integer_to_bit_list(0x08, 8, 'big')),
            ....:                 set_fixed_variables('key', 'equal', range(16), (0,) * 16)]
            sage: trails = sat.find_all_xor_quasidifferential_trails_with_weight_at_most(1, fixed_values=fixed_values)
            sage: sorted({trail['total_weight'] for trail in trails})
            [0.0, 1.0]
        """
        solutions_list = []
        for weight in range(min_weight, max_weight + 1):
            solutions = self.find_all_xor_quasidifferential_trails_with_fixed_weight(
                weight, fixed_values=fixed_values, fixed_masks=fixed_masks, solver_name=solver_name
            )
            for solution in solutions:
                solution["test_name"] = "find_all_xor_quasidifferential_trails_with_weight_at_most"
            solutions_list.extend(solutions)

        return solutions_list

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

        - **dictionary**; with keys ``characteristic``, ``trails``, ``dimension``, ``key_equations``, ``key_rank``,
          ``weak_key_fraction`` and ``probability_in_class``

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
            raise ValueError(
                f"No characteristic of weight {fixed_weight} satisfies fixed_values with zero masks: "
                "the basis exists only at the weight of the characteristic."
            )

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
            "characteristic": characteristic,
            "trails": trails,
            "dimension": len(trails),
            "key_equations": key_equations,
            "key_rank": key_rank,
            "weak_key_fraction": Fraction(1, 2**key_rank) if solvable else Fraction(0),
            "probability_in_class": 2.0 ** (len(trails) - int(fixed_weight)) if solvable else 0.0,
        }

    @staticmethod
    def combine_deterministic_xor_quasidifferential_trail_bases(bases):
        """
        Return the distribution ``{probability: share of keys}`` of a differential from the bases of its
        characteristics.

        INPUT:

        - ``bases`` -- **list**; the bases, as returned by ``find_deterministic_xor_quasidifferential_trail_basis``

        EXAMPLES:

        Two characteristics of probability 2^-8 and 2^-12 in their own classes of keys::

            sage: from fractions import Fraction
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: bases = [{'key_equations': [(0b11, 1)], 'probability_in_class': 2.0**-7},
            ....:          {'key_equations': [(0b01, 0)], 'probability_in_class': 2.0**-9}]
            sage: sorted(SatXorQuasidifferentialModel.combine_deterministic_xor_quasidifferential_trail_bases(bases).items())
            [(0.0, Fraction(1, 4)),
             (0.00195312500000000, Fraction(1, 4)),
             (0.00781250000000000, Fraction(1, 4)),
             (0.00976562500000000, Fraction(1, 4))]
        """
        number_of_subsets = 1 << len(bases)

        # Start from the share of keys solving the equations of AT LEAST the characteristics in a subset, and turn it
        # into EXACTLY those characteristics by Mobius inversion.
        shares = []
        for subset in range(number_of_subsets):
            equations = [
                equation
                for index, basis in enumerate(bases)
                if subset >> index & 1
                for equation in basis["key_equations"]
            ]
            rank, solvable = SatXorQuasidifferentialModel._gf2_rank(equations)
            shares.append(Fraction(1, 2**rank) if solvable else Fraction(0))

        for index in range(len(bases)):
            for subset in range(number_of_subsets):
                if not subset >> index & 1:
                    shares[subset] -= shares[subset | 1 << index]

        distribution = defaultdict(Fraction)
        for subset, share in enumerate(shares):
            if share:
                probability = sum(
                    (basis["probability_in_class"] for index, basis in enumerate(bases) if subset >> index & 1), 0.0
                )
                distribution[probability] += share

        return dict(sorted(distribution.items()))

    @staticmethod
    def _gf2_rank(equations):
        """
        Return the rank of a system of linear equations over GF(2) and whether it is solvable.

        Each equation is ``(row, value)``, the row an integer whose bits are the coefficients.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._gf2_rank([(0b11, 1), (0b01, 0), (0b10, 1)])
            (2, True)
            sage: SatXorQuasidifferentialModel._gf2_rank([(0b11, 1), (0b11, 0)])
            (1, False)
        """
        pivots = {}
        solvable = True
        for row, value in equations:
            row, value = int(row), int(value)
            while row:
                leading_bit = row.bit_length() - 1
                if leading_bit not in pivots:
                    pivots[leading_bit] = (row, value)
                    break
                pivot_row, pivot_value = pivots[leading_bit]
                row ^= pivot_row
                value ^= pivot_value
            if not row and value:
                solvable = False

        return len(pivots), solvable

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

    def _characteristics(self, max_weight, fixed_values, solver_name):
        # Every characteristic of weight at most ``max_weight``: the trails with zero masks.
        self.build_xor_quasidifferential_trail_model(weight=max_weight, fixed_variables=fixed_values)
        model = self._model_constraints + [f"-{mask_id}" for mask_id in self._mask_ids()]
        characteristics = []
        self._model_constraints = list(model)
        solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)
        while is_satisfiable(solution):
            characteristics.append(solution)
            model.append(self._blocking_clause(solution))
            self._model_constraints = list(model)
            solution = self.solve(XOR_QUASIDIFFERENTIAL, solver_name=solver_name)

        return characteristics

    def _basis_of(self, characteristic, fixed_masks, solver_name):
        return self.find_deterministic_xor_quasidifferential_trail_basis(
            int(characteristic["total_weight"]),
            fixed_values=self._pinned_differences(characteristic),
            fixed_masks=fixed_masks,
            solver_name=solver_name,
        )

    def _pinned_differences(self, characteristic):
        # The fixed values deciding every difference of ``characteristic``.
        return [
            set_fixed_variables(
                id_,
                "equal",
                range(size),
                integer_to_bit_list(int(characteristic["components_values"][id_]["value"], 16), size, "big"),
            )
            for id_, size in list(zip(self._cipher.inputs, self._cipher.inputs_bit_size))
            + [(component.id, component.output_bit_size) for component in self._cipher.all_components()]
        ]

    def _heavier_trail_searches(self, characteristics, min_weight, max_weight):
        # The (fixed values, weight) searches listing the trails heavier than each characteristic.
        searches = []
        for characteristic in characteristics:
            pinned = self._pinned_differences(characteristic)
            lowest = max(min_weight, int(characteristic["total_weight"]) + 1)
            searches += [(pinned, weight) for weight in range(lowest, max_weight + 1)]

        return searches

    def estimate_fixed_key_probability(
        self,
        max_weight,
        min_weight=0,
        fixed_values=[],
        fixed_masks=None,
        solver_name=solvers.SOLVER_DEFAULT,
        key=None,
        max_trails_per_weight=None,
        timeout_per_weight=None,
        use_trail_basis=False,
    ):
        """
        Estimate the probability of a differential for a fixed key by summing its quasidifferential trails
        (Theorem 4.1).

        Each trail contributes ``(-1)^(key_mask . key) * sign * 2^-weight``. Without ``key``, only the trails whose
        key masks are zero are counted, which gives the probability averaged over all the keys.

        INPUT:

        - ``max_weight`` -- **integer**; the highest weight of the trails
        - ``min_weight`` -- **integer** (default: `0`); the lowest weight of the trails
        - ``fixed_values`` -- **list** (default: `[]`); difference constraints, usually the input and output
          differences
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, the boundary masks if ``None``
        - ``solver_name`` -- **string** (default: `CRYPTOMINISAT_EXT`); the SAT solver
        - ``key`` -- **integer** (default: `None`); the key, all the key inputs concatenated in the order of the
          inputs of the cipher
        - ``max_trails_per_weight`` -- **integer** (default: `None`); stop listing a weight after this many trails
        - ``timeout_per_weight`` -- **number** (default: `None`); stop listing a weight after this many seconds
        - ``use_trail_basis`` -- **boolean** (default: `False`); sum the deterministic trails through bases
          ([BNS2026]_) and list only the heavier trails

        OUTPUT:

        - **dictionary**; with keys ``trails``, ``estimated_probability``, ``num_trails``, ``num_trails_found``,
          ``key``, ``averaged_over_keys``, ``truncated``, ``truncated_weights`` and ``bases``

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: sat = SatXorQuasidifferentialModel(speck)
            sage: fixed_values = [set_fixed_variables('plaintext', 'equal', range(8), integer_to_bit_list(0x08, 8, 'big')),
            ....:                 set_fixed_variables('key', 'equal', range(16), (0,) * 16)]
            sage: sat.estimate_fixed_key_probability(0, fixed_values=fixed_values, key=0)['estimated_probability']
            1.0
        """
        if fixed_masks is None:
            fixed_masks = self.boundary_masks()

        key_input_names = self._key_inputs()
        trails = []
        truncated_weights = []
        characteristics = self._characteristics(max_weight, fixed_values, solver_name) if use_trail_basis else []
        bases = [
            self._basis_of(characteristic, fixed_masks, solver_name)
            for characteristic in characteristics
            if characteristic["total_weight"] >= min_weight
        ]
        total, num_trails, num_trails_found = self._sum_of_deterministic_trails(bases, key)

        # Without the basis: every trail of the differential, weight by weight. With it: only the heavier trails,
        # one characteristic at a time with its differences pinned.
        if use_trail_basis:
            searches = self._heavier_trail_searches(characteristics, min_weight, max_weight)
        else:
            searches = [(fixed_values, weight) for weight in range(min_weight, max_weight + 1)]

        for values, weight in searches:
            solutions, truncated = self._solutions_at_weight(
                weight,
                values,
                fixed_masks,
                solver_name,
                max_trails_per_weight,
                timeout_per_weight,
                suggest_basis=not use_trail_basis,
            )
            if truncated and weight not in truncated_weights:
                truncated_weights.append(weight)
            num_trails_found += len(solutions)
            for solution in solutions:
                trail = self._trail_record(solution, key_input_names, key)
                if trail is None:
                    continue
                trails.append(trail)
                total += trail["correlation"]
                num_trails += 1

        return {
            "trails": trails,
            "estimated_probability": total,
            "num_trails": num_trails,
            "num_trails_found": num_trails_found,
            "key": key,
            "averaged_over_keys": key is None,
            "truncated": bool(truncated_weights),
            "truncated_weights": sorted(truncated_weights),
            "bases": bases,
        }

    @staticmethod
    def _sum_of_deterministic_trails(bases, key):
        # The sum of the 2^d deterministic trails of each basis, without listing them.
        total = 0.0
        num_trails = 0
        num_trails_found = 0
        for basis in bases:
            num_trails_found += 2 ** basis["dimension"]
            if key is None:
                num_trails += 2 ** (basis["dimension"] - basis["key_rank"])
                total += basis["probability_in_class"] * basis["weak_key_fraction"]
            else:
                num_trails += 2 ** basis["dimension"]
                if all(bin(mask & key).count("1") % 2 == value for mask, value in basis["key_equations"]):
                    total += basis["probability_in_class"]

        return total, num_trails, num_trails_found

    def boundary_masks(self):
        """
        Return the mask constraints setting to zero the masks of the plaintext and of the last state output.

        These are the boundary masks of Theorem 4.1: summing the trails with zero input and output masks gives the
        probability of the differential. The key-schedule outputs keep free masks, because weak-key conditions come
        from them.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: [mask['component_id'] for mask in sat.boundary_masks()]
            ['plaintext', 'cipher_output_1_12']
        """
        if INPUT_PLAINTEXT not in self._cipher.inputs:
            raise ValueError(
                f"{self._cipher.id}: the input mask cannot be placed automatically, "
                f"because this cipher has no {INPUT_PLAINTEXT!r} input "
                f"(its inputs are {self._cipher.inputs}). Build fixed_masks by hand."
            )

        block_bit_size = self._cipher.output_bit_size
        # Keep the state outputs only: "round_output" or "round_key_output" decides, as both have the same type.
        state_outputs = [
            component.id
            for component in self._cipher.all_components()
            if component.description[0] in ("round_output", "cipher_output")
            and component.output_bit_size == block_bit_size
        ]
        last_round = int(state_outputs[-1].split("_")[-2])
        component_ids = [INPUT_PLAINTEXT] + [
            output_id for output_id in state_outputs if int(output_id.split("_")[-2]) == last_round
        ]

        return [
            {"component_id": component_id, "bit_positions": range(block_bit_size), "bit_values": [0] * block_bit_size}
            for component_id in component_ids
        ]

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

    def _count_trail_and_hint(self, solution, weight, mask_ids, trails_per_characteristic):
        # Count the trails of each characteristic and suggest the basis once one has many deterministic trails.
        differences = tuple(value for _, value in self._difference_bits(solution))
        count, own_weight = trails_per_characteristic.get(differences, (0, False))
        count += 1
        own_weight = own_weight or not any(solution["qdt_variable_assignment"].get(mask_id) for mask_id in mask_ids)
        trails_per_characteristic[differences] = (count, own_weight)
        if own_weight and count >= BASIS_HINT_TRAILS:
            print(
                f"A characteristic of weight {weight} has at least {BASIS_HINT_TRAILS} deterministic trails. "
                "With use_trail_basis=True, estimate_fixed_key_probability gets the same sum from a basis "
                "of d trails in d + 2 solver calls, instead of listing all 2^d of them."
            )
            return True

        return False

    def _key_inputs(self):
        return [
            input_id
            for input_id in self._cipher.inputs
            if input_id == INPUT_KEY or input_id.startswith(f"{INPUT_KEY}_")
        ]

    def _mask_ids(self):
        return [
            variable_id
            for variable_id in self._variables_list
            if variable_id.startswith("qdt_") and not variable_id.startswith("qdt_dummy_")
        ]

    def _difference_bits(self, solution):
        # The difference bits of ``solution``, cipher inputs first, as (variable, value) pairs.
        assignment = solution["qdt_variable_assignment"]
        bits = [
            f"{id_}_{position}"
            for id_, bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size)
            for position in range(bit_size)
        ] + [
            f"{component.id}_{position}"
            for component in self._cipher.all_components()
            for position in range(component.output_bit_size)
        ]

        return [(bit, assignment[bit]) for bit in bits if bit in assignment]

    def _trail_record(self, solution, key_input_names, key):
        """
        Return the sign, weight, key mask and correlation of a trail for ``key``, or ``None`` if, averaged over the
        keys, the trail cancels out.
        """
        key_mask = 0
        key_mask_per_input = {}
        for input_id in key_input_names:
            size = self._cipher.inputs_bit_size[self._cipher.inputs.index(input_id)]
            value = int(solution["components_values"][input_id].get("mask", "0x0"), 16)
            key_mask_per_input[input_id] = value
            key_mask = (key_mask << size) | value

        if key is None:
            key_factor = 0 if key_mask else 1
        else:
            key_factor = -1 if bin(key_mask & key).count("1") % 2 else 1
        if not key_factor:
            return None

        sign = self.compute_trail_sign(solution)
        weight = solution["total_weight"]

        return {
            "sign": sign,
            "weight": weight,
            "key_mask": key_mask,
            "key_mask_per_input": key_mask_per_input,
            "correlation": key_factor * sign * (2.0 ** (-weight)),
        }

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

    @staticmethod
    def _mask_hex_value(identifier, bit_size, variable2value):
        """
        Return the mask of ``identifier`` in ``variable2value`` as a hexadecimal string; a missing bit is 0.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._mask_hex_value('x', 8, {'qdt_x_0': 1, 'qdt_x_7': 1})
            '0x81'
        """
        value = 0
        for position in range(bit_size):
            value = (value << 1) | variable2value.get(f"qdt_{identifier}_{position}", 0)
        hex_digits = bit_size // 4 + (bit_size % 4 != 0)

        return f"{value:#0{hex_digits + 2}x}"

    # ------------------------------------------------------------------ #
    #  Trail sign (post-processing of a solved trail)                     #
    # ------------------------------------------------------------------ #
    #
    # The search finds trails and their WEIGHT (-log2|correlation|). The SIGN of the correlation is computed after
    # solving, from the solved differences and masks. Per Definition 4.1 the correlation of a trail is the PRODUCT of
    # the local coefficients of its components, so the sign is the product of their local signs. Only SBOX, AND, OR,
    # MODADD, MODSUB, NOT and CONSTANT contribute a sign other than +1.

    def compute_trail_sign(self, solution):
        """
        Return the sign, 1 or -1, of the correlation of the solved trail ``solution``.

        INPUT:

        - ``solution`` -- **dictionary**; a solution of this model

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: sat = SatXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))
            sage: trail = sat.find_one_xor_quasidifferential_trail_with_fixed_weight(2)
            sage: sat.compute_trail_sign(trail) in (1, -1)
            True
        """
        assignment = solution.get("qdt_variable_assignment")
        previous_assignment = getattr(self, "_variable2value", None)
        if assignment is not None:
            self._variable2value = assignment
        try:
            return self._compute_trail_sign(solution)
        finally:
            if assignment is not None:
                self._variable2value = previous_assignment

    def _compute_trail_sign(self, solution):
        components_solutions = solution["components_values"]
        sign = 1
        for component in self._cipher.all_components():
            local_sign = self._local_sign_rule(component)
            if local_sign is not None:
                sign *= local_sign(component, components_solutions)

        return sign

    def _local_sign_rule(self, component):
        if SBOX in component.type:
            return self._sbox_local_sign
        if CONSTANT in component.type:
            return self._constant_local_sign
        if component.type != WORD_OPERATION:
            return None

        return {
            "AND": self._and_local_sign,
            "MODADD": self._modadd_local_sign,
            "MODSUB": self._modsub_local_sign,
            "NOT": self._not_local_sign,
            "OR": self._or_local_sign,
        }.get(component.description[0])

    @staticmethod
    def _parity(value):
        return bin(value).count("1") % 2

    def _bit_size_of(self, id_):
        for input_id, input_bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            if input_id == id_:
                return input_bit_size
        for component in self._cipher.all_components():
            if component.id == id_:
                return component.output_bit_size

        raise ValueError(f"{id_}: unknown cipher input or component id")

    def _read_component_input_integer(self, component, field, components_solutions):
        # The input difference ("value") or mask ("mask") of ``component``, as one integer.
        if field == "mask":
            return self._read_component_input_mask(component)
        result = 0
        for input_id, bit_positions in zip(component.input_id_links, component.input_bit_positions):
            upstream_size = self._bit_size_of(input_id)
            upstream_value = int(components_solutions[input_id][field], 16)
            for position in bit_positions:
                result = (result << 1) | (upstream_value >> (upstream_size - 1 - position)) & 1

        return result

    def _read_component_input_mask(self, component):
        # The masks a component reads are its branch masks, not the mask of the source of a forked wire.
        variable2value = getattr(self, "_variable2value", None)
        if not variable2value:
            raise ValueError(
                f"{component.id}: no solver assignment available for mask "
                f"reconstruction -- _parse_solver_output must run first."
            )
        result = 0
        for input_id, position, read_index in self._component_wire_reads(component):
            variable = self.qdt_input_bit_id(component, input_id, position, read_index)
            result = (result << 1) | variable2value.get(variable, 0)

        return result

    def _read_component_input_operands(self, component, field, components_solutions, num_operands, word_size):
        full_value = self._read_component_input_integer(component, field, components_solutions)
        total_bits = num_operands * word_size
        mask = (1 << word_size) - 1

        return [(full_value >> (total_bits - (index + 1) * word_size)) & mask for index in range(num_operands)]

    def _sbox_local_sign(self, component, components_solutions):
        qdt = self.sboxes_qdt_matrices.get(str(component.description))
        if qdt is None:
            raise ValueError(
                f"{component.id}: no cached QDT matrix found for sign "
                f"lookup -- was sat_xor_quasidifferential_propagation_constraints "
                f"called for this sbox before solving?"
            )
        n = component.input_bit_size
        m = component.output_bit_size
        a = self._read_component_input_integer(component, "value", components_solutions)
        u = self._read_component_input_integer(component, "mask", components_solutions)
        b = int(components_solutions[component.id]["value"], 16)
        v = int(components_solutions[component.id]["mask"], 16)
        coefficient = qdt[(2**m) * b + v, (2**n) * a + u]
        if coefficient == 0:
            raise ValueError(
                f"{component.id}: the solved (a={a:#x}, u={u:#x}, "
                f"b={b:#x}, v={v:#x}) transition has a zero QDT "
                f"coefficient -- this should never happen for a valid "
                f"SAT solution."
            )

        return 1 if coefficient > 0 else -1

    def _two_operand_values(self, component, components_solutions):
        if component.description[1] != 2:
            raise NotImplementedError(
                f"{component.id}: sign computation for {component.description[0]} is only implemented for 2 operands."
            )
        word_size = component.output_bit_size
        a, b = self._read_component_input_operands(component, "value", components_solutions, 2, word_size)
        u, v = self._read_component_input_operands(component, "mask", components_solutions, 2, word_size)
        c = int(components_solutions[component.id]["value"], 16)
        w = int(components_solutions[component.id].get("mask", "0x0"), 16)

        return a, b, c, u, v, w, word_size

    def _and_local_sign(self, component, components_solutions):
        a, b, c, u, v, _, word_size = self._two_operand_values(component, components_solutions)

        return self._and_sign_word(a, b, c, u, v, word_size)

    def _modadd_local_sign(self, component, components_solutions):
        a, b, c, u, v, w, word_size = self._two_operand_values(component, components_solutions)

        return self._modadd_sign_word(a, b, c, u, v, w, word_size)

    def _not_local_sign(self, component, components_solutions):
        # Theorem 3.2 (4): the translation by the all-one word multiplies by (-1)^(v . 1).
        v = int(components_solutions[component.id]["mask"], 16)

        return -1 if self._parity(v) else 1

    def _or_local_sign(self, component, components_solutions):
        a, b, c, u, v, w, word_size = self._two_operand_values(component, components_solutions)

        return self._or_sign_word(a, b, c, u, v, w, word_size)

    def _modsub_local_sign(self, component, components_solutions):
        a, b, c, u, v, w, word_size = self._two_operand_values(component, components_solutions)

        # z = x - y is x = z + y, so MODSUB(a, b, c, u, v, w) is MODADD with the roles of the first input and the
        # output swapped.
        return self._modadd_sign_word(c, b, a, w, v, u, word_size)

    @staticmethod
    def _or_sign_word(a, b, c, u, v, w, word_size):
        """
        Return the sign of an OR transition: AND's sign times ``(-1)^(wt(u) + wt(v) + wt(w))``.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._or_sign_word(0, 0, 0, 1, 0, 0, 1)
            -1
        """
        base = SatXorQuasidifferentialModel._and_sign_word(a, b, c, u, v, word_size)
        correction_parity = (
            SatXorQuasidifferentialModel._parity(u)
            + SatXorQuasidifferentialModel._parity(v)
            + SatXorQuasidifferentialModel._parity(w)
        ) % 2

        return base * ((-1) ** correction_parity)

    def _constant_local_sign(self, component, components_solutions):
        # Theorem 3.2 (4): a constant t multiplies by (-1)^(v . t). Base 0 reads both '0x...' and '0b...'.
        t = int(component.description[0], 0)
        v = int(components_solutions[component.id]["mask"], 16)

        return -1 if self._parity(t & v) else 1

    @staticmethod
    def _and_sign_word(a, b, c, u, v, word_size):
        """
        Return the sign of an AND transition (proof of Theorem 5.1).

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._and_sign_word(0, 0, 0, 1, 1, 1)
            -1
        """
        mask = (1 << word_size) - 1
        comp_a = a ^ mask
        comp_b = b ^ mask
        comp_c = c ^ mask
        term1 = ((comp_a & u) ^ (c & v)) & ((comp_b & v) ^ (c & u))
        term2 = (u & v) & (c ^ (a & b & comp_c))
        p = SatXorQuasidifferentialModel._parity(term1)
        q = SatXorQuasidifferentialModel._parity(term2)

        return -1 if (p ^ q) else 1

    @staticmethod
    def _modadd_sign_word(a, b, c, u, v, w, word_size):
        """
        Return the sign of a modular addition transition (proof of Theorem 5.2), through the AND of the primed values.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model import SatXorQuasidifferentialModel
            sage: SatXorQuasidifferentialModel._modadd_sign_word(0, 0, 0, 0, 0, 0, 4)
            1
        """
        mask = (1 << word_size) - 1
        abc_xor = a ^ b ^ c
        shifted_left = (abc_xor << 1) & mask
        c_prime = (abc_xor ^ shifted_left) >> 1
        a_prime = b ^ c
        b_prime = a ^ c
        u_prime = u ^ w
        v_prime = v ^ w

        return SatXorQuasidifferentialModel._and_sign_word(a_prime, b_prime, c_prime, u_prime, v_prime, word_size)
