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

# Turning the key masks of a set of trails into a probability per key class costs one signed sum per
# class, 2^rank of them, so past this rank the verdict is left undecided instead of being paid for.
MAX_KEY_MASK_RANK = 20

# Which object a key-dependence verdict is about: the differential, every characteristic with the same
# two ends summed together, or one characteristic of it. A verdict on one is no verdict on the other.
DIFFERENTIAL_SCOPE = "differential"
CHARACTERISTIC_SCOPE = "characteristic"


class SmtXorQuasidifferentialModel(SmtModel):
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

    def _input_wires(self, component):
        """
        Return the source of each input bit of ``component``, in the order it reads them.

        Each source is a ``(source_id, bit_position)`` pair.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._input_wires(cipher.component_from_id('xor_0_0'))
            [('plaintext', 0), ('plaintext', 1), ('key', 0), ('key', 1)]
        """
        return [(source_id, position) for source_id, position, _ in self._component_wire_reads(component)]

    def _difference_bit_map(self, component):
        """
        Return which input bit each output bit of a bit-moving component copies.

        Entry ``i`` is the position in ``_input_wires`` that output bit ``i`` copies, or ``None`` if
        the component forces output bit ``i`` to zero, as a shift does.

        The whole result is ``None`` for a component that does more than move bits, an S-box above
        all, whose output difference does not follow from its input difference at all.

        Difference and mask both travel along this same map, so both directions of the propagation
        read it: forward looks up where an output bit came from, backward where an input bit went.

        Each case mirrors that component's own ``smt_constraints``, so the two cannot drift apart.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES:

        A rotation by one, on two bits, swaps them::

            sage: from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = RotateCipher(bit_size=2, rotation_amount=1)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._difference_bit_map(cipher.component_from_id('rot_0_0'))
            [1, 0]

        An S-box does more than move bits, so it is refused::

            sage: from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
            sage: rectangle = RectangleBlockCipher(number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(rectangle)
            sage: smt._difference_bit_map(rectangle.component_from_id('sbox_0_1')) is None
            True
        """
        positions = list(range(len(self._input_wires(component))))
        output_bit_size = component.output_bit_size

        if component.type in (CIPHER_OUTPUT, INTERMEDIATE_OUTPUT):
            # These only concatenate the bits they read.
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
        Return the bit map of a shift by ``shift_amount``, as ``_difference_bit_map`` describes it.

        A positive amount shifts right and a negative one left; the vacated bits are forced to zero
        and map to ``None``.

        INPUT:

        - ``output_bit_size`` -- **integer**; the number of bits shifted
        - ``shift_amount`` -- **integer**; the shift amount, negative for a left shift

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._shift_bit_map(4, 1)
            [None, 0, 1, 2]
            sage: SmtXorQuasidifferentialModel._shift_bit_map(4, -1)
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
        """
        Return bit ``position`` of ``source_id``'s difference, or ``None`` when not yet known.

        INPUT:

        - ``known`` -- **dictionary**; a ``_known_differences`` map
        - ``source_id`` -- **string**; the id of a cipher input or of a component
        - ``position`` -- **integer**; the bit position in ``source_id``

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(XorCipher(word_bit_size=2, number_of_inputs=2))
            sage: smt._wire_bit({'plaintext': [1, None]}, 'plaintext', 0)
            1
            sage: smt._wire_bit({'plaintext': [1, None]}, 'key', 0) is None
            True
        """
        bits = known.get(source_id)
        return None if bits is None else bits[position]

    def _learn(self, known, id_, positions_and_bits):
        """
        Record difference bits of ``id_``, and say whether any were new.

        A bit already recorded with the other value means the fixed values contradict each other,
        which is raised rather than dropped.

        INPUT:

        - ``known`` -- **dictionary**; a ``_known_differences`` map, updated in place
        - ``id_`` -- **string**; the id of a cipher input or of a component
        - ``positions_and_bits`` -- **iterable**; the ``(position, bit)`` pairs to record; a
          ``None`` bit is skipped

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(XorCipher(word_bit_size=2, number_of_inputs=2))
            sage: known = {}
            sage: smt._learn(known, 'plaintext', [(0, 1)]), known
            (True, {'plaintext': [1, None]})
            sage: smt._learn(known, 'plaintext', [(0, 1)])
            False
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
        """
        Work out ``component``'s output difference from its inputs.

        Return whether anything was learned.

        Only components whose output difference follows from their input difference. An S-box's does
        not, which is the whole reason its difference has to come from the fixed values instead.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``known`` -- **dictionary**; a ``_known_differences`` map, updated in place

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: known = {'plaintext': [1, 0], 'key': [1, 1]}
            sage: smt._propagate_forward(cipher.component_from_id('xor_0_0'), known)
            True
            sage: known['xor_0_0']
            [0, 1]
        """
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
        """
        Work out ``component``'s input differences from its output.

        Return whether anything was learned.

        This is the direction an S-box layer needs: the caller fixes a round output, and the S-box
        output differences are only reachable by pulling that back through the linear layer above
        them.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``known`` -- **dictionary**; a ``_known_differences`` map, updated in place

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.rotate_cipher import RotateCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = RotateCipher(bit_size=2, rotation_amount=1)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: known = {'rot_0_0': [1, 0]}
            sage: smt._propagate_backward(cipher.component_from_id('rot_0_0'), known)
            True
            sage: known['plaintext']
            [0, 1]
        """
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
        """
        Solve an XOR for its one unknown operand, bit position by bit position.

        The XOR is given by its ``_input_wires`` and its known output difference. A position whose
        operands are all known teaches nothing, and one with two or more unknowns is not determined,
        so only the single-unknown case is used.

        INPUT:

        - ``component`` -- **Component object**; an XOR component of the cipher
        - ``wires`` -- **list**; the ``_input_wires`` of ``component``
        - ``output_bits`` -- **list**; the output difference of ``component``, ``None`` where
          unknown
        - ``known`` -- **dictionary**; a ``_known_differences`` map, updated in place

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: xor = cipher.component_from_id('xor_0_0')
            sage: known = {'xor_0_0': [0, 1], 'key': [1, 1]}
            sage: smt._xor_backward(xor, smt._input_wires(xor), known['xor_0_0'], known)
            True
            sage: known['plaintext']
            [1, 0]
        """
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
        Return the difference of every wire that ``fixed_variables`` already settles.

        The result is ``{id: [bit, ...]}``, with ``None`` where a bit is still unknown.

        The fixed values are the starting point. From there differences are pushed forward and
        pulled backward through the components that only move or combine bits, until nothing more is
        learned. Nothing is guessed: a bit is recorded only where the wiring forces it, so a
        characteristic that leaves wires undecided simply leaves them undecided here.

        INPUT:

        - ``fixed_variables`` -- **list**; difference constraints, built with
          ``set_fixed_variables``

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: fixed = [set_fixed_variables('plaintext', 'equal', range(2), [1, 0]),
            ....:          set_fixed_variables('key', 'equal', range(2), [1, 1])]
            sage: smt._known_differences(fixed)['xor_0_0']
            [0, 1]

        Fixing the output instead works just as well, since the XOR is also pulled backward:

            sage: fixed = [set_fixed_variables('xor_0_0', 'equal', range(2), [0, 1]),
            ....:          set_fixed_variables('key', 'equal', range(2), [1, 1])]
            sage: smt._known_differences(fixed)['plaintext']
            [1, 0]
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
        Collect the S-boxes from ``known``, as ``{sbox_id: (a, b)}``.

        There is one entry per S-box whose input difference ``a`` and output difference ``b`` are
        both known. ``known`` is the map of wire differences that ``_known_differences`` builds.

        Only S-boxes need this. An S-box is modelled from a table, one case for each transition it
        allows, and fixing ``a`` and ``b`` keeps only the few cases that agree with them. Every
        other component is modelled from a formula, so it is small already.

        An S-box that the characteristic does not decide is left out, and keeps its whole table.
        That is slower to solve but just as correct, which is why this is safe to do automatically.

        INPUT:

        - ``known`` -- **dictionary**; a ``_known_differences`` map

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(RectangleBlockCipher(number_of_rounds=1))
            sage: smt._sbox_differences_from({})
            {}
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
        """
        The integer of a bit list, bit 0 being the most significant.

        INPUT:

        - ``bits`` -- **list**; the bits, each one ``0`` or ``1``

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._bits_to_integer([1, 0, 1, 1])
            11
        """
        value = 0

        for bit in bits:
            value = (value << 1) | bit

        return value

    def _qdt_local_weight_variables(self, component, max_weight):
        """
        The local weight indicators ``hw_qdt_<component id>_<i>`` of a component.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``max_weight`` -- **integer**; the highest local weight the component can have

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._qdt_local_weight_variables(cipher.component_from_id('xor_0_0'), 3)
            ['hw_qdt_xor_0_0_0', 'hw_qdt_xor_0_0_1', 'hw_qdt_xor_0_0_2']
        """
        return [f"hw_qdt_{component.id}_{i}" for i in range(int(max_weight))]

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

    def calculate_component_weight(self, component, out_suffix, output_values_dict):
        """
        Calculate the local quasidifferential weight.

        Generalized to any component that declares hw_qdt_{component.id}_* weight-bit variables
        (currently: Sbox, via a thermometer encoding; And, via a single per-bit OR indicator -- see
        And.smt_xor_quasidifferential_propagation_constraints). For components with no such
        variables (XOR, LinearLayer, ...) the sum is naturally 0, since none match the prefix.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``out_suffix`` -- **string**; the suffix of the output variables, unused here
        - ``output_values_dict`` -- **dictionary**; the solver assignment, from variable name to
          value

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=2)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: xor = speck.component_from_id('xor_0_2')
            sage: smt.calculate_component_weight(xor, '', {})
            0
        """
        prefix = f"hw_qdt_{component.id}_"
        return sum(value for variable, value in output_values_dict.items() if variable.startswith(prefix))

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

    @staticmethod
    def _component_wire_reads(component):
        """
        Yield ``(source_id, position, read_index)`` for every input bit a component reads.

        The bits come in the order the component's constraints use them.

        ``read_index`` counts how many times THIS component has already read THIS bit. A component
        may read the same wire bit more than once -- DES's expansion feeds 16 bits of
        ``permutation_0_0`` into both halves of ``xor_0_7`` -- and each read is a separate branch of
        the copy map, so each needs its own mask variable. Keying a branch by consumer id alone
        gives the two reads one name, and ``_fork_constraints`` then emits it twice inside one
        ``xor``, where it cancels: the branch drops out of the source relation entirely.

        ``__init__``, ``_qdt_input_bit_ids`` and ``_read_component_input_mask`` all walk the reads
        through this one generator, so the three stay aligned by construction.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: list(SmtXorQuasidifferentialModel._component_wire_reads(cipher.component_from_id('xor_0_0')))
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

        It is the mask through which ``consumer_id``'s ``read_index``-th read of ``source_id`` bit
        ``position`` sees the wire. The first read keeps the plain ``_to_<consumer>`` form.

        INPUT:

        - ``source_id`` -- **string**; the id of the wire's source
        - ``position`` -- **integer**; the bit position in ``source_id``
        - ``consumer_id`` -- **string**; the id of the component reading the bit
        - ``read_index`` -- **integer**; how many times ``consumer_id`` read the bit before

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._branch_mask_id('plaintext', 16, 'modadd_0_1', 0)
            'qdt_plaintext_16_to_modadd_0_1'

        A further read of the same bit by the same component, as in DES:

            sage: SmtXorQuasidifferentialModel._branch_mask_id('permutation_0_0', 63, 'xor_0_7', 1)
            'qdt_permutation_0_0_63_to_xor_0_7_read1'
        """
        suffix = "" if read_index == 0 else f"_read{read_index}"
        return f"qdt_{source_id}_{position}_to_{consumer_id}{suffix}"

    def qdt_input_bit_id(self, component, source_id, position, read_index=0):
        """
        Return the mask variable through which ``component`` reads a wire bit.

        It is the variable of ``component``'s ``read_index``-th read of bit ``position`` of
        ``source_id``.

        A wire read exactly once keeps the shared name, which is correct: the XOR of a single branch
        mask is that mask. A FORKED wire gets one variable per read, tied to the source by the XOR
        constraint in ``_fork_constraints``.

        INPUT:

        - ``component`` -- **Component object**; the component reading the bit
        - ``source_id`` -- **string**; the id of the wire's source
        - ``position`` -- **integer**; the bit position in ``source_id``
        - ``read_index`` -- **integer** (default: `0`); how many times ``component`` read the bit
          before

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=2)
            sage: smt = SmtXorQuasidifferentialModel(speck)

        Bit 16 of the plaintext is read by two components, so each read sees the wire through its
        own branch mask:

            sage: smt.qdt_input_bit_id(speck.component_from_id('modadd_0_1'), 'plaintext', 16)
            'qdt_plaintext_16_to_modadd_0_1'

        Bit 0 has a single reader, and keeps the shared name -- the XOR of one branch is that
        branch:

            sage: smt.qdt_input_bit_id(speck.component_from_id('rot_0_0'), 'plaintext', 0)
            'qdt_plaintext_0'
        """
        consumers = self._wire_consumers.get((source_id, position), ())

        if len(consumers) <= 1:
            return f"qdt_{source_id}_{position}"

        return self._branch_mask_id(source_id, position, component.id, read_index)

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

    def _qdt_input_bit_ids(self, component):
        """
        Return the QDT mask variables of the inputs of ``component``.

        Forked wires get their per-read branch variables.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._qdt_input_bit_ids(cipher.component_from_id('xor_0_0'))
            ['qdt_plaintext_0', 'qdt_plaintext_1', 'qdt_key_0', 'qdt_key_1']
        """
        return [
            self.qdt_input_bit_id(component, input_id, position, read_index)
            for input_id, position, read_index in self._component_wire_reads(component)
        ]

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

    def _qdt_get_operands(self, solution):
        """
        Return the blocking-clause literals of a solution's primary-input boundary.

        Unlike the ordinary differential model's ``get_operands`` (which only needs to block the
        primary input DIFFERENCE, since the mask side does not exist there), a quasidifferential
        trail's boundary also includes the primary input MASK -- two trails sharing the same input
        difference but differing in input mask are genuinely different trails and must not be
        treated as duplicates.

        INPUT:

        - ``solution`` -- **dictionary**; a solution returned by ``solve``

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: len(smt._qdt_get_operands(solution))
            48

        Difference and mask of the 8-bit plaintext and of the 16-bit key.
        """
        operands = []

        for input_, bit_len in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            operands.extend(self._excluding_literals(input_, solution["components_values"][input_], bit_len))

        return operands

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

    def _is_nonlinear_component(self, component):
        """
        Return whether ``component`` adds degrees of freedom to a quasidifferential trail.

        These are the components whose specific (difference, mask) transition must be blocked when
        enumerating distinct trails.

        These are exactly the components with a nontrivial QDT: Sbox, AND, OR, MODADD and MODSUB.
        Every other currently-implemented component (XOR, NOT, LinearLayer, Permutation, Rotate,
        Shift, MixColumn, CipherOutput, IntermediateOutput, Constant) is deterministic, forwards on
        the difference side and backwards on the mask side, so blocking it would be redundant.

        A nonlinear component is not deterministic backwards on the mask side: its input masks are
        free given its output mask. ``_blocking_clause_operands`` therefore blocks them as well.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=2)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: smt._is_nonlinear_component(speck.component_from_id('modadd_0_1'))
            True
            sage: smt._is_nonlinear_component(speck.component_from_id('rot_0_0'))
            False
        """
        if SBOX in component.type:
            return True

        if component.type == WORD_OPERATION and component.description[0] in ("AND", "MODADD", "MODSUB", "OR"):
            return True

        return False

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

    def find_all_xor_quasidifferential_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return all the XOR quasidifferential trails with total weight loss ``fixed_weight``.

        Mirrors SmtXorDifferentialModel.find_all_xor_differential_trails_with_fixed_weight. A
        quasidifferential trail is fully determined by its primary-input boundary (difference AND
        mask -- see ``_qdt_get_operands``) together with the specific transition chosen at each
        NONLINEAR component (Sbox, AND, OR, MODADD, MODSUB -- see ``_is_nonlinear_component``),
        input masks included. Every other component (XOR, LinearLayer, Permutation, Rotate,
        MixColumn, ...) is fully deterministic, forwards on the difference side and backwards on the
        mask side, so it contributes no extra degrees of freedom to block on.

        INPUT:

        - ``fixed_weight`` -- **integer**; the total weight of the trails
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables``
          method
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, which ``fixed_values``
          cannot express, in the format described in ``estimate_fixed_key_probability``; see
          ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: trails = smt.find_all_xor_quasidifferential_trails_with_fixed_weight(0)
            sage: len(trails)
            96

        Ninety-six trails at weight 0 on one round of 8-bit Speck: they share the characteristic and
        differ in their masks, which is what makes a trail finer than a characteristic.

        At the weight of a characteristic its trails form a vector space, so listing them is not
        needed: ``find_deterministic_xor_quasidifferential_trail_basis`` finds a basis of them.
        """
        solutions, _ = self._solutions_at_weight(fixed_weight, fixed_values, fixed_masks or [], solver_name, None, None)

        for solution in solutions:
            solution["test_name"] = "find_all_xor_quasidifferential_trails_with_fixed_weight"

        return solutions

    def find_all_xor_quasidifferential_trails_with_weight_at_most(
        self, max_weight, min_weight=0, fixed_values=[], fixed_masks=None, solver_name=solvers.SOLVER_DEFAULT
    ):
        """
        Return all the XOR quasidifferential trails with weight in ``[min_weight, max_weight]``.

        Mirrors SmtXorDifferentialModel.find_all_xor_differential_trails_with_weight_at_most.

        INPUT:

        - ``max_weight`` -- **integer**; the highest total weight of the trails
        - ``min_weight`` -- **integer** (default: `0`); the lowest total weight of the trails
        - ``fixed_values`` -- **list** (default: `[]`); can be created using ``set_fixed_variables``
          method
        - ``fixed_masks`` -- **list** (default: `None`); mask constraints, which ``fixed_values``
          cannot express, in the format described in ``estimate_fixed_key_probability``; see
          ``boundary_masks``
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: trails = smt.find_all_xor_quasidifferential_trails_with_weight_at_most(0)
            sage: len(trails)
            96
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
            raise ValueError(
                f"No characteristic of weight {fixed_weight} satisfies fixed_values with zero masks: "
                "the basis exists only at the weight of the characteristic."
            )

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
        Return ``{probability: share of keys}`` from the bases of a differential's characteristics.

        For one key the probability of the differential is the sum of its characteristics', and each
        characteristic adds its ``probability_in_class`` only for the keys of its own weak-key class
        ([BNS2026]_, Section 3.2). The share of keys that falls in exactly a given set of classes
        comes from the ranks of the joined key equations, by inclusion-exclusion over the subsets of
        characteristics, so the cost grows as 2^(number of characteristics).

        INPUT:

        - ``bases`` -- **list**; results of ``find_deterministic_xor_quasidifferential_trail_basis``,
          for characteristics of the same differential of the same cipher

        Returns a dict from each probability to the share of keys that get it.

        EXAMPLES:

        The two characteristics of [BNS2026]_, Example 2, with K1 = k0 + k1, K2 = k2 + k3 and
        K3 = k4: the first gives 2^-7 when K1 + K2 = 1, and the second 2^-9 when K1 = 0, K2 = 1 and
        K3 = 0::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: first = {'key_equations': [(0b01111, 1)], 'probability_in_class': float(2**-7)}
            sage: second = {'key_equations': [(0b00011, 0), (0b01100, 1), (0b10000, 0)],
            ....:           'probability_in_class': float(2**-9)}
            sage: SmtXorQuasidifferentialModel.combine_deterministic_xor_quasidifferential_trail_bases([first, second])
            {0.0: Fraction(1, 2), 0.0078125: Fraction(3, 8), 0.009765625: Fraction(1, 8)}
        """
        number_of_subsets = 1 << len(bases)

        # Start from the share of keys solving the equations of AT LEAST the characteristics in a
        # subset, and turn it into EXACTLY those characteristics by Mobius inversion.
        shares = []
        for subset in range(number_of_subsets):
            equations = [
                equation
                for index, basis in enumerate(bases)
                if subset >> index & 1
                for equation in basis["key_equations"]
            ]
            rank, solvable = SmtXorQuasidifferentialModel._gf2_rank(equations)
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
        Return the rank of a linear system over GF(2), and whether it has a solution.

        INPUT:

        - ``equations`` -- **list**; ``(row, value)`` pairs, each row an integer read as a bit vector

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._gf2_rank([(0b011, 1), (0b110, 0), (0b101, 1)])
            (2, True)
            sage: SmtXorQuasidifferentialModel._gf2_rank([(0b011, 1), (0b110, 0), (0b101, 0)])
            (2, False)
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

    def _basis_of(self, characteristic, fixed_masks, solver_name):
        """
        Return ``find_deterministic_xor_quasidifferential_trail_basis`` for one characteristic.

        Every difference of the characteristic is fixed, which also lets the S-boxes keep only the
        transitions of the characteristic.

        INPUT:

        - ``characteristic`` -- **dictionary**; a trail with all masks zero, as ``_characteristics``
          returns it
        - ``fixed_masks`` -- **list**; the boundary masks, or ``None`` for ``boundary_masks``
        - ``solver_name`` -- **string**; the name of the solver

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
            sage: smt._basis_of(characteristic, None, 'Z3_EXT')['dimension']
            3
        """
        return self.find_deterministic_xor_quasidifferential_trail_basis(
            int(characteristic["total_weight"]),
            fixed_values=self._pinned_differences(characteristic),
            fixed_masks=fixed_masks,
            solver_name=solver_name,
        )

    def _pinned_differences(self, characteristic):
        """
        Return the ``fixed_values`` fixing every input and component difference of a characteristic.

        INPUT:

        - ``characteristic`` -- **dictionary**; a trail with all masks zero, as ``_characteristics``
          returns it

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
            sage: pinned = smt._pinned_differences(characteristic)
            sage: pinned[0]['component_id'], pinned[0]['bit_values'], pinned[-1]['component_id']
            ('plaintext', [0, 0, 1, 0, 0, 1], 'cipher_output_1_6')
        """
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

    def _heavier_trail_searches(self, characteristics, min_weight, max_weight):
        """
        Return the ``(fixed_values, weight)`` searches for each characteristic's heavier trails.

        Each search pins the characteristic's differences and runs from just above its weight (or
        from ``min_weight``) up to ``max_weight``.

        INPUT:

        - ``characteristics`` -- **list**; every characteristic of weight at most ``max_weight``, as
          ``_characteristics`` returns them
        - ``min_weight`` -- **integer**; the lowest weight to list
        - ``max_weight`` -- **integer**; the highest weight to list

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
            sage: characteristics = smt._characteristics(10, fixed_values, 'Z3_EXT')
            sage: [weight for _, weight in smt._heavier_trail_searches(characteristics, 0, 10)]
            [9, 10, 9, 10, 9, 10, 9, 10]
        """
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
        Estimate a probability by summing the signed correlations of quasidifferential trails.

        Every trail found with weight in ``[min_weight, max_weight]`` is summed with its SIGNED
        correlation ([BR2022]_, Theorem 4.1 / Equation 5).

        ``key`` selects WHICH probability is returned, and the two answers are different quantities:

        - ``key=None`` (default) -- the AVERAGE probability over all keys. A trail's contribution
          carries the factor chi_u(k) = (-1)^<u, k> for the mask ``u`` on the key input, and
          averaging that over all keys kills every trail with a non-zero key mask, so only the
          zero-key-mask trails are summed. Exact, and independent of any particular key.

        - ``key=<integer>`` -- the FIXED-KEY probability for that key: every trail is summed, each
          multiplied by its own chi_u(key) = (-1)^popcount(key_mask & key).

        Without the key factor the sum is neither: it is the fixed-key probability of the all-zero
        key, which is why ``key`` has no "just add them all up" setting. On a 6-round Simon
        characteristic of weight 12 the three correction trails carry non-zero key masks, and the
        fixed-key probability ranges from 2^-12.83 to 2^-11.36 across key classes while the average
        stays at 2^-12.

        Each entry of ``"trails"`` records the trail's ``"key_mask"``, so a caller can re-evaluate
        the sum for other keys without re-solving.

        signed_correlation = sign * 2**(-weight), summed over all trails.

        INPUT:

        - ``max_weight`` -- **integer**; the highest weight to enumerate
        - ``min_weight`` -- **integer** (default: `0`); the lowest weight to enumerate
        - ``fixed_values`` -- **list** (default: `[]`); ordinary DIFFERENCE constraints, built with
          ``set_fixed_variables``
        - ``fixed_masks`` -- **list** (default: `None`); QDT MASK constraints, which
          set_fixed_variables cannot express (it only fixes ordinary difference bits, never
          ``qdt_``-prefixed ones). Each entry is a dict:

          | {
          |     'component_id': 'plaintext',
          |     'bit_positions': range(64),
          |     'bit_values': [0] * 64
          |   }

          Theorem 4.1 requires the BOUNDARY masks to be zero (u_1 = u_{r+1} = 0) for the sum to
          equal the fixed-key probability of a specific differential -- pass those here, typically
          for the primary cipher inputs and the cipher output component; ``boundary_masks`` builds
          them. With ``None`` the masks come from ``boundary_masks``, because the sum is not a
          probability without them. Pass ``[]`` to set no masks.
        - ``solver_name`` -- **string** (default: `Z3_EXT`); the name of the solver
        - ``key`` -- **integer** (default: `None`); the key whose fixed-key probability is returned,
          or ``None`` for the average over all keys
        - ``max_trails_per_weight`` -- **integer** (default: `None`); stop enumerating a weight
          after this many trails. With ``use_trail_basis`` it applies to each characteristic's
          search at each weight.
        - ``timeout_per_weight`` -- **integer** (default: `None`); stop enumerating a weight after
          this many seconds. Checked between solver calls, so one slow call can overrun it. With
          ``use_trail_basis`` it applies to each characteristic's search at each weight.
        - ``use_trail_basis`` -- **boolean** (default: `False`); take the deterministic trails of each
          characteristic from a basis ([BNS2026]_) instead of listing them. Same result, see below.

        A weight is reported truncated whenever a bound stopped the loop, even if no further trail
        existed: telling the two apart would take the very solver call the bound was there to avoid.

        Masks admit many trails per weight and each one costs a full solve, so on most ciphers the
        exhaustive sum does not terminate: those two bounds make the search finish. What they return
        is not the same quantity. **Only an exhaustive sum is the fixed-key probability of Theorem
        4.1**; when a bound cuts a weight short the value is the contribution of the trails that
        were found and nothing more, and the result says so in ``"truncated"`` and
        ``"truncated_weights"``. A truncated sum of a signed series is not even an approximation
        with a known direction -- the trails left out can carry either sign.

        This method runs its own build-and-enumerate loop (rather than delegating to
        find_all_xor_quasidifferential_trails_with_weight_at_most) precisely so that fixed_masks can
        be injected into the model after each rebuild -- the same _model_constraints manipulation
        technique already used by the sign cross-validation tests. Nothing outside this file is
        modified, so no other model (differential, linear, ...) that shares
        fix_variables_value_constraints is affected.

        Inherits the same known scaling limits as the underlying blocking-clause enumeration:
        practical mainly when most DIFFERENCES are already fixed (e.g. matching a known differential
        characteristic, as in rectangle.py's own reference script), leaving primarily masks to
        enumerate.

        The trails at a characteristic's own weight w (none weighs less) are its deterministic
        trails: 2^d of them, a vector space ([BR2022]_, Theorem 4.2), adding up to 2^(d - w) or 0
        for a fixed key. With ``use_trail_basis=True`` the sum takes three steps:

        1. find every characteristic of weight at most ``max_weight`` (all masks zero);
        2. for each one, find a basis of its deterministic trails, and add 2^(d - w) if ``key``
           solves its key equations;
        3. list its heavier trails, with its differences pinned, up to ``max_weight``.

        Both ways give the same value when nothing is truncated; the bounds apply to step 3 only. A
        characteristic costs d + 3 solver calls with the basis against 2^d without: cheaper for
        large d, two calls more for d = 0 or 1, which is why it is not the default. Without it, a
        hint is printed when a characteristic has ``BASIS_HINT_TRAILS`` deterministic trails. For
        every key at once, from the deterministic trails only, see
        ``estimate_fixed_key_probability_distribution``.

        Returns a dict with:

        - ``"trails"``: one entry per summed trail, with its ``"sign"``, ``"weight"``,
          ``"key_mask"``, ``"key_mask_per_input"`` and signed ``"correlation"``; with
          ``use_trail_basis`` the deterministic trails are not listed here but in ``"bases"``;
        - ``"estimated_probability"``: the sum of all signed correlations;
        - ``"num_trails"``: how many trails were summed;
        - ``"num_trails_found"``: how many trails were found, including the ones that averaging over
          the keys discards;
        - ``"key"``: the ``key`` argument;
        - ``"averaged_over_keys"``: whether ``key`` was ``None``;
        - ``"truncated"``: whether ``max_trails_per_weight`` or ``timeout_per_weight`` cut a weight
          short; trails above ``max_weight`` are never searched, so ``False`` does not mean the sum
          is complete;
        - ``"truncated_weights"``: the weights it cut short;
        - ``"bases"``: with ``use_trail_basis``, the result of
          ``find_deterministic_xor_quasidifferential_trail_basis`` for each characteristic, else
          ``[]``.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables, integer_to_bit_list
            sage: from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT
            sage: toyspn = ToySPN1(number_of_rounds=2)

        The differential 0x02 -> 0x20, with its boundary masks pinned to zero as Theorem 4.1
        requires:

            sage: fixed_values = [
            ....:     set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6),
            ....:     set_fixed_variables(INPUT_PLAINTEXT, 'equal', range(6), integer_to_bit_list(0x02, 6, 'big')),
            ....:     set_fixed_variables('cipher_output_1_6', 'equal', range(6), integer_to_bit_list(0x20, 6, 'big')),
            ....: ]
            sage: fixed_masks = [
            ....:     {'component_id': INPUT_PLAINTEXT, 'bit_positions': range(6), 'bit_values': [0] * 6},
            ....:     {'component_id': 'cipher_output_1_6', 'bit_positions': range(6), 'bit_values': [0] * 6},
            ....: ]

        Averaged over all keys, only the two zero-key-mask trails survive out of the four found:

            sage: average = SmtXorQuasidifferentialModel(toyspn).estimate_fixed_key_probability(
            ....:     max_weight=8, fixed_values=fixed_values, fixed_masks=fixed_masks)
            sage: average['estimated_probability']
            0.125
            sage: average['num_trails'], average['num_trails_found']
            (2, 4)

        For a single key all four count, each with its own character, and the answer is a different
        number -- twice the average for key 0, and zero for key 2, where the two key-masked trails
        cancel the others exactly:

            sage: for key in (0x00, 0x02):
            ....:     result = SmtXorQuasidifferentialModel(toyspn).estimate_fixed_key_probability(
            ....:         max_weight=8, fixed_values=fixed_values, fixed_masks=fixed_masks, key=key)
            ....:     print(key, result['estimated_probability'], result['truncated'])
            0 0.25 False
            2 0.0 False

        Both values are exact: counting over all 64 plaintexts gives 0.25 for key 0 and 0 for key 2.

        The differential 0x1f -> 0x29 has four characteristics of weight 8, with 2^4, 2^3, 2^3 and
        2^4 deterministic trails. Listing them prints the hint, and the basis gives the same sum with
        no trail listed (27 solver calls instead of 49; counting also gives 2^-4 for this key):

            sage: fixed_values = [
            ....:     set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6),
            ....:     set_fixed_variables(INPUT_PLAINTEXT, 'equal', range(6), integer_to_bit_list(0x1f, 6, 'big')),
            ....:     set_fixed_variables('cipher_output_1_6', 'equal', range(6), integer_to_bit_list(0x29, 6, 'big')),
            ....: ]
            sage: listed = SmtXorQuasidifferentialModel(toyspn).estimate_fixed_key_probability(
            ....:     max_weight=8, min_weight=8, fixed_values=fixed_values, key=0x2a)
            A characteristic of weight 8 has at least 16 deterministic trails. With use_trail_basis=True, ...
            sage: with_basis = SmtXorQuasidifferentialModel(toyspn).estimate_fixed_key_probability(
            ....:     max_weight=8, min_weight=8, fixed_values=fixed_values, key=0x2a, use_trail_basis=True)
            sage: listed['estimated_probability'], with_basis['estimated_probability']
            (0.0625, 0.0625)
            sage: len(listed['trails']), len(with_basis['trails']), sorted(b['dimension'] for b in with_basis['bases'])
            (48, 0, [3, 3, 4, 4])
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

        # Without the basis: every trail of the differential, weight by weight. With it: only the heavier
        # trails, one characteristic at a time with its differences pinned.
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
        """
        Return the sum of the deterministic trails of some characteristics, from their bases.

        The 2^d trails of a basis add up to 2^(d - w) for the keys of its class and to 0 for the
        others. Averaged over the keys only the trails with a zero key mask count: there are
        2^(d - key_rank) of them, and they add up to 2^(d - w) times the share of the class.

        INPUT:

        - ``bases`` -- **list**; results of ``find_deterministic_xor_quasidifferential_trail_basis``
        - ``key`` -- **integer**; the key, or ``None`` to average over all keys

        Returns the sum, the number of trails summed, and the number of trails the bases stand for,
        as ``estimate_fixed_key_probability`` counts them.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from fractions import Fraction
            sage: one_trail = {'dimension': 1, 'key_rank': 1, 'key_equations': [(0b11, 1)],
            ....:              'probability_in_class': float(2**-7), 'weak_key_fraction': Fraction('1/2')}
            sage: [SmtXorQuasidifferentialModel._sum_of_deterministic_trails([one_trail], key) for key in (0b01, 0b11, None)]
            [(0.0078125, 2, 2), (0.0, 2, 2), (0.00390625, 1, 2)]
        """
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

    def boundary_masks(self):
        """
        Return the ``fixed_masks`` setting the cipher's input and output masks to zero.

        The masks in between are left free.

        The output end covers every state output of the final round, since a mask left free on any
        of them admits trails outside the characteristic.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.rectangle_block_cipher import RectangleBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: rectangle = RectangleBlockCipher(number_of_rounds=3)
            sage: masks = SmtXorQuasidifferentialModel(rectangle).boundary_masks()
            sage: [entry['component_id'] for entry in masks]
            ['plaintext', 'intermediate_output_2_32', 'cipher_output_2_33']
            sage: set(masks[0]['bit_values'])
            {0}
        """
        if INPUT_PLAINTEXT not in self._cipher.inputs:
            raise ValueError(
                f"{self._cipher.id}: the input mask cannot be placed automatically, "
                f"because this cipher has no {INPUT_PLAINTEXT!r} input "
                f"(its inputs are {self._cipher.inputs}). Build fixed_masks by hand."
            )

        block_bit_size = self._cipher.output_bit_size
        # Keep the state outputs only. The key schedule has outputs too, and setting their masks to
        # zero would lose the round-key masks, which is where weak-key conditions come from. Both
        # kinds have the same component type, so the description has to decide: "round_output" or
        # "round_key_output".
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

    def _count_trail_and_hint(self, solution, weight, mask_ids, trails_per_characteristic):
        """
        Count a trail under its characteristic; print the hint and return ``True`` once that has
        ``BASIS_HINT_TRAILS`` trails at its own weight, known when its all-zero-mask trail shows up.

        INPUT:

        - ``solution`` -- **dictionary**; a trail of weight ``weight``
        - ``weight`` -- **integer**; the weight being listed
        - ``mask_ids`` -- **list**; the mask variables, as ``_mask_ids`` returns them
        - ``trails_per_characteristic`` -- **dictionary**; updated here: characteristic -> (number
          of trails, whether ``weight`` is its own weight)

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
            sage: from claasp.name_mappings import INPUT_KEY, INPUT_PLAINTEXT
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: fixed_values = [
            ....:     set_fixed_variables(INPUT_KEY, 'equal', range(6), (0,) * 6),
            ....:     set_fixed_variables(INPUT_PLAINTEXT, 'equal', range(6), integer_to_bit_list(0x08, 6, 'big'))]
            sage: characteristic = smt._characteristics(2, fixed_values, 'Z3_EXT')[0]
            sage: counts = {}
            sage: smt._count_trail_and_hint(characteristic, 2, smt._mask_ids(), counts), list(counts.values())
            (False, [(1, True)])
        """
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
        """
        Return the names of the cipher's key inputs.

        They are ``key``, or the one input per round key that ``Cipher.remove_key_schedule()``
        leaves behind, named ``key_0_2``, ``key_1_2`` and so on.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel(SpeckBlockCipher(number_of_rounds=2))._key_inputs()
            ['key']
        """
        return [
            input_id
            for input_id in self._cipher.inputs
            if input_id == INPUT_KEY or input_id.startswith(f"{INPUT_KEY}_")
        ]

    def _mask_ids(self):
        """
        Return the mask variables of the model just built, without the ``qdt_dummy_`` copies.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model()
            sage: 'qdt_plaintext_0' in smt._mask_ids(), any(m.startswith('qdt_dummy_') for m in smt._mask_ids())
            (True, False)
        """
        return [
            variable_id
            for variable_id in self._variables_list
            if variable_id.startswith("qdt_") and not variable_id.startswith("qdt_dummy_")
        ]

    def _difference_bits(self, solution):
        """
        Return the difference bits of a trail (its characteristic) as ``(variable, value)`` pairs.

        INPUT:

        - ``solution`` -- **dictionary**; a solution returned by ``solve``

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyspn1 import ToySPN1
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: from claasp.cipher_modules.models.utils import set_fixed_variables
            sage: smt = SmtXorQuasidifferentialModel(ToySPN1(number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=2, fixed_variables=[
            ....:     set_fixed_variables('plaintext', 'equal', range(6), [0, 0, 1, 0, 0, 0])])
            sage: smt._difference_bits(smt.solve('xor_quasidifferential'))[:3]
            [('plaintext_0', 0), ('plaintext_1', 0), ('plaintext_2', 1)]
        """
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
        Return one entry of ``"trails"``, or ``None`` for a trail the key factor kills.

        Averaging over keys kills every trail whose key mask is non-zero: chi_u averages to 0 unless
        u = 0. For a specific key nothing is killed, and the factor is that trail's own character.

        ``key_input_names`` says where to read masks from; ``key`` is the key value, or ``None`` to
        average over all keys. Those masks are joined in cipher-input order into the single integer
        ``"key_mask"``, while ``"key_mask_per_input"`` keeps them split by input, which is what a
        caller needs to state a weak-key condition on one round key.

        INPUT:

        - ``solution`` -- **dictionary**; a solution returned by ``solve``
        - ``key_input_names`` -- **list**; the key inputs, as returned by ``_key_inputs``
        - ``key`` -- **integer**; the key, or ``None`` to average over all keys

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: record = smt._trail_record(solution, ['key'], 0)
            sage: sorted(record)
            ['correlation', 'key_mask', 'key_mask_per_input', 'sign', 'weight']
            sage: record['weight']
            0.0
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

    @staticmethod
    def _mask_hex_value(identifier, bit_size, variable2value):
        """
        Return the mask on ``identifier`` as a hex string, read from a solver assignment.

        ``identifier`` is a cipher input or a component, and the mask is read from its
        ``qdt_<identifier>_<i>`` variables. Bits the assignment does not mention are 0.

        INPUT:

        - ``identifier`` -- **string**; the id of a cipher input or of a component
        - ``bit_size`` -- **integer**; the bit size of ``identifier``
        - ``variable2value`` -- **dictionary**; the solver assignment, from variable name to value

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._mask_hex_value('xor_0_0', 2, {'qdt_xor_0_0_0': 1, 'qdt_xor_0_0_1': 0})
            '0x2'
        """
        value = 0

        for position in range(bit_size):
            value = (value << 1) | variable2value.get(f"qdt_{identifier}_{position}", 0)

        hex_digits = bit_size // 4 + (bit_size % 4 != 0)
        return f"{value:#0{hex_digits + 2}x}"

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

    def compute_trail_sign(self, solution):
        """
        Compute the overall correlation sign of an already-solved quasidifferential trail.

        The trail is a solution as returned, e.g., by ``find_one_xor_quasidifferential_trail`` or
        ``find_one_xor_quasidifferential_trail_with_fixed_weight``.

        Returns +1 or -1.

        Reads the mask assignment carried by ``solution`` itself, so a solution stored earlier --
        one element of the list returned by
        ``find_all_xor_quasidifferential_trails_with_fixed_weight``, say -- still gets its own sign
        and not the latest solve's.

        INPUT:

        - ``solution`` -- **dictionary**; a solution returned by ``solve``

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: smt.compute_trail_sign(solution)
            1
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
        """
        Return the sign of a solved trail, read with the assignment the model holds.

        See ``compute_trail_sign``.

        INPUT:

        - ``solution`` -- **dictionary**; a solution returned by ``solve``

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: smt = SmtXorQuasidifferentialModel(SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1))
            sage: smt.build_xor_quasidifferential_trail_model(weight=0)
            sage: solution = smt.solve('xor_quasidifferential')
            sage: smt._compute_trail_sign(solution) in (-1, 1)
            True
        """
        components_solutions = solution["components_values"]
        sign = 1

        for component in self._cipher.all_components():
            local_sign = self._local_sign_rule(component)

            if local_sign is not None:
                sign *= local_sign(component, components_solutions)

        return sign

    def _local_sign_rule(self, component):
        """
        Return the rule giving the local sign of ``component``, or ``None`` if it has none.

        A pure linear map or the identity contributes +1 and drops out of the product.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(number_of_rounds=2)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: smt._local_sign_rule(speck.component_from_id('modadd_0_1')).__name__
            '_modadd_local_sign'
            sage: smt._local_sign_rule(speck.component_from_id('rot_0_0')) is None
            True
        """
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
        """
        Parity of the number of set bits of ``value``.

        INPUT:

        - ``value`` -- **integer**; a non-negative integer

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._parity(0b1011)
            1
        """
        return bin(value).count("1") % 2

    def _bit_size_of(self, id_):
        """
        Return the bit size of a cipher input or of a component's output, given its id.

        INPUT:

        - ``id_`` -- **string**; the id of a cipher input or of a component

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._bit_size_of('plaintext'), smt._bit_size_of('xor_0_0')
            (2, 2)
        """
        for input_id, input_bit_size in zip(self._cipher.inputs, self._cipher.inputs_bit_size):
            if input_id == id_:
                return input_bit_size

        for component in self._cipher.all_components():
            if component.id == id_:
                return component.output_bit_size

        raise ValueError(f"{id_}: unknown cipher input or component id")

    def _read_component_input_integer(self, component, field, components_solutions):
        """
        Reconstruct the full input integer of a component, difference or mask.

        The integer is the difference "value" or the QDT "mask". It is built by reading the
        requested bits from its upstream producers' (or primary inputs') already-solved hex
        value/mask, in the same order used everywhere else in this model to build input bit ids
        (_generate_input_ids, _qdt_input_bit_ids): for each (input_id, bit_positions) pair in
        component.input_id_links / component.input_bit_positions, in order, each position in
        bit_positions in order (position 0 = MSB of the upstream id's own value/mask).

        For ``field="mask"`` on a FORKED wire the value must come from this component's own BRANCH
        variable, not from the producer's mask: the producer's mask is the XOR of all branches,
        while the component's constraints were written over its own branch. Using the producer's
        value there yields a transition the solver never asserted -- for an sbox, one whose QDT
        coefficient may be zero.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``field`` -- **string**; ``'value'`` for the difference, ``'mask'`` for the mask
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: solution = {'plaintext': {'value': '0x2'}, 'key': {'value': '0x1'}}
            sage: smt._read_component_input_integer(cipher.component_from_id('xor_0_0'), 'value', solution)
            9

        The plaintext bits ``10`` followed by the key bits ``01``.
        """
        if field == "mask":
            return self._read_component_input_mask(component)

        result = 0

        for input_id, bit_positions in zip(component.input_id_links, component.input_bit_positions):
            upstream_size = self._bit_size_of(input_id)
            upstream_value = int(components_solutions[input_id][field], 16)

            for position in bit_positions:
                bit = (upstream_value >> (upstream_size - 1 - position)) & 1
                result = (result << 1) | bit

        return result

    def _read_component_input_mask(self, component):
        """
        Reconstruct a component's input MASK from the solver's variable assignment.

        On forked wires the branch variable is used.

        Reads ``self._variable2value``, populated by ``_parse_solver_output``, because branch
        variables have no ``components_values`` entry of their own: they belong to no component.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._variable2value = {'qdt_plaintext_0': 1, 'qdt_plaintext_1': 0, 'qdt_key_0': 0, 'qdt_key_1': 1}
            sage: smt._read_component_input_mask(cipher.component_from_id('xor_0_0'))
            9
        """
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
        """
        Like ``_read_component_input_integer``, but split into ``num_operands`` integers.

        Each one has ``word_size`` bits (one per AND/MODADD operand), matching the same
        [:word_size], [word_size:2*word_size], ... slicing convention used by And/ModAdd's own
        smt_xor_quasidifferential_propagation_constraints.

        Delegates the reconstruction to _read_component_input_integer, which on forked wires reads
        the component's own BRANCH mask rather than the producer's -- see the note there.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``field`` -- **string**; ``'value'`` for the difference, ``'mask'`` for the mask
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id
        - ``num_operands`` -- **integer**; the number of operands
        - ``word_size`` -- **integer**; the bit size of each operand

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.xor_cipher import XorCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = XorCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: solution = {'plaintext': {'value': '0x2'}, 'key': {'value': '0x1'}}
            sage: smt._read_component_input_operands(cipher.component_from_id('xor_0_0'), 'value', solution, 2, 2)
            [2, 1]
        """
        full_value = self._read_component_input_integer(component, field, components_solutions)
        total_bits = num_operands * word_size
        mask = (1 << word_size) - 1
        return [(full_value >> (total_bits - (index + 1) * word_size)) & mask for index in range(num_operands)]

    def _sbox_local_sign(self, component, components_solutions):
        """
        Return the sign of the S-box's QDT coefficient at the solved (a, u, b, v) point.

        It is looked up directly from the cached deinterleaved QDT matrix (see
        Sbox.smt_xor_quasidifferential_propagation_constraints, which populates
        model.sboxes_qdt_matrices).

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.sbox_cipher import SboxCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = SboxCipher(bit_size=2, lookup_table=[0, 1, 3, 2])
            sage: sbox = cipher.component_from_id('sbox_0_0')
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: _ = sbox.smt_xor_quasidifferential_propagation_constraints(smt)
            sage: smt._variable2value = {'qdt_plaintext_0': 0, 'qdt_plaintext_1': 0}
            sage: smt._sbox_local_sign(sbox, {'plaintext': {'value': '0x1'}, 'sbox_0_0': {'value': '0x1', 'mask': '0x0'}})
            1
        """
        cache_key = str(component.description)
        qdt = self.sboxes_qdt_matrices.get(cache_key)

        if qdt is None:
            raise ValueError(
                f"{component.id}: no cached QDT matrix found for sign "
                f"lookup -- was smt_xor_quasidifferential_propagation_constraints "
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
        """
        Return ``(a, b, c, u, v, w, word_size)`` of a solved two-operand word operation.

        They are the input differences, output difference, input masks and output mask. The sign
        rules of AND, OR, MODADD and MODSUB all start from these.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.and_cipher import AndCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = AndCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._variable2value = {'qdt_plaintext_0': 0, 'qdt_plaintext_1': 1, 'qdt_key_0': 1, 'qdt_key_1': 0}
            sage: solution = {'plaintext': {'value': '0x3'}, 'key': {'value': '0x1'},
            ....:             'and_0_0': {'value': '0x1', 'mask': '0x3'}}
            sage: smt._two_operand_values(cipher.component_from_id('and_0_0'), solution)
            (3, 1, 1, 1, 2, 3, 2)
        """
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
        """
        Sign of a solved AND transition (Theorem 5.1).

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.and_cipher import AndCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = AndCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._variable2value = {'qdt_plaintext_0': 0, 'qdt_plaintext_1': 1, 'qdt_key_0': 1, 'qdt_key_1': 0}
            sage: solution = {'plaintext': {'value': '0x3'}, 'key': {'value': '0x1'},
            ....:             'and_0_0': {'value': '0x1', 'mask': '0x3'}}
            sage: smt._and_local_sign(cipher.component_from_id('and_0_0'), solution)
            1
        """
        a, b, c, u, v, _, word_size = self._two_operand_values(component, components_solutions)
        return self._and_sign_word(a, b, c, u, v, word_size)

    def _modadd_local_sign(self, component, components_solutions):
        """
        Sign of a solved MODADD transition (Theorem 5.2).

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.modadd_cipher import ModaddCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = ModaddCipher(word_bit_size=2, number_of_inputs=2, modulus=4)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._variable2value = {'qdt_plaintext_0': 0, 'qdt_plaintext_1': 0, 'qdt_key_0': 0, 'qdt_key_1': 0}
            sage: solution = {'plaintext': {'value': '0x0'}, 'key': {'value': '0x0'},
            ....:             'modadd_0_0': {'value': '0x0', 'mask': '0x0'}}
            sage: smt._modadd_local_sign(cipher.component_from_id('modadd_0_0'), solution)
            1
        """
        a, b, c, u, v, w, word_size = self._two_operand_values(component, components_solutions)
        return self._modadd_sign_word(a, b, c, u, v, w, word_size)

    def _not_local_sign(self, component, components_solutions):
        """
        Return the local sign of a solved NOT, chi_v(t) with t = all-ones.

        NOT is the affine map x -> x xor 1, so by Theorem 3.2 (4) its only contribution is the sign
        factor (-1)^(v . 1) = (-1)^popcount(v), where v is the component's output mask. Differences
        and masks themselves pass through unchanged (see
        Not.smt_xor_quasidifferential_propagation_constraints).

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.not_cipher import NotCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = NotCipher(bit_size=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: component = cipher.component_from_id('not_0_0')
            sage: smt._not_local_sign(component, {'not_0_0': {'mask': '0x1'}})
            -1
            sage: smt._not_local_sign(component, {'not_0_0': {'mask': '0x3'}})
            1
        """
        v = int(components_solutions[component.id]["mask"], 16)
        return -1 if self._parity(v) else 1

    def _or_local_sign(self, component, components_solutions):
        """
        Sign of a solved OR transition: AND's sign times (-1)^(u + v + w).

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.or_cipher import OrCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = OrCipher(word_bit_size=2, number_of_inputs=2)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._variable2value = {'qdt_plaintext_0': 0, 'qdt_plaintext_1': 1, 'qdt_key_0': 0, 'qdt_key_1': 0}
            sage: solution = {'plaintext': {'value': '0x0'}, 'key': {'value': '0x0'},
            ....:             'or_0_0': {'value': '0x0', 'mask': '0x0'}}
            sage: smt._or_local_sign(cipher.component_from_id('or_0_0'), solution)
            -1

        One input mask bit is set, so the parity of ``u + v + w`` is odd.
        """
        a, b, c, u, v, w, word_size = self._two_operand_values(component, components_solutions)
        return self._or_sign_word(a, b, c, u, v, w, word_size)

    def _modsub_local_sign(self, component, components_solutions):
        """
        Sign of a solved MODSUB transition, computed as MODADD with permuted roles.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.modsub_cipher import ModsubCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = ModsubCipher(word_bit_size=2, number_of_inputs=2, modulus=4)
            sage: smt = SmtXorQuasidifferentialModel(cipher)
            sage: smt._variable2value = {'qdt_plaintext_0': 0, 'qdt_plaintext_1': 0, 'qdt_key_0': 0, 'qdt_key_1': 0}
            sage: solution = {'plaintext': {'value': '0x0'}, 'key': {'value': '0x0'},
            ....:             'modsub_0_0': {'value': '0x0', 'mask': '0x0'}}
            sage: smt._modsub_local_sign(cipher.component_from_id('modsub_0_0'), solution)
            1
        """
        a, b, c, u, v, w, word_size = self._two_operand_values(component, components_solutions)

        # z = x - y is x = z + y, so MODSUB(a, b, c, u, v, w) is MODADD with the roles of the first
        # input and the output swapped.
        return self._modadd_sign_word(c, b, a, w, v, u, word_size)

    @staticmethod
    def _or_sign_word(a, b, c, u, v, w, word_size):
        """
        Word-level sign of a bitwise-OR quasidifferential transition.

        OR is AND conjugated by complementation (x1 | x2 = ~(~x1 & ~x2)). Complementation does not
        change differences, so OR's validity conditions and |coefficients| -- and hence its WEIGHT
        -- are IDENTICAL to AND's; only the sign differs, by the translation factors of Theorem 3.2
        (4).

        Verified by exhaustive brute force of Equation (4) on the 1-bit case (all 64 combinations:
        same validity, same absolute value, sign ratio exactly (-1)^(u+v+w) per bit), then
        cross-checked at word level against the per-bit tensor product over 200000 random 4-bit
        vectors (8403 valid transitions, 0 mismatches).

        Note that unlike AND's sign, OR's DOES depend on the output mask w.

        INPUT:

        - ``a`` -- **integer**; the difference of the first input
        - ``b`` -- **integer**; the difference of the second input
        - ``c`` -- **integer**; the difference of the output
        - ``u`` -- **integer**; the mask of the first input
        - ``v`` -- **integer**; the mask of the second input
        - ``w`` -- **integer**; the mask of the output
        - ``word_size`` -- **integer**; the bit size of each operand

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._or_sign_word(0, 0, 0, 1, 0, 0, 1)
            -1
        """
        base = SmtXorQuasidifferentialModel._and_sign_word(a, b, c, u, v, word_size)
        correction_parity = (
            SmtXorQuasidifferentialModel._parity(u)
            + SmtXorQuasidifferentialModel._parity(v)
            + SmtXorQuasidifferentialModel._parity(w)
        ) % 2
        return base * ((-1) ** correction_parity)

    def _constant_local_sign(self, component, components_solutions):
        """
        Return the local sign of a solved constant, chi_v(t) = (-1)^(v . t).

        This is Theorem 3.2 (4), the translation-sign factor for a constant addition. The constant's
        own difference contribution is always 0 (see
        Constant.smt_xor_quasidifferential_propagation_constraints), so only its mask v and its
        known value t matter here.

        INPUT:

        - ``component`` -- **Component object**; a component of the cipher
        - ``components_solutions`` -- **dictionary**; the ``components_values`` of a solution, with
          a ``value`` and a ``mask`` entry per id

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.constant_cipher import ConstantCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: cipher = ConstantCipher(output_bit_size=3, value=2)
            sage: constant = cipher.component_from_id('constant_0_0')
            sage: constant.description
            ['0b010']
            sage: smt = SmtXorQuasidifferentialModel(cipher)

        The mask ``0b010`` sees the one set bit of the constant, so the sign flips; the mask
        ``0b001`` does not see it:

            sage: smt._constant_local_sign(constant, {'constant_0_0': {'mask': '0x2'}})
            -1
            sage: smt._constant_local_sign(constant, {'constant_0_0': {'mask': '0x1'}})
            1
        """

        # Base 0 reads both forms CLAASP uses for constants: '0x...' and '0b...'. Base 16 would
        # accept '0b010' silently, as 0xb010.
        t = int(component.description[0], 0)
        v = int(components_solutions[component.id]["mask"], 16)
        return -1 if self._parity(t & v) else 1

    @staticmethod
    def _and_sign_word(a, b, c, u, v, word_size):
        """
        Return the word-level sign of a bitwise-AND quasidifferential transition.

        It follows [BR2022]_, Theorem 5.1 and its proof in Appendix A.3, applied bit-independently
        across the whole word via Theorem 3.2 (2) ("boxed maps": the sign of the word-level
        transition is the product of the per-bit signs, since each bit's AND is an independent
        sub-function acting on its own disjoint pair of input bits).

        Transliterated from simon_32.py's correlation_sign_and (the paper authors' own reference
        implementation) and verified against a direct brute-force evaluation of Equation (4) for the
        1-bit case (29 valid transitions, 0 mismatches) before being encoded here.

        INPUT:

        - ``a`` -- **integer**; the difference of the first input
        - ``b`` -- **integer**; the difference of the second input
        - ``c`` -- **integer**; the difference of the output
        - ``u`` -- **integer**; the mask of the first input
        - ``v`` -- **integer**; the mask of the second input
        - ``word_size`` -- **integer**; the bit size of each operand

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._and_sign_word(0, 0, 0, 0, 0, 2)
            1
            sage: SmtXorQuasidifferentialModel._and_sign_word(0, 0, 0, 1, 1, 1)
            -1
        """
        mask = (1 << word_size) - 1
        comp_a = a ^ mask
        comp_b = b ^ mask
        comp_c = c ^ mask
        term1 = ((comp_a & u) ^ (c & v)) & ((comp_b & v) ^ (c & u))
        term2 = (u & v) & (c ^ (a & b & comp_c))
        p = SmtXorQuasidifferentialModel._parity(term1)
        q = SmtXorQuasidifferentialModel._parity(term2)
        return -1 if (p ^ q) else 1

    @staticmethod
    def _modadd_sign_word(a, b, c, u, v, w, word_size):
        """
        Return the word-level sign of a modular-addition quasidifferential transition.

        It follows [BR2022]_, Theorem 5.2, computed via the same AND-sign formula applied to the
        primed variables (a' = b xor c, b' = a xor c, c' = M+(a xor b xor c), u' = u xor w, v' = v
        xor w) -- since MODADD's theory is derived via CCZ-equivalence to a quadratic function
        "nearly the same as bitwise-and" (paper, Section 5.2 / Appendix A.4).

        Transliterated from common.py's compute_sign_speck (the paper authors' own reference
        implementation), using the SAME u' = u xor w / v' = v xor w substitution already used, and
        already verified, for the validity/weight constraints in
        ModAdd.smt_xor_quasidifferential_propagation_constraints -- NOT compute_sign_speck's extra
        inter-round rotation logic, which is specific to how Speck wires masks between rounds and is
        already handled separately by claasp's own Rotate components.

        INPUT:

        - ``a`` -- **integer**; the difference of the first input
        - ``b`` -- **integer**; the difference of the second input
        - ``c`` -- **integer**; the difference of the output
        - ``u`` -- **integer**; the mask of the first input
        - ``v`` -- **integer**; the mask of the second input
        - ``w`` -- **integer**; the mask of the output
        - ``word_size`` -- **integer**; the bit size of each operand

        EXAMPLES::

            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: SmtXorQuasidifferentialModel._modadd_sign_word(0, 0, 0, 0, 0, 0, 2)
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
        return SmtXorQuasidifferentialModel._and_sign_word(a_prime, b_prime, c_prime, u_prime, v_prime, word_size)
