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
The solver-independent part of the XOR quasidifferential models [BR2022]_.

:py:class:`XorQuasidifferentialMixin` holds what
:py:class:`~claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model.SmtXorQuasidifferentialModel`
and
:py:class:`~claasp.cipher_modules.models.sat.sat_models.sat_xor_quasidifferential_model.SatXorQuasidifferentialModel`
share and does not depend on how the solver is written to: the propagation of differences that decides the S-box
transitions, the wire and mask names, the listing of trails, the deterministic trail bases and their combination, and
the sign of a solved trail. Theorem, Definition and Equation numbers quoted in this module refer to [BR2022]_.

The examples use the SMT model; the SAT model gives the same results.
"""

from collections import defaultdict
from fractions import Fraction

from claasp.cipher_modules.models.utils import integer_to_bit_list, set_fixed_variables
from claasp.name_mappings import (
    CIPHER_OUTPUT,
    CONSTANT,
    INPUT_KEY,
    INPUT_PLAINTEXT,
    INTERMEDIATE_OUTPUT,
    PERMUTATION_COMPONENT,
    SBOX,
    UNSATISFIABLE,
    WORD_OPERATION,
)

# The basis costs d + 3 solver calls per characteristic and listing 2^d, so from 2^d = 16 on the basis
# might be cheaper.
BASIS_HINT_TRAILS = 16


class XorQuasidifferentialMixin:
    """
    The methods the SMT and SAT XOR quasidifferential models share.

    A model using it provides the solver-specific part: ``build_xor_quasidifferential_trail_model``, ``solve``,
    ``find_lowest_weight_xor_quasidifferential_trail``, ``find_deterministic_xor_quasidifferential_trail_basis``,
    ``_solutions_at_weight``, ``_characteristics`` and ``_apply_fixed_masks``, the ``sboxes_qdt_matrices`` and
    ``_wire_consumers`` attributes, and ``default_solver_name``, the solver used when ``solver_name`` is ``None``.
    """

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

        Each case mirrors that component's own ``smt_constraints`` and ``sat_constraints``, so they cannot drift apart.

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

    # out_suffix is unused, but the method overrides the one of SmtModel and SatModel, whose callers pass it
    def calculate_component_weight(self, component, out_suffix, output_values_dict):  # NOSONAR
        """
        Calculate the local quasidifferential weight.

        Generalized to any component that declares hw_qdt_{component.id}_* weight-bit variables
        (currently: Sbox, via a thermometer encoding; And, via a single per-bit OR indicator -- see
        And.{smt,sat}_xor_quasidifferential_propagation_constraints). For components with no such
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

    def find_all_xor_quasidifferential_trails_with_fixed_weight(
        self, fixed_weight, fixed_values=[], fixed_masks=None, solver_name=None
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
        - ``solver_name`` -- **string** (default: `None`); the name of the solver, the default solver of
          the model if ``None``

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
        if solver_name is None:
            solver_name = self.default_solver_name

        solutions, _ = self._solutions_at_weight(fixed_weight, fixed_values, fixed_masks or [], solver_name, None, None)

        for solution in solutions:
            solution["test_name"] = "find_all_xor_quasidifferential_trails_with_fixed_weight"

        return solutions

    def find_all_xor_quasidifferential_trails_with_weight_at_most(
        self, max_weight, min_weight=0, fixed_values=[], fixed_masks=None, solver_name=None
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
        - ``solver_name`` -- **string** (default: `None`); the name of the solver, the default solver of
          the model if ``None``

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: from claasp.cipher_modules.models.smt.smt_models.smt_xor_quasidifferential_model import SmtXorQuasidifferentialModel
            sage: speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=1)
            sage: smt = SmtXorQuasidifferentialModel(speck)
            sage: trails = smt.find_all_xor_quasidifferential_trails_with_weight_at_most(0)
            sage: len(trails)
            96
        """
        if solver_name is None:
            solver_name = self.default_solver_name

        solutions_list = []

        for weight in range(min_weight, max_weight + 1):
            solutions = self.find_all_xor_quasidifferential_trails_with_fixed_weight(
                weight, fixed_values=fixed_values, fixed_masks=fixed_masks, solver_name=solver_name
            )

            for solution in solutions:
                solution["test_name"] = "find_all_xor_quasidifferential_trails_with_weight_at_most"

            solutions_list.extend(solutions)

        return solutions_list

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
            rank, solvable = XorQuasidifferentialMixin._gf2_rank(equations)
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
    def _basis_without_characteristic():
        """
        Return what ``find_deterministic_xor_quasidifferential_trail_basis`` finds when no characteristic exists.

        No characteristic of the weight satisfies the differences: the solver proved it, so the result is UNSATISFIABLE
        and not an error. Every key gets probability 0 from it, which adds nothing when it is joined with other bases
        by ``combine_deterministic_xor_quasidifferential_trail_bases``.

        EXAMPLES::

            sage: from claasp.cipher_modules.models.xor_quasidifferential import XorQuasidifferentialMixin
            sage: basis = XorQuasidifferentialMixin._basis_without_characteristic()
            sage: basis['status'], basis['characteristic'], basis['dimension'], basis['probability_in_class']
            ('UNSATISFIABLE', None, 0, 0.0)
        """
        return {
            "status": UNSATISFIABLE,
            "characteristic": None,
            "trails": [],
            "dimension": 0,
            "key_equations": [],
            "key_rank": 0,
            "weak_key_fraction": Fraction(0),
            "probability_in_class": 0.0,
        }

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
        solver_name=None,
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
        - ``solver_name`` -- **string** (default: `None`); the name of the solver, the default solver of
          the model if ``None``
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
        if solver_name is None:
            solver_name = self.default_solver_name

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
        {smt,sat}_xor_quasidifferential_propagation_constraints.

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
        Sbox.{smt,sat}_xor_quasidifferential_propagation_constraints, which populates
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
                f"lookup -- were the quasidifferential constraints of this sbox built "
                f"before solving?"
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
        Not.{smt,sat}_xor_quasidifferential_propagation_constraints).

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
        base = XorQuasidifferentialMixin._and_sign_word(a, b, c, u, v, word_size)
        correction_parity = (
            XorQuasidifferentialMixin._parity(u)
            + XorQuasidifferentialMixin._parity(v)
            + XorQuasidifferentialMixin._parity(w)
        ) % 2
        return base * ((-1) ** correction_parity)

    def _constant_local_sign(self, component, components_solutions):
        """
        Return the local sign of a solved constant, chi_v(t) = (-1)^(v . t).

        This is Theorem 3.2 (4), the translation-sign factor for a constant addition. The constant's
        own difference contribution is always 0 (see
        Constant.{smt,sat}_xor_quasidifferential_propagation_constraints), so only its mask v and its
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
        p = XorQuasidifferentialMixin._parity(term1)
        q = XorQuasidifferentialMixin._parity(term2)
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
        ModAdd.{smt,sat}_xor_quasidifferential_propagation_constraints -- NOT compute_sign_speck's extra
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
        return XorQuasidifferentialMixin._and_sign_word(a_prime, b_prime, c_prime, u_prime, v_prime, word_size)
