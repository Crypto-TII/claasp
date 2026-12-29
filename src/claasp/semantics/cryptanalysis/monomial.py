"""Generic component semantics for Boolean monomial trails."""

from dataclasses import dataclass

from claasp.components import (
    Add,
    BitVectorSBox,
    BitwiseAnd,
    Constant,
    Identity,
    Permutation,
    Rotate,
    Shift,
    Xor,
)
from claasp.representations.constraints.polynomial import monomial_transition_table
from claasp.unit_types import BinaryExtensionField, Bit


class ComponentMonomialSemantics:
    """Check exact local 3SDP-woU transitions selected by component type.

    Masks are MSB-first exponent vectors encoded as integers. The relation is
    deliberately local and dependency-free, allowing graph composers and
    solver representations to share the same checker.

    EXAMPLES::

        >>> from claasp import Primitive, UnitArrayType
        >>> from claasp.unit_types import Bit
        >>> from claasp.components import Identity
        >>> from claasp.semantics.cryptanalysis import ComponentMonomialSemantics
        >>> graph = Primitive("identity", {"x": UnitArrayType(Bit(), (2,))})
        >>> component = Identity(graph.graph.input("x"))
        >>> ComponentMonomialSemantics.is_possible(component, (0b10,), 0b10)
        True
    """

    @staticmethod
    def is_possible(component, input_masks: tuple[int, ...], output_mask: int) -> bool:
        """Return whether a local component monomial transition is possible.

        EXAMPLES::

            >>> from claasp import Primitive, UnitArrayType
            >>> from claasp.unit_types import Bit
            >>> from claasp.components import Identity
            >>> from claasp.semantics.cryptanalysis import ComponentMonomialSemantics
            >>> graph = Primitive("identity", {"x": UnitArrayType(Bit(), (1,))})
            >>> ComponentMonomialSemantics.is_possible(Identity(graph.graph.input("x")), (1,), 1)
            True
        """

        if not isinstance(component.output_type.unit_type, Bit):
            raise TypeError("Boolean monomial semantics currently require the Bit unit_type")
        output_width = component.output_type.unit_count
        ComponentMonomialSemantics._mask(output_mask, output_width, "output_mask")
        if len(input_masks) != len(component.inputs):
            raise ValueError("one input mask is required for each component input")
        for index, (mask, selection) in enumerate(zip(input_masks, component.inputs)):
            ComponentMonomialSemantics._mask(
                mask, selection.array_type.unit_count, f"input_masks[{index}]"
            )

        if isinstance(component, BitVectorSBox):
            return input_masks[0] in monomial_transition_table(component.table)[output_mask]
        if isinstance(component, Identity):
            return input_masks == (output_mask,)
        if isinstance(component, Permutation):
            return input_masks == (
                ComponentMonomialSemantics._permutation_input(component, output_mask),
            )
        if isinstance(component, Add):
            # Over GF(2), each selected output variable chooses exactly one of
            # the corresponding operand variables. Input masks form a disjoint
            # partition of the output mask.
            union = 0
            for mask in input_masks:
                if union & mask:
                    return False
                union |= mask
            return union == output_mask
        if isinstance(component, Constant):
            selected_positions = (
                index
                for index in range(output_width)
                if output_mask & (1 << (output_width - 1 - index))
            )
            return all(component.values[index] == 1 for index in selected_positions)
        raise NotImplementedError(f"no monomial semantics for {type(component).__name__}")

    @staticmethod
    def _permutation_input(component: Permutation, output_mask: int) -> int:
        width = component.output_type.unit_count
        result = 0
        for output_position, input_position in enumerate(component.mapping):
            if output_mask & (1 << (width - 1 - output_position)):
                result |= 1 << (width - 1 - input_position)
        return result

    @staticmethod
    def _mask(value: int, width: int, name: str) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << width:
            raise ValueError(f"{name} must fit its {width}-bit exponent vector")


@dataclass(frozen=True, slots=True)
class BitMonomialRule:
    """The monomial-trail relation of one component on its encoded bits.

    Exponent vectors are MSB-first bit tuples: ``inputs`` concatenates the
    component's operands and ``outputs`` is its output. A ``lookup`` selects one
    exact transition. In a ``rows`` component each active output bit takes the
    monomial of exactly one input bit of its row; rows never share an input bit.
    ``and`` repeats the output exponent on every operand, and a ``constant`` bit
    can only carry exponent 1 where the constant is 1.

    EXAMPLES::

        >>> xor = BitMonomialRule("rows", rows=((0, 2), (1, 3)))
        >>> xor.allows((1, 0, 0, 1), (1, 1)), xor.allows((1, 0, 1, 0), (1, 0))
        (True, False)
        >>> xor.predecessor((1, 0), live=(False, False, True, True))
        (0, 0, 1, 0)
    """

    kind: str
    rows: tuple[tuple[int, ...], ...] = ()
    transitions: frozenset[tuple[int, int]] = frozenset()
    constant: tuple[int, ...] = ()
    operands: int = 0

    @classmethod
    def for_component(cls, component) -> "BitMonomialRule":
        """Return the rule of a supported component, or raise NotImplementedError."""

        widths = tuple(_size(selection.array_type) for selection in component.inputs)
        if isinstance(component, BitVectorSBox):
            if len(widths) != 1 or 1 << widths[0] != len(component.table):
                raise NotImplementedError("monomial trails require one lookup operand")
            table = monomial_transition_table(component.table)
            transitions = frozenset(
                (input_mask, output_mask)
                for output_mask, input_masks in table.items()
                for input_mask in input_masks
            )
            return cls("lookup", transitions=transitions)
        if isinstance(component, BitwiseAnd):
            return cls("and", operands=len(widths))
        if isinstance(component, Constant):
            unit = _size(component.output_type.unit_type)
            bits = tuple(
                value >> (unit - 1 - bit) & 1 for value in component.values for bit in range(unit)
            )
            return cls("constant", constant=bits)
        rows = _positional_rows(component, sum(widths))
        if rows is None:
            raise NotImplementedError(f"no monomial trail rule for {type(component).__name__}")
        return cls("rows", rows=rows)

    def allows(self, inputs: tuple[int, ...], outputs: tuple[int, ...]) -> bool:
        """Return whether ``inputs`` can reach ``outputs`` through the component."""

        if self.kind == "lookup":
            return (_to_mask(inputs), _to_mask(outputs)) in self.transitions
        if self.kind == "and":
            return inputs == outputs * self.operands
        if self.kind == "constant":
            return not inputs and all(out <= bit for out, bit in zip(outputs, self.constant))
        used = {column for row in self.rows for column in row}
        return all(
            sum(inputs[column] for column in row) == out for row, out in zip(self.rows, outputs)
        ) and not any(bit for column, bit in enumerate(inputs) if column not in used)

    def predecessor(self, outputs, live) -> tuple[int, ...] | None:
        """Return the least input exponent using only ``live`` input bits, or None."""

        if self.kind == "lookup":
            return self._lookup_predecessor(outputs, live)
        if self.kind == "and":
            inputs = tuple(outputs) * self.operands
            return inputs if all(l or not b for b, l in zip(inputs, live)) else None
        if self.kind == "constant":
            return () if self.allows((), tuple(outputs)) else None
        return self._linear_predecessor(outputs, live)

    def _lookup_predecessor(self, outputs, live) -> tuple[int, ...] | None:
        target = _to_mask(outputs)
        allowed = _to_mask(live)
        masks = [i for i, o in self.transitions if o == target and i & ~allowed == 0]
        return _to_bits(min(masks), len(live)) if masks else None

    def _linear_predecessor(self, outputs, live) -> tuple[int, ...] | None:
        chosen_bits = [0] * len(live)
        for row, out in zip(self.rows, outputs):
            if not out:
                continue
            chosen = next((column for column in row if live[column]), None)
            if chosen is None:
                return None
            chosen_bits[chosen] = 1
        return tuple(chosen_bits)

    def live_outputs(self, live, width) -> tuple[bool, ...]:
        """Return which output bits can carry a nonzero exponent."""

        if self.kind == "lookup":
            allowed = _to_mask(live)
            reach = 0
            for input_mask, output_mask in self.transitions:
                if input_mask & ~allowed == 0:
                    reach |= output_mask
            return tuple(bool(bit) for bit in _to_bits(reach, width))
        if self.kind == "and":
            return tuple(
                all(live[operand * width + bit] for operand in range(self.operands))
                for bit in range(width)
            )
        if self.kind == "constant":
            return tuple(bool(bit) for bit in self.constant)
        return tuple(any(live[column] for column in row) for row in self.rows)


def _positional_rows(component, total):
    """Return each output bit's input bits for a bit-moving or XOR component."""

    if isinstance(component, Identity):
        return tuple((bit,) for bit in range(total))
    if isinstance(component, Xor) or (
        isinstance(component, Add)
        and isinstance(component.output_type.unit_type, (Bit, BinaryExtensionField))
    ):
        return _xor_rows(len(component.inputs), total)
    if isinstance(component, Permutation):
        unit = total // len(component.mapping)
        return tuple((source * unit + bit,) for source in component.mapping for bit in range(unit))
    if isinstance(component, (Rotate, Shift)):
        return _moved_rows(component, total)
    return None


def _xor_rows(count, total):
    width = total // count
    return tuple(tuple(operand * width + bit for operand in range(count)) for bit in range(width))


def _moved_rows(component, total):
    width = _size(component.output_type.unit_type)
    amount = component.amount if component.direction == "left" else -component.amount
    rotate = isinstance(component, Rotate)
    rows: list[tuple[int, ...]] = []
    for start in range(0, total, width):
        rows.extend(_moved_bit(start, bit + amount, width, rotate) for bit in range(width))
    return tuple(rows)


def _moved_bit(start, source, width, rotate):
    if rotate:
        return (start + source % width,)
    return (start + source,) if 0 <= source < width else ()


def _size(encoded) -> int:
    """Return the encoded bit size of a type, which monomial trails require."""

    size = encoded.encoded_bit_size
    if size is None:
        raise NotImplementedError("monomial trails require fixed-size values")
    return size


def _to_mask(bits) -> int:
    mask = 0
    for bit in bits:
        mask = mask << 1 | int(bit)
    return mask


def _to_bits(mask: int, width: int) -> tuple[int, ...]:
    return tuple(mask >> (width - 1 - bit) & 1 for bit in range(width))
