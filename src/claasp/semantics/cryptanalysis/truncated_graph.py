"""Dependency-free deterministic truncated propagation through typed graphs.

Each component applies its sound three-valued rule bitwise or per unit:
wiring moves bits, XOR and finite-field addition use the unknown-absorbing
XOR, AND and OR use the conservative zero-only rule, modular addition and
subtraction use paired carries, and S-boxes join every compatible concrete
derivative. Inputs other than the active one, and constants, have zero
difference.
"""

from claasp.components import (
    Add,
    BitVectorSBox,
    BitwiseAnd,
    BitwiseNot,
    BitwiseOr,
    Constant,
    Identity,
    ModularAdd,
    ModularSubtract,
    Permutation,
    Rotate,
    SBox,
    Shift,
    Xor,
)
from claasp.unit_types import BinaryExtensionField, Bit

from .truncated import (
    TruncatedBit,
    TruncatedXorDifference,
    truncated_modular_add,
    truncated_modular_subtract,
)

ZERO = TruncatedBit.ZERO
UNKNOWN = TruncatedBit.UNKNOWN
Ref = tuple[str, int]


def _units(bits, width):
    return [
        TruncatedXorDifference(tuple(bits[start : start + width]))
        for start in range(0, len(bits), width)
    ]


def _xor_bit(left, right):
    if UNKNOWN in (left, right):
        return UNKNOWN
    return TruncatedBit.ONE if left is not right else ZERO


def _and_bit(left, right):
    return ZERO if left is right is ZERO else UNKNOWN


def _fold_bits(operands, rule):
    result = list(operands[0])
    for operand in operands[1:]:
        result = [rule(a, b) for a, b in zip(result, operand)]
    return result


def _fold_units(operands, width, rule):
    result = _units(operands[0], width)
    for operand in operands[1:]:
        result = [rule(a, b) for a, b in zip(result, _units(operand, width))]
    return [bit for unit in result for bit in unit.bits]


def _move(component, bits):
    width = component.output_type.unit_type.encoded_bit_size
    amount = component.amount if component.direction == "left" else -component.amount
    moved = []
    for start in range(0, len(bits), width):
        for bit in range(width):
            source = bit + amount
            if isinstance(component, Rotate):
                moved.append(bits[start + source % width])
            else:
                moved.append(bits[start + source] if 0 <= source < width else ZERO)
    return moved


def _sbox(component, bits):
    from .trails import SBoxTransitionSemantics

    semantics = SBoxTransitionSemantics(component.table)
    width = (
        len(bits)
        if isinstance(component, BitVectorSBox)
        else component.output_type.unit_type.encoded_bit_size
    )
    return [
        bit
        for unit in _units(bits, width)
        for bit in semantics.truncated_xor_differential(unit).bits
    ]


def _is_field_xor(component):
    return isinstance(component, Xor) or (
        isinstance(component, Add)
        and isinstance(component.output_type.unit_type, (Bit, BinaryExtensionField))
    )


def propagate_component(component, operands):
    """Return the truncated output bits of one component from operand bits.

    ``operands`` holds one MSB-first list of :class:`TruncatedBit` per input
    selection. Unsupported components raise :class:`NotImplementedError`.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedBit as B
        >>> from claasp.primitives import Speck
        >>> add = Speck(number_of_rounds=1).graph._intermediate_components[0]["modular_add"]
        >>> zero = [B.ZERO] * 16
        >>> "".join(propagate_component(add, [[B.ONE] + zero[1:], zero]))
        '1000000000000000'
    """

    flat = [bit for operand in operands for bit in operand]
    width = component.output_type.unit_type.encoded_bit_size
    if isinstance(component, Constant):
        return [ZERO] * (width * component.output_type.unit_count)
    if isinstance(component, (Identity, BitwiseNot)):
        return flat
    if isinstance(component, Permutation):
        unit = len(flat) // len(component.mapping)
        return [flat[source * unit + bit] for source in component.mapping for bit in range(unit)]
    if isinstance(component, (Rotate, Shift)):
        return _move(component, flat)
    if _is_field_xor(component):
        return _fold_bits(operands, _xor_bit)
    if isinstance(component, (BitwiseAnd, BitwiseOr)):
        return _fold_bits(operands, _and_bit)
    if isinstance(component, ModularAdd) and component.modulus is None:
        return _fold_units(operands, width, truncated_modular_add)
    if isinstance(component, ModularSubtract):
        return _fold_units(operands, width, truncated_modular_subtract)
    if isinstance(component, (SBox, BitVectorSBox)):
        return _sbox(component, flat)
    raise NotImplementedError(
        "first unsupported component has no sound three-valued propagation rule: "
        f"{type(component).__name__} {component.component_id}"
    )


def active_components(primitive, active_input):
    """Return the ids of components whose value depends on ``active_input``."""

    graph = primitive.graph
    active = {active_input}
    for component in graph.components:
        if any(
            source in active
            for selection in component.inputs
            for source, _ in graph.selection_bit_sources(selection)
        ):
            active.add(component.component_id)
    return active


def propagate_bits(primitive, known, components):
    """Propagate ``known`` bits through ``components`` in graph order.

    Bits of sources absent from ``known`` have zero difference. The returned
    mapping extends ``known`` with every output bit of ``components``.
    """

    graph = primitive.graph
    bits: dict[Ref, TruncatedBit] = dict(known)
    for component in components:
        operands = [
            [bits.get(ref, ZERO) for ref in graph.selection_bit_sources(selection)]
            for selection in component.inputs
        ]
        for position, bit in enumerate(propagate_component(component, operands)):
            bits[component.component_id, position] = bit
    return bits


def round_cut(primitive, active_input, rounds_done):
    """Return the active bits crossing from the first ``rounds_done`` rounds.

    The bits are ordered as later rounds, then the output, first read them.
    """

    graph = primitive.graph
    active = active_components(primitive, active_input)
    early = {
        component.component_id for rnd in graph.rounds[:rounds_done] for component in rnd.components
    }
    early.add(active_input)
    readers = [
        selection
        for rnd in graph.rounds[rounds_done:]
        for component in rnd.components
        if component.component_id in active
        for selection in component.inputs
    ]
    readers.append(graph.output)
    cut: list[Ref] = []
    seen = set()
    for selection in readers:
        for ref in graph.selection_bit_sources(selection):
            if ref[0] in active and ref[0] in early and ref not in seen:
                seen.add(ref)
                cut.append(ref)
    return tuple(cut)


def propagate_truncated_rounds(primitive, input_pattern, *, active_input=None):
    """Return the truncated state after each round from one active input.

    ``active_input`` defaults to the first public input. The first boundary is
    the input pattern; the last is the primitive output. Every other input has
    zero difference.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> boundaries = propagate_truncated_rounds(Speck(number_of_rounds=1), "0" * 31 + "1")
        >>> str(boundaries[1])
        '???????????????1???????????????1'
    """

    graph = primitive.graph
    if active_input is None:
        active_input = next(
            (name for name in graph.input_arrays if name not in graph.secret_inputs), None
        )
    if active_input not in graph.input_arrays:
        raise ValueError("active_input must name a primitive input")
    pattern = (
        TruncatedXorDifference.parse(input_pattern)
        if isinstance(input_pattern, str)
        else input_pattern
    )
    width = graph.input_arrays[active_input].array_type.encoded_bit_size
    if len(pattern.bits) != width:
        raise ValueError(f"input pattern must contain {width} bits")
    active = active_components(primitive, active_input)
    known = {(active_input, position): bit for position, bit in enumerate(pattern.bits)}
    bits = propagate_bits(
        primitive, known, [c for c in graph.components if c.component_id in active]
    )
    boundaries = [pattern]
    for rounds_done in range(1, len(graph.rounds)):
        cut = round_cut(primitive, active_input, rounds_done)
        boundaries.append(TruncatedXorDifference(tuple(bits[ref] for ref in cut)))
    output = graph.selection_bit_sources(graph.output)
    boundaries.append(TruncatedXorDifference(tuple(bits.get(ref, ZERO) for ref in output)))
    return tuple(boundaries)
