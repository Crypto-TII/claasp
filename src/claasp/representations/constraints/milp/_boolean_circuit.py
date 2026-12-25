"""Polynomial-size Boolean circuit lowering for monomial-path analysis."""

from claasp import Primitive, UnitArrayType
from claasp.components import (
    Add,
    BitVectorSBox,
    BitwiseAnd,
    BitwiseNot,
    BitwiseOr,
    Constant,
    IDEAMultiply,
    Identity,
    ModularAdd,
    ModularSubtract,
    Multiply,
    Permutation,
    Rotate,
    SBox,
    Shift,
    VariableRotate,
    VariableShift,
    Xor,
)
from claasp.graph import GraphPropagation, as_selection
from claasp.representations.constraints.polynomial import anf_from_truth_table
from claasp.unit_types import Bit, Word


def _xor_bits(gate, *bits):
    """XOR the present bits; ``None`` stands for a structural zero."""
    present = tuple(bit for bit in bits if bit is not None)
    return gate("xor", present) if present else None


def _and_bits(gate, *bits):
    """AND the bits; a structural zero (``None``) makes the product zero."""
    return None if any(bit is None for bit in bits) else gate("and", bits)


_FULL_ADDER = (0, 1, 1, 2, 1, 2, 2, 3)  # (carry, sum) of a + b + c, MSB first


def _ripple_add(gate, full_adder, left, right, carry):
    """Add LSB-first bit lists and return the sums and the carry out.

    Three present bits use one exact full-adder lookup, whose monomial
    transitions are the rule ``a + b + c = s + 2 c'``; two bits use a half
    adder.
    """
    sums = []
    for a, b in zip(left, right):
        present = tuple(bit for bit in (a, b, carry) if bit is not None)
        if len(present) == 3:
            carry, total = full_adder(present)
        elif len(present) == 2:
            carry, total = gate("and", present), gate("xor", present)
        else:
            carry, total = None, (present[0] if present else None)
        sums.append(total)
    return sums, carry


def _stage_source(word, position, rotate):
    """Return the bit moved to a stage output; a shift brings in a structural zero."""
    if rotate:
        return word[position % len(word)]
    return word[position] if 0 <= position < len(word) else None


def _variable_amount_bits(component, operands, width, gate):
    """Lower a rotation or shift by a variable amount to conditional stages.

    Stage ``i`` uses amount bit ``s_i`` (weight ``2**i``) and computes
    ``z'_j = z_j + s_i z_j + s_i z_src(j)``, as in the exact monomial model of
    develop PRs #743 and #756. A shift takes its amount modulo the width, which
    is a bitwise truncation only for power-of-two widths.
    """
    value, amount = operands
    rotate = isinstance(component, VariableRotate)
    sign = 1 if component.direction == "left" else -1
    if not rotate and 1 << len(amount) > width and width & (width - 1):
        raise NotImplementedError(
            "monomial variable shift needs a power-of-two width when the amount can reach it"
        )
    stages = []
    for stage in range(len(amount)):
        step = (1 << stage) % width if rotate else 1 << stage
        if 0 < step < width:
            stages.append((amount[len(amount) - 1 - stage], sign * step))
    output = []
    for start in range(0, len(value), width):
        word = list(value[start : start + width])
        for selector, offset in stages:
            sources = [_stage_source(word, bit + offset, rotate) for bit in range(width)]
            word = [
                _xor_bits(
                    gate, bit, _and_bits(gate, selector, bit), _and_bits(gate, selector, source)
                )
                for bit, source in zip(word, sources)
            ]
        output.extend(word)
    return output


def _idea_product(left, right, constant, gate, full_adder):
    """Lower one IDEA product of two MSB-first words modulo ``2**n + 1``.

    The word 0 stands for ``2**n``. With the full product ``lo + 2**n hi`` of
    the ``n + 1``-digit operands, the result is ``(lo - hi + [lo < hi]) mod
    2**n``, as in the exact monomial model of develop PR #787.
    """
    width = len(left)
    one = constant(1)

    def digits(word):
        zero = _and_bits(gate, *(_xor_bits(gate, bit, one) for bit in word))
        return list(reversed(word)) + [zero]

    x, y = digits(left), digits(right)
    product = [None] * (2 * width + 1)
    for shift, y_bit in enumerate(y):
        row = [None] * shift + [_and_bits(gate, x_bit, y_bit) for x_bit in x]
        product, _ = _ripple_add(
            gate, full_adder, product, row + [None] * (len(product) - len(row)), None
        )
    low, high = product[:width], product[width:]
    not_high = [_xor_bits(gate, bit, one) for bit in high]
    difference, carry = _ripple_add(gate, full_adder, low, not_high[:width], one)
    borrow = _xor_bits(gate, _and_bits(gate, not_high[width], carry), one)
    total, _ = _ripple_add(gate, full_adder, difference, [borrow] + [None] * (width - 1), None)
    return [constant(0) if bit is None else bit for bit in reversed(total)]


def _idea_multiply_bits(component, operands, width, constant, gate, full_adder):
    """Lower an IDEA multiplication unit by unit, chaining its operands."""
    if component.inverse_inputs:
        raise NotImplementedError("monomial circuits do not invert IDEA operands")
    output = []
    for start in range(0, len(operands[0]), width):
        word = list(operands[0][start : start + width])
        for operand in operands[1:]:
            word = _idea_product(word, operand[start : start + width], constant, gate, full_adder)
        output.extend(word)
    return output


def _boolean_circuit(primitive):
    domains = [array.array_type for array in primitive.graph.input_arrays.values()] + [
        component.output_type for component in primitive.graph.components
    ]
    if any(not isinstance(array.unit_type, (Bit, Word)) for array in domains):
        raise NotImplementedError("Boolean monomial circuits require Bit or Word units")
    derived = Primitive(
        primitive.family_name + "_boolean",
        {
            name: UnitArrayType(Word(1), (array.array_type.encoded_bit_size,))
            for name, array in primitive.graph.input_arrays.items()
        },
    )
    derived._builder.add_round()
    values = {
        name: tuple(
            derived.graph.input(name)[bit] for bit in range(array.array_type.encoded_bit_size)
        )
        for name, array in primitive.graph.input_arrays.items()
    }
    constants, gates = {}, {}

    def constant(value):
        if value not in constants:
            constants[value] = derived._builder.add_component(
                Constant(UnitArrayType(Word(1), (1,)), (value,))
            )
        return constants[value]

    def gate(kind, operands):
        if len(operands) == 1:
            return operands[0]
        selected = tuple(as_selection(operand) for operand in operands)
        key = (kind, tuple((operand.source.source_id, operand.positions) for operand in selected))
        if key not in gates:
            gates[key] = derived._builder.add_component(
                (Xor if kind == "xor" else BitwiseAnd)(tuple(operands))
            )
        return gates[key]

    adders = {}

    def full_adder(bits):
        key = tuple(
            (operand.source.source_id, operand.positions) for operand in map(as_selection, bits)
        )
        if key not in adders:
            box = derived._builder.add_component(
                BitVectorSBox(
                    derived._builder.unpack_bits(derived._builder.join(*bits)),
                    _FULL_ADDER,
                    output_bit_size=2,
                )
            )
            packed = derived._builder.pack_bits(box, 1)
            adders[key] = (packed[0], packed[1])
        return adders[key]

    def add_words(left, right, subtract=False):
        carry, output = constant(int(subtract)), []
        for a, raw_b in zip(reversed(left), reversed(right)):
            b = gate("xor", (raw_b, constant(1))) if subtract else raw_b
            output.append(gate("xor", (a, b, carry)))
            carry = gate(
                "xor", (gate("and", (a, b)), gate("and", (a, carry)), gate("and", (b, carry)))
            )
        return tuple(reversed(output))

    propagation = GraphPropagation(primitive)

    def rule(component, operands):
        if isinstance(component, Add) and not isinstance(component.output_type.unit_type, Bit):
            raise NotImplementedError(
                "Boolean circuit Add requires Bit units; use ModularAdd or Xor for Word units"
            )
        unit_type = component.output_type.unit_type
        assert isinstance(unit_type, (Bit, Word))
        width = 1 if isinstance(unit_type, Bit) else unit_type.width
        if isinstance(component, Constant):
            output = tuple(
                constant((value >> bit) & 1)
                for value in component.values
                for bit in reversed(range(width))
            )
        elif isinstance(component, Identity):
            output = operands[0]
        elif isinstance(component, Permutation):
            output = tuple(
                operands[0][index * width + bit]
                for index in component.mapping
                for bit in range(width)
            )
        elif isinstance(component, (Rotate, Shift)):
            shifted_output = []
            for start in range(0, len(operands[0]), width):
                word = operands[0][start : start + width]
                for bit in range(width):
                    source = (
                        bit + component.amount
                        if component.direction == "left"
                        else bit - component.amount
                    )
                    shifted_output.append(
                        word[source % width]
                        if isinstance(component, Rotate)
                        else (word[source] if 0 <= source < width else constant(0))
                    )
            output = tuple(shifted_output)
        elif isinstance(component, (VariableRotate, VariableShift)):
            output = tuple(_variable_amount_bits(component, operands, width, gate))
        elif isinstance(component, IDEAMultiply):
            output = tuple(
                _idea_multiply_bits(component, operands, width, constant, gate, full_adder)
            )
        elif isinstance(component, BitwiseNot):
            output = tuple(gate("xor", (bit, constant(1))) for bit in operands[0])
        elif isinstance(
            component, (Xor, BitwiseAnd, BitwiseOr, Add, Multiply, ModularAdd, ModularSubtract)
        ):
            if isinstance(component, (ModularAdd, ModularSubtract)) or (
                isinstance(component, Add) and isinstance(component.output_type.unit_type, Word)
            ):
                output = operands[0]
                for right in operands[1:]:
                    output = tuple(
                        bit
                        for start in range(0, len(output), width)
                        for bit in add_words(
                            output[start : start + width],
                            right[start : start + width],
                            isinstance(component, ModularSubtract),
                        )
                    )
            elif isinstance(component, BitwiseOr):
                output = operands[0]
                for right in operands[1:]:
                    output = tuple(
                        gate("xor", (a, b, gate("and", (a, b)))) for a, b in zip(output, right)
                    )
            else:
                if isinstance(component, Multiply) and not isinstance(
                    component.output_type.unit_type, Bit
                ):
                    raise NotImplementedError("monomial Multiply currently requires Bit units")
                kind = "and" if isinstance(component, (BitwiseAnd, Multiply)) else "xor"
                output = tuple(gate(kind, bits) for bits in zip(*operands))
        elif isinstance(component, (SBox, BitVectorSBox)):
            input_width = (
                len(operands[0])
                if isinstance(component, BitVectorSBox)
                else component.inputs[0].array_type.unit_type.encoded_bit_size
            )
            output_width = (
                component.output_bit_size if isinstance(component, BitVectorSBox) else width
            )
            assert input_width is not None
            if input_width > 8:
                raise NotImplementedError(
                    "monomial lookup lowering supports at most eight input bits"
                )
            sbox_output = []
            for start in range(0, len(operands[0]), input_width):
                for bit in reversed(range(output_width)):
                    polynomial = anf_from_truth_table(
                        tuple((value >> bit) & 1 for value in component.table)
                    )
                    terms = tuple(
                        gate(
                            "and",
                            tuple(
                                operands[0][start + int(name[1:])] for name in monomial.variables
                            ),
                        )
                        if monomial.variables
                        else constant(1)
                        for monomial in polynomial.monomials
                    )
                    sbox_output.append(gate("xor", terms) if terms else constant(0))
            output = tuple(sbox_output)
        else:
            raise NotImplementedError(
                f"monomial circuit does not support {type(component).__name__}"
            )
        return tuple(output)

    propagated = propagation.run(
        values,
        rule,
        select=lambda selection, current, cache: propagation.select_bits(selection, current),
    )
    selected = propagated.output
    assert selected is not None
    derived._builder.set_output(derived._builder.join(*selected))
    return derived
