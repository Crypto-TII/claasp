"""Tagged hybrid propagation through bit-level SPN graphs.

A graph is compiled forward from one active input: wiring components and
additions with a single active operand only rename symbols, S-boxes use
:class:`HybridSBoxCPModel`, and additions of several active operands use the
tagged XOR rule. Every other input keeps a zero difference.
"""

from dataclasses import dataclass, field

from claasp.components import Add, BitVectorSBox, Identity, Permutation, Rotate, SBox, Shift, Xor
from claasp.representations.constraints.cp.components import HybridSBoxCPModel, HybridXorCPModel
from claasp.unit_types import BinaryExtensionField, Bit, Word

ZERO = "0"


def _bit_count(array_type):
    return array_type.unit_count * array_type.unit_type.encoded_bit_size


def _wiring(component, input_bits):
    """Return the input bit each output bit copies (None: constant zero), or None."""

    if isinstance(component, Identity):
        return list(range(input_bits))
    if isinstance(component, Permutation):
        width = input_bits // len(component.mapping)
        return [unit * width + bit for unit in component.mapping for bit in range(width)]
    if isinstance(component, (Rotate, Shift)):
        return _moved_wiring(component, input_bits)
    return None


def _moved_wiring(component, input_bits):
    width = component.output_type.unit_type.encoded_bit_size
    if width is None:
        return None
    amount = component.amount if component.direction == "left" else -component.amount
    rotate = isinstance(component, Rotate)
    wiring: list[int | None] = []
    for start in range(0, input_bits, width):
        wiring.extend(_moved_source(start, bit + amount, width, rotate) for bit in range(width))
    return wiring


def _moved_source(start, source, width, rotate):
    if rotate:
        return start + source % width
    return start + source if 0 <= source < width else None


def _is_xor(component):
    if isinstance(component, Xor):
        return True
    return isinstance(component, Add) and isinstance(
        component.output_type.unit_type, (Bit, BinaryExtensionField)
    )


def _sbox_applications(component):
    """Return (table, input width) per independent application, or None."""

    if isinstance(component, BitVectorSBox):
        width = _bit_count(component.output_type)
        return ((component.table, width),)
    if isinstance(component, SBox) and isinstance(
        component.output_type.unit_type, (Bit, Word, BinaryExtensionField)
    ):
        width = component.output_type.unit_type.encoded_bit_size
        return ((component.table, width),) * component.output_type.unit_count
    return None


@dataclass
class HybridSBoxApplication:
    """One S-box application with its named MiniZinc input and output arrays."""

    model: HybridSBoxCPModel
    input_name: str
    output_name: str
    key: tuple[str, int]


@dataclass
class HybridGraphCompilation:
    """MiniZinc text and checked relations of one forward hybrid graph."""

    input_name: str
    input_width: int
    outputs: tuple[str, ...]
    declarations: list[str] = field(default_factory=list)
    constraints: list[str] = field(default_factory=list)
    sboxes: list[HybridSBoxApplication] = field(default_factory=list)
    xors: list[tuple[str, str, str]] = field(default_factory=list)
    groups: tuple[tuple[int, ...], ...] = ()


class HybridGraphCompiler:
    """Compile one graph forward from ``active_input`` with tags from ``first_tag``."""

    def __init__(self, primitive, active_input, *, prefix, first_tag, maximum_tag):
        self.primitive = primitive
        self.graph = primitive.graph
        self.active_input = active_input
        self.prefix = prefix
        self.next_tag = first_tag
        self.maximum_tag = maximum_tag
        self.symbols: dict[tuple[str, int], str] = {}
        self.origins: dict[tuple[str, int], tuple[str, int, int]] = {}
        self.result: HybridGraphCompilation | None = None

    def compile(self):
        width = _bit_count(self.graph.input_arrays[self.active_input].array_type)
        input_name = f"{self.prefix}input"
        result = HybridGraphCompilation(input_name, width, ())
        self.result = result
        result.declarations.append(f"array[0..{width - 1}] of var HybridDomain: {input_name};")
        for bit in range(width):
            self.symbols[self.active_input, bit] = f"{input_name}[{bit}]"
        active = active_components(self.primitive, self.active_input)
        for component in self.graph.components:
            if component.component_id in active:
                self._component(component)
        refs = self.graph.selection_bit_sources(self.graph.output)
        result.outputs = tuple(self.symbols.get(ref, ZERO) for ref in refs)
        result.groups = self._groups(refs)
        return result

    def _operand_bits(self, component):
        return [
            [self.symbols.get(ref, ZERO) for ref in self.graph.selection_bit_sources(selection)]
            for selection in component.inputs
        ]

    def _operand_refs(self, component):
        return [
            ref
            for selection in component.inputs
            for ref in self.graph.selection_bit_sources(selection)
        ]

    def _component(self, component):
        operands = self._operand_bits(component)
        flat = [symbol for operand in operands for symbol in operand]
        refs = self._operand_refs(component)
        wiring = _wiring(component, len(flat))
        applications = _sbox_applications(component)
        if wiring is not None:
            outputs = [ZERO if index is None else flat[index] for index in wiring]
            self._copy_origins(component, [None if i is None else refs[i] for i in wiring])
        elif _is_xor(component):
            outputs = self._xor(component, operands)
        elif applications is not None:
            outputs = self._sboxes(component, flat, applications)
        else:
            raise NotImplementedError(
                f"hybrid propagation does not support {type(component).__name__} "
                f"component {component.component_id}"
            )
        for bit, symbol in enumerate(outputs):
            self.symbols[component.component_id, bit] = symbol

    def _copy_origins(self, component, sources):
        for bit, ref in enumerate(sources):
            if ref is not None and ref in self.origins:
                self.origins[component.component_id, bit] = self.origins[ref]

    def _xor(self, component, operands):
        width = len(operands[0])
        refs = [self.graph.selection_bit_sources(selection) for selection in component.inputs]
        active = [
            index for index, operand in enumerate(operands) if any(s != ZERO for s in operand)
        ]
        if len(active) == 1:
            self._copy_origins(component, list(refs[active[0]]))
            return list(operands[active[0]])
        result = [ZERO] * width
        for number, operand in enumerate(operands):
            result = self._xor_pair(component, number, result, operand)
        return result

    def _xor_pair(self, component, number, left, right):
        if all(symbol == ZERO for symbol in left):
            return list(right)
        if all(symbol == ZERO for symbol in right):
            return list(left)
        name = f"{self.prefix}{component.component_id}_xor_{number}"
        assert self.result is not None
        self.result.declarations.append(f"array[0..{len(left) - 1}] of var HybridDomain: {name};")
        output = []
        for bit, (a, b) in enumerate(zip(left, right)):
            term = f"{name}[{bit}]"
            self.result.constraints.append(HybridXorCPModel.relation_constraint(a, b, term))
            self.result.xors.append((a, b, term))
            output.append(term)
        return output

    def _sboxes(self, component, flat, applications):
        assert self.result is not None
        outputs = []
        start = 0
        for number, (table, width) in enumerate(applications):
            if len(table) != 1 << width:
                raise NotImplementedError("hybrid S-box propagation needs square S-boxes")
            input_name = f"{self.prefix}{component.component_id}_{number}_input"
            output_name = f"{self.prefix}{component.component_id}_{number}_output"
            model = HybridSBoxCPModel(table, output_tag=self.next_tag, maximum_tag=self.maximum_tag)
            self.next_tag += 10
            self.result.declarations.extend(
                f"array[0..{width - 1}] of var HybridDomain: {name};"
                for name in (input_name, output_name)
            )
            self.result.constraints.extend(
                f"constraint {input_name}[{bit}] = {flat[start + bit]};" for bit in range(width)
            )
            self.result.constraints.append(model.relation_constraint(input_name, output_name))
            self.result.sboxes.append(
                HybridSBoxApplication(
                    model, input_name, output_name, (component.component_id, number)
                )
            )
            for bit in range(width):
                self.origins[component.component_id, start + bit] = (
                    component.component_id,
                    number,
                    bit,
                )
                outputs.append(f"{output_name}[{bit}]")
            start += width
        return outputs

    def _groups(self, refs):
        """Group output positions copying all bits of one S-box application."""

        assert self.result is not None
        sizes = {sbox.key: sbox.model.semantics.width for sbox in self.result.sboxes}
        groups: dict[tuple[str, int], dict[int, int]] = {}
        for position, ref in enumerate(refs):
            origin = self.origins.get(ref)
            if origin is not None:
                groups.setdefault(origin[:2], {})[origin[2]] = position
        return tuple(
            tuple(bits[bit] for bit in range(sizes[key]))
            for key, bits in groups.items()
            if len(bits) == sizes[key]
        )


def sbox_count(primitive, active_input):
    """Return how many S-box applications depend on ``active_input``."""

    active = active_components(primitive, active_input)
    return sum(
        len(_sbox_applications(component) or ())
        for component in primitive.graph.components
        if component.component_id in active
    )


def active_components(primitive, active_input):
    """Return the ids of components depending on ``active_input``."""

    graph = primitive.graph
    active = {active_input}
    for component in graph.components:
        if any(
            source in active
            for selection in component.inputs
            for source, _ in graph.selection_bit_sources(selection)
        ):
            active.add(component.component_id)
    return active - {active_input}


def term_value(term, assignment):
    """Return the integer a compiled symbol takes in a MiniZinc assignment."""

    if term == ZERO:
        return 0
    name, index = term[:-1].split("[")
    return int(assignment[name][int(index)])


def middle_state(primitive, middle_round, active_input):
    """Return the one component output carrying the active state after ``middle_round`` rounds."""

    graph = primitive.graph
    active = active_components(primitive, active_input) | {active_input}
    early = {
        component.component_id
        for rnd in graph.rounds[:middle_round]
        for component in rnd.components
    }
    early.add(active_input)
    readers = [
        selection
        for rnd in graph.rounds[middle_round:]
        for component in rnd.components
        if component.component_id in active
        for selection in component.inputs
    ]
    readers.append(graph.output)
    cut = {
        ref
        for selection in readers
        for ref in graph.selection_bit_sources(selection)
        if ref[0] in active and ref[0] in early
    }
    sources = {source for source, _ in cut}
    if len(sources) == 1:
        (source,) = sources
        component = next((c for c in graph.components if c.component_id == source), None)
        if component is not None and len(cut) == _bit_count(component.output_type):
            return component.output
    raise ValueError("the active state after middle_round must be one whole component output")
