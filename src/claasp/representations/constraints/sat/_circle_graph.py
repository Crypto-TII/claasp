"""Direct circle relation composition on the shared graph propagation schedule."""

import re
from dataclasses import dataclass
from fractions import Fraction
from math import prod

from claasp.components import (
    Add,
    BinaryAffineMap,
    BitwiseAnd,
    BitwiseNot,
    BitwiseOr,
    IDEAMultiply,
    Identity,
    LinearMap,
    ModularAdd,
    ModularMultiply,
    ModularSubtract,
    Multiply,
    Permutation,
    Power,
    Rotate,
    SBox,
    Shift,
    Xor,
)
from claasp.graph import GraphPropagation
from claasp.representations.constraints.sat._boolean import _BooleanBuilder
from claasp.representations.constraints.sat.circle_components import encode_circle_relation
from claasp.representations.constraints.smt._probability_encoding import _encode_probability_product
from claasp.representations.execution import ScalarExecutionDriver
from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace, CircleBasis
from claasp.semantics.cryptanalysis.circle_components import (
    CircleComponentRelation,
    _XorArithmeticRelation,
)
from claasp.semantics.cryptanalysis.trails import (
    TrailKind,
    TrailStep,
    Transition,
    XorDifference,
    XorMask,
)
from claasp.unit_types import BinaryExtensionField, Bit


def _capability_error(message):
    from claasp.analysis.trail_search import TrailSearchCapabilityError

    return TrailSearchCapabilityError(message)


def _pack(values, width):
    result = 0
    for value in values:
        result = (result << width) | value
    return result


def _unpack(value, array):
    width = array.unit_type.encoded_bit_size
    return tuple(
        (value >> (width * i)) & ((1 << width) - 1) for i in reversed(range(array.unit_count))
    )


def _slice_basis(basis, start, end):
    cells, offset = [], 0
    for cell in basis.cells:
        following = offset + cell.width
        if start <= offset and following <= end:
            cells.append(cell)
        elif offset < end and following > start:
            return None
        offset = following
    return CircleBasis(tuple(cells)) if cells else None


@dataclass(frozen=True)
class _Source:
    width: int
    basis: CircleBasis
    names: tuple[str, ...] = ()
    known: int | None = None


@dataclass(frozen=True)
class _Factor:
    relation: CircleComponentRelation | _XorArithmeticRelation
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    owner: str
    round_number: int
    wiring: bool


@dataclass(frozen=True)
class _Witness:
    input_pattern: int
    output_pattern: int
    steps: tuple[TrailStep, ...]
    semantic_assignment: tuple[tuple[str, int], ...]
    component_coefficients: tuple[tuple[str, Fraction], ...]

    @property
    def probability(self):
        return prod(
            (
                abs(Fraction(step.transition.numerator, step.transition.denominator))
                for step in self.steps
            ),
            start=Fraction(1),
        )


class _DirectCircleGraph:
    def __init__(
        self,
        primitive,
        kind,
        *,
        bibrace=None,
        input_basis=None,
        output_basis=None,
        input_name="plaintext",
        fixed_inputs=None,
        component_bases=None,
        operand_bases=None,
        maximum_inputs=1 << 12,
        maximum_entries=1 << 20,
    ):
        from claasp.analysis._circle import _BinaryCircleAnalysis

        self.context = _BinaryCircleAnalysis(
            primitive,
            bibrace=bibrace,
            input_basis=input_basis,
            output_basis=output_basis,
            input_name=input_name,
        )
        self.primitive, self.kind, self.input_name = primitive, TrailKind(kind), input_name
        self.fixed_inputs = self.context._fixed(fixed_inputs)
        self.maximum_inputs, self.maximum_entries = maximum_inputs, maximum_entries
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in (maximum_inputs, maximum_entries)
        ):
            raise ValueError("direct circle table budgets must be positive integers")
        self.builder = _BooleanBuilder()
        self.weights: list[str] = []
        self.probability_factors: list[tuple[int, tuple[int | bool, ...]]] = []
        self.factors: list[_Factor] = []
        self.consumers: dict[str, list[str]] = {}
        self.sources: dict[str, _Source] = {}
        self.operands: dict[str, tuple[_Source, ...]] = {}
        self.component_inputs: dict[str, tuple[str, ...]] = {}
        self.component_bases, self.operand_bases = (
            dict(component_bases or {}),
            dict(operand_bases or {}),
        )
        self.plan = GraphPropagation(primitive)
        self.wiring_prefix = "__circle_wiring_"
        while any(str(c.component_id).startswith(self.wiring_prefix) for c in self.plan.components):
            self.wiring_prefix += "_"
        unknown = set(self.component_bases) - {c.component_id for c in self.plan.components}
        if unknown:
            raise ValueError(f"unknown component basis targets: {sorted(unknown)}")
        unknown_operands = set(self.operand_bases) - {
            (c.component_id, i) for c in self.plan.components for i in range(len(c.inputs))
        }
        if unknown_operands:
            raise ValueError(f"unknown operand basis targets: {sorted(unknown_operands)}")
        self.operation = bibrace
        if self.operation is None and len(set(self.context.input_basis.cells)) == 1:
            self.operation = self.context.input_basis.cells[0]
        self.executor = ScalarExecutionDriver()
        self.counter = 0
        self.allocation = 0
        self.round_number = 0
        self.select_basis = None
        inputs = {}
        for name, array in primitive.graph.input_arrays.items():
            width = array.array_type.encoded_bit_size
            if name == input_name:
                source = _Source(
                    width, self.context.input_basis, self._allocate(f"source:{name}", width)
                )
                self.input_names = source.names
            else:
                source = _Source(width, self._basis(width), known=self.fixed_inputs[name])
            inputs[name] = (source,)
            self.sources[name] = source

        # Selection and relation dispatch share the same topological driver as
        # concrete evaluation and ordinary XOR propagation. Bindings are local
        # affine relations whenever they change or split circle cells.
        propagated = self.plan.run(
            inputs, self._rule, select=lambda selection, values, cache: ((selection, values),)
        )
        self.select_basis = self.context.output_basis
        assert propagated.output is not None
        output_selection, source_values = propagated.output[0]
        selected = self._select(output_selection, source_values, {})[0]
        self.output_names = self._allocate("external_output", selected.width)
        for name in self.output_names:
            self.consumers.pop(name)
        if selected.known is not None:
            if self.kind is TrailKind.XOR_DIFFERENTIAL:
                for name in self.output_names:
                    self.builder.require(-self.builder.indices[name], "constant_output_difference")
        else:
            for left, right in zip(self._read(selected.names), self.output_names):
                self.builder.equal(self.builder.indices[left], self.builder.indices[right])
        self.constant_output = selected.known
        if self.kind is TrailKind.XOR_LINEAR:
            for name, used in self.consumers.items():
                self.builder.equal(
                    self.builder.indices[name],
                    self.builder.xor(self.builder.indices[item] for item in used),
                )
        self.semantic_names = tuple(self.builder.variables)
        self.objective_bits: tuple[int | bool, ...] = ()
        self.denominator = 1
        if self.probability_factors:
            self.objective_bits, self.denominator = _encode_probability_product(
                self.probability_factors,
                self.weights,
                self.builder.allocate,
                self.builder.indices,
                self.builder.add,
            )
        self.semantic_names = tuple(self.builder.variables)
        self.base_formula = self.builder.formula()

    def _basis(self, width, explicit=None):
        if explicit is not None:
            if not isinstance(explicit, CircleBasis) or explicit.width != width:
                raise ValueError(
                    "component and operand bases must match their complete encoded widths"
                )
            return explicit
        if self.operation is not None and width % self.operation.width == 0:
            return CircleBasis((self.operation,) * (width // self.operation.width))
        return CircleBasis((BinaryBibrace(width),))

    def _allocate(self, prefix, width):
        self.allocation += 1
        safe = re.sub(r"[^A-Za-z0-9_]", "_", prefix)
        names = tuple(
            self.builder.allocate(f"circle_{self.allocation}_{safe}_{i}") for i in range(width)
        )
        for name in names:
            self.consumers.setdefault(name, [])
        return names

    def _read(self, names):
        if self.kind is TrailKind.XOR_DIFFERENTIAL:
            return names
        self.counter += 1
        edge = self._allocate(f"edge:{self.counter}", len(names))
        # Edge masks are independent relation inputs, not producer boundaries.
        for item in edge:
            self.consumers.pop(item)
        for source, consumer in zip(names, edge):
            self.consumers[source].append(consumer)
        return edge

    def _factor(self, relation, inputs, outputs, owner, wiring=False):
        self.counter += 1
        try:
            encode_circle_relation(
                relation,
                self.kind,
                self.builder,
                inputs,
                outputs,
                self.weights,
                self.probability_factors,
                f"relation_{self.counter}",
                maximum_inputs=self.maximum_inputs,
                maximum_entries=self.maximum_entries,
            )
        except NotImplementedError as error:
            raise _capability_error(f"{owner}: {error}") from error
        self.factors.append(
            _Factor(relation, tuple(inputs), tuple(outputs), owner, self.round_number, wiring)
        )

    def _select(self, selection, values, cache):
        del cache
        refs = self.plan.bit_sources(selection)
        basis = self.select_basis or self.context.output_basis
        if basis.width != len(refs):
            raise ValueError("selection circle basis has the wrong width")
        sources = {name: values[name][0] for name, _ in refs}
        if all(source.known is not None for source in sources.values()):
            value = 0
            for name, position in refs:
                source = sources[name]
                value = (value << 1) | ((source.known >> (source.width - 1 - position)) & 1)
            return (_Source(len(refs), basis, known=value),)
        cells, positions = [], {}
        input_names: list[str] = []
        for name, position in refs:
            source = sources[name]
            if source.known is not None:
                continue
            offset = 0
            for index, cell in enumerate(source.basis.cells):
                following = offset + cell.width
                if offset <= position < following and (name, index) not in positions:
                    positions[name, index] = len(input_names), offset
                    cells.append(cell)
                    input_names.extend(source.names[offset:following])
                offset = following
        n = len(input_names)
        rows, constant = [], 0
        for index, (name, position) in enumerate(refs):
            source = sources[name]
            row = 0
            if source.known is not None:
                constant |= ((source.known >> (source.width - 1 - position)) & 1) << (
                    len(refs) - 1 - index
                )
            else:
                offset = 0
                for cell_index, cell in enumerate(source.basis.cells):
                    if offset <= position < offset + cell.width:
                        local, start = positions[name, cell_index]
                        row = 1 << (n - 1 - local - (position - start))
                        break
                    offset += cell.width
            rows.append(row)
        names = self._allocate(f"selection:{self.counter}", len(refs))
        relation = CircleComponentRelation(
            CircleBasis(tuple(cells)), basis, rows=tuple(reversed(rows)), offset=constant
        )
        self._factor(
            relation,
            self._read(tuple(input_names)),
            names,
            f"{self.wiring_prefix}{self.counter}",
            wiring=True,
        )
        return (_Source(len(refs), basis, names),)

    def _rule(self, component, operands):
        self.round_number = self.plan.round_numbers[component.component_id]
        selected = []
        for i, item in enumerate(operands):
            selection, values = item[0]
            self.select_basis = self._basis(
                selection.array_type.encoded_bit_size,
                self.operand_bases.get((component.component_id, i)),
            )
            selected.append(self._select(selection, values, {})[0])
        operands = tuple(selected)
        width = component.output_type.encoded_bit_size
        basis = self._basis(width, self.component_bases.get(component.component_id))
        if all(item.known is not None for item in operands):
            decoded = tuple(
                _unpack(item.known, selection.array_type)
                for item, selection in zip(operands, component.inputs)
            )
            output = self.executor.evaluate_component(component, decoded)
            source = _Source(
                width, basis, known=_pack(output, component.output_type.unit_type.encoded_bit_size)
            )
        else:
            names = self._allocate(f"source:{component.component_id}", width)
            source = _Source(width, basis, names)
            self.operands[component.component_id] = operands
            active = tuple(i for i, item in enumerate(operands) if item.known is None)
            input_basis = CircleBasis(
                tuple(cell for i in active for cell in operands[i].basis.cells)
            )
            input_names = tuple(name for i in active for name in operands[i].names)
            input_names = self._read(input_names)
            self.component_inputs[component.component_id] = input_names
            affine = isinstance(
                component,
                (Xor, Identity, Permutation, Rotate, Shift, BitwiseNot, LinearMap, BinaryAffineMap),
            ) or (
                isinstance(component, Add)
                and isinstance(component.output_type.unit_type, (Bit, BinaryExtensionField))
            )

            def function(value):
                supplied = []
                remaining = input_basis.width
                for item, selection in zip(operands, component.inputs):
                    if item.known is None:
                        remaining -= item.width
                        local = (value >> remaining) & ((1 << item.width) - 1)
                    else:
                        local = item.known
                    supplied.append(_unpack(local, selection.array_type))
                return _pack(
                    self.executor.evaluate_component(component, tuple(supplied)),
                    component.output_type.unit_type.encoded_bit_size,
                )

            if affine:
                constant = function(0)
                columns = tuple(function(1 << i) ^ constant for i in range(input_basis.width))
                rows = tuple(
                    sum(((column >> bit) & 1) << i for i, column in enumerate(columns))
                    for bit in range(width)
                )
                relation = CircleComponentRelation(input_basis, basis, rows=rows, offset=constant)
                self._factor(relation, input_names, names, component.component_id)
            else:
                self._nonlinear(component, operands, source, input_basis, input_names, function)
        self.sources[component.component_id] = source
        return (source,)

    def _nonlinear(self, component, operands, output, input_basis, input_names, function):
        # Independent parallel units/cells may be factored exactly: there is
        # no summation over an internal mask or difference inside a component.
        m = output.width
        if isinstance(component, (ModularAdd, ModularSubtract)) and len(operands) == 2:
            width = component.output_type.unit_type.encoded_bit_size
            assert width is not None
            if (
                all(item.known is None for item in operands)
                and width >= 2
                and getattr(component, "modulus", None) in (None, 1 << width)
                and all(
                    not cell.forms for basis in (input_basis, output.basis) for cell in basis.cells
                )
            ):
                for unit in range(component.output_type.unit_count):
                    start, end = unit * width, (unit + 1) * width
                    relation = _XorArithmeticRelation(width, isinstance(component, ModularSubtract))
                    names = (*input_names[start:end], *input_names[m + start : m + end])
                    self._factor(relation, names, output.names[start:end], component.component_id)
                return
        chunks = [(0, m)]
        pointwise = (
            Add,
            Multiply,
            Power,
            ModularAdd,
            ModularSubtract,
            ModularMultiply,
            IDEAMultiply,
            SBox,
        )
        if isinstance(component, (BitwiseAnd, BitwiseOr, *pointwise)):
            cuts = set(range(m + 1))
            all_bases = [output.basis, *(item.basis for item in operands if item.known is None)]
            for basis in all_bases:
                offset, local = 0, {0}
                for cell in basis.cells:
                    offset += cell.width
                    local.add(offset)
                if all(not cell.forms for cell in basis.cells):
                    local = set(range(m + 1))
                cuts &= local
            if isinstance(component, pointwise):
                unit_width = component.output_type.unit_type.encoded_bit_size
                assert unit_width is not None
                cuts &= set(range(0, m + 1, unit_width))
            ordered = sorted(cuts)
            if ordered and ordered[0] == 0 and ordered[-1] == m:
                chunks = list(zip(ordered, ordered[1:]))
        active = [item for item in operands if item.known is None]
        if len(chunks) > 1 and all(item.width == m for item in active):
            for start, end in chunks:
                width = end - start
                local_input = CircleBasis(
                    tuple(
                        cell
                        for item in active
                        for cell in (self._part_basis(item.basis, start, end)).cells
                    )
                )
                local_output = self._part_basis(output.basis, start, end)
                local_names = tuple(
                    input_names[i * m + start : i * m + end] for i in range(len(active))
                )
                local_names = tuple(name for group in local_names for name in group)

                def local_function(value, width=width, end=end):
                    whole = 0
                    for i in range(len(active)):
                        part = (value >> (width * (len(active) - 1 - i))) & ((1 << width) - 1)
                        whole = (whole << m) | (part << (m - end))
                    return (function(whole) >> (m - end)) & ((1 << width) - 1)

                self._lookup(
                    local_input,
                    local_output,
                    local_names,
                    output.names[start:end],
                    local_function,
                    component.component_id,
                )
            return
        self._lookup(
            input_basis, output.basis, input_names, output.names, function, component.component_id
        )

    def _part_basis(self, basis, start, end):
        if all(not cell.forms for cell in basis.cells):
            return CircleBasis((BinaryBibrace(end - start),))
        result = _slice_basis(basis, start, end)
        if result is None:
            raise _capability_error("component factorization would split a circle cell")
        return result

    def _lookup(self, before, after, inputs, outputs, function, owner):
        n, m = before.width, after.width
        if (1 << n) > self.maximum_inputs or max(1 << (n + m), 1 << (2 * n)) > self.maximum_entries:
            raise _capability_error(
                f"{owner}: complete direct circle transition ({n} input, {m} output bits) "
                "exceeds the exact local-table budget; no expanded-graph fallback is used"
            )
        relation = CircleComponentRelation(
            before, after, table=tuple(function(x) for x in range(1 << n))
        )
        self._factor(relation, inputs, outputs, owner)

    def _value(self, names, assignment):
        return _pack(tuple(int(assignment[name]) for name in names), 1)

    def decode(self, assignment):
        if not self.base_formula.is_satisfied(assignment):
            raise ValueError("circle characteristic violates its base constraints")
        pattern = XorDifference if self.kind is TrailKind.XOR_DIFFERENTIAL else XorMask
        steps, patterns = [], {}
        coefficients: dict[str, Fraction] = {}
        for factor in self.factors:
            a, b = self._value(factor.inputs, assignment), self._value(factor.outputs, assignment)
            coefficient = factor.relation.coordinate_coefficient(self.kind, a, b)
            if not coefficient:
                raise ValueError(
                    "circle characteristic has an impossible complete component transition"
                )
            coefficients[factor.owner] = coefficients.get(factor.owner, Fraction(1)) * coefficient
            patterns[factor.owner] = (a, len(factor.inputs), b, len(factor.outputs))
        for owner, coefficient in coefficients.items():
            if owner in self.component_inputs:
                names = self.component_inputs[owner]
                target = self.sources[owner]
                a, aw, b, bw = (
                    self._value(names, assignment),
                    len(names),
                    self._value(target.names, assignment),
                    target.width,
                )
            else:
                a, aw, b, bw = patterns[owner]
            steps.append(
                TrailStep(
                    owner,
                    Transition(
                        self.kind,
                        pattern(a, aw),
                        pattern(b, bw),
                        abs(coefficient.numerator),
                        coefficient.denominator,
                        -1 if coefficient < 0 else 1,
                    ),
                )
            )
        return _Witness(
            self._value(self.input_names, assignment),
            self._value(self.output_names, assignment),
            tuple(steps),
            tuple((name, int(assignment[name])) for name in self.semantic_names),
            tuple(coefficients.items()),
        )
