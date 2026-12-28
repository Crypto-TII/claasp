"""Whole-word graph linear characteristics, including key-schedule fanout."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
from hashlib import sha256
from typing import cast

from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp.components import (
    Add,
    BinaryAffineMap,
    BitVectorSBox,
    BitwiseAnd,
    BitwiseNot,
    BitwiseOr,
    Constant,
    Identity,
    LinearMap,
    ModularAdd,
    ModularSubtract,
    Permutation,
    Rotate,
    SBox,
    Shift,
    Xor,
)
from claasp.drivers.solvers import SatStatus
from claasp.graph import GraphPropagation
from claasp.representations.constraints import ConstraintBackend, _direct_model
from claasp.representations.constraints._execution import _checked_assignment
from claasp.representations.constraints._propagation import component_applications
from claasp.representations.constraints.smt._cardinality import _at_most
from claasp.representations.constraints.smt._probability_encoding import (
    _add_weight_interval,
    _encode_probability_product,
    _weight_interval,
    _within_interval,
)
from claasp.representations.constraints.smt._sbox_encoding import (
    _add_sbox_relation,
    _lookup_semantics,
    _LookupTable,
    _override_transitions,
    _require_lookup_overrides_only,
)
from claasp.representations.constraints.smt.formula import SMTFormula
from claasp.representations.constraints.smt.transitions import (
    ModularAddXorLinearSMTModel,
    _xor_equivalence,
)
from claasp.semantics.cryptanalysis import (
    BitwiseAndSemantics,
    BitwiseOrSemantics,
    ModularAddXorLinearSemantics,
    ModularSubtractXorLinearSemantics,
    TrailKind,
    TrailStep,
    Transition,
)
from claasp.unit_types import BinaryExtensionField, Bit, Word


@dataclass(frozen=True, slots=True)
class WordXorLinearCharacteristic(_PlotMixin):
    """Exact component characteristic, not a whole-primitive linear hull.

    Plotting
    ~~~~~~~~

    Weights use absolute correlation, not squared correlation. The correlation sign stays in the report.

    EXAMPLES::

        >>> result = WordXorLinearCharacteristic((('plaintext', 1),), 1, (), -1, ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    input_masks: tuple[tuple[str, int], ...]
    output_mask: int
    steps: tuple[TrailStep, ...]
    constant_sign: int
    semantic_assignment: tuple[tuple[str, int], ...]
    input_widths: tuple[tuple[str, int], ...] = ()
    output_width: int | None = None

    @property
    def total_weight(self):
        return sum(step.transition.weight for step in self.steps)

    @property
    def sign(self):
        result = self.constant_sign
        for step in self.steps:
            result *= step.transition.sign
        return result

    def to_terminal(self, *, details: bool = False, value_format="hex", file=None) -> None:
        """Print retained characteristic evidence without starting a solver.

        ``value_format`` selects ``hex`` (default), MSB-first ``binary``
        with a ``0b`` prefix, ``underscore_one`` (zero shown as ``_``),
        or ``dot_one`` (zero shown as ``.``).
        Model-produced results retain full input/output widths, including
        leading zeros. The same notation applies with ``details=True``.

        EXAMPLES::

            >>> from io import StringIO
            >>> result = WordXorLinearCharacteristic((('plaintext', 1),), 2, (), -1, ())
            >>> output = StringIO()
            >>> result.to_terminal(value_format="binary", file=output)
            >>> 'plaintext=0b1' in output.getvalue()
            True
            >>> output = StringIO()
            >>> result.to_terminal(details=True, value_format="underscore_one", file=output)
            >>> '1_' in output.getvalue()
            True
            >>> output = StringIO()
            >>> result.to_terminal(details=True, value_format="dot_one", file=output)
            >>> '1.' in output.getvalue()
            True
        """
        from claasp.presentation._terminal import to_terminal
        from claasp.presentation._trail_queries import characteristic_section

        to_terminal(
            characteristic_section(self, linear=True, details=details, value_format=value_format),
            file=file,
        )


@dataclass(frozen=True, slots=True)
class WordXorLinearEnumeration(_PlotMixin):
    """Enumeration is proof-complete only after terminal solver UNSAT.

    Plotting
    ~~~~~~~~

    Weights use absolute correlation per retained characteristic, not an aggregated hull.

    EXAMPLES::

        >>> result = WordXorLinearEnumeration((), False, 0.0)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    trails: tuple[WordXorLinearCharacteristic, ...]
    complete: bool
    runtime_seconds: float
    reproducibility: tuple[tuple[str, str], ...] = ()

    def require_complete(self):
        if not self.complete:
            raise RuntimeError("linear characteristic enumeration is incomplete")
        return self

    def to_terminal(self, *, details: bool = False, value_format="hex", file=None) -> None:
        """Print retained characteristic evidence without starting a solver.

        ``value_format`` selects ``hex`` (default), MSB-first ``binary``
        with a ``0b`` prefix, ``underscore_one`` (zero shown as ``_``),
        or ``dot_one`` (zero shown as ``.``).
        Model-produced results retain full input/output widths, including
        leading zeros. The same notation applies with ``details=True``.

        EXAMPLES::

            >>> from io import StringIO
            >>> result = WordXorLinearEnumeration((), False, 0.0)
            >>> output = StringIO()
            >>> result.to_terminal(file=output)
            >>> "Incomplete enumeration" in output.getvalue()
            True
        """
        from claasp.presentation._terminal import to_terminal
        from claasp.presentation._trail_queries import enumeration_section

        to_terminal(
            enumeration_section(self, linear=True, details=details, value_format=value_format),
            file=file,
        )


class WordXorLinearSMTModel:
    """Exact XOR/rotation/addition mask wiring with explicit external masks.

    Constants contribute a sign and zero weight. Fanout XORs all consumer
    masks back to the producer. Native XOR-aware execution is not required.


    ``output_mask`` fixes the packed MSB-first mask at the complete graph
    output. None is unrestricted; zero explicitly fixes the all-zero mask.
    The restriction participates in decoding checks and enumeration metadata.

    ``registry`` optionally supplies the transitions of S-box components, as a
    ``ComponentSemanticsRegistry`` such as ``PropagationProblem.registry``;
    S-boxes without a matching binding keep their lookup-table semantics.

    EXAMPLES::

        >>> try:
        ...     WordXorLinearSMTModel()
        ... except TypeError:
        ...     print("required configuration rejected")
        required configuration rejected
    """

    model_provenance = _direct_model(
        ConstraintBackend.SMT,
        "WordXorLinearSMTModel",
        "xor_linear",
        "direct word-graph mask composition",
        "Component relations are derived directly from graph wiring and truth tables.",
    )

    def __init__(
        self,
        primitive,
        *,
        maximum_weight=None,
        minimum_weight=None,
        fixed_weight=None,
        weight_tolerance=0,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
        registry=None,
    ):
        self._weight_interval = _weight_interval(
            maximum_weight, fixed_weight, minimum_weight, weight_tolerance
        )
        self._general_weight_query = (
            minimum_weight is not None
            or weight_tolerance != 0
            or any(
                value is not None and not isinstance(value, int)
                for value in (maximum_weight, fixed_weight)
            )
        )
        self._general_weight_query |= fixed_weight is not None
        self.primitive = primitive
        self.maximum_weight = maximum_weight
        from claasp.analysis.constraints import _trail_constraints

        self.constraints = _trail_constraints(constraints, primitive)
        self.nonzero_input = nonzero_input
        self.fixed_input_masks = dict(fixed_input_masks or {})
        self.output_mask = output_mask
        if output_mask is not None:
            output_type = primitive.graph.output.array_type
            if (
                not isinstance(output_type.unit_type, (Bit, Word, BinaryExtensionField))
                or not isinstance(output_mask, int)
                or isinstance(output_mask, bool)
                or not 0 <= output_mask < (1 << output_type.encoded_bit_size)
            ):
                raise ValueError("output mask must fit the complete graph-output width")
        self.fixed_inputs = dict(fixed_inputs or {})
        for name, value in self.fixed_inputs.items():
            if name not in primitive.graph.input_arrays:
                raise ValueError("unknown fixed concrete input")
            primitive._decode_boundary(value, primitive.graph.input_arrays[name].array_type)
        if nonzero_input in self.fixed_inputs:
            raise ValueError("a concrete fixed input cannot have a nonzero external mask")
        if nonzero_input is not None and nonzero_input not in primitive.graph.input_arrays:
            raise ValueError("unknown nonzero input")
        for name, value in self.fixed_input_masks.items():
            if name not in primitive.graph.input_arrays:
                raise ValueError("unknown fixed input")
            array_type = primitive.graph.input_arrays[name].array_type
            if (
                not isinstance(array_type.unit_type, (Bit, Word, BinaryExtensionField))
                or not isinstance(value, int)
                or isinstance(value, bool)
                or not 0
                <= value
                < (1 << (array_type.unit_count * array_type.unit_type.encoded_bit_size))
            ):
                raise ValueError("fixed masks must fit the input word type")
        self.registry = registry
        _require_lookup_overrides_only(primitive, registry, TrailKind.XOR_LINEAR)
        self._formula = None

    def _constant_subgraph(self):
        """Fold only nodes whose complete dependency set has concrete fixed inputs."""
        if not self.fixed_inputs:
            return {}
        trace = self.primitive.evaluate_with_trace(
            {name: self.fixed_inputs.get(name, 0) for name in self.primitive.graph.input_arrays}
        ).trace
        return GraphPropagation(self.primitive).fold(
            {name: tuple(trace.value_of(name)) for name in self.fixed_inputs},
            lambda component: tuple(trace.value_of(component.component_id)),
        )

    @staticmethod
    def _names(prefix, array_type):
        if not isinstance(array_type.unit_type, (Bit, Word, BinaryExtensionField)):
            raise NotImplementedError(
                "linear lowering requires Bit, Word, or BinaryExtensionField domains"
            )
        return tuple(
            f"{prefix}_{bit}"
            for bit in range(array_type.unit_count * array_type.unit_type.encoded_bit_size)
        )

    def smt_formula(self):
        """Compute the smt formula for this public typed contract."""

        variables, indices, clauses, provenance = [], {}, [], []

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(items, label):
            clauses.append(tuple(items))
            provenance.append(label)

        propagation = GraphPropagation(self.primitive)
        folded = self._constant_subgraph()
        unit_arrays, edges, external_output, consumers = propagation.bit_wiring(
            allocate,
            source_names=lambda name, vt: self._names(f"mask_{name}", vt),
            edge_names=lambda c, i, selection: self._names(
                f"edge_{c.component_id}_{i}", selection.array_type
            ),
            omit=folded,
            output_names=lambda vt: self._names("external_output", vt),
        )
        records: list[tuple[str, int, int, str | None]] = []
        sbox_records: list[tuple[str, int, tuple[str, ...], tuple[str, ...]]] = []
        weights: list[str] = []
        probability_factors: list[tuple[int, tuple[int, ...]]] = []
        lookup_tables: list[_LookupTable] = []
        self._weight_limit: tuple[tuple[str, ...], int, int] | None = None

        weights_by_component = {}

        def component_rule(component, operands, output):
            width = component.output_type.unit_type.encoded_bit_size
            assert width is not None
            if isinstance(component, (ModularAdd, ModularSubtract)):
                if len(operands) != 2:
                    raise NotImplementedError("linear modular addition requires two operands")
                for unit in range(component.output_type.unit_count):
                    local = ModularAddXorLinearSMTModel(width).smt_formula()
                    prefix = f"add_{component.component_id}_{unit}"
                    local_names = {name: allocate(f"{prefix}_{name}") for name in local.variables}
                    mapping = {
                        i: indices[local_names[name]] for i, name in enumerate(local.variables, 1)
                    }
                    for clause, label in zip(local.assertions, local.provenance):
                        add(
                            (
                                mapping[abs(literal)] * (1 if literal > 0 else -1)
                                for literal in clause
                            ),
                            label,
                        )
                    groups = [operand[unit * width : (unit + 1) * width] for operand in operands]
                    groups.append(output[unit * width : (unit + 1) * width])
                    for label, names in zip(("left", "right", "output"), groups):
                        for bit, name in enumerate(names):
                            _xor_equivalence(
                                (name, local_names[f"{label}_{bit}"]), indices, clauses, provenance
                            )
                    weights.extend(local_names[f"weight_{bit}"] for bit in range(width))
                    records.append((cast(str, component.component_id), unit, width, prefix))
            elif isinstance(component, (BitwiseAnd, BitwiseOr)):
                for bit, target in enumerate(output):
                    for operand_names in operands:
                        add(
                            (indices[target], -indices[operand_names[bit]]),
                            "and_linear_support",
                        )
                weights.extend(output)
                for unit in range(component.output_type.unit_count):
                    records.append((cast(str, component.component_id), unit, width, None))
            elif isinstance(component, (Xor, Add)):
                for operand_names in operands:
                    for source_name, target_name in zip(operand_names, output):
                        _xor_equivalence((source_name, target_name), indices, clauses, provenance)
            elif isinstance(component, (Identity, BitwiseNot)):
                flattened = tuple(name for operand in operands for name in operand)
                for source, target in zip(flattened, output):
                    _xor_equivalence((source, target), indices, clauses, provenance)
            elif isinstance(component, Rotate):
                amount = component.amount if component.direction == "right" else -component.amount
                for unit in range(component.output_type.unit_count):
                    for bit in range(width):
                        _xor_equivalence(
                            (
                                operands[0][unit * width + bit],
                                output[unit * width + (bit + amount) % width],
                            ),
                            indices,
                            clauses,
                            provenance,
                        )
            elif isinstance(component, Shift):
                amount = min(component.amount, width)
                for unit in range(component.output_type.unit_count):
                    base = unit * width
                    used_sources = set()
                    for output_bit in range(width):
                        source_bit = (
                            output_bit - amount
                            if component.direction == "right"
                            else output_bit + amount
                        )
                        target = output[base + output_bit]
                        if 0 <= source_bit < width:
                            used_sources.add(source_bit)
                            _xor_equivalence(
                                (operands[0][base + source_bit], target),
                                indices,
                                clauses,
                                provenance,
                            )
                    for source_bit in set(range(width)) - used_sources:
                        add(
                            (-indices[operands[0][base + source_bit]],),
                            "discarded_shift_input_mask",
                        )
            elif isinstance(component, Permutation):
                for target_unit, source_unit in enumerate(component.mapping):
                    for bit in range(width):
                        _xor_equivalence(
                            (
                                operands[0][source_unit * width + bit],
                                output[target_unit * width + bit],
                            ),
                            indices,
                            clauses,
                            provenance,
                        )
            elif isinstance(component, (BitVectorSBox, SBox)):
                input_names = tuple(name for operand in operands for name in operand)
                if isinstance(component, BitVectorSBox):
                    weights.extend(
                        _add_sbox_relation(
                            component.table,
                            TrailKind.XOR_LINEAR,
                            input_names,
                            output,
                            component.component_id,
                            allocate,
                            indices,
                            add,
                            probability_factors,
                            lookup_tables=lookup_tables,
                            weighted=_override_transitions(
                                self.registry,
                                component,
                                TrailKind.XOR_LINEAR,
                                len(input_names),
                                len(output),
                            ),
                        )
                    )
                    sbox_records.append((cast(str, component.component_id), 0, input_names, output))
                else:
                    unit_weighted = _override_transitions(
                        self.registry, component, TrailKind.XOR_LINEAR, width, width
                    )
                    for unit in range(component.output_type.unit_count):
                        start = unit * width
                        local_input = input_names[start : start + width]
                        local_output = output[start : start + width]
                        weights.extend(
                            _add_sbox_relation(
                                component.table,
                                TrailKind.XOR_LINEAR,
                                local_input,
                                local_output,
                                f"{component.component_id}_{unit}",
                                allocate,
                                indices,
                                add,
                                probability_factors,
                                lookup_tables=lookup_tables,
                                weighted=unit_weighted,
                            )
                        )
                        sbox_records.append(
                            (cast(str, component.component_id), unit, local_input, local_output)
                        )
            elif isinstance(component, (LinearMap, BinaryAffineMap)):
                from claasp.analysis.linear_properties import expand_binary_field_matrix

                matrix = (
                    expand_binary_field_matrix(component.matrix, component.output_type.unit_type)
                    if isinstance(component, LinearMap)
                    and isinstance(component.output_type.unit_type, BinaryExtensionField)
                    else component.matrix
                )
                source = tuple(name for operand in operands for name in operand)
                matrix_groups: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
                    tuple(
                        (
                            source[unit * width : (unit + 1) * width],
                            output[unit * width : (unit + 1) * width],
                        )
                        for unit in range(component.output_type.unit_count)
                    )
                    if isinstance(component, BinaryAffineMap)
                    else ((source, output),)
                )
                for local_source, local_output in matrix_groups:
                    for source_bit, input_mask in enumerate(local_source):
                        _xor_equivalence(
                            (
                                input_mask,
                                *(
                                    local_output[output_bit]
                                    for output_bit, row in enumerate(matrix)
                                    if row[source_bit]
                                ),
                            ),
                            indices,
                            clauses,
                            provenance,
                            allocate,
                        )
            elif not isinstance(component, Constant):
                raise NotImplementedError(
                    f"no word linear semantics for {type(component).__name__}"
                )

        def rule(component, operands, output):
            start = len(weights)
            component_rule(component, operands, output)
            weights_by_component[component.component_id] = tuple(weights[start:])

        self._weights_by_component = weights_by_component
        propagation.relations(rule, unit_arrays, edges, omit=folded)
        output = external_output
        for name, names in unit_arrays.items():
            for bit, target in enumerate(names):
                _xor_equivalence(
                    (target, *consumers[name][bit]),
                    indices,
                    clauses,
                    provenance,
                    allocate,
                )
        if self.nonzero_input is not None:
            add((indices[n] for n in unit_arrays[self.nonzero_input]), "nonzero_external_mask")
        for name, value in self.fixed_input_masks.items():
            if name in self.fixed_inputs:
                if value != 0:
                    raise ValueError("fixed concrete inputs cannot have nonzero external masks")
                continue
            for bit, variable in enumerate(unit_arrays[name]):
                literal = indices[variable]
                add(
                    (literal if value & (1 << (len(unit_arrays[name]) - 1 - bit)) else -literal,),
                    "fixed_external_mask",
                )
        if self.output_mask is not None:
            for bit, variable in enumerate(output):
                literal = indices[variable]
                add(
                    (literal if self.output_mask & (1 << (len(output) - 1 - bit)) else -literal,),
                    "fixed_output_mask",
                )
        semantic_names = tuple(variables)
        self.constraints._encode(unit_arrays, output, allocate, indices, add)
        self._weight_names = tuple(weights)
        self._probability_bits: tuple[int | bool, ...] = ()
        self._probability_denominator = 1
        if probability_factors or self._general_weight_query:
            self._probability_bits, self._probability_denominator = _encode_probability_product(
                probability_factors,
                weights,
                allocate,
                indices,
                add,
            )
            _add_weight_interval(
                self._probability_bits,
                self._probability_denominator,
                self._weight_interval,
                allocate,
                indices,
                add,
            )
        elif self.maximum_weight is not None:
            _at_most(weights, self.maximum_weight, allocate, indices, add)
            self._weight_limit = (tuple(weights), 0, self.maximum_weight)
        self._unit_arrays, self._edges, self._records, self._output = (
            unit_arrays,
            edges,
            records,
            output,
        )
        self._sbox_records = tuple(sbox_records)
        self._lookup_tables = tuple(lookup_tables)
        self._folded_values = folded
        self._semantic_names = semantic_names
        self._formula = SMTFormula(
            tuple(variables),
            tuple(clauses),
            tuple(provenance),
            component_applications(
                self.primitive,
                self.model_provenance,
                ((ModularAdd, ModularAddXorLinearSMTModel.model_provenance),),
            ),
        )
        return self._formula

    def decode_characteristic(self, assignment):
        """Validate the full Boolean witness and independently recount additions."""
        if self._formula is None:
            raise ValueError("build the formula before decoding")
        from claasp.representations.constraints.sat import CNFFormula

        if not CNFFormula(
            self._formula.variables, self._formula.assertions, self._formula.provenance
        ).is_satisfied(assignment):
            raise ValueError("invalid word linear witness")
        steps = []
        for component_id, unit, width, prefix in self._records:
            if prefix is None:
                masks = [
                    _packed(names[unit * width : (unit + 1) * width], assignment)
                    for names in self._edges[component_id]
                ]
                output = _packed(
                    self._unit_arrays[component_id][unit * width : (unit + 1) * width], assignment
                )
                component = next(
                    item
                    for item in self.primitive.graph.components
                    if item.component_id == component_id
                )
                semantics = (
                    BitwiseOrSemantics(width)
                    if isinstance(component, BitwiseOr)
                    else BitwiseAndSemantics(width)
                )
                left_mask, right_mask = masks
                transition = semantics.xor_linear(left_mask, right_mask, output)
            else:
                local = ModularAddXorLinearSMTModel(width)
                projected = {
                    name: assignment[f"{prefix}_{name}"] for name in local.smt_formula().variables
                }
                transition = local.decode_transition(projected)
                component = next(
                    item
                    for item in self.primitive.graph.components
                    if item.component_id == component_id
                )
                if isinstance(component, ModularSubtract):
                    transition = ModularSubtractXorLinearSemantics(width).xor_linear(
                        transition.input_pattern.value >> width,
                        transition.input_pattern.value & ((1 << width) - 1),
                        transition.output_pattern.value,
                    )
            steps.append(TrailStep(f"{component_id}[{unit}]", transition))
        for component_id, unit, input_names, output_names in self._sbox_records:
            component = next(
                item
                for item in self.primitive.graph.components
                if item.component_id == component_id
            )
            transition = _lookup_semantics(
                self.registry, component, TrailKind.XOR_LINEAR, len(output_names)
            ).xor_linear(_packed(input_names, assignment), _packed(output_names, assignment))
            steps.append(TrailStep(f"{component_id}[{unit}]", transition))
        constant_sign = 1
        for name in self.fixed_inputs:
            for unit, value in enumerate(self._folded_values[name]):
                width = self.primitive.graph.input_arrays[
                    name
                ].array_type.unit_type.encoded_bit_size
                mask = _packed(
                    self._unit_arrays[name][unit * width : (unit + 1) * width], assignment
                )
                if (mask & value).bit_count() % 2:
                    constant_sign *= -1
        for component in GraphPropagation(self.primitive).components:
            if isinstance(component, Constant) or component.component_id in self._folded_values:
                value = 0
                encoded_width = component.output_type.unit_type.encoded_bit_size
                assert encoded_width is not None
                for unit in self._folded_values.get(
                    component.component_id, getattr(component, "values", ())
                ):
                    value = (value << encoded_width) | unit
                if (
                    value & _packed(self._unit_arrays[component.component_id], assignment)
                ).bit_count() % 2:
                    constant_sign *= -1
            elif isinstance(component, BitwiseNot):
                if _packed(self._unit_arrays[component.component_id], assignment).bit_count() % 2:
                    constant_sign *= -1
            elif isinstance(component, BinaryAffineMap):
                affine_width = component.output_type.unit_type.encoded_bit_size
                if affine_width is None:
                    raise ValueError("binary affine maps require a finite encoded width")
                offset = component.offset
                for unit in range(component.output_type.unit_count):
                    mask = _packed(
                        self._unit_arrays[component.component_id][
                            unit * affine_width : (unit + 1) * affine_width
                        ],
                        assignment,
                    )
                    if (mask & offset).bit_count() % 2:
                        constant_sign *= -1
        # Arithmetic and lookup records are collected separately by the
        # encoder. Restore graph order before comparing with the independent
        # checker, which visits mixed nonlinear layers in execution order.
        order = {
            f"{component.component_id}[{unit}]": (position, unit)
            for position, component in enumerate(GraphPropagation(self.primitive).components)
            for unit in range(
                1 if isinstance(component, BitVectorSBox) else component.output_type.unit_count
            )
        }
        steps.sort(key=lambda step: order[step.component_id])
        result = WordXorLinearCharacteristic(
            tuple(
                (
                    name,
                    0
                    if name in self.fixed_inputs
                    else _packed(self._unit_arrays[name], assignment),
                )
                for name in self.primitive.graph.input_arrays
            ),
            _packed(self._output, assignment),
            tuple(steps),
            constant_sign,
            tuple((name, assignment[name]) for name in self._semantic_names),
            tuple(
                (name, item.array_type.unit_count * item.array_type.unit_type.encoded_bit_size)
                for name, item in self.primitive.graph.input_arrays.items()
            ),
            len(self._output),
        )
        if not _within_interval(result.steps, self._weight_interval):
            raise ValueError("word linear witness exceeds weight bound")
        if not self.check_characteristic(result):
            raise ValueError("word linear witness violates independent graph mask rules")
        return result

    def check_characteristic(self, trail):
        """Check arithmetic pullbacks and fanout, without consulting SMT clauses."""
        if self._formula is None:
            raise ValueError("build the formula before checking")
        values = dict(trail.semantic_assignment)
        if (
            len(values) != len(trail.semantic_assignment)
            or set(values) != set(self._semantic_names)
            or any(value not in (0, 1) for value in values.values())
        ):
            return False
        sources = [
            (name, unit_array.array_type)
            for name, unit_array in self.primitive.graph.input_arrays.items()
        ]
        sources += [
            (item.component_id, item.output_type) for item in self.primitive.graph.components
        ]
        fanout = {name: [0] * vt.unit_count for name, vt in sources}
        steps, constant_sign = [], 1

        def units(names, width):
            return tuple(_packed(names[i : i + width], values) for i in range(0, len(names), width))

        for name in self.fixed_inputs:
            masks = units(
                self._unit_arrays[name],
                self.primitive.graph.input_arrays[name].array_type.unit_type.encoded_bit_size,
            )
            if (
                sum(
                    (mask & value).bit_count()
                    for mask, value in zip(masks, self._folded_values[name])
                )
                % 2
            ):
                constant_sign *= -1

        for component in GraphPropagation(self.primitive).components:
            component_id = cast(str, component.component_id)
            width = component.output_type.unit_type.encoded_bit_size
            assert width is not None
            output = units(self._unit_arrays[component.component_id], width)
            operands: list[tuple[int, ...]] = [
                units(names, selection.array_type.unit_type.encoded_bit_size)
                for names, selection in zip(self._edges[component.component_id], component.inputs)
            ]
            for selection, edge_names in zip(component.inputs, self._edges[component.component_id]):
                for edge_name, (source_id, source_bit) in zip(
                    edge_names, self.primitive.graph.selection_bit_sources(selection)
                ):
                    source_type = dict(sources)[source_id]
                    source_width = source_type.unit_type.encoded_bit_size
                    position, bit = divmod(source_bit, source_width)
                    fanout[source_id][position] ^= values[edge_name] << (source_width - 1 - bit)
            if component.component_id in self._folded_values:
                if (
                    sum(
                        (mask & value).bit_count()
                        for mask, value in zip(output, self._folded_values[component.component_id])
                    )
                    % 2
                ):
                    constant_sign *= -1
            elif isinstance(component, (ModularAdd, ModularSubtract)):
                for unit, mask in enumerate(output):
                    arithmetic_semantics = (
                        ModularSubtractXorLinearSemantics(width)
                        if isinstance(component, ModularSubtract)
                        else ModularAddXorLinearSemantics(width)
                    )
                    transition = arithmetic_semantics.xor_linear(
                        operands[0][unit], operands[1][unit], mask
                    )
                    if not transition.is_possible:
                        return False
                    steps.append(TrailStep(f"{component.component_id}[{unit}]", transition))
            elif isinstance(component, (BitwiseAnd, BitwiseOr)):
                for unit, mask in enumerate(output):
                    bitwise_semantics = (
                        BitwiseOrSemantics(width)
                        if isinstance(component, BitwiseOr)
                        else BitwiseAndSemantics(width)
                    )
                    transition = bitwise_semantics.xor_linear(
                        operands[0][unit], operands[1][unit], mask
                    )
                    if not transition.is_possible:
                        return False
                    steps.append(TrailStep(f"{component.component_id}[{unit}]", transition))
            elif isinstance(component, (Xor, Add)):
                if any(operand != output for operand in operands):
                    return False
            elif isinstance(component, (Identity, BitwiseNot)):
                if tuple(value for operand in operands for value in operand) != output:
                    return False
                if (
                    isinstance(component, BitwiseNot)
                    and sum(mask.bit_count() for mask in output) % 2
                ):
                    constant_sign *= -1
            elif isinstance(component, Rotate):
                amount = component.amount if component.direction == "right" else -component.amount
                amount %= width
                expected = tuple(
                    ((mask << amount) | (mask >> (width - amount))) & ((1 << width) - 1)
                    for mask in output
                )
                if operands[0] != expected:
                    return False
            elif isinstance(component, Shift):
                amount = min(component.amount, width)
                mask = (1 << width) - 1
                expected = tuple(
                    (value << amount) & mask if component.direction == "right" else value >> amount
                    for value in output
                )
                if operands[0] != expected:
                    return False
            elif isinstance(component, Permutation):
                permuted = [0] * len(output)
                for target_unit, source_unit in enumerate(component.mapping):
                    permuted[source_unit] = output[target_unit]
                if operands[0] != tuple(permuted):
                    return False
            elif isinstance(component, (BitVectorSBox, SBox)):
                semantics = _lookup_semantics(
                    self.registry,
                    component,
                    TrailKind.XOR_LINEAR,
                    len(self._unit_arrays[component.component_id])
                    if isinstance(component, BitVectorSBox)
                    else width,
                )
                flat_input = tuple(value for operand in operands for value in operand)
                if isinstance(component, BitVectorSBox):
                    transitions: tuple[Transition, ...] = (
                        semantics.xor_linear(
                            _packed(self._edges[component_id][0], values),
                            _packed(self._unit_arrays[component.component_id], values),
                        ),
                    )
                else:
                    transitions = tuple(
                        semantics.xor_linear(flat_input[unit], target)
                        for unit, target in enumerate(output)
                    )
                if any(not transition.is_possible for transition in transitions):
                    return False
                steps.extend(
                    TrailStep(f"{component.component_id}[{unit}]", transition)
                    for unit, transition in enumerate(transitions)
                )
            elif isinstance(component, (LinearMap, BinaryAffineMap)):
                from claasp.analysis.linear_properties import expand_binary_field_matrix

                matrix = (
                    expand_binary_field_matrix(component.matrix, component.output_type.unit_type)
                    if isinstance(component, LinearMap)
                    and isinstance(component.output_type.unit_type, BinaryExtensionField)
                    else component.matrix
                )
                flat_input = tuple(value for operand in operands for value in operand)
                input_bits = tuple(
                    (value >> (width - 1 - bit)) & 1 for value in flat_input for bit in range(width)
                )
                output_bits = tuple(
                    (value >> (width - 1 - bit)) & 1 for value in output for bit in range(width)
                )
                if isinstance(component, BinaryAffineMap):
                    expected = tuple(
                        sum(
                            matrix[row_number][column] & output_bits[unit * width + row_number]
                            for row_number in range(width)
                        )
                        & 1
                        for unit in range(component.output_type.unit_count)
                        for column in range(width)
                    )
                    if sum((mask & component.offset).bit_count() for mask in output) % 2:
                        constant_sign *= -1
                else:
                    expected = tuple(
                        sum(
                            row[column] & output_bits[row_number]
                            for row_number, row in enumerate(matrix)
                        )
                        & 1
                        for column in range(len(matrix[0]))
                    )
                if input_bits != expected:
                    return False
            elif isinstance(component, Constant):
                if (
                    sum((mask & value).bit_count() for mask, value in zip(output, component.values))
                    % 2
                ):
                    constant_sign *= -1
            else:
                return False
        for output_name, (source_id, source_bit) in zip(
            self._output, self.primitive.graph.selection_bit_sources(self.primitive.graph.output)
        ):
            source_type = dict(sources)[source_id]
            source_width = source_type.unit_type.encoded_bit_size
            position, bit = divmod(source_bit, source_width)
            fanout[source_id][position] ^= values[output_name] << (source_width - 1 - bit)
        if any(
            tuple(fanout[name]) != units(self._unit_arrays[name], vt.unit_type.encoded_bit_size)
            for name, vt in sources
        ):
            return False
        inputs = tuple(
            (name, 0 if name in self.fixed_inputs else _packed(self._unit_arrays[name], values))
            for name in self.primitive.graph.input_arrays
        )
        input_dict = dict(inputs)
        return (
            trail.input_masks == inputs
            and trail.output_mask == _packed(self._output, values)
            and (self.output_mask is None or trail.output_mask == self.output_mask)
            and trail.steps == tuple(steps)
            and trail.constant_sign == constant_sign
            and _within_interval(trail.steps, self._weight_interval)
            and self.constraints._check(self._unit_arrays, self._output, values)
            and (self.nonzero_input is None or input_dict[self.nonzero_input] != 0)
            and all(input_dict[name] == value for name, value in self.fixed_input_masks.items())
        )

    def enumerate_trails(self, solver, *, limit=1000):
        """Block semantic assignments, excluding auxiliary counter multiplicity."""
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        formula = self.smt_formula().to_cnf()
        metadata = (
            ("primitive", self.primitive.family_name),
            ("weight_interval", repr(self._weight_interval)),
            (
                "realization",
                getattr(getattr(self.primitive, "realization", None), "name", "default"),
            ),
            ("solver", type(solver).__name__),
            ("executable", str(getattr(solver, "executable", "embedded"))),
            (
                "version",
                solver.version() if callable(getattr(solver, "version", None)) else "unreported",
            ),
            (
                "graph_sha256",
                sha256(
                    repr(
                        (
                            self.primitive.graph.input_arrays,
                            self.primitive.graph.bindings,
                            tuple(self.primitive.graph.components),
                            self.primitive.graph.output,
                        )
                    ).encode()
                ).hexdigest(),
            ),
            ("formula_sha256", sha256(repr(formula).encode()).hexdigest()),
            ("fixed_inputs", repr(tuple(sorted(self.fixed_inputs.items())))),
            ("output_mask", repr(self.output_mask)),
        )
        blocking_names = {name for names in self._unit_arrays.values() for name in names}
        blocking_names.update(
            name for operands in self._edges.values() for names in operands for name in names
        )
        indices = {name: i for i, name in enumerate(formula.variables, 1)}
        trails: list[WordXorLinearCharacteristic] = []
        blocks: list[tuple[int, ...]] = []
        runtime = 0.0
        context = (
            solver.incremental(formula)
            if callable(getattr(solver, "incremental", None))
            else nullcontext(solver)
        )
        with context as execution:
            while True:
                current = replace(
                    formula,
                    clauses=formula.clauses + tuple(blocks),
                    provenance=formula.provenance + ("characteristic_block",) * len(blocks),
                )
                result = execution.solve(current)
                runtime += result.runtime_seconds
                if result.status is SatStatus.UNSATISFIABLE:
                    return WordXorLinearEnumeration(tuple(trails), True, runtime, metadata)
                if result.status is not SatStatus.SATISFIABLE:
                    return WordXorLinearEnumeration(tuple(trails), False, runtime, metadata)
                assignment = _checked_assignment(current, result)
                if len(trails) == limit:
                    return WordXorLinearEnumeration(tuple(trails), False, runtime, metadata)
                trail = self.decode_characteristic(assignment)
                trails.append(trail)
                blocks.append(
                    tuple(
                        -indices[name] if value else indices[name]
                        for name, value in trail.semantic_assignment
                        if name in blocking_names
                    )
                )


def _packed(names, assignment):
    value = 0
    for name in names:
        value = (value << 1) | assignment[name]
    return value
