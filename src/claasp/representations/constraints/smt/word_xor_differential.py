"""Word-graph differential characteristics, including related-key paths."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
from fractions import Fraction
from hashlib import sha256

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
    ModularAddXorDifferentialSMTModel,
    _xor_equivalence,
)
from claasp.semantics.cryptanalysis import (
    BitwiseAndSemantics,
    BitwiseOrSemantics,
    ModularAddTransitionSemantics,
    TrailKind,
    TrailStep,
    Transition,
)
from claasp.unit_types import BinaryExtensionField, Bit, Word

from .word_xor_linear import _packed


@dataclass(frozen=True, slots=True)
class WordXorDifferentialCharacteristic(_PlotMixin):
    """Component-product differential evidence, not an aggregated differential.

    Plotting
    ~~~~~~~~

    Relative and cumulative weights follow component transitions; no round evidence is invented.

    EXAMPLES::

        >>> result = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    input_differences: tuple[tuple[str, int], ...]
    output_difference: int
    steps: tuple[TrailStep, ...]
    semantic_assignment: tuple[tuple[str, int], ...]
    input_widths: tuple[tuple[str, int], ...] = ()
    output_width: int | None = None

    @property
    def total_weight(self):
        return sum(step.transition.weight for step in self.steps)

    def to_terminal(self, *, details: bool = False, value_format="hex", file=None) -> None:
        """Print retained characteristic evidence without starting a solver.

        ``value_format`` selects ``hex`` (default), MSB-first ``binary``
        with a ``0b`` prefix, ``underscore_one`` (zero shown as ``_``),
        or ``dot_one`` (zero shown as ``.``).
        Model-produced results retain full input/output widths, including
        leading zeros. The same notation applies with ``details=True``.

        EXAMPLES::

            >>> from io import StringIO
            >>> result = WordXorDifferentialCharacteristic((('plaintext', 1),), 2, (), ())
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
            characteristic_section(self, linear=False, details=details, value_format=value_format),
            file=file,
        )


@dataclass(frozen=True, slots=True)
class WordXorDifferentialEnumeration(_PlotMixin):
    """Retained WordXorDifferentialEnumeration evidence.

    Plotting
    ~~~~~~~~

    Weights are indexed by retained characteristic; incomplete enumeration is not a complete cluster.

    EXAMPLES::

        >>> result = WordXorDifferentialEnumeration((), False, 0.0)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    trails: tuple[WordXorDifferentialCharacteristic, ...]
    complete: bool
    runtime_seconds: float
    reproducibility: tuple[tuple[str, str], ...] = ()

    def require_complete(self):
        if not self.complete:
            raise RuntimeError("differential characteristic enumeration is incomplete")
        return self

    def cluster_probability(self):
        """Sum exact component products for a complete fixed-boundary cluster.

        This is the characteristic-model probability, not an experimentally
        measured probability of the concrete primitive or an unrestricted
        differential: the declared search weight range still applies.
        """
        self.require_complete()
        boundaries = {(trail.input_differences, trail.output_difference) for trail in self.trails}
        if len(boundaries) > 1:
            raise ValueError("a differential cluster requires common fixed boundaries")
        total = Fraction(0)
        for trail in self.trails:
            probability = Fraction(1)
            for step in trail.steps:
                probability *= Fraction(step.transition.numerator, step.transition.denominator)
            total += probability
        return total

    def to_terminal(self, *, details: bool = False, value_format="hex", file=None) -> None:
        """Print retained characteristic evidence without starting a solver.

        ``value_format`` selects ``hex`` (default), MSB-first ``binary``
        with a ``0b`` prefix, ``underscore_one`` (zero shown as ``_``),
        or ``dot_one`` (zero shown as ``.``).
        Model-produced results retain full input/output widths, including
        leading zeros. The same notation applies with ``details=True``.

        EXAMPLES::

            >>> from io import StringIO
            >>> result = WordXorDifferentialEnumeration((), False, 0.0)
            >>> output = StringIO()
            >>> result.to_terminal(file=output)
            >>> "Incomplete enumeration" in output.getvalue()
            True
        """
        from claasp.presentation._terminal import to_terminal
        from claasp.presentation._trail_queries import enumeration_section

        to_terminal(
            enumeration_section(self, linear=False, details=details, value_format=value_format),
            file=file,
        )


class WordXorDifferentialSMTModel:
    """Forward difference wiring with explicit input and weight restrictions.

    ``registry`` optionally supplies the transitions of S-box components, as a
    ``ComponentSemanticsRegistry`` such as ``PropagationProblem.registry``;
    S-boxes without a matching binding keep their lookup-table semantics.

    EXAMPLES::

        >>> try:
        ...     WordXorDifferentialSMTModel()
        ... except TypeError:
        ...     print("required configuration rejected")
        required configuration rejected
    """

    model_provenance = _direct_model(
        ConstraintBackend.SMT,
        "WordXorDifferentialSMTModel",
        "xor_differential",
        "direct word-graph difference composition",
        "Component relations are derived directly from graph wiring and truth tables.",
    )

    def __init__(
        self,
        primitive,
        *,
        maximum_weight=None,
        fixed_weight=None,
        minimum_weight=None,
        weight_tolerance=0,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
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
        if nonzero_input is not None and nonzero_input not in primitive.graph.input_arrays:
            raise ValueError("unknown nonzero input")
        self.primitive, self.maximum_weight, self.fixed_weight = (
            primitive,
            maximum_weight,
            fixed_weight,
        )
        from claasp.analysis.constraints import _trail_constraints

        self.constraints = _trail_constraints(constraints, primitive)
        self.nonzero_input = nonzero_input
        self.fixed_input_differences = dict(fixed_input_differences or {})
        self.output_difference = output_difference
        for name, value in self.fixed_input_differences.items():
            if name not in primitive.graph.input_arrays:
                raise ValueError("unknown fixed input difference")
            self._validate(value, primitive.graph.input_arrays[name].array_type)
        if output_difference is not None:
            self._validate(output_difference, primitive.graph.output.array_type)
        self.registry = registry
        _require_lookup_overrides_only(primitive, registry, TrailKind.XOR_DIFFERENTIAL)
        self._formula = None

    @staticmethod
    def _validate(value, array_type):
        if not isinstance(array_type.unit_type, (Bit, Word, BinaryExtensionField)):
            raise NotImplementedError(
                "differential lowering requires Bit, Word, or BinaryExtensionField domains"
            )
        width = array_type.unit_type.encoded_bit_size
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 0 <= value < 1 << (array_type.unit_count * width)
        ):
            raise ValueError("differences must fit their word type")

    def smt_formula(self):
        """Compute the smt formula for this public typed contract."""

        variables, indices, clauses, provenance = [], {}, [], []

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(literals, label):
            clauses.append(tuple(literals))
            provenance.append(label)

        propagation = GraphPropagation(self.primitive)

        def source_names(name, array_type):
            self._validate(0, array_type)
            return tuple(
                f"difference_{name}_{bit}"
                for bit in range(array_type.unit_count * array_type.unit_type.encoded_bit_size)
            )

        unit_arrays, operands_by_id, output, _ = propagation.bit_wiring(
            allocate, source_names=source_names
        )
        weights = []
        probability_factors: list[tuple[int, tuple[int, ...]]] = []
        lookup_tables: list[_LookupTable] = []
        self._weight_limit: tuple[tuple[str, ...], int, int] | None = None

        weights_by_component = {}

        def component_rule(component, operands, output):
            width = component.output_type.unit_type.encoded_bit_size
            assert width is not None
            if isinstance(component, (ModularAdd, ModularSubtract)):
                if len(operands) != 2:
                    raise NotImplementedError("differential modular addition requires two operands")
                for unit in range(component.output_type.unit_count):
                    local = ModularAddXorDifferentialSMTModel(width).smt_formula()
                    local_names = {}
                    for prefix, names in zip(("left", "right", "output"), (*operands, output)):
                        for bit in range(width):
                            local_names[f"{prefix}_{bit}"] = names[unit * width + bit]
                    for bit in range(width - 1):
                        local_names[f"weight_{bit}"] = allocate(
                            f"weight_{component.component_id}_{unit}_{bit}"
                        )
                        weights.append(local_names[f"weight_{bit}"])
                    mapping = {
                        i: indices[local_names[name]] for i, name in enumerate(local.variables, 1)
                    }
                    for clause, label in zip(local.assertions, local.provenance):
                        add((mapping[abs(lit)] * (1 if lit > 0 else -1) for lit in clause), label)
            elif isinstance(component, (BitwiseAnd, BitwiseOr)):
                for bit, target in enumerate(output):
                    left, right = (indices[operand[bit]] for operand in operands)
                    weight = indices[allocate(f"weight_{component.component_id}_{bit}")]
                    weights.append(variables[weight - 1])
                    add((left, right, -indices[target]), "bitwise_differential_support")
                    add((-left, weight), "bitwise_differential_weight")
                    add((-right, weight), "bitwise_differential_weight")
                    add((left, right, -weight), "bitwise_differential_weight")
            elif isinstance(component, (Xor, Add)):
                for bit, target in enumerate(output):
                    _xor_equivalence(
                        (target, *(operand[bit] for operand in operands)),
                        indices,
                        clauses,
                        provenance,
                        allocate,
                    )
            elif isinstance(component, (Identity, BitwiseNot)):
                for source, target in zip(
                    (name for operand in operands for name in operand), output
                ):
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
                    for bit in range(width):
                        source = bit - amount if component.direction == "right" else bit + amount
                        target = output[base + bit]
                        if 0 <= source < width:
                            _xor_equivalence(
                                (operands[0][base + source], target),
                                indices,
                                clauses,
                                provenance,
                            )
                        else:
                            add((-indices[target],), "zero_fill_shift_difference")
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
                            TrailKind.XOR_DIFFERENTIAL,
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
                                TrailKind.XOR_DIFFERENTIAL,
                                len(input_names),
                                len(output),
                            ),
                        )
                    )
                else:
                    unit_weighted = _override_transitions(
                        self.registry, component, TrailKind.XOR_DIFFERENTIAL, width, width
                    )
                    for unit in range(component.output_type.unit_count):
                        start = unit * width
                        weights.extend(
                            _add_sbox_relation(
                                component.table,
                                TrailKind.XOR_DIFFERENTIAL,
                                input_names[start : start + width],
                                output[start : start + width],
                                f"{component.component_id}_{unit}",
                                allocate,
                                indices,
                                add,
                                probability_factors,
                                lookup_tables=lookup_tables,
                                weighted=unit_weighted,
                            )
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
                groups = (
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
                for local_source, local_output in groups:
                    for target, row in zip(local_output, matrix):
                        _xor_equivalence(
                            (
                                target,
                                *(
                                    name
                                    for name, coefficient in zip(local_source, row)
                                    if coefficient
                                ),
                            ),
                            indices,
                            clauses,
                            provenance,
                            allocate,
                        )
            elif isinstance(component, Constant):
                for name in output:
                    add((-indices[name],), "zero_constant_difference")
            else:
                raise NotImplementedError(
                    f"no word differential semantics for {type(component).__name__}"
                )

        def rule(component, operands, output):
            start = len(weights)
            component_rule(component, operands, output)
            weights_by_component[component.component_id] = tuple(weights[start:])

        self._weights_by_component = weights_by_component
        propagation.relations(rule, unit_arrays, operands_by_id)
        if self.nonzero_input is not None:
            add(
                (indices[name] for name in unit_arrays[self.nonzero_input]),
                "nonzero_external_difference",
            )
        for names, value in [
            (unit_arrays[name], value) for name, value in self.fixed_input_differences.items()
        ] + [(output, self.output_difference)]:
            if value is not None:
                for bit, name in enumerate(names):
                    add(
                        (
                            indices[name]
                            if value & (1 << (len(names) - 1 - bit))
                            else -indices[name],
                        ),
                        "fixed_difference",
                    )
        self._semantic_names = tuple(variables)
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
        else:
            bound = self.fixed_weight if self.fixed_weight is not None else self.maximum_weight
            if bound is not None:
                _at_most(weights, bound, allocate, indices, add)
                lower = 0 if self.fixed_weight is None else self.fixed_weight
                self._weight_limit = (tuple(weights), lower, bound)
            if self.fixed_weight is not None:
                if self.fixed_weight > len(weights):
                    impossible = indices[allocate("impossible_fixed_weight")]
                    add((impossible,), "impossible_fixed_weight")
                    add((-impossible,), "impossible_fixed_weight")
                else:
                    complements = []
                    for bit, name in enumerate(weights):
                        complement = allocate(f"weight_complement_{bit}")
                        add((indices[name], indices[complement]), "weight_complement")
                        add((-indices[name], -indices[complement]), "weight_complement")
                        complements.append(complement)
                    _at_most(
                        complements,
                        len(weights) - self.fixed_weight,
                        lambda name: allocate("lower_" + name),
                        indices,
                        add,
                    )
        self._unit_arrays, self._operands, self._output = unit_arrays, operands_by_id, output
        self._lookup_tables = tuple(lookup_tables)
        self._formula = SMTFormula(
            tuple(variables),
            tuple(clauses),
            tuple(provenance),
            component_applications(
                self.primitive,
                self.model_provenance,
                ((ModularAdd, ModularAddXorDifferentialSMTModel.model_provenance),),
            ),
        )
        return self._formula

    def _steps_and_wiring(self, values):
        steps = []
        for component in GraphPropagation(self.primitive).components:
            width = component.output_type.unit_type.encoded_bit_size
            assert width is not None

            def units(names, width=width):
                return tuple(
                    _packed(names[i : i + width], values) for i in range(0, len(names), width)
                )

            output = units(self._unit_arrays[component.component_id])
            operands = tuple(units(names) for names in self._operands[component.component_id])
            if isinstance(component, (ModularAdd, ModularSubtract, BitwiseAnd, BitwiseOr)):
                semantics = (
                    ModularAddTransitionSemantics(width)
                    if isinstance(component, (ModularAdd, ModularSubtract))
                    else (
                        BitwiseOrSemantics(width)
                        if isinstance(component, BitwiseOr)
                        else BitwiseAndSemantics(width)
                    )
                )
                for unit, target in enumerate(output):
                    transition = semantics.xor_differential(
                        operands[0][unit], operands[1][unit], target
                    )
                    if not transition.is_possible:
                        return None
                    if isinstance(component, (ModularAdd, ModularSubtract)):
                        for bit in range(width - 1):
                            lower = width - 2 - bit
                            triple = tuple(
                                (value >> lower) & 1
                                for value in (operands[0][unit], operands[1][unit], target)
                            )
                            if values[f"weight_{component.component_id}_{unit}_{bit}"] != int(
                                not (triple[0] == triple[1] == triple[2])
                            ):
                                return None
                    else:
                        for bit in range(width):
                            if (
                                values[f"weight_{component.component_id}_{unit * width + bit}"]
                                != ((operands[0][unit] | operands[1][unit]) >> (width - 1 - bit))
                                & 1
                            ):
                                return None
                    steps.append(TrailStep(f"{component.component_id}[{unit}]", transition))
            else:
                if isinstance(component, (Xor, Add)):
                    from functools import reduce

                    expected = tuple(reduce(int.__xor__, items, 0) for items in zip(*operands))
                elif isinstance(component, Rotate):
                    amount = (
                        component.amount if component.direction == "right" else -component.amount
                    ) % width
                    expected = tuple(
                        ((value >> amount) | (value << (width - amount))) & ((1 << width) - 1)
                        for value in operands[0]
                    )
                elif isinstance(component, Shift):
                    amount = min(component.amount, width)
                    mask = (1 << width) - 1
                    expected = tuple(
                        (value >> amount)
                        if component.direction == "right"
                        else (value << amount) & mask
                        for value in operands[0]
                    )
                elif isinstance(component, Permutation):
                    expected = tuple(operands[0][position] for position in component.mapping)
                elif isinstance(component, (BitVectorSBox, SBox)):
                    sbox_semantics = _lookup_semantics(
                        self.registry,
                        component,
                        TrailKind.XOR_DIFFERENTIAL,
                        len(self._unit_arrays[component.component_id])
                        if isinstance(component, BitVectorSBox)
                        else width,
                    )
                    flat_input = tuple(value for operand in operands for value in operand)
                    transitions: list[Transition] = []
                    if isinstance(component, BitVectorSBox):
                        transitions.append(
                            sbox_semantics.xor_differential(
                                _packed(self._operands[component.component_id][0], values),
                                _packed(self._unit_arrays[component.component_id], values),
                            )
                        )
                    else:
                        for unit, target in enumerate(output):
                            transitions.append(
                                sbox_semantics.xor_differential(flat_input[unit], target)
                            )
                    if any(not transition.is_possible for transition in transitions):
                        return None
                    steps.extend(
                        TrailStep(f"{component.component_id}[{unit}]", transition)
                        for unit, transition in enumerate(transitions)
                    )
                    continue
                elif isinstance(component, (LinearMap, BinaryAffineMap)):
                    from claasp.analysis.linear_properties import apply_matrix

                    if isinstance(component, BinaryAffineMap):
                        expected = tuple(
                            sum(
                                (
                                    sum(
                                        coefficient & ((value >> (width - 1 - column)) & 1)
                                        for column, coefficient in enumerate(row)
                                    )
                                    & 1
                                )
                                << (width - 1 - row_number)
                                for row_number, row in enumerate(component.matrix)
                            )
                            for value in operands[0]
                        )
                    else:
                        expected = apply_matrix(
                            component.matrix,
                            tuple(value for operand in operands for value in operand),
                            component.output_type.unit_type,
                        )
                elif isinstance(component, Constant):
                    expected = (0,) * len(output)
                else:
                    expected = tuple(value for operand in operands for value in operand)
                if output != expected:
                    return None
        return tuple(steps)

    def decode_characteristic(self, assignment):
        """Compute the decode characteristic for this public typed contract."""

        from claasp.representations.constraints.sat import CNFFormula

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not CNFFormula(
            self._formula.variables, self._formula.assertions, self._formula.provenance
        ).is_satisfied(assignment):
            raise ValueError("invalid word differential witness")
        result = WordXorDifferentialCharacteristic(
            tuple(
                (name, _packed(self._unit_arrays[name], assignment))
                for name in self.primitive.graph.input_arrays
            ),
            _packed(self._output, assignment),
            self._steps_and_wiring(assignment),
            tuple((name, assignment[name]) for name in self._semantic_names),
            tuple(
                (name, item.array_type.unit_count * item.array_type.unit_type.encoded_bit_size)
                for name, item in self.primitive.graph.input_arrays.items()
            ),
            len(self._output),
        )
        if not self.check_characteristic(result):
            raise ValueError("word differential witness violates exact graph semantics")
        return result

    def check_characteristic(self, trail):
        """Compute the check characteristic for this public typed contract."""

        if self._formula is None:
            raise ValueError("build the formula before checking")
        values = dict(trail.semantic_assignment)
        if (
            len(values) != len(trail.semantic_assignment)
            or set(values) != set(self._semantic_names)
            or any(value not in (0, 1) for value in values.values())
        ):
            return False
        steps = self._steps_and_wiring(values)
        inputs = tuple(
            (name, _packed(self._unit_arrays[name], values))
            for name in self.primitive.graph.input_arrays
        )
        output = _packed(self._output, values)
        return (
            steps is not None
            and trail.steps == steps
            and trail.input_differences == inputs
            and trail.output_difference == output
            and _within_interval(trail.steps, self._weight_interval)
            and self.constraints._check(self._unit_arrays, self._output, values)
            and (self.output_difference is None or output == self.output_difference)
            and (self.nonzero_input is None or dict(inputs)[self.nonzero_input] != 0)
            and all(
                dict(inputs)[name] == value for name, value in self.fixed_input_differences.items()
            )
        )

    def enumerate_trails(self, solver, *, limit=1000):
        """Compute the enumerate trails for this public typed contract."""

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
            ("weight_range", repr((self.fixed_weight, self.maximum_weight))),
            ("fixed_input_differences", repr(tuple(sorted(self.fixed_input_differences.items())))),
            ("output_difference", repr(self.output_difference)),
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
        )
        blocking_names = {name for names in self._unit_arrays.values() for name in names}
        indices = {name: index for index, name in enumerate(formula.variables, 1)}
        trails: list[WordXorDifferentialCharacteristic] = []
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
                    return WordXorDifferentialEnumeration(tuple(trails), True, runtime, metadata)
                if result.status is not SatStatus.SATISFIABLE:
                    return WordXorDifferentialEnumeration(tuple(trails), False, runtime, metadata)
                assignment = _checked_assignment(current, result)
                if len(trails) == limit:
                    return WordXorDifferentialEnumeration(tuple(trails), False, runtime, metadata)
                trail = self.decode_characteristic(assignment)
                trails.append(trail)
                blocks.append(
                    tuple(
                        -indices[name] if value else indices[name]
                        for name, value in trail.semantic_assignment
                        if name in blocking_names
                    )
                )
