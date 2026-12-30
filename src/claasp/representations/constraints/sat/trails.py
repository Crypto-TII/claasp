"""Complete SAT assembly for weighted word-graph trail searches."""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import combinations, product
from typing import Any

from claasp._result_presentation import ImpossiblePlotMixin as _ImpossiblePlotMixin
from claasp._result_presentation import ImpossibleTerminalMixin as _ImpossibleTerminalMixin
from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp._result_presentation import TerminalMixin as _TerminalMixin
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
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _direct_model,
    _unaudited_model,
    _verified_model,
)
from claasp.representations.constraints._execution import _checked_assignment
from claasp.representations.constraints._propagation import (
    component_applications as _component_applications,
)
from claasp.representations.constraints.sat.components import (
    ImpossibleBoundarySATModel,
    ModularAddDeterministicTruncatedSATModel,
    ModularAddNWindowSATModel,
    ModularAddWindowedProbabilisticTruncatedSATModel,
    ModularAddXorDifferentialSATModel,
    ModularAddXorLinearSATModel,
    ModularSubtractDeterministicTruncatedSATModel,
    ProbabilisticTruncatedModularAddSATModel,
    TruncatedToXorLinearSATModel,
    XorDifferentialToTruncatedSATModel,
)
from claasp.representations.constraints.sat.lowering import _native_xor_formula
from claasp.representations.constraints.sat.model import CNFFormula, NativeXorCNFFormula
from claasp.representations.constraints.smt.word_xor_differential import (
    WordXorDifferentialEnumeration,
    WordXorDifferentialSMTModel,
)
from claasp.representations.constraints.smt.word_xor_linear import (
    WordXorLinearEnumeration,
    WordXorLinearSMTModel,
)
from claasp.semantics.cryptanalysis import (
    ImpossiblePropagationBoundary,
    ProbabilisticTruncatedTrail,
    TruncatedBit,
    TruncatedXorDifference,
    WordwiseDifferenceKind,
    WordwiseXorDifference,
    propagate_dense_wordwise_activity,
    truncated_modular_add,
    truncated_modular_subtract,
)
from claasp.transformations import invert_primitive, slice_rounds
from claasp.unit_types import BinaryExtensionField, Bit, Word


def _cnf(formula, constraint_models) -> CNFFormula:
    return CNFFormula(
        formula.variables,
        formula.assertions,
        formula.provenance,
        constraint_models,
    )


@dataclass(frozen=True, slots=True, init=False)
class NWindowSATStrategy:
    """Select optional modular-add carry-difference run bounds.

    Choose one uniform window, one value per authored round, or one value per
    modular-add component.  ``None`` and the legacy value ``-1`` disable a
    location.  Full-window counting is optional and counts overlapping runs.

    EXAMPLES::

        >>> NWindowSATStrategy(2).window_size
        2
        >>> strategy = NWindowSATStrategy(
        ...     by_component={"modular_add_0_1": 2},
        ...     number_of_full_windows=1,
        ...     full_window_operator="at_most",
        ... )
        >>> strategy.full_window_operator
        'at_most'
    """

    window_size: int | None
    by_round: tuple[int | None, ...] | None
    by_component: tuple[tuple[str, int | None], ...] | None
    number_of_full_windows: int | None
    full_window_operator: str

    def __init__(
        self,
        window_size=None,
        *,
        by_round=None,
        by_component=None,
        number_of_full_windows=None,
        full_window_operator="at_least",
    ) -> None:
        choices = sum(value is not None for value in (window_size, by_round, by_component))
        if choices != 1:
            raise ValueError("choose exactly one uniform, per-round, or per-component window")
        if number_of_full_windows is not None and (
            not isinstance(number_of_full_windows, int)
            or isinstance(number_of_full_windows, bool)
            or number_of_full_windows < 0
        ):
            raise ValueError("number_of_full_windows must be a nonnegative integer")
        if full_window_operator not in {"at_least", "at_most", "exactly"}:
            raise ValueError("full_window_operator must be at_least, at_most, or exactly")
        object.__setattr__(
            self,
            "window_size",
            self._window(window_size) if window_size is not None else None,
        )
        normalized_rounds = (
            tuple(self._window(value) for value in by_round) if by_round is not None else None
        )
        normalized_components = (
            tuple(sorted((name, self._window(value)) for name, value in by_component.items()))
            if by_component is not None
            else None
        )
        object.__setattr__(self, "by_round", normalized_rounds)
        object.__setattr__(self, "by_component", normalized_components)
        object.__setattr__(self, "number_of_full_windows", number_of_full_windows)
        object.__setattr__(self, "full_window_operator", full_window_operator)

    @staticmethod
    def _window(value):
        if value is None or value == -1:
            return None
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("window sizes must be nonnegative integers, None, or -1")
        return value

    def selections(self, primitive):
        """Return validated ``(component, window_size)`` selections."""

        additions = tuple(
            component
            for component in primitive.graph.components
            if isinstance(component, ModularAdd)
        )
        if self.window_size is not None:
            selected = tuple((component, self.window_size) for component in additions)
        elif self.by_round is not None:
            if len(self.by_round) != len(primitive.graph.rounds):
                raise ValueError("per-round windows must match the primitive round count")
            round_numbers = {
                component.component_id: primitive_round.number
                for primitive_round in primitive.graph.rounds
                for component in primitive_round.components
            }
            selected = tuple(
                (component, self.by_round[round_numbers[component.component_id]])
                for component in additions
                if self.by_round[round_numbers[component.component_id]] is not None
            )
        else:
            configured = dict(self.by_component or ())
            if any(component.component_id is None for component in additions):
                raise ValueError("modular-add components must have graph identifiers")
            addition_ids = {str(component.component_id) for component in additions}
            if set(configured) != addition_ids:
                raise ValueError(
                    "per-component windows must name every modular-add component exactly once"
                )
            selected_items = []
            for component in additions:
                window = configured[str(component.component_id)]
                if window is not None:
                    selected_items.append((component, window))
            selected = tuple(selected_items)
        for component, window in selected:
            width = getattr(component.output_type.unit_type, "width", None)
            if width is None:
                raise NotImplementedError("n-window constraints require Word domains")
            if window > width - 1:
                raise ValueError(
                    f"window for {component.component_id} must not exceed word width - 1"
                )
        if self.number_of_full_windows is not None and any(window == 0 for _, window in selected):
            raise ValueError("full-window counting requires positive window sizes")
        return selected

    def __repr__(self) -> str:
        if self.window_size is not None:
            selection = f"window_size={self.window_size!r}"
        elif self.by_round is not None:
            selection = f"by_round={self.by_round!r}"
        else:
            selection = f"by_component={dict(self.by_component or ())!r}"
        return (
            f"NWindowSATStrategy({selection}, "
            f"number_of_full_windows={self.number_of_full_windows!r}, "
            f"full_window_operator={self.full_window_operator!r})"
        )


def _at_most(variables, bound, allocate, indices, add, prefix):
    if bound < 0:
        impossible = indices[allocate(f"{prefix}_impossible")]
        add((impossible,), "n_window_full_count")
        add((-impossible,), "n_window_full_count")
        return
    if bound >= len(variables):
        return
    if bound == 0:
        for name in variables:
            add((-indices[name],), "n_window_full_count")
        return
    previous = ()
    for position, name in enumerate(variables):
        current = tuple(allocate(f"{prefix}_{position}_{count}") for count in range(1, bound + 1))
        add((-indices[name], indices[current[0]]), "n_window_full_count")
        if previous:
            for count in range(bound):
                add((-indices[previous[count]], indices[current[count]]), "n_window_full_count")
            for count in range(1, bound):
                add(
                    (-indices[name], -indices[previous[count - 1]], indices[current[count]]),
                    "n_window_full_count",
                )
            add((-indices[name], -indices[previous[-1]]), "n_window_full_count")
        previous = current


def _apply_n_window(model, formula, strategy):
    variables = list(formula.variables)
    indices = {name: index for index, name in enumerate(variables, 1)}
    clauses = list(formula.clauses)
    provenance = list(formula.provenance)

    def allocate(name):
        if name not in indices:
            variables.append(name)
            indices[name] = len(variables)
        return name

    def add(literals, label):
        clauses.append(tuple(literals))
        provenance.append(label)

    selections = strategy.selections(model.primitive)
    full_windows: list[str] = []
    for component, window in selections:
        width = component.output_type.unit_type.width
        operands = model._shared._operands[component.component_id]
        output = model._shared._unit_arrays[component.component_id]
        for unit in range(component.output_type.unit_count):
            local_model = ModularAddNWindowSATModel(width, window)
            local = local_model.cnf_formula()
            groups = [operand[unit * width : (unit + 1) * width] for operand in operands]
            groups.append(output[unit * width : (unit + 1) * width])
            mapped = {
                f"{label}_{bit}": name
                for label, names in zip(("left", "right", "output"), groups)
                for bit, name in enumerate(names)
            }
            prefix = f"__n_window_{component.component_id}_{unit}"
            for name in local.variables:
                if name not in mapped:
                    mapped[name] = allocate(f"{prefix}_{name}")
            local_indices = {
                position: indices[mapped[name]] for position, name in enumerate(local.variables, 1)
            }
            for clause, label in zip(local.clauses, local.provenance):
                add(
                    (
                        local_indices[abs(literal)] * (1 if literal > 0 else -1)
                        for literal in clause
                    ),
                    label,
                )
            full_windows.extend(mapped[name] for name in local_model.full_window_names)

    count = strategy.number_of_full_windows
    if count is not None:
        operator = strategy.full_window_operator
        if operator in {"at_most", "exactly"}:
            _at_most(full_windows, count, allocate, indices, add, "__n_window_at_most")
        if operator in {"at_least", "exactly"}:
            complements = []
            for position, name in enumerate(full_windows):
                complement = allocate(f"__n_window_complement_{position}")
                add((indices[name], indices[complement]), "n_window_full_count")
                add((-indices[name], -indices[complement]), "n_window_full_count")
                complements.append(complement)
            _at_most(
                complements,
                len(full_windows) - count,
                allocate,
                indices,
                add,
                "__n_window_at_least",
            )
    applications = formula.constraint_models
    if selections:
        applications += (
            ConstraintModelApplication(
                ModularAddNWindowSATModel.model_provenance,
                tuple(component.component_id for component, _ in selections),
            ),
        )
    model._n_window_selections = selections
    return CNFFormula(tuple(variables), tuple(clauses), tuple(provenance), applications)


def _check_n_window(model, trail):
    if model.n_window is None:
        return True
    values = dict(trail.semantic_assignment)
    full_window_count = 0
    for component, window in model._n_window_selections:
        width = component.output_type.unit_type.width
        operands = model._shared._operands[component.component_id]
        output = model._shared._unit_arrays[component.component_id]
        for unit in range(component.output_type.unit_count):
            carry_differences = tuple(
                values[operands[0][unit * width + bit]]
                ^ values[operands[1][unit * width + bit]]
                ^ values[output[unit * width + bit]]
                for bit in range(width - 1)
            )
            run_length = window + 1
            if any(
                all(carry_differences[start : start + run_length])
                for start in range(len(carry_differences) - run_length + 1)
            ):
                return False
            if window:
                full_window_count += sum(
                    all(carry_differences[start : start + window])
                    for start in range(len(carry_differences) - window + 1)
                )
    expected = model.n_window.number_of_full_windows
    if expected is None:
        return True
    if model.n_window.full_window_operator == "at_least":
        return full_window_count >= expected
    if model.n_window.full_window_operator == "at_most":
        return full_window_count <= expected
    return full_window_count == expected


def _enumeration_metadata(model, formula, solver, extra=()):
    return (
        ("primitive", model.primitive.family_name),
        (
            "realization",
            getattr(getattr(model.primitive, "realization", None), "name", "default"),
        ),
        ("backend", "sat"),
        (
            "formulation",
            "native_xor" if isinstance(formula, NativeXorCNFFormula) else "ordinary_cnf",
        ),
        ("solver", type(solver).__name__),
        ("executable", str(getattr(solver, "executable", "embedded"))),
        (
            "version",
            solver.version() if callable(getattr(solver, "version", None)) else "unreported",
        ),
        *extra,
        (
            "graph_sha256",
            sha256(
                repr(
                    (
                        model.primitive.graph.input_arrays,
                        model.primitive.graph.bindings,
                        tuple(model.primitive.graph.components),
                        model.primitive.graph.output,
                    )
                ).encode()
            ).hexdigest(),
        ),
        ("formula_sha256", sha256(repr(formula).encode()).hexdigest()),
    )


def _enumerate(model, formula, solver, enumeration_type, metadata, limit):
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("limit must be a positive integer")
    if isinstance(formula, NativeXorCNFFormula):
        from claasp.drivers.solvers.cryptominisat import CryptoMiniSatSolver

        if not isinstance(solver, CryptoMiniSatSolver):
            raise TypeError("native-XOR trail formulas require CryptoMiniSatSolver")
    indices = {name: index for index, name in enumerate(formula.variables, 1)}
    trails: list[Any] = []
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
                return enumeration_type(tuple(trails), True, runtime, metadata)
            if result.status is not SatStatus.SATISFIABLE:
                return enumeration_type(tuple(trails), False, runtime, metadata)
            assignment = _checked_assignment(current, result)
            if len(trails) == limit:
                return enumeration_type(tuple(trails), False, runtime, metadata)
            trail = model.decode_characteristic(assignment)
            trails.append(trail)
            blocks.append(
                tuple(
                    -indices[name] if value else indices[name]
                    for name, value in trail.semantic_assignment
                )
            )


@dataclass(frozen=True, slots=True)
class WordDeterministicTruncatedCharacteristic(_TerminalMixin, _PlotMixin):
    """One independently checked deterministic-truncated Word-graph witness.

    EXAMPLES::

        >>> zero = TruncatedXorDifference.parse("0")
        >>> characteristic = WordDeterministicTruncatedCharacteristic(
        ...     (("plaintext", zero),), zero, (), ()
        ... )
        >>> str(characteristic.output_pattern)
        '0'

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The view shows retained bit patterns with ? explicitly marked unknown.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse('01?')
        >>> result = WordDeterministicTruncatedCharacteristic((('plaintext', p),), p, (), ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The view shows retained bit patterns with ? explicitly marked unknown.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse('01?')
        >>> result = WordDeterministicTruncatedCharacteristic((('plaintext', p),), p, (), ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    input_patterns: tuple[tuple[str, TruncatedXorDifference], ...]
    output_pattern: TruncatedXorDifference
    component_patterns: tuple[tuple[str, TruncatedXorDifference], ...]
    semantic_assignment: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class WordDeterministicTruncatedEnumeration(_TerminalMixin, _PlotMixin):
    """Results and reproducibility metadata from a truncated SAT search.

    EXAMPLES::

        >>> result = WordDeterministicTruncatedEnumeration(
        ...     (), True, 0.01, (("solver", "MinisatSolver"),)
        ... )
        >>> (result.complete, dict(result.metadata)["solver"])
        (True, 'MinisatSolver')

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Retained truncated patterns are labelled by trail; completeness remains explicit.

    EXAMPLES::

        >>> result = WordDeterministicTruncatedEnumeration((), False, 0.0, ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Retained truncated patterns are labelled by trail; completeness remains explicit.

    EXAMPLES::

        >>> result = WordDeterministicTruncatedEnumeration((), False, 0.0, ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    trails: tuple[WordDeterministicTruncatedCharacteristic, ...]
    complete: bool
    runtime_seconds: float
    metadata: tuple[tuple[str, str], ...]


def _truncated_pattern(bits, assignment):
    return TruncatedXorDifference(
        tuple(
            TruncatedBit.UNKNOWN
            if assignment[unknown]
            else TruncatedBit.ONE
            if assignment[value]
            else TruncatedBit.ZERO
            for unknown, value in bits
        )
    )


def _truncated_width(array_type):
    if not isinstance(array_type.unit_type, (Bit, Word, BinaryExtensionField)):
        raise NotImplementedError(
            "truncated SAT lowering requires Bit, Word or binary-field domains"
        )
    return array_type.unit_type.encoded_bit_size


def _truncated_binary_matrix(component):
    from claasp.analysis.linear_properties import expand_binary_field_matrix

    if isinstance(component, LinearMap) and isinstance(
        component.output_type.unit_type, BinaryExtensionField
    ):
        return expand_binary_field_matrix(component.matrix, component.output_type.unit_type)
    if not isinstance(component.output_type.unit_type, (Bit, BinaryExtensionField)):
        raise NotImplementedError("truncated linear maps require binary fields or bits")
    return component.matrix


class WordDeterministicTruncatedSATModel:
    """Assemble deterministic-truncated ARX Word graphs as ordinary CNF.

    UnitArray trits use a canonical ``(unknown, value)`` representation. Structural
    wiring and XOR are composed directly, while every two-input modular-add
    step reuses :class:`ModularAddDeterministicTruncatedSATModel`. Decoding
    independently propagates the typed three-valued semantics over the graph.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordDeterministicTruncatedSATModel(
        ...     ToySpeck(2), fixed_input_patterns={"key": "0" * 16},
        ...     nonzero_input="plaintext",
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "truncated_nonzero_input" in formula.provenance)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordDeterministicTruncatedSATModel",
        "deterministic_truncated_xor",
        "direct ARX word-graph composition with paired-carry modular addition",
        "Graph wiring is direct; modular addition reuses the recovered legacy clauses.",
    )

    def __init__(
        self,
        primitive,
        *,
        fixed_input_patterns=None,
        output_pattern=None,
        nonzero_input=None,
    ) -> None:
        self.primitive = primitive
        if nonzero_input is not None and nonzero_input not in primitive.graph.input_arrays:
            raise ValueError("unknown nonzero input")
        self.nonzero_input = nonzero_input
        fixed = dict(fixed_input_patterns or {})
        unknown = set(fixed) - set(primitive.graph.input_arrays)
        if unknown:
            raise ValueError(f"unknown fixed input pattern: {sorted(unknown)!r}")
        self.fixed_input_patterns = {
            name: self._coerce(pattern, primitive.graph.input_arrays[name].array_type)
            for name, pattern in fixed.items()
        }
        self.output_pattern = (
            None
            if output_pattern is None
            else self._coerce(output_pattern, primitive.graph.output.array_type)
        )
        self._formula: CNFFormula | None = None
        self._unit_arrays: dict[str, tuple[tuple[str, str], ...]] = {}
        self._operands: dict[str, tuple[tuple[tuple[str, str], ...], ...]] = {}
        self._output: tuple[tuple[str, str], ...] = ()
        self._semantic_names: tuple[str, ...] = ()

    @staticmethod
    def _coerce(pattern, array_type):
        _truncated_width(array_type)
        if isinstance(pattern, str):
            pattern = TruncatedXorDifference.parse(pattern)
        if not isinstance(pattern, TruncatedXorDifference):
            raise TypeError("truncated patterns must be strings or TruncatedXorDifference values")
        expected = array_type.unit_count * _truncated_width(array_type)
        if len(pattern.bits) != expected:
            raise ValueError(f"truncated pattern must contain {expected} bits")
        return pattern

    def cnf_formula(self) -> CNFFormula:
        """Return the complete deterministic-truncated graph formula."""

        variables, indices, clauses, provenance = [], {}, [], []

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(literals, label):
            clauses.append(tuple(literals))
            provenance.append(label)

        def pair(name):
            result = (allocate(name + "_unknown"), allocate(name + "_value"))
            add((-indices[result[0]], -indices[result[1]]), "truncated_canonical_unknown")
            return result

        def equal(left, right, label):
            for source, target in zip(left, right):
                add((-indices[source], indices[target]), label)
                add((indices[source], -indices[target]), label)

        def xor_relation(operands, output, label):
            symbols = ((0, 0), (0, 1), (1, 0))
            for inputs in product(symbols, repeat=len(operands)):
                expected = (1, 0) if (1, 0) in inputs else (0, sum(v for _, v in inputs) % 2)
                for candidate in symbols:
                    if candidate == expected:
                        continue
                    add(
                        (
                            -indices[name] if bit else indices[name]
                            for names_pair, bits_pair in zip(
                                (*operands, output), (*inputs, candidate)
                            )
                            for name, bit in zip(names_pair, bits_pair)
                        ),
                        label,
                    )

        propagation = GraphPropagation(self.primitive)
        unit_arrays, operands_by_id, output, _ = propagation.bit_wiring(
            pair,
            source_names=lambda name, vt: tuple(
                f"truncated_{name}_{bit}" for bit in range(vt.unit_count * _truncated_width(vt))
            ),
        )

        def rule(component, operands, output):
            component_id = component.component_id
            width = _truncated_width(component.output_type)
            if isinstance(component, Add) and not isinstance(
                component.output_type.unit_type, (Bit, BinaryExtensionField)
            ):
                raise NotImplementedError(
                    "truncated Add requires Bit units; use ModularAdd or Xor for Word units"
                )
            if isinstance(component, (ModularAdd, ModularSubtract)):
                for unit in range(component.output_type.unit_count):
                    accumulator = operands[0][unit * width : (unit + 1) * width]
                    for operand_number, operand_group in enumerate(operands[1:], 1):
                        operand = operand_group[unit * width : (unit + 1) * width]
                        last = operand_number == len(operands) - 1
                        target = (
                            output[unit * width : (unit + 1) * width]
                            if last
                            else tuple(
                                pair(f"__truncated_{component_id}_{unit}_{operand_number}_{bit}")
                                for bit in range(width)
                            )
                        )
                        local_type = (
                            ModularAddDeterministicTruncatedSATModel
                            if not isinstance(component, ModularSubtract)
                            else ModularSubtractDeterministicTruncatedSATModel
                        )
                        local = local_type(width).cnf_formula()
                        mapping = {}
                        for prefix, names in (
                            ("left", accumulator),
                            ("right", operand),
                            ("output", target),
                        ):
                            for bit, names_pair in enumerate(names):
                                for field, name in zip(("unknown", "value"), names_pair):
                                    mapping[f"{prefix}_{bit}_{field}"] = name
                        for name in local.variables:
                            if name not in mapping:
                                mapping[name] = allocate(
                                    f"__truncated_{component_id}_{unit}_{operand_number}_{name}"
                                )
                        remap = {
                            position: indices[mapping[name]]
                            for position, name in enumerate(local.variables, 1)
                        }
                        for clause, label in zip(local.clauses, local.provenance):
                            add(
                                (
                                    remap[abs(literal)] * (1 if literal > 0 else -1)
                                    for literal in clause
                                ),
                                label,
                            )
                        accumulator = target
            elif isinstance(component, (BitVectorSBox, SBox)):
                from claasp.semantics.cryptanalysis._lookup_truncated import _truncated_lookup

                input_width = (
                    len(operands[0])
                    if isinstance(component, BitVectorSBox)
                    else _truncated_width(component.inputs[0].array_type)
                )
                output_width = len(output) if isinstance(component, BitVectorSBox) else width
                for start in range(0, len(operands[0]), input_width):
                    target_start = start // input_width * output_width
                    source = operands[0][start : start + input_width]
                    target = output[target_start : target_start + output_width]
                    for symbols in product("01?", repeat=input_width):
                        expected = _truncated_lookup(
                            tuple(component.table),
                            TruncatedXorDifference.parse("".join(symbols)),
                            output_width,
                        )
                        antecedent = tuple(
                            -indices[name] if value else indices[name]
                            for names_pair, symbol in zip(source, symbols)
                            for name, value in zip(
                                names_pair, (1, 0) if symbol == "?" else (0, int(symbol))
                            )
                        )
                        for names_pair, symbol in zip(target, str(expected)):
                            for name, value in zip(
                                names_pair, (1, 0) if symbol == "?" else (0, int(symbol))
                            ):
                                add(
                                    antecedent + ((indices[name] if value else -indices[name]),),
                                    "truncated_lookup",
                                )
            elif isinstance(component, (BitwiseAnd, BitwiseOr)):
                for bit, target in enumerate(output):
                    for symbols in product("01?", repeat=len(operands)):
                        expected = (0, 0) if all(symbol == "0" for symbol in symbols) else (1, 0)
                        antecedent = tuple(
                            -indices[name] if value else indices[name]
                            for operand, symbol in zip(operands, symbols)
                            for name, value in zip(
                                operand[bit], (1, 0) if symbol == "?" else (0, int(symbol))
                            )
                        )
                        for name, value in zip(target, expected):
                            add(
                                antecedent + ((indices[name] if value else -indices[name]),),
                                "truncated_boolean_nonlinear",
                            )
            elif isinstance(component, (Xor, Add)):
                for bit, target in enumerate(output):
                    xor_relation(
                        tuple(operand[bit] for operand in operands), target, "truncated_xor"
                    )
            elif isinstance(component, (LinearMap, BinaryAffineMap)):
                matrix = _truncated_binary_matrix(component)
                source = tuple(bit for group in operands for bit in group)
                groups = (
                    ((source, output),)
                    if isinstance(component, LinearMap)
                    else tuple(
                        (source[i : i + width], output[i : i + width])
                        for i in range(0, len(output), width)
                    )
                )
                for local_source, local_output in groups:
                    for row, target in zip(matrix, local_output):
                        selected_bits = tuple(
                            bit for bit, coefficient in zip(local_source, row) if coefficient
                        )
                        if selected_bits:
                            xor_relation(selected_bits, target, "truncated_binary_linear")
                        else:
                            for name in target:
                                add((-indices[name],), "truncated_binary_linear_zero")
            elif isinstance(component, (Identity, BitwiseNot)):
                for source, target in zip(operands[0], output):
                    equal(source, target, "truncated_identity")
            elif isinstance(component, Permutation):
                units = tuple(
                    operands[0][start : start + width]
                    for start in range(0, len(operands[0]), width)
                )
                for target_unit, source_unit in enumerate(component.mapping):
                    for source, target in zip(
                        units[source_unit], output[target_unit * width : (target_unit + 1) * width]
                    ):
                        equal(source, target, "truncated_permutation")
            elif isinstance(component, Shift):
                offset = component.amount if component.direction == "left" else -component.amount
                for unit in range(component.output_type.unit_count):
                    source = operands[0][unit * width : (unit + 1) * width]
                    target = output[unit * width : (unit + 1) * width]
                    for bit, names in enumerate(target):
                        position = bit + offset
                        if 0 <= position < width:
                            equal(source[position], names, "truncated_shift")
                        else:
                            for name in names:
                                add((-indices[name],), "truncated_shift_zero")
            elif isinstance(component, Rotate):
                offset = component.amount if component.direction == "right" else -component.amount
                for unit in range(component.output_type.unit_count):
                    source = operands[0][unit * width : (unit + 1) * width]
                    target = output[unit * width : (unit + 1) * width]
                    for bit in range(width):
                        equal(source[bit], target[(bit + offset) % width], "truncated_rotate")
            elif isinstance(component, Constant):
                for unknown_name, value_name in output:
                    add((-indices[unknown_name],), "truncated_zero_constant")
                    add((-indices[value_name],), "truncated_zero_constant")
            else:
                raise NotImplementedError(
                    f"no deterministic-truncated SAT semantics for {type(component).__name__}"
                )

        propagation.relations(rule, unit_arrays, operands_by_id)
        if self.nonzero_input is not None:
            add(
                (
                    indices[name]
                    for names_pair in unit_arrays[self.nonzero_input]
                    for name in names_pair
                ),
                "truncated_nonzero_input",
            )

        def fix(names, pattern, label):
            for names_pair, bit in zip(names, pattern.bits):
                encoded = (1, 0) if bit is TruncatedBit.UNKNOWN else (0, int(bit.value))
                for name, value in zip(names_pair, encoded):
                    add(((indices[name] if value else -indices[name]),), label)

        for name, pattern in self.fixed_input_patterns.items():
            fix(unit_arrays[name], pattern, "truncated_fixed_input")
        if self.output_pattern is not None:
            fix(output, self.output_pattern, "truncated_fixed_output")

        self._unit_arrays, self._operands, self._output = unit_arrays, operands_by_id, output
        self._semantic_names = tuple(
            name for names in unit_arrays.values() for names_pair in names for name in names_pair
        )
        self._formula = CNFFormula(
            tuple(variables),
            tuple(clauses),
            tuple(provenance),
            _component_applications(
                self.primitive,
                self.model_provenance,
                (
                    (ModularAdd, ModularAddDeterministicTruncatedSATModel.model_provenance),
                    (
                        ModularSubtract,
                        ModularSubtractDeterministicTruncatedSATModel.model_provenance,
                    ),
                ),
            ),
        )
        return self._formula

    @staticmethod
    def _units(pattern, width):
        return tuple(
            TruncatedXorDifference(pattern.bits[start : start + width])
            for start in range(0, len(pattern.bits), width)
        )

    def _evaluate(self, assignment):
        patterns = {
            name: _truncated_pattern(bits, assignment) for name, bits in self._unit_arrays.items()
        }
        for component in self.primitive.graph.components:
            assert component.component_id is not None
            width = _truncated_width(component.output_type)
            operands = tuple(
                _truncated_pattern(names, assignment)
                for names in self._operands[component.component_id]
            )
            operand_units = tuple(self._units(pattern, width) for pattern in operands)
            if isinstance(component, (ModularAdd, ModularSubtract)):
                expected_units = []
                for items in zip(*operand_units):
                    value = items[0]
                    for operand in items[1:]:
                        value = (
                            truncated_modular_add(value, operand)
                            if not isinstance(component, ModularSubtract)
                            else truncated_modular_subtract(value, operand)
                        )
                    expected_units.append(value)
            elif isinstance(component, (BitVectorSBox, SBox)):
                from claasp.semantics.cryptanalysis._lookup_truncated import _truncated_lookup

                if isinstance(component, BitVectorSBox):
                    expected_units = [
                        _truncated_lookup(
                            tuple(component.table),
                            operands[0],
                            len(patterns[component.component_id].bits),
                        )
                    ]
                else:
                    input_width = _truncated_width(component.inputs[0].array_type)
                    expected_units = [
                        _truncated_lookup(tuple(component.table), item, width)
                        for item in self._units(operands[0], input_width)
                    ]
            elif isinstance(component, (BitwiseAnd, BitwiseOr)):
                expected_units = [
                    TruncatedXorDifference.parse(
                        "".join(
                            "0" if all(str(item)[bit] == "0" for item in items) else "?"
                            for bit in range(width)
                        )
                    )
                    for items in zip(*operand_units)
                ]
            elif isinstance(component, (Xor, Add)):
                expected_units = []
                for items in zip(*operand_units):
                    value = items[0]
                    for operand in items[1:]:
                        value = value.xor(operand)
                    expected_units.append(value)
            elif isinstance(component, (LinearMap, BinaryAffineMap)):
                matrix = _truncated_binary_matrix(component)
                source = tuple(bit for operand in operands for bit in operand.bits)
                groups = (
                    (source,)
                    if isinstance(component, LinearMap)
                    else tuple(source[i : i + width] for i in range(0, len(source), width))
                )
                bits = []
                for group in groups:
                    for row in matrix:
                        selected_bits = tuple(
                            bit for bit, coefficient in zip(group, row) if coefficient
                        )
                        bits.append(
                            TruncatedBit.UNKNOWN
                            if TruncatedBit.UNKNOWN in selected_bits
                            else TruncatedBit(str(sum(int(bit.value) for bit in selected_bits) % 2))
                        )
                expected_units = list(self._units(TruncatedXorDifference(tuple(bits)), width))
            elif isinstance(component, (Identity, BitwiseNot, Permutation)):
                items = operand_units[0]
                expected_units = (
                    [items[position] for position in component.mapping]
                    if isinstance(component, Permutation)
                    else list(items)
                )
            elif isinstance(component, Shift):
                offset = component.amount if component.direction == "left" else -component.amount
                expected_units = [
                    TruncatedXorDifference(
                        tuple(
                            item.bits[bit + offset]
                            if 0 <= bit + offset < width
                            else TruncatedBit.ZERO
                            for bit in range(width)
                        )
                    )
                    for item in operand_units[0]
                ]
            elif isinstance(component, Rotate):
                method = "rotate_right" if component.direction == "right" else "rotate_left"
                expected_units = [
                    getattr(item, method)(component.amount) for item in operand_units[0]
                ]
            elif isinstance(component, Constant):
                expected_units = [
                    TruncatedXorDifference.parse("0" * width)
                ] * component.output_type.unit_count
            else:
                return None
            expected = TruncatedXorDifference(
                tuple(bit for unit in expected_units for bit in unit.bits)
            )
            if patterns[component.component_id] != expected:
                return None
        return patterns

    def decode_characteristic(self, assignment):
        """Decode and independently validate a complete SAT assignment."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid deterministic-truncated SAT witness")
        patterns = self._evaluate(assignment)
        if patterns is None:
            raise ValueError("truncated witness violates independent graph propagation")
        result = WordDeterministicTruncatedCharacteristic(
            tuple((name, patterns[name]) for name in self.primitive.graph.input_arrays),
            _truncated_pattern(self._output, assignment),
            tuple(
                (item.component_id, patterns[item.component_id])
                for item in self.primitive.graph.components
            ),
            tuple((name, int(bool(assignment[name]))) for name in self._semantic_names),
        )
        if not self.check_characteristic(result):
            raise ValueError("truncated witness violates requested boundaries")
        return result

    def check_characteristic(self, trail) -> bool:
        """Recheck graph propagation and requested boundary restrictions."""

        if self._formula is None:
            raise ValueError("build the formula before checking")
        values = dict(trail.semantic_assignment)
        if (
            len(values) != len(trail.semantic_assignment)
            or set(values) != set(self._semantic_names)
            or any(value not in (0, 1) for value in values.values())
        ):
            return False
        patterns = self._evaluate(values)
        if patterns is None:
            return False
        inputs = tuple((name, patterns[name]) for name in self.primitive.graph.input_arrays)
        output = _truncated_pattern(self._output, values)
        components = tuple(
            (item.component_id, patterns[item.component_id])
            for item in self.primitive.graph.components
        )
        selected_input = None if self.nonzero_input is None else dict(inputs)[self.nonzero_input]
        return (
            trail.input_patterns == inputs
            and trail.output_pattern == output
            and trail.component_patterns == components
            and (self.output_pattern is None or output == self.output_pattern)
            and (
                selected_input is None
                or selected_input != TruncatedXorDifference.parse("0" * len(selected_input.bits))
            )
            and all(
                dict(inputs)[name] == pattern for name, pattern in self.fixed_input_patterns.items()
            )
        )

    def enumerate_trails(self, solver, *, limit=1000):
        """Enumerate distinct unit_array-pattern characteristics."""

        formula = self.cnf_formula()
        metadata = _enumeration_metadata(
            self,
            formula,
            solver,
            (
                (
                    "fixed_input_patterns",
                    repr(
                        tuple(
                            sorted(
                                (name, str(value))
                                for name, value in self.fixed_input_patterns.items()
                            )
                        )
                    ),
                ),
                (
                    "output_pattern",
                    repr(None if self.output_pattern is None else str(self.output_pattern)),
                ),
            ),
        )
        return _enumerate(
            self,
            formula,
            solver,
            WordDeterministicTruncatedEnumeration,
            metadata,
            limit,
        )


@dataclass(frozen=True, slots=True)
class WordwiseDeterministicTruncatedCharacteristic(_TerminalMixin, _PlotMixin):
    """A decoded four-state wordwise characteristic over a complete graph.

    EXAMPLES::

        >>> zero = WordwiseXorDifference(4, WordwiseDifferenceKind.ZERO)
        >>> trail = WordwiseDeterministicTruncatedCharacteristic(
        ...     (("plaintext", (zero,)),), (zero,), (), ()
        ... )
        >>> trail.output_differences[0].kind.name
        'ZERO'

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Zero, known, nonzero and unknown word states are distinct categories.

    EXAMPLES::

        >>> result = WordwiseDeterministicTruncatedCharacteristic((), (), (), ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Zero, known, nonzero and unknown word states are distinct categories.

    EXAMPLES::

        >>> result = WordwiseDeterministicTruncatedCharacteristic((), (), (), ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    input_differences: tuple[tuple[str, tuple[WordwiseXorDifference, ...]], ...]
    output_differences: tuple[WordwiseXorDifference, ...]
    component_differences: tuple[tuple[str, tuple[WordwiseXorDifference, ...]], ...]
    semantic_assignment: tuple[tuple[str, int], ...]


class WordwiseDeterministicTruncatedSATModel:
    """Assemble exact four-state wordwise propagation as portable CNF.

    The model retains concrete nonzero word differences, exact cancellation
    through field addition/XOR, bijective S-box activity, direct wiring, and
    the reviewed dense nonzero-coefficient linear-layer abstraction.
    Modular addition/subtraction and Boolean gates use conservative activity
    transfers; carries do not preserve a known XOR value. Pack/unpack bindings
    retain known bits and may forget correlations in abstract nonzero words.

    EXAMPLES::

        >>> from claasp.primitives import ToyAES
        >>> model = WordwiseDeterministicTruncatedSATModel(
        ...     ToyAES(number_of_rounds=1, word_size=4, state_size=2),
        ...     zero_difference_inputs=("key",), nonzero_input="plaintext",
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "wordwise_nonzero_input" in formula.provenance)
        (True, True)

    Carries may change a known XOR value. One changing modular-add operand
    guarantees a nonzero output, but not the same value. Requires Kissat::

        >>> from claasp.primitives.single_component_primitives import ModularAdd as AddPrimitive
        >>> from claasp.semantics.cryptanalysis import WordwiseXorDifference as Difference
        >>> from claasp.semantics.cryptanalysis import WordwiseDifferenceKind as Kind
        >>> from claasp.drivers.solvers import KissatSolver
        >>> model = WordwiseDeterministicTruncatedSATModel(AddPrimitive(3),
        ...     fixed_input_differences={"input_0": (Difference.known(3, 1),),
        ...                              "input_1": (Difference(3, Kind.ZERO),)})
        >>> solved = KissatSolver().solve(model.cnf_formula())
        >>> trail = model.decode_characteristic(solved.assignment)
        >>> trail.output_differences[0].kind.name
        'NONZERO'
    """

    model_provenance = _verified_model(
        ConstraintBackend.SAT,
        "WordwiseDeterministicTruncatedSATModel",
        "wordwise_deterministic_truncated_xor",
        "four-state word graph with exact known-value XOR and dense-layer abstraction",
        "10.13154/tosc.v2020.i3.262-287",
        "On the Usage of Deterministic (Related-Key) Truncated Differentials and Multidimensional Linear Approximations for SPN Ciphers",
        "section 2.1, Lemmas 1--4; section 3.1; section 3.2, Models 1--5",
    )

    _KINDS = tuple(WordwiseDifferenceKind)

    def __init__(
        self,
        primitive,
        *,
        fixed_input_differences=None,
        output_differences=None,
        zero_difference_inputs=(),
        nonzero_input=None,
    ) -> None:
        from claasp.analysis._impossible_capabilities import _require_impossible_capability

        _require_impossible_capability(primitive, "wordwise")
        self.primitive = primitive
        if nonzero_input is not None and nonzero_input not in primitive.graph.input_arrays:
            raise ValueError("unknown nonzero input")
        if any(name not in primitive.graph.input_arrays for name in zero_difference_inputs):
            raise ValueError("unknown zero-difference input")
        if nonzero_input in zero_difference_inputs:
            raise ValueError("an input cannot be both zero and nonzero")
        self.nonzero_input = nonzero_input
        self.zero_difference_inputs = tuple(zero_difference_inputs)
        fixed = dict(fixed_input_differences or {})
        if unknown := set(fixed) - set(primitive.graph.input_arrays):
            raise ValueError(f"unknown fixed input differences: {sorted(unknown)!r}")
        self.fixed_input_differences = {
            name: self._coerce(values, primitive.graph.input_arrays[name].array_type)
            for name, values in fixed.items()
        }
        self.output_differences = (
            None
            if output_differences is None
            else self._coerce(output_differences, primitive.graph.output.array_type)
        )
        self._formula: CNFFormula | None = None
        self._unit_arrays: dict[str, tuple[Any, ...]] = {}
        self._operands: dict[str, tuple[Any, ...]] = {}
        self._output: tuple[Any, ...] = ()
        self._semantic_names: tuple[str, ...] = ()

    @staticmethod
    def _coerce(values, array_type):
        values = tuple(values)
        if len(values) != array_type.unit_count:
            raise ValueError(f"wordwise boundary must contain {array_type.unit_count} units")
        width = array_type.unit_type.encoded_bit_size
        if any(not isinstance(item, WordwiseXorDifference) for item in values):
            raise TypeError("wordwise boundaries require WordwiseXorDifference values")
        if any(item.width != width for item in values):
            raise ValueError(f"wordwise boundary units must have width {width}")
        return values

    def cnf_formula(self) -> CNFFormula:
        """Return the complete four-state graph formula."""

        variables, indices, clauses, provenance = [], {}, [], []

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(literals, label):
            clauses.append(tuple(literals))
            provenance.append(label)

        def exactly_one(names, label):
            add((indices[name] for name in names), label)
            for left, right in combinations(names, 2):
                add((-indices[left], -indices[right]), label)

        def equivalent(left, right, label):
            add((-indices[left], indices[right]), label)
            add((indices[left], -indices[right]), label)

        converted: list[tuple[Any, ...]] = []

        def word(name, width):
            states = tuple(allocate(f"{name}_{kind.name.lower()}") for kind in self._KINDS)
            value = tuple(allocate(f"{name}_value_{bit}") for bit in range(width))
            exactly_one(states, "wordwise_state_one_hot")
            known = states[WordwiseDifferenceKind.KNOWN.value]
            for bit in value:
                add((indices[known], -indices[bit]), "wordwise_canonical_value")
            add((-indices[known], *(indices[bit] for bit in value)), "wordwise_known_nonzero")
            return states, value

        def equal_words(left, right, label):
            for source, target in zip((*left[0], *left[1]), (*right[0], *right[1])):
                equivalent(source, target, label)

        def xor_gate(left, right, output, label):
            a, b, c = indices[left], indices[right], indices[output]
            add((-a, -b, -c), label)
            add((-a, b, c), label)
            add((a, -b, c), label)
            add((a, b, -c), label)

        def or_gate(inputs, output, label):
            target = indices[output]
            for source in inputs:
                add((-indices[source], target), label)
            add((-target, *(indices[source] for source in inputs)), label)

        def xor_words(operands, output, prefix):
            parity = []
            for bit in range(len(output[1])):
                accumulator = operands[0][1][bit]
                for number, operand in enumerate(operands[1:], 1):
                    target = allocate(f"__{prefix}_parity_{bit}_{number}")
                    xor_gate(accumulator, operand[1][bit], target, "wordwise_known_xor")
                    accumulator = target
                parity.append(accumulator)
            parity_nonzero = allocate(f"__{prefix}_parity_nonzero")
            or_gate(parity, parity_nonzero, "wordwise_known_xor_nonzero")
            for kinds in product(self._KINDS, repeat=len(operands)):
                antecedent = tuple(
                    -indices[operand[0][kind.value]] for operand, kind in zip(operands, kinds)
                )
                nonzero = sum(kind is WordwiseDifferenceKind.NONZERO for kind in kinds)
                if WordwiseDifferenceKind.UNKNOWN in kinds or nonzero > 1:
                    add((*antecedent, indices[output[0][3]]), "wordwise_xor_state")
                elif nonzero == 1:
                    add(
                        (*antecedent, -indices[parity_nonzero], indices[output[0][3]]),
                        "wordwise_xor_state",
                    )
                    add(
                        (*antecedent, indices[parity_nonzero], indices[output[0][2]]),
                        "wordwise_xor_state",
                    )
                else:
                    add(
                        (*antecedent, -indices[parity_nonzero], indices[output[0][1]]),
                        "wordwise_xor_state",
                    )
                    add(
                        (*antecedent, indices[parity_nonzero], indices[output[0][0]]),
                        "wordwise_xor_state",
                    )
            known = output[0][WordwiseDifferenceKind.KNOWN.value]
            for source, target in zip(parity, output[1]):
                add((-indices[known], -indices[source], indices[target]), "wordwise_xor_value")
                add((-indices[known], indices[source], -indices[target]), "wordwise_xor_value")

        def through_bijection(source, target, label):
            mapping = (0, 2, 2, 3)
            for source_kind, target_kind in enumerate(mapping):
                add(
                    (-indices[source[0][source_kind]], indices[target[0][target_kind]]),
                    label,
                )

        propagation = GraphPropagation(self.primitive)
        sources = propagation.sources
        unit_arrays = {
            name: tuple(
                word(f"wordwise_{name}_{position}", array_type.unit_type.encoded_bit_size)
                for position in range(array_type.unit_count)
            )
            for name, array_type in sources
        }

        def binding_word(width):
            result = word(f"__wordwise_binding_{len(converted)}", width)
            converted.append(result)
            return result

        def disjunction(literals):
            target = indices[allocate(f"__wordwise_gate_{len(variables)}")]
            for literal in literals:
                add((-literal, target), "wordwise_binding_or")
            add((-target, *literals), "wordwise_binding_or")
            return target

        def conjunction(target, literals):
            for literal in literals:
                add((-target, literal), "wordwise_binding_and")
            add((target, *(-literal for literal in literals)), "wordwise_binding_and")

        def pack(bits, width):
            target = binding_word(width)
            ones = tuple(disjunction((indices[item[0][1]], indices[item[0][2]])) for item in bits)
            unknown = disjunction(tuple(indices[item[0][3]] for item in bits))
            active = disjunction(ones)
            for state, conditions in zip(
                target[0],
                ((-unknown, -active), (-unknown, active), (unknown, active), (unknown, -active)),
            ):
                conjunction(indices[state], conditions)
            for bit, one in zip(target[1], ones):
                conjunction(indices[bit], (indices[target[0][1]], one))
            return target

        def unpack(source, width):
            result = tuple(binding_word(1) for _ in range(width))
            for target, value in zip(result, source[1]):
                add((-indices[source[0][0]], indices[target[0][0]]), "wordwise_unpack_zero")
                add(
                    (-indices[source[0][1]], -indices[value], indices[target[0][1]]),
                    "wordwise_unpack_known",
                )
                add(
                    (-indices[source[0][1]], indices[value], indices[target[0][0]]),
                    "wordwise_unpack_known",
                )
                for kind in (2, 3):
                    add(
                        (-indices[source[0][kind]], indices[target[0][3]]),
                        "wordwise_unpack_abstract",
                    )
            return result

        operands_by_id, output = propagation.unit_wiring(unit_arrays, pack=pack, unpack=unpack)

        def rule(component, operands, output):
            if isinstance(component, (Add, Xor)):
                if isinstance(component, Add) and not isinstance(
                    component.output_type.unit_type, (Bit, BinaryExtensionField)
                ):
                    raise NotImplementedError("wordwise Add requires characteristic-two fields")
                if any(len(items) != len(output) for items in operands):
                    raise NotImplementedError("wordwise XOR operands must align by unit")
                for position, target in enumerate(output):
                    xor_words(
                        tuple(items[position] for items in operands),
                        target,
                        f"{component.component_id}_{position}",
                    )
            elif isinstance(component, (ModularAdd, ModularSubtract, BitwiseAnd, BitwiseOr)):
                for position, target in enumerate(output):
                    sources = tuple(items[position] for items in operands)
                    if isinstance(component, (ModularAdd, ModularSubtract)) and len(target[1]) == 1:
                        xor_words(sources, target, f"{component.component_id}_{position}")
                        continue
                    if len(sources) == 1:
                        equal_words(sources[0], target, "wordwise_unary_identity")
                        continue
                    for kinds in product(self._KINDS, repeat=len(sources)):
                        active = sum(kind is not WordwiseDifferenceKind.ZERO for kind in kinds)
                        result_kind = (
                            WordwiseDifferenceKind.ZERO
                            if not active
                            else WordwiseDifferenceKind.NONZERO
                            if isinstance(component, (ModularAdd, ModularSubtract))
                            and active == 1
                            and WordwiseDifferenceKind.UNKNOWN not in kinds
                            else WordwiseDifferenceKind.UNKNOWN
                        )
                        add(
                            tuple(
                                -indices[item[0][kind.value]] for item, kind in zip(sources, kinds)
                            )
                            + (indices[target[0][result_kind.value]],),
                            "wordwise_conservative_operation",
                        )
            elif isinstance(component, SBox):
                if sorted(component.table) != list(range(len(component.table))):
                    raise NotImplementedError("wordwise S-box propagation requires a bijection")
                for source, target in zip(operands[0], output):
                    through_bijection(source, target, "wordwise_bijective_sbox")
            elif isinstance(component, (Identity, BitwiseNot)):
                for source, target in zip(operands[0], output):
                    equal_words(source, target, "wordwise_wiring")
            elif isinstance(component, Rotate):
                for source, target in zip(operands[0], output):
                    for source_state, target_state in zip(source[0], target[0]):
                        equivalent(source_state, target_state, "wordwise_rotate_state")
                    width = len(source[1])
                    offset = (
                        component.amount if component.direction == "left" else -component.amount
                    )
                    for position, target_bit in enumerate(target[1]):
                        equivalent(
                            source[1][(position + offset) % width],
                            target_bit,
                            "wordwise_rotate_value",
                        )
            elif isinstance(component, Permutation):
                for target, position in zip(output, component.mapping):
                    equal_words(operands[0][position], target, "wordwise_permutation")
            elif isinstance(component, Constant):
                for target in output:
                    add((indices[target[0][0]],), "wordwise_zero_constant")
            elif isinstance(component, LinearMap):
                # Zero coefficients create no dependency. Apply the reviewed
                # dense abstraction separately to the nonzero support of each row.
                for row, target in zip(component.matrix, output):
                    source = tuple(
                        item for item, coefficient in zip(operands[0], row) if coefficient
                    )
                    for kinds in product(self._KINDS, repeat=len(source)):
                        antecedent = tuple(
                            -indices[item[0][kind.value]] for item, kind in zip(source, kinds)
                        )
                        active = sum(kind is not WordwiseDifferenceKind.ZERO for kind in kinds)
                        target_kind = (
                            WordwiseDifferenceKind.UNKNOWN
                            if WordwiseDifferenceKind.UNKNOWN in kinds or active > 1
                            else WordwiseDifferenceKind.NONZERO
                            if active
                            else WordwiseDifferenceKind.ZERO
                        )
                        add(
                            (*antecedent, indices[target[0][target_kind.value]]),
                            "wordwise_dense_linear_layer",
                        )
            else:
                raise NotImplementedError(
                    f"no wordwise deterministic semantics for {type(component).__name__}"
                )

        propagation.relations(rule, unit_arrays, operands_by_id)

        def fix(words, differences, label):
            for encoded, difference in zip(words, differences):
                add((indices[encoded[0][difference.kind.value]],), label)
                if difference.kind is WordwiseDifferenceKind.KNOWN:
                    for bit, name in enumerate(encoded[1]):
                        value = (difference.value >> (len(encoded[1]) - 1 - bit)) & 1
                        add(((indices[name] if value else -indices[name]),), label)

        for name in self.zero_difference_inputs:
            fix(
                unit_arrays[name],
                tuple(
                    WordwiseXorDifference(
                        self.primitive.graph.input_arrays[
                            name
                        ].array_type.unit_type.encoded_bit_size,
                        WordwiseDifferenceKind.ZERO,
                    )
                    for _ in unit_arrays[name]
                ),
                "wordwise_zero_input",
            )
        for name, differences in self.fixed_input_differences.items():
            fix(unit_arrays[name], differences, "wordwise_fixed_input")
        if self.output_differences is not None:
            fix(output, self.output_differences, "wordwise_fixed_output")
        if self.nonzero_input is not None:
            add(
                (
                    -indices[item[0][WordwiseDifferenceKind.ZERO.value]]
                    for item in unit_arrays[self.nonzero_input]
                ),
                "wordwise_nonzero_input",
            )

        self._unit_arrays, self._operands, self._output = unit_arrays, operands_by_id, output
        self._semantic_names = tuple(
            name
            for words in (*unit_arrays.values(), tuple(converted))
            for states, value in words
            for name in (*states, *value)
        )
        self._formula = CNFFormula(
            tuple(variables),
            tuple(clauses),
            tuple(provenance),
            (
                ConstraintModelApplication(self.model_provenance),
                ConstraintModelApplication(
                    _direct_model(
                        ConstraintBackend.SAT,
                        "WordwiseElementaryTransfers",
                        "wordwise_deterministic_truncated_xor",
                        "conservative modular/Boolean transfer and bit/word conversion",
                        "Operand-wise bijectivity preserves one active modular operand; Boolean operations preserve equality; conversion forgets joint correlations. Exhaustive small-domain correctness tests check containment.",
                    ),
                    tuple(
                        c.component_id
                        for c in self.primitive.graph.components
                        if c.component_id is not None
                        and isinstance(
                            c, (ModularAdd, ModularSubtract, BitwiseAnd, BitwiseOr, BitwiseNot)
                        )
                    ),
                ),
            ),
        )
        return self._formula

    @staticmethod
    def _decode_words(words, assignment):
        decoded = []
        for states, value_names in words:
            kinds = tuple(kind for kind in WordwiseDifferenceKind if assignment[states[kind.value]])
            if len(kinds) != 1:
                raise ValueError("wordwise state must select exactly one category")
            kind = kinds[0]
            value = sum(
                int(bool(assignment[name])) << (len(value_names) - 1 - bit)
                for bit, name in enumerate(value_names)
            )
            if kind is not WordwiseDifferenceKind.KNOWN and value:
                raise ValueError("abstract wordwise values must use the canonical zero payload")
            decoded.append(
                WordwiseXorDifference.known(len(value_names), value)
                if kind is WordwiseDifferenceKind.KNOWN
                else WordwiseXorDifference(len(value_names), kind)
            )
        return tuple(decoded)

    def _evaluate(self, assignment):
        patterns = {
            name: self._decode_words(words, assignment) for name, words in self._unit_arrays.items()
        }
        from claasp.semantics.cryptanalysis._wordwise_operations import (
            _boolean,
            _modular,
            _pack,
            _unpack,
        )

        semantic_operands, semantic_output = GraphPropagation(self.primitive).unit_wiring(
            patterns, pack=_pack, unpack=_unpack
        )
        for component in self.primitive.graph.components:
            operands = semantic_operands[component.component_id]
            if operands != tuple(
                self._decode_words(words, assignment)
                for words in self._operands[component.component_id]
            ):
                return None
            if isinstance(component, (Add, Xor)):
                expected = tuple(WordwiseXorDifference.xor_many(items) for items in zip(*operands))
            elif isinstance(component, (ModularAdd, ModularSubtract)):
                expected = tuple(_modular(items) for items in zip(*operands))
            elif isinstance(component, (BitwiseAnd, BitwiseOr)):
                expected = tuple(_boolean(items) for items in zip(*operands))
            elif isinstance(component, SBox):
                expected = tuple(item.through_bijection() for item in operands[0])
            elif isinstance(component, (Identity, BitwiseNot)):
                expected = operands[0]
            elif isinstance(component, Rotate):
                expected = tuple(
                    WordwiseXorDifference.known(
                        item.width,
                        (
                            (
                                (item.value << component.amount)
                                | (item.value >> (item.width - component.amount))
                            )
                            if component.direction == "left"
                            else (
                                (item.value >> component.amount)
                                | (item.value << (item.width - component.amount))
                            )
                        )
                        & ((1 << item.width) - 1),
                    )
                    if item.kind is WordwiseDifferenceKind.KNOWN and component.amount
                    else item
                    for item in operands[0]
                )
            elif isinstance(component, Permutation):
                expected = tuple(operands[0][position] for position in component.mapping)
            elif isinstance(component, Constant):
                width = component.output_type.unit_type.encoded_bit_size
                if width is None:
                    raise NotImplementedError(
                        "wordwise constants require a finite encoded unit_type"
                    )
                expected = tuple(
                    WordwiseXorDifference(width, WordwiseDifferenceKind.ZERO)
                    for _ in range(component.output_type.unit_count)
                )
            elif isinstance(component, LinearMap):
                width = component.output_type.unit_type.encoded_bit_size
                assert width is not None
                expected = tuple(
                    propagate_dense_wordwise_activity(selected, 1)[0]
                    if (
                        selected := tuple(
                            item for item, coefficient in zip(operands[0], row) if coefficient
                        )
                    )
                    else WordwiseXorDifference(width, WordwiseDifferenceKind.ZERO)
                    for row in component.matrix
                )
            else:
                return None
            if patterns[component.component_id] != expected:
                return None
        if self._decode_words(self._output, assignment) != semantic_output:
            return None
        return patterns

    def decode_characteristic(self, assignment):
        """Decode and independently recheck a complete wordwise witness."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        projected = {name: int(bool(assignment[name])) for name in self._formula.variables}
        if not self._formula.is_satisfied(projected):
            raise ValueError("invalid wordwise deterministic witness")
        patterns = self._evaluate(projected)
        if patterns is None:
            raise ValueError("wordwise witness violates independent graph propagation")
        trail = WordwiseDeterministicTruncatedCharacteristic(
            tuple((name, patterns[name]) for name in self.primitive.graph.input_arrays),
            self._decode_words(self._output, projected),
            tuple(
                (component.component_id, patterns[component.component_id])
                for component in self.primitive.graph.components
            ),
            tuple((name, projected[name]) for name in self._semantic_names),
        )
        if not self.check_characteristic(trail):
            raise ValueError("wordwise witness violates requested boundaries")
        return trail

    def check_characteristic(self, trail) -> bool:
        """Recheck graph propagation and all requested boundaries."""

        if self._formula is None:
            raise ValueError("build the formula before checking")
        assignment = dict(trail.semantic_assignment)
        if set(assignment) != set(self._semantic_names) or any(
            value not in (0, 1) for value in assignment.values()
        ):
            return False
        try:
            patterns = self._evaluate(assignment)
        except ValueError:
            return False
        if patterns is None:
            return False
        inputs = tuple((name, patterns[name]) for name in self.primitive.graph.input_arrays)
        output = self._decode_words(self._output, assignment)
        components = tuple(
            (component.component_id, patterns[component.component_id])
            for component in self.primitive.graph.components
        )
        return (
            trail.input_differences == inputs
            and trail.output_differences == output
            and trail.component_differences == components
            and all(
                dict(inputs)[name] == value for name, value in self.fixed_input_differences.items()
            )
            and (self.output_differences is None or output == self.output_differences)
            and all(
                all(item.kind is WordwiseDifferenceKind.ZERO for item in dict(inputs)[name])
                for name in self.zero_difference_inputs
            )
            and (
                self.nonzero_input is None
                or any(
                    item.kind is not WordwiseDifferenceKind.ZERO
                    for item in dict(inputs)[self.nonzero_input]
                )
            )
        )


class WordDeterministicTruncatedNativeXorSATModel(WordDeterministicTruncatedSATModel):
    """Use native XOR records for exact parity groups in truncated trails.

    The historical CryptoMiniSat wrapper emitted the same clauses as its
    ordinary-SAT parent and warned that no advantage was known. This explicit
    v5 alternative re-encodes only complete canonical parity groups; expanding
    every native record reconstructs the ordinary formula exactly.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordDeterministicTruncatedNativeXorSATModel(
        ...     ToySpeck(2), fixed_input_patterns={"key": "0" * 16}
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.native_xor_count, formula.expanded_cnf().clause_count)
        (48, 797)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordDeterministicTruncatedNativeXorSATModel",
        "deterministic_truncated_xor",
        "canonical parity groups as CryptoMiniSat native XOR records",
        "Each replaced parity group is verified against its complete ordinary-CNF expansion.",
    )

    def cnf_formula(self) -> NativeXorCNFFormula:
        """Return the complete truncated formula with native parity records."""

        formula = _native_xor_formula(super().cnf_formula())
        self._formula = formula
        return formula


@dataclass(frozen=True, slots=True)
class WordImpossibleSATTrail(_ImpossibleTerminalMixin, _ImpossiblePlotMixin):
    """One independently checked impossible-differential Word-graph witness.

    EXAMPLES::

        >>> zero = TruncatedXorDifference.parse("00")
        >>> characteristic = WordDeterministicTruncatedCharacteristic((), zero, (), ())
        >>> trail = WordImpossibleSATTrail(
        ...     characteristic, characteristic,
        ...     ImpossiblePropagationBoundary(
        ...         TruncatedXorDifference.parse("01"),
        ...         TruncatedXorDifference.parse("00"),
        ...     ),
        ...     (),
        ... )
        >>> trail.boundary.contradictory_positions
        (1,)

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The two middle patterns and their contradictory bit positions are shown together.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import ImpossiblePropagationBoundary, TruncatedXorDifference
        >>> b = ImpossiblePropagationBoundary(TruncatedXorDifference.parse('01?'), TruncatedXorDifference.parse('00?'))
        >>> result = WordImpossibleSATTrail(None, None, b, ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The two middle patterns and their contradictory bit positions are shown together.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import ImpossiblePropagationBoundary, TruncatedXorDifference
        >>> b = ImpossiblePropagationBoundary(TruncatedXorDifference.parse('01?'), TruncatedXorDifference.parse('00?'))
        >>> result = WordImpossibleSATTrail(None, None, b, ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    forward: WordDeterministicTruncatedCharacteristic
    backward: WordDeterministicTruncatedCharacteristic
    boundary: ImpossiblePropagationBoundary
    semantic_assignment: tuple[tuple[str, int], ...]
    middle_round: int | None = None
    forward_rounds: tuple[tuple[int, TruncatedXorDifference], ...] = ()
    backward_rounds: tuple[tuple[int, TruncatedXorDifference], ...] = ()


SpeckImpossibleSATTrail = WordImpossibleSATTrail


@dataclass(frozen=True, slots=True)
class AutomaticWordImpossibleSATResult(_ImpossibleTerminalMixin, _ImpossiblePlotMixin):
    """Outcome of deterministic split-round enumeration.

    EXAMPLES::

        >>> result = AutomaticWordImpossibleSATResult(None, None, (1, 2), "exhausted_unsat")
        >>> result.found
        False

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The report records attempted splits and termination; no witness is fabricated after UNSAT.

    EXAMPLES::

        >>> result = AutomaticWordImpossibleSATResult(None, None, (1, 2), 'exhausted_unsat')
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The report records attempted splits and termination; no witness is fabricated after UNSAT.

    EXAMPLES::

        >>> result = AutomaticWordImpossibleSATResult(None, None, (1, 2), 'exhausted_unsat')
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    middle_round: int | None
    trail: WordImpossibleSATTrail | None
    attempted_rounds: tuple[int, ...]
    termination: str

    @property
    def found(self) -> bool:
        """Return whether an independently decodable contradiction was found."""

        return self.trail is not None


class WordImpossibleSATModel:
    """Search an impossible differential across a reversible Word-graph split.

    The prefix propagates a plaintext difference forward. The suffix is sliced
    from the same primitive, inverted, and propagates an output difference
    backward. Their middle-state trits are joined by exact incompatibility
    indicators, at least one of which must identify opposite known bits.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = WordImpossibleSATModel(
        ...     Speck(number_of_rounds=3), middle_round=1,
        ...     active_input="plaintext", zero_difference_inputs=("key",),
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "truncated_incompatibility_exists" in formula.provenance)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordImpossibleSATModel",
        "impossible_xor_differential",
        "generic forward/backward deterministic-truncated Word-graph composition",
        "The whole-graph assembly composes reviewed encodings without a literature claim.",
    )

    def __init__(
        self,
        primitive,
        middle_round: int,
        *,
        active_input: str,
        zero_difference_inputs: tuple[str, ...] = (),
        input_pattern=None,
        output_pattern=None,
    ) -> None:
        selected = primitive.graph.input_arrays.get(active_input)
        if selected is None or not isinstance(
            selected.array_type.unit_type, (Bit, Word, BinaryExtensionField)
        ):
            raise ValueError("active_input must name a Bit/Word/binary-field primitive input")
        if not isinstance(zero_difference_inputs, tuple) or any(
            name == active_input or name not in primitive.graph.input_arrays
            for name in zero_difference_inputs
        ):
            raise ValueError("zero_difference_inputs must name other primitive inputs")
        if not isinstance(middle_round, int) or isinstance(middle_round, bool):
            raise TypeError("middle_round must be an integer")
        if not 1 <= middle_round < len(primitive.graph.rounds):
            raise ValueError("middle_round must be inside the primitive")
        self.primitive = primitive
        self.middle_round = middle_round
        self.active_input = active_input
        self.zero_difference_inputs = zero_difference_inputs
        from claasp.representations.constraints.sat._impossible_observations import _round_labels

        prefix_slice = slice_rounds(primitive, 0, middle_round - 1)
        suffix_slice = slice_rounds(primitive, middle_round, len(primitive.graph.rounds) - 1)
        prefix, suffix = prefix_slice.primitive, suffix_slice.primitive
        self._forward_round_labels = _round_labels(
            primitive, prefix_slice, start=0, stop=middle_round
        )
        self._backward_round_labels = _round_labels(
            primitive, suffix_slice, start=middle_round, stop=len(primitive.graph.rounds)
        )
        inverse = invert_primitive(
            suffix,
            recover_input="state",
            retained_inputs=tuple(
                name for name in zero_difference_inputs if name in suffix.graph.input_arrays
            ),
        ).primitive
        zero_patterns = {
            name: "0"
            * (
                primitive.graph.input_arrays[name].array_type.unit_count
                * _truncated_width(primitive.graph.input_arrays[name].array_type)
            )
            for name in zero_difference_inputs
        }
        forward_patterns = {
            name: value
            for name, value in zero_patterns.items()
            if name in prefix.graph.input_arrays
        }
        if input_pattern is not None:
            forward_patterns[active_input] = input_pattern
        self.forward_model = WordDeterministicTruncatedSATModel(
            prefix,
            fixed_input_patterns=forward_patterns,
            nonzero_input=active_input,
        )
        self.backward_model = WordDeterministicTruncatedSATModel(
            inverse,
            fixed_input_patterns={
                **{
                    name: value
                    for name, value in zero_patterns.items()
                    if name in inverse.graph.input_arrays
                },
                **({"output": output_pattern} if output_pattern is not None else {}),
            },
            nonzero_input="output",
        )
        self._formula: CNFFormula | None = None
        self._forward_map: dict[str, str] = {}
        self._backward_map: dict[str, str] = {}
        self._boundary_map: dict[str, str] = {}

    def cnf_formula(self) -> CNFFormula:
        """Return the composed forward, backward, and contradiction formula."""

        forward = self.forward_model.cnf_formula()
        backward = self.backward_model.cnf_formula()
        variables: list[str] = []
        clauses: list[tuple[int, ...]] = []
        provenance: list[str] = []
        indices: dict[str, int] = {}

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def append_formula(formula, prefix):
            mapping = {name: allocate(prefix + name) for name in formula.variables}
            local = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            clauses.extend(
                tuple(local[abs(literal)] * (1 if literal > 0 else -1) for literal in clause)
                for clause in formula.clauses
            )
            provenance.extend(formula.provenance)
            return mapping

        self._forward_map = append_formula(forward, "forward__")
        self._backward_map = append_formula(backward, "backward__")
        boundary_model = ImpossibleBoundarySATModel(len(self.forward_model._output))
        boundary = boundary_model.cnf_formula()
        mapped = {}
        for bit in range(boundary_model.width):
            for field_number, field in enumerate(("unknown", "value")):
                mapped[f"forward_{bit}_{field}"] = self._forward_map[
                    self.forward_model._output[bit][field_number]
                ]
                mapped[f"backward_{bit}_{field}"] = self._backward_map[
                    self.backward_model._output[bit][field_number]
                ]
        for name in boundary.variables:
            mapped.setdefault(name, allocate("boundary__" + name))
        local = {
            position: indices[mapped[name]] for position, name in enumerate(boundary.variables, 1)
        }
        clauses.extend(
            tuple(local[abs(literal)] * (1 if literal > 0 else -1) for literal in clause)
            for clause in boundary.clauses
        )
        provenance.extend(boundary.provenance)
        self._boundary_map = mapped
        self._formula = CNFFormula(
            tuple(variables),
            tuple(clauses),
            tuple(provenance),
            forward.constraint_models
            + backward.constraint_models
            + boundary.constraint_models
            + (ConstraintModelApplication(self.model_provenance),),
        )
        return self._formula

    def decode_trail(self, assignment) -> WordImpossibleSATTrail:
        """Decode and independently validate a complete SAT assignment."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid impossible-differential SAT witness")
        forward_assignment = {
            name: assignment[mapped] for name, mapped in self._forward_map.items()
        }
        backward_assignment = {
            name: assignment[mapped] for name, mapped in self._backward_map.items()
        }
        boundary_assignment = {
            name: assignment[mapped] for name, mapped in self._boundary_map.items()
        }
        forward = self.forward_model.decode_characteristic(forward_assignment)
        backward = self.backward_model.decode_characteristic(backward_assignment)
        boundary = ImpossibleBoundarySATModel(len(forward.output_pattern.bits)).decode_boundary(
            boundary_assignment
        )
        expected = ImpossiblePropagationBoundary(forward.output_pattern, backward.output_pattern)
        if boundary != expected or not boundary.is_impossible:
            raise ValueError("decoded directional trails do not form an impossible boundary")
        from claasp.representations.constraints.sat._impossible_observations import _decode_rounds

        forward_assignment = {
            name: assignment[mapped] for name, mapped in self._forward_map.items()
        }
        backward_assignment = {
            name: assignment[mapped] for name, mapped in self._backward_map.items()
        }
        return WordImpossibleSATTrail(
            forward,
            backward,
            boundary,
            tuple((name, int(bool(assignment[name]))) for name in self._formula.variables),
            self.middle_round,
            _decode_rounds(
                self.forward_model, forward_assignment, self._forward_round_labels, wordwise=False
            ),
            _decode_rounds(
                self.backward_model,
                backward_assignment,
                self._backward_round_labels,
                inverse=True,
                wordwise=False,
            ),
        )


def find_word_impossible_sat(
    primitive,
    solver,
    *,
    active_input: str,
    zero_difference_inputs: tuple[str, ...] = (),
    input_pattern=None,
    output_pattern=None,
    split_order=None,
) -> AutomaticWordImpossibleSATResult:
    """Enumerate internal round splits and return the first decoded witness.

    The order is explicit and deterministic; by default shorter forward
    prefixes are attempted first. A solver timeout or unknown result stops the
    search rather than being misreported as exhaustion.

    EXAMPLES::

        >>> from claasp.drivers.solvers import MinisatSolver
        >>> from claasp.primitives import Speck
        >>> result = find_word_impossible_sat(  # doctest: +SKIP
        ...     Speck(number_of_rounds=3), MinisatSolver(timeout_seconds=30),
        ...     active_input="plaintext", zero_difference_inputs=("key",),
        ... )
        >>> (result.found, result.middle_round)  # doctest: +SKIP
        (True, 1)
    """

    from claasp.drivers.solvers import SatStatus

    available = tuple(range(1, len(primitive.graph.rounds)))
    rounds = available if split_order is None else tuple(split_order)
    if len(rounds) != len(set(rounds)) or any(
        round_number not in available for round_number in rounds
    ):
        raise ValueError("split_order must contain unique internal round numbers")
    attempted = []
    for middle_round in rounds:
        attempted.append(middle_round)
        model = WordImpossibleSATModel(
            primitive,
            middle_round,
            active_input=active_input,
            zero_difference_inputs=zero_difference_inputs,
            input_pattern=input_pattern,
            output_pattern=output_pattern,
        )
        solved = solver.solve(model.cnf_formula())
        if solved.status is SatStatus.SATISFIABLE:
            if solved.assignment is None:
                raise RuntimeError("SAT solver omitted the satisfying assignment")
            return AutomaticWordImpossibleSATResult(
                middle_round,
                model.decode_trail(solved.assignment),
                tuple(attempted),
                "satisfiable",
            )
        if solved.status is not SatStatus.UNSATISFIABLE:
            return AutomaticWordImpossibleSATResult(
                None, None, tuple(attempted), solved.status.value
            )
    return AutomaticWordImpossibleSATResult(None, None, tuple(attempted), "exhausted_unsat")


@dataclass(frozen=True, slots=True)
class WordwiseImpossibleMiddle:
    """The selected contradictory word positions at a four-state boundary.

    EXAMPLES::

        >>> middle = WordwiseImpossibleMiddle((2, 0), (0, 0), (0,))
        >>> middle.contradictory_positions
        (0,)
    """

    forward_states: tuple[int, ...]
    backward_states: tuple[int, ...]
    contradictory_positions: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class WordwiseImpossibleSATTrail(_ImpossibleTerminalMixin, _ImpossiblePlotMixin):
    """Two independently checked wordwise graphs joined by a contradiction.

    EXAMPLES::

        >>> WordwiseImpossibleMiddle((0,), (2,), (0,)).contradictory_positions
        (0,)

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Contradictions use the retained wordwise model evidence; unknown is a separate category.

    EXAMPLES::

        >>> result = WordwiseImpossibleSATTrail(None, None, WordwiseImpossibleMiddle((2, 3), (0, 3), (0,)), ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Contradictions use the retained wordwise model evidence; unknown is a separate category.

    EXAMPLES::

        >>> result = WordwiseImpossibleSATTrail(None, None, WordwiseImpossibleMiddle((2, 3), (0, 3), (0,)), ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    forward: WordwiseDeterministicTruncatedCharacteristic
    backward: WordwiseDeterministicTruncatedCharacteristic
    middle: WordwiseImpossibleMiddle
    semantic_assignment: tuple[tuple[str, int], ...]
    middle_round: int | None = None
    forward_rounds: tuple[tuple[int, tuple[WordwiseXorDifference, ...]], ...] = ()
    backward_rounds: tuple[tuple[int, tuple[WordwiseXorDifference, ...]], ...] = ()


class WordwiseImpossibleSATModel:
    """Compose four-state forward/backward graphs at an impossible middle.

    Exactly one selector chooses one of the legacy incompatible state pairs
    ``(0,1)``, ``(0,2)``, ``(1,0)``, or ``(2,0)``. State 3 remains unknown
    and never proves a contradiction.

    EXAMPLES::

        >>> from claasp.primitives import ToyAES
        >>> model = WordwiseImpossibleSATModel(
        ...     ToyAES(number_of_rounds=2, word_size=4, state_size=2), 1,
        ...     active_input="plaintext", zero_difference_inputs=("key",),
        ... )
        >>> "wordwise_contradiction_exists" in model.cnf_formula().provenance
        True
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordwiseImpossibleSATModel",
        "wordwise_impossible_xor_differential",
        "forward/backward four-state graph composition with legacy incompatibility pairs",
        "The assembly composes recovered abstract relations without claiming a concrete differential proof.",
    )
    _INCOMPATIBLE = ((0, 1), (0, 2), (1, 0), (2, 0))

    def __init__(
        self,
        primitive,
        middle_round: int,
        *,
        active_input: str,
        zero_difference_inputs: tuple[str, ...] = (),
        input_differences=None,
        output_differences=None,
    ) -> None:
        if active_input not in primitive.graph.input_arrays:
            raise ValueError("active_input must name a primitive input")
        if not isinstance(zero_difference_inputs, tuple) or any(
            name == active_input or name not in primitive.graph.input_arrays
            for name in zero_difference_inputs
        ):
            raise ValueError("zero_difference_inputs must name other primitive inputs")
        if not isinstance(middle_round, int) or isinstance(middle_round, bool):
            raise TypeError("middle_round must be an integer")
        if not 1 <= middle_round < len(primitive.graph.rounds):
            raise ValueError("middle_round must be inside the primitive")
        self.primitive = primitive
        self.middle_round = middle_round
        self.active_input = active_input
        self.zero_difference_inputs = zero_difference_inputs
        from claasp.representations.constraints.sat._impossible_observations import _round_labels

        prefix_slice = slice_rounds(primitive, 0, middle_round - 1)
        suffix_slice = slice_rounds(primitive, middle_round, len(primitive.graph.rounds) - 1)
        prefix, suffix = prefix_slice.primitive, suffix_slice.primitive
        self._forward_round_labels = _round_labels(
            primitive, prefix_slice, start=0, stop=middle_round
        )
        self._backward_round_labels = _round_labels(
            primitive, suffix_slice, start=middle_round, stop=len(primitive.graph.rounds)
        )
        inverse = invert_primitive(
            suffix,
            recover_input="state",
            retained_inputs=tuple(
                name for name in zero_difference_inputs if name in suffix.graph.input_arrays
            ),
        ).primitive

        def zeros(unit_array):
            width = unit_array.array_type.unit_type.encoded_bit_size
            if width is None:
                raise NotImplementedError("wordwise impossible search requires finite domains")
            return tuple(
                WordwiseXorDifference(width, WordwiseDifferenceKind.ZERO)
                for _ in range(unit_array.array_type.unit_count)
            )

        forward_fixed = {
            name: zeros(primitive.graph.input_arrays[name])
            for name in zero_difference_inputs
            if name in prefix.graph.input_arrays
        }
        if input_differences is not None:
            forward_fixed[active_input] = input_differences
        backward_fixed = {
            name: zeros(inverse.graph.input_arrays[name])
            for name in zero_difference_inputs
            if name in inverse.graph.input_arrays
        }
        if output_differences is not None:
            backward_fixed["output"] = output_differences
        self.forward_model = WordwiseDeterministicTruncatedSATModel(
            prefix,
            fixed_input_differences=forward_fixed,
            nonzero_input=active_input,
        )
        self.backward_model = WordwiseDeterministicTruncatedSATModel(
            inverse,
            fixed_input_differences=backward_fixed,
            nonzero_input="output",
        )
        self._formula: CNFFormula | None = None
        self._forward_map: dict[str, str] = {}
        self._backward_map: dict[str, str] = {}
        self._selectors: tuple[tuple[str, int, int, int], ...] = ()

    def cnf_formula(self) -> CNFFormula:
        """Return both directional graphs and one middle contradiction."""

        forward = self.forward_model.cnf_formula()
        backward = self.backward_model.cnf_formula()
        if len(self.forward_model._output) != len(self.backward_model._output):
            raise ValueError("forward and backward wordwise boundaries must align")
        variables: list[str] = []
        clauses: list[tuple[int, ...]] = []
        provenance: list[str] = []
        indices: dict[str, int] = {}

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def append_formula(formula, prefix):
            mapping = {name: allocate(prefix + name) for name in formula.variables}
            local = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            clauses.extend(
                tuple(local[abs(literal)] * (1 if literal > 0 else -1) for literal in clause)
                for clause in formula.clauses
            )
            provenance.extend(formula.provenance)
            return mapping

        self._forward_map = append_formula(forward, "forward__")
        self._backward_map = append_formula(backward, "backward__")
        selectors = []
        for position, (forward_word, backward_word) in enumerate(
            zip(self.forward_model._output, self.backward_model._output)
        ):
            for forward_state, backward_state in self._INCOMPATIBLE:
                name = allocate(f"middle_pair_{position}_{forward_state}_{backward_state}")
                selectors.append((name, position, forward_state, backward_state))
                forward_name = self._forward_map[forward_word[0][forward_state]]
                backward_name = self._backward_map[backward_word[0][backward_state]]
                clauses.extend(
                    (
                        (-indices[name], indices[forward_name]),
                        (-indices[name], indices[backward_name]),
                    )
                )
                provenance.extend(("wordwise_incompatible_pair",) * 2)
        clauses.append(tuple(indices[name] for name, *_ in selectors))
        provenance.append("wordwise_contradiction_exists")
        for left, right in combinations((name for name, *_ in selectors), 2):
            clauses.append((-indices[left], -indices[right]))
            provenance.append("wordwise_single_contradiction")
        self._selectors = tuple(selectors)
        self._formula = CNFFormula(
            tuple(variables),
            tuple(clauses),
            tuple(provenance),
            forward.constraint_models
            + backward.constraint_models
            + (ConstraintModelApplication(self.model_provenance),),
        )
        return self._formula

    def decode_trail(self, assignment) -> WordwiseImpossibleSATTrail:
        """Decode both directions and independently verify the selected pair."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid wordwise impossible witness")
        forward = self.forward_model.decode_characteristic(
            {name: assignment[mapped] for name, mapped in self._forward_map.items()}
        )
        backward = self.backward_model.decode_characteristic(
            {name: assignment[mapped] for name, mapped in self._backward_map.items()}
        )
        forward_states = tuple(item.kind.value for item in forward.output_differences)
        backward_states = tuple(item.kind.value for item in backward.output_differences)
        selected = tuple(
            (position, forward_state, backward_state)
            for name, position, forward_state, backward_state in self._selectors
            if assignment[name]
        )
        if len(selected) != 1:
            raise ValueError("wordwise impossible witness must select one contradiction")
        position, forward_state, backward_state = selected[0]
        if (
            forward_states[position] != forward_state
            or backward_states[position] != backward_state
            or (forward_state, backward_state) not in self._INCOMPATIBLE
        ):
            raise ValueError("selected wordwise middle pair is not contradictory")
        from claasp.representations.constraints.sat._impossible_observations import _decode_rounds

        forward_assignment = {
            name: assignment[mapped] for name, mapped in self._forward_map.items()
        }
        backward_assignment = {
            name: assignment[mapped] for name, mapped in self._backward_map.items()
        }
        return WordwiseImpossibleSATTrail(
            forward,
            backward,
            WordwiseImpossibleMiddle(forward_states, backward_states, (position,)),
            tuple((name, int(bool(assignment[name]))) for name in self._formula.variables),
            self.middle_round,
            _decode_rounds(
                self.forward_model, forward_assignment, self._forward_round_labels, wordwise=True
            ),
            _decode_rounds(
                self.backward_model,
                backward_assignment,
                self._backward_round_labels,
                inverse=True,
                wordwise=True,
            ),
        )


@dataclass(frozen=True, slots=True)
class WindowedProbabilisticTruncatedModularAddTransition:
    """Decoded transition produced by the recovered window formulation.

    EXAMPLES::

        >>> transition = WindowedProbabilisticTruncatedModularAddTransition(
        ...     TruncatedXorDifference.parse("01"),
        ...     TruncatedXorDifference.parse("00"),
        ...     TruncatedXorDifference.parse("01"),
        ...     100,
        ... )
        >>> transition.weight
        1.0
    """

    left: TruncatedXorDifference
    right: TruncatedXorDifference
    output: TruncatedXorDifference
    scaled_weight: int

    @property
    def weight(self) -> float:
        """Return the base-two probability weight."""

        return self.scaled_weight / 100


@dataclass(frozen=True, slots=True)
class WindowedProbabilisticTruncatedTrail(_TerminalMixin, _PlotMixin):
    """A decoded trail using recovered look-ahead-window additions.

    EXAMPLES::

        >>> empty = WindowedProbabilisticTruncatedTrail(
        ...     TruncatedXorDifference.parse("00"),
        ...     TruncatedXorDifference.parse("00"),
        ...     (),
        ... )
        >>> (empty.scaled_weight, empty.weight)
        (0, 0.0)

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Legacy fixed-point transition costs are converted to bits and labelled as model estimates.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse('01?')
        >>> result = WindowedProbabilisticTruncatedTrail(p, p, ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Legacy fixed-point transition costs are converted to bits and labelled as model estimates.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse('01?')
        >>> result = WindowedProbabilisticTruncatedTrail(p, p, ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    input_pattern: TruncatedXorDifference
    output_pattern: TruncatedXorDifference
    transitions: tuple[WindowedProbabilisticTruncatedModularAddTransition, ...]

    @property
    def scaled_weight(self) -> int:
        """Return the sum of the historical fixed-point transition costs."""

        return sum(transition.scaled_weight for transition in self.transitions)

    @property
    def weight(self) -> float:
        """Return the base-two probability weight."""

        return self.scaled_weight / 100


_CANONICAL_SYMBOLS = ((0, 0), (0, 1), (1, 0))


class _TruncatedPairFormula:
    """Collect canonical truncated pairs and clauses; canonical clauses lead the formula."""

    def __init__(self):
        self.variables: list[str] = []
        self.indices: dict[str, int] = {}
        self.clauses: list[tuple[int, ...]] = []
        self.provenance: list[str] = []
        self.canonical: list[tuple[int, ...]] = []
        self.zero_pair: tuple[str, str] | None = None

    def allocate(self, name):
        if name not in self.indices:
            self.variables.append(name)
            self.indices[name] = len(self.variables)
        return name

    def add(self, literals, label):
        self.clauses.append(tuple(literals))
        self.provenance.append(label)

    def new_pair(self, prefix):
        pair = (self.allocate(f"{prefix}_unknown"), self.allocate(f"{prefix}_value"))
        self.canonical.append((-self.indices[pair[0]], -self.indices[pair[1]]))
        return pair

    def materialize(self, pair):
        """Return ``pair``, or the shared known-zero pair for a zero difference."""
        if pair is not None:
            return pair
        if self.zero_pair is None:
            self.zero_pair = (self.allocate("zero_unknown"), self.allocate("zero_value"))
            for name in self.zero_pair:
                self.add((-self.indices[name],), "truncated_zero")
        return self.zero_pair

    def formula(self, applications):
        return CNFFormula(
            tuple(self.variables),
            (*self.canonical, *self.clauses),
            ("truncated_canonical_unknown",) * len(self.canonical) + tuple(self.provenance),
            applications,
        )


def _fix_truncated_boundary(pairs, pattern, indices, add, side):
    """Fix each canonical pair of one boundary to its pattern symbol, if any."""

    if pattern is None:
        return
    for pair, bit in zip(pairs, pattern.bits):
        encoded = (1, 0) if bit is TruncatedBit.UNKNOWN else (0, int(bit.value))
        for name, value in zip(pair, encoded):
            add(((indices[name] if value else -indices[name]),), f"fixed_probabilistic_{side}")


def _excluding_clause(assignments, indices):
    """Return the clause forbidding every pair taking its encoded value."""

    return tuple(
        -indices[name] if bit else indices[name]
        for pair, encoded in assignments
        for name, bit in zip(pair, encoded)
    )


class WordProbabilisticTruncatedSATModel:
    """Compose counter-based probabilistic truncated additions over any Word graph.

    Every active bit is a canonical ``(unknown, value)`` pair. Wiring aliases
    pairs, XOR uses the canonical three-valued relation, and each modular
    addition word reuses :class:`ProbabilisticTruncatedModularAddSATModel`.
    ``input_pattern`` applies to ``active_input`` (the first public input by
    default); every other input and every constant has zero difference.
    Decoding rechecks every addition with its local model and recomputes every
    other component with the deterministic truncated rules.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = WordProbabilisticTruncatedSATModel(
        ...     Speck(number_of_rounds=2),
        ...     "00000000011111001110000000000000",
        ...     "???????????????1???????????????1",
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 900, formula.clause_count > 200000)
        (True, True)
    """

    model_provenance = _unaudited_model(
        ConstraintBackend.SAT,
        "WordProbabilisticTruncatedSATModel",
        "probabilistic_truncated_xor",
        "counter-based partial additions composed over any Word graph in ordinary CNF",
        "The composed additions use the unresolved legacy counter recurrence and scaled costs.",
    )
    _addition_model_type: type[Any] = ProbabilisticTruncatedModularAddSATModel
    _trail_type: type[Any] = ProbabilisticTruncatedTrail
    _witness_error = "invalid probabilistic truncated SAT witness"

    def __init__(
        self,
        primitive,
        input_pattern,
        output_pattern,
        *,
        maximum_scaled_weight=None,
        active_input=None,
    ) -> None:
        graph = primitive.graph
        if active_input is None:
            active_input = next(
                (name for name in graph.input_arrays if name not in graph.secret_inputs), None
            )
        if active_input not in graph.input_arrays:
            raise ValueError("active_input must name a primitive input")
        self.primitive = primitive
        self.active_input = active_input
        self._input_width = graph.input_arrays[active_input].array_type.encoded_bit_size
        self._output_width = graph.output.array_type.encoded_bit_size
        self.input_pattern = self._coerce(input_pattern, self._input_width)
        self.output_pattern = self._coerce(output_pattern, self._output_width)
        if maximum_scaled_weight is not None and (
            not isinstance(maximum_scaled_weight, int)
            or isinstance(maximum_scaled_weight, bool)
            or maximum_scaled_weight < 0
        ):
            raise ValueError("maximum_scaled_weight must be a nonnegative integer")
        self.maximum_scaled_weight = maximum_scaled_weight
        self._formula: CNFFormula | None = None
        self._additions: list[tuple[Any, int, Any, dict[str, str]]] = []
        self._pending_costs: list[tuple[dict[str, str], int, str]] = []
        self._pairs: dict[tuple[str, int], tuple[str, str]] = {}
        self._active: set[str] = set()
        self.input_pairs: tuple[tuple[str, str], ...] = ()
        self.output_pairs: tuple[tuple[str, str], ...] = ()

    @staticmethod
    def _coerce(pattern, width):
        if pattern is None:
            return None
        if isinstance(pattern, str):
            pattern = TruncatedXorDifference.parse(pattern)
        if not isinstance(pattern, TruncatedXorDifference):
            raise TypeError("boundaries must be strings or TruncatedXorDifference values")
        if len(pattern.bits) != width:
            raise ValueError(f"boundaries must contain {width} bits")
        return pattern

    def cnf_formula(self) -> CNFFormula:
        """Return the boundaries and every probabilistic component relation in CNF."""

        from claasp.semantics.cryptanalysis.truncated_graph import active_components

        graph = self.primitive.graph
        builder = _TruncatedPairFormula()
        allocate, indices, add = builder.allocate, builder.indices, builder.add
        new_pair, materialize = builder.new_pair, builder.materialize
        pairs = {
            (self.active_input, bit): new_pair(f"{self.active_input}_{bit}")
            for bit in range(self._input_width)
        }
        applications: list[ConstraintModelApplication] = []
        weighted_costs: list[str] = []
        self._additions = []
        self._pending_costs = []
        active = active_components(self.primitive, self.active_input)
        self._active = active
        for component in graph.components:
            if component.component_id not in active:
                continue
            operands = [
                [pairs.get(ref) for ref in graph.selection_bit_sources(selection)]
                for selection in component.inputs
            ]
            outputs = self._component(
                component,
                operands,
                materialize,
                new_pair,
                allocate,
                indices,
                add,
                applications,
                weighted_costs,
            )
            for position, pair in enumerate(outputs):
                if pair is not None:
                    pairs[component.component_id, position] = pair
        self._flush_costs(weighted_costs, allocate, indices, add)
        self.input_pairs = tuple(pairs[self.active_input, bit] for bit in range(self._input_width))
        self.output_pairs = tuple(
            materialize(pairs.get(ref)) for ref in graph.selection_bit_sources(graph.output)
        )
        self._pairs = pairs
        _fix_truncated_boundary(self.input_pairs, self.input_pattern, indices, add, "input")
        _fix_truncated_boundary(self.output_pairs, self.output_pattern, indices, add, "output")
        add(
            (indices[name] for pair in self.input_pairs for name in pair),
            "probabilistic_nonzero_input",
        )
        if self.maximum_scaled_weight is not None:
            _at_most(
                weighted_costs,
                self.maximum_scaled_weight,
                allocate,
                indices,
                add,
                "__probabilistic_weight",
            )
        self._formula = builder.formula(
            tuple(applications) + (ConstraintModelApplication(self.model_provenance),)
        )
        return self._formula

    def _component(
        self,
        component,
        operands,
        materialize,
        new_pair,
        allocate,
        indices,
        add,
        applications,
        costs,
    ):
        """Return output pairs for one component; ``None`` marks a known-zero difference."""
        from claasp.semantics.cryptanalysis.truncated_graph import propagate_component

        identifier = component.component_id
        if isinstance(component, Constant):
            size = component.output_type.encoded_bit_size
            if size is None:
                raise NotImplementedError(f"constant {identifier} has no finite bit encoding")
            return [None] * size
        if isinstance(component, (Identity, BitwiseNot, Permutation, Rotate, Shift)):
            moved = propagate_component(component, operands)
            return [None if pair is TruncatedBit.ZERO else pair for pair in moved]
        if isinstance(component, Xor) or (
            isinstance(component, Add)
            and isinstance(component.output_type.unit_type, (Bit, BinaryExtensionField))
        ):
            return self._xor_fold(identifier, operands, new_pair, indices, add)
        if isinstance(component, ModularAdd) and component.modulus is None and len(operands) == 2:
            operands = [[materialize(pair) for pair in operand] for operand in operands]
            return self._addition(
                component, operands, new_pair, allocate, indices, add, applications, costs
            )
        raise NotImplementedError(
            "probabilistic truncated propagation has no rule for "
            f"{type(component).__name__} component {identifier}"
        )

    def _xor_fold(self, identifier, operands, new_pair, indices, add):
        """Fold XOR operands pairwise; a known-zero operand bit aliases the other."""

        result = operands[0]
        for number, operand in enumerate(operands[1:], 1):
            prefix = identifier if number == len(operands) - 1 else f"{identifier}__xor_{number}"
            folded = []
            for bit, (left, right) in enumerate(zip(result, operand)):
                if left is None or right is None:
                    folded.append(right if left is None else left)
                    continue
                output = new_pair(f"{prefix}_{bit}")
                self._xor_relation(left, right, output, indices, add)
                folded.append(output)
            result = folded
        return result

    @staticmethod
    def _xor_relation(left, right, output, indices, add):
        for left_value in _CANONICAL_SYMBOLS:
            for right_value in _CANONICAL_SYMBOLS:
                expected = (
                    (1, 0)
                    if (1, 0) in (left_value, right_value)
                    else (0, left_value[1] ^ right_value[1])
                )
                for candidate in _CANONICAL_SYMBOLS:
                    if candidate != expected:
                        add(
                            _excluding_clause(
                                ((left, left_value), (right, right_value), (output, candidate)),
                                indices,
                            ),
                            "probabilistic_truncated_xor",
                        )

    def _addition(self, component, operands, new_pair, allocate, indices, add, applications, costs):
        self._flush_costs(costs, allocate, indices, add)
        width = component.output_type.unit_type.encoded_bit_size
        outputs = []
        for unit in range(component.output_type.unit_count):
            local_model = self._addition_model_type(width)
            local = local_model.cnf_formula()
            tag = f"{component.component_id}_{unit}"
            mapping = {}
            for bit in range(width):
                position = unit * width + bit
                output = new_pair(f"{component.component_id}_{position}")
                outputs.append(output)
                for field_number, field in enumerate(("unknown", "value")):
                    mapping[f"left_{bit}_{field}"] = operands[0][position][field_number]
                    mapping[f"right_{bit}_{field}"] = operands[1][position][field_number]
                    mapping[f"output_{bit}_{field}"] = output[field_number]
            for name in local.variables:
                mapping.setdefault(name, allocate(f"{tag}__{name}"))
            local_indices = {
                position: indices[mapping[name]] for position, name in enumerate(local.variables, 1)
            }
            for clause, label in zip(local.clauses, local.provenance):
                add(
                    tuple(
                        local_indices[abs(literal)] * (1 if literal > 0 else -1)
                        for literal in clause
                    ),
                    label,
                )
            applications.extend(local.constraint_models)
            self._additions.append((component, unit, local_model, mapping))
        # Each word's cost clauses follow the next relations, as in the legacy encoding.
        self._pending_costs = [
            (mapping, width, f"{component.component_id}_{unit}")
            for _, unit, _, mapping in self._additions[-component.output_type.unit_count :]
        ]
        return outputs

    def _flush_costs(self, costs, allocate, indices, add):
        for mapping, width, tag in self._pending_costs:
            costs.extend(self._weighted_cost_names(mapping, width, tag, allocate, indices, add))
        self._pending_costs = []

    def _weighted_cost_names(self, mapping, width, _tag, _allocate, _indices, _add):
        return (
            mapping[f"cost_{bit}_{cost}"]
            for bit in range(width)
            for cost in (4, 9, 19, 41, 100)
            for _ in range(cost)
        )

    def _transition(self, local_model, local_assignment):
        return local_model.decode_transition(local_assignment)

    def decode_trail(self, assignment):
        """Decode and independently recheck every component and boundary."""

        from claasp.semantics.cryptanalysis.truncated_graph import propagate_component

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError(self._witness_error)
        graph = self.primitive.graph
        decoded = {
            ref: _truncated_pattern((pair,), assignment).bits[0]
            for ref, pair in self._pairs.items()
        }
        additions: dict[str, list[tuple[int, Any, dict[str, str]]]] = {}
        for component, unit, local_model, mapping in self._additions:
            additions.setdefault(component.component_id, []).append((unit, local_model, mapping))
        bits = {
            (self.active_input, b): decoded[self.active_input, b] for b in range(self._input_width)
        }
        transitions: list[Any] = []
        for component in graph.components:
            identifier = component.component_id
            if identifier not in self._active:
                continue
            operands = [
                [bits.get(ref, TruncatedBit.ZERO) for ref in graph.selection_bit_sources(selection)]
                for selection in component.inputs
            ]
            if identifier in additions:
                output = self._decode_addition(
                    component, operands, additions[identifier], assignment, transitions
                )
            else:
                output = propagate_component(component, operands)
            for position, bit in enumerate(output):
                if decoded.get((identifier, position), TruncatedBit.ZERO) is not bit:
                    raise ValueError(f"probabilistic trail violates component {identifier}")
                bits[identifier, position] = bit
        return self._checked_trail(bits, transitions)

    def _decode_addition(self, component, operands, units, assignment, transitions):
        """Decode one addition's words and check the wiring into each of them."""

        width = component.output_type.unit_type.encoded_bit_size
        output = []
        for unit, local_model, mapping in units:
            local = {name: assignment[mapped] for name, mapped in mapping.items()}
            transition = self._transition(local_model, local)
            span = slice(unit * width, (unit + 1) * width)
            if (
                list(transition.left.bits) != operands[0][span]
                or list(transition.right.bits) != operands[1][span]
            ):
                raise ValueError(
                    f"probabilistic trail violates the wiring into {component.component_id}"
                )
            transitions.append(transition)
            output.extend(transition.output.bits)
        return output

    def _checked_trail(self, bits, transitions):
        """Build the decoded trail and recheck both fixed boundaries."""

        graph = self.primitive.graph
        trail = self._trail_type(
            TruncatedXorDifference(
                tuple(bits[self.active_input, b] for b in range(self._input_width))
            ),
            TruncatedXorDifference(
                tuple(
                    bits.get(ref, TruncatedBit.ZERO)
                    for ref in graph.selection_bit_sources(graph.output)
                )
            ),
            tuple(transitions),
        )
        if self.input_pattern is not None and trail.input_pattern != self.input_pattern:
            raise ValueError("decoded probabilistic trail changed its input boundary")
        if self.output_pattern is not None and trail.output_pattern != self.output_pattern:
            raise ValueError("decoded probabilistic trail changed its output boundary")
        return trail


class WordWindowedProbabilisticTruncatedSATModel(WordProbabilisticTruncatedSATModel):
    """Compose recovered look-ahead-window additions over any Word graph.

    This formulation keeps the same graph wiring, boundaries, and scaled-weight
    interface as :class:`WordProbabilisticTruncatedSATModel`, making the two
    encodings directly comparable without changing the selected SAT solver.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = WordWindowedProbabilisticTruncatedSATModel(
        ...     Speck(number_of_rounds=2),
        ...     "00000000011111001110000000000000",
        ...     "???????????????1???????????????1",
        ...     maximum_scaled_weight=100,
        ... )
        >>> formula = model.cnf_formula()
        >>> formula.clause_count < 1200000
        True
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordWindowedProbabilisticTruncatedSATModel",
        "windowed_probabilistic_truncated_xor",
        "recovered look-ahead-window additions composed over any Word graph in ordinary CNF",
        "Direct graph wiring; nested modular-add applications retain the unresolved source status.",
    )
    _addition_model_type = ModularAddWindowedProbabilisticTruncatedSATModel
    _trail_type = WindowedProbabilisticTruncatedTrail
    _witness_error = "invalid windowed probabilistic truncated SAT witness"

    def _weighted_cost_names(self, mapping, width, tag, allocate, indices, add):
        weighted: list[str] = []
        weights = (0, 4, 9, 19, 41, 100)
        for bit in range(width):
            selectors = []
            for code, weight in enumerate(weights):
                selector = allocate(f"{tag}__weight_{bit}_{weight}")
                selectors.append(selector)
                desired = tuple(
                    indices[mapping[f"weight_{field}_{bit}"]] * (1 if code & mask else -1)
                    for field, mask in (("p", 4), ("q", 2), ("r", 1))
                )
                for literal in desired:
                    add(
                        (-indices[selector], literal),
                        "windowed_probabilistic_truncated_weight_selector",
                    )
                add(
                    (indices[selector], *(-literal for literal in desired)),
                    "windowed_probabilistic_truncated_weight_selector",
                )
                weighted.extend(selector for _ in range(weight))
            add(
                (indices[selector] for selector in selectors),
                "windowed_probabilistic_truncated_weight_code",
            )
        return weighted

    def _transition(self, local_model, local_assignment):
        left, right, output, scaled_weight = local_model.decode_transition(local_assignment)
        return WindowedProbabilisticTruncatedModularAddTransition(
            left, right, output, scaled_weight
        )


class WordXorDifferentialSATModel:
    """Assemble exact XOR-differential component relations as ordinary CNF.

    The model supports the same typed Word graph as the backend-neutral Boolean
    assembly, including modular addition and bitwise AND. Deterministic wiring,
    boundary restrictions, nonzero inputs, and total-weight restrictions are
    included in one solver-ready formula.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordXorDifferentialSATModel(
        ...     ToySpeck(2), fixed_weight=1, nonzero_input="plaintext",
        ...     fixed_input_differences={"key": 0},
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "nonzero_external_difference" in formula.provenance)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordXorDifferentialSATModel",
        "xor_differential",
        "direct word-graph difference composition",
        "Component relations and graph wiring are composed directly as Boolean clauses.",
    )

    def __init__(
        self,
        primitive,
        *,
        maximum_weight=None,
        fixed_weight=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
        n_window=None,
        registry=None,
    ) -> None:
        if n_window is not None and not isinstance(n_window, NWindowSATStrategy):
            raise TypeError("n_window must be an NWindowSATStrategy")
        self._shared = WordXorDifferentialSMTModel(
            primitive,
            maximum_weight=maximum_weight,
            fixed_weight=fixed_weight,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            output_difference=output_difference,
            registry=registry,
        )
        self.primitive = self._shared.primitive
        self.maximum_weight = self._shared.maximum_weight
        self.fixed_weight = self._shared.fixed_weight
        self.nonzero_input = self._shared.nonzero_input
        self.fixed_input_differences = self._shared.fixed_input_differences
        self.output_difference = self._shared.output_difference
        self.n_window = n_window
        self._formula: CNFFormula | None = None
        self._n_window_selections = ()

    def cnf_formula(self) -> CNFFormula:
        """Return the complete weighted differential trail formula."""

        formula = self._shared.smt_formula()
        result = _cnf(
            formula,
            _component_applications(
                self.primitive,
                self.model_provenance,
                ((ModularAdd, ModularAddXorDifferentialSATModel.model_provenance),),
            ),
        )
        if self.n_window is not None:
            result = _apply_n_window(self, result, self.n_window)
        self._formula = result
        return result

    def decode_characteristic(self, assignment):
        """Decode and independently validate a complete SAT assignment."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid word differential SAT witness")
        trail = self._shared.decode_characteristic(assignment)
        if not self.check_characteristic(trail):
            raise ValueError("word differential witness violates the n-window strategy")
        return trail

    def check_characteristic(self, trail) -> bool:
        """Recheck component transitions, graph wiring, and requested bounds."""

        return self._shared.check_characteristic(trail) and _check_n_window(self, trail)

    def enumerate_trails(self, solver, *, limit=1000):
        """Enumerate distinct semantic characteristics until UNSAT or ``limit``."""

        formula = self.cnf_formula()
        metadata = _enumeration_metadata(
            self,
            formula,
            solver,
            (
                ("weight_range", repr((self.fixed_weight, self.maximum_weight))),
                (
                    "fixed_input_differences",
                    repr(tuple(sorted(self.fixed_input_differences.items()))),
                ),
                ("output_difference", repr(self.output_difference)),
                ("n_window", repr(self.n_window)),
            ),
        )
        return _enumerate(
            self,
            formula,
            solver,
            WordXorDifferentialEnumeration,
            metadata,
            limit,
        )


@dataclass(frozen=True, slots=True)
class SharedDifferencePairedSATTrail(_TerminalMixin, _PlotMixin):
    """Two characteristics sharing one input difference.

    Corresponding modular-add output differences are mutually exclusive, as
    in the recovered legacy high-order characteristic search.

    EXAMPLES::

        >>> from types import SimpleNamespace
        >>> trail = SharedDifferencePairedSATTrail(
        ...     SimpleNamespace(total_weight=2), SimpleNamespace(total_weight=3)
        ... )
        >>> trail.total_weight
        5

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The two characteristic weights remain separate; their sum is the paired objective.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> result = SharedDifferencePairedSATTrail(t, t)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The two characteristic weights remain separate; their sum is the paired objective.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> result = SharedDifferencePairedSATTrail(t, t)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    left: Any
    right: Any

    @property
    def total_weight(self):
        """Return the sum of both component-characteristic weights."""

        return self.left.total_weight + self.right.total_weight


class SharedDifferencePairedWordXorDifferentialSATModel:
    """Recover the legacy shared-difference paired characteristic search.

    This is deliberately not the exact four-evaluation paired graph. It
    composes two XOR-differential characteristics with identical external
    input differences and forbids corresponding modular-add output bits from
    being active in both copies.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = SharedDifferencePairedWordXorDifferentialSATModel(
        ...     ToySpeck(2), maximum_total_weight=2,
        ...     fixed_input_differences={"key": 0}, nonzero_input="plaintext",
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "paired_modadd_output_exclusion" in formula.provenance)
        (True, True)
    """

    model_provenance = _unaudited_model(
        ConstraintBackend.SAT,
        "SharedDifferencePairedWordXorDifferentialSATModel",
        "shared_difference_paired_input_differential",
        "two shared-input-difference characteristics with modular-add output exclusion",
        "Recovered from legacy CLAASP; its precise high-order interpretation remains unaudited.",
    )

    def __init__(
        self,
        primitive,
        *,
        maximum_total_weight=None,
        fixed_total_weight=None,
        nonzero_input=None,
        fixed_input_differences=None,
        left_output_difference=None,
        right_output_difference=None,
    ) -> None:
        if maximum_total_weight is not None and fixed_total_weight is not None:
            raise ValueError("choose maximum_total_weight or fixed_total_weight, not both")
        for weight in (maximum_total_weight, fixed_total_weight):
            if weight is not None and (
                not isinstance(weight, int) or isinstance(weight, bool) or weight < 0
            ):
                raise ValueError("total weights must be nonnegative integers")
        options = {
            "nonzero_input": nonzero_input,
            "fixed_input_differences": fixed_input_differences,
        }
        self.left_model = WordXorDifferentialSATModel(
            primitive, output_difference=left_output_difference, **options
        )
        self.right_model = WordXorDifferentialSATModel(
            primitive, output_difference=right_output_difference, **options
        )
        self.primitive = primitive
        self.maximum_total_weight = maximum_total_weight
        self.fixed_total_weight = fixed_total_weight
        self._formula: CNFFormula | None = None
        self._maps: dict[str, dict[str, str]] = {}

    def cnf_formula(self) -> CNFFormula:
        """Return the paired characteristic formula."""

        subformulas = (
            ("left", self.left_model.cnf_formula()),
            ("right", self.right_model.cnf_formula()),
        )
        variables: list[str] = []
        indices: dict[str, int] = {}
        clauses: list[tuple[int, ...]] = []
        provenance: list[str] = []
        applications: list[ConstraintModelApplication] = []
        maps: dict[str, dict[str, str]] = {}

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(literals, label):
            clauses.append(tuple(literals))
            provenance.append(label)

        for namespace, formula in subformulas:
            mapping = {name: allocate(f"{namespace}_{name}") for name in formula.variables}
            remap = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            for clause, label in zip(formula.clauses, formula.provenance):
                add(
                    (remap[abs(literal)] * (1 if literal > 0 else -1) for literal in clause),
                    label,
                )
            applications.extend(formula.constraint_models)
            maps[namespace] = mapping

        for input_name in self.primitive.graph.input_arrays:
            left = self.left_model._shared._unit_arrays[input_name]
            right = self.right_model._shared._unit_arrays[input_name]
            for left_name, right_name in zip(left, right):
                left_index = indices[maps["left"][left_name]]
                right_index = indices[maps["right"][right_name]]
                add((-left_index, right_index), "paired_shared_input_difference")
                add((left_index, -right_index), "paired_shared_input_difference")

        additions = tuple(
            component
            for component in self.primitive.graph.components
            if isinstance(component, ModularAdd)
        )
        for component in additions:
            left = self.left_model._shared._unit_arrays[component.component_id]
            right = self.right_model._shared._unit_arrays[component.component_id]
            for left_name, right_name in zip(left, right):
                add(
                    (
                        -indices[maps["left"][left_name]],
                        -indices[maps["right"][right_name]],
                    ),
                    "paired_modadd_output_exclusion",
                )

        weights = [
            maps[namespace][name]
            for namespace, formula in subformulas
            for name in formula.variables
            if name.startswith("weight_")
        ]
        bound = (
            self.fixed_total_weight
            if self.fixed_total_weight is not None
            else self.maximum_total_weight
        )
        if bound is not None:
            _at_most(weights, bound, allocate, indices, add, "__paired_weight")
        if self.fixed_total_weight is not None:
            if self.fixed_total_weight > len(weights):
                impossible = allocate("__paired_impossible_weight")
                add((indices[impossible],), "paired_fixed_weight")
                add((-indices[impossible],), "paired_fixed_weight")
            else:
                complements = []
                for position, name in enumerate(weights):
                    complement = allocate(f"__paired_weight_complement_{position}")
                    add((indices[name], indices[complement]), "paired_fixed_weight")
                    add((-indices[name], -indices[complement]), "paired_fixed_weight")
                    complements.append(complement)
                _at_most(
                    complements,
                    len(weights) - self.fixed_total_weight,
                    allocate,
                    indices,
                    add,
                    "__paired_lower_weight",
                )

        applications.append(
            ConstraintModelApplication(
                self.model_provenance,
                tuple(str(component.component_id) for component in additions),
            )
        )
        self._maps = maps
        self._formula = CNFFormula(
            tuple(variables), tuple(clauses), tuple(provenance), tuple(applications)
        )
        return self._formula

    def decode_trail(self, assignment) -> SharedDifferencePairedSATTrail:
        """Decode both characteristics and recheck the paired restrictions."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid shared-difference paired SAT witness")

        def project(namespace):
            return {
                local: assignment[global_name]
                for local, global_name in self._maps[namespace].items()
            }

        left_assignment, right_assignment = project("left"), project("right")
        left = self.left_model.decode_characteristic(left_assignment)
        right = self.right_model.decode_characteristic(right_assignment)
        if left.input_differences != right.input_differences:
            raise ValueError("paired characteristics do not share their input difference")
        for component in self.primitive.graph.components:
            if not isinstance(component, ModularAdd):
                continue
            left_names = self.left_model._shared._unit_arrays[component.component_id]
            right_names = self.right_model._shared._unit_arrays[component.component_id]
            if any(
                left_assignment[a] and right_assignment[b] for a, b in zip(left_names, right_names)
            ):
                raise ValueError("paired modular-add output differences overlap")
        trail = SharedDifferencePairedSATTrail(left, right)
        bound = self.fixed_total_weight
        if bound is not None and trail.total_weight != bound:
            raise ValueError("paired trail changed its fixed total weight")
        if self.maximum_total_weight is not None and trail.total_weight > self.maximum_total_weight:
            raise ValueError("paired trail exceeds its total-weight bound")
        return trail


class WordXorLinearSATModel:
    """Assemble exact XOR-linear component masks and fanout as ordinary CNF.

    External input masks, constants, component mask relations, fanout, and the
    total-weight bound are represented explicitly. Decoding independently
    rechecks component transitions, correlation signs, and graph wiring.

    ``output_mask`` fixes the packed MSB-first mask at the complete graph
    output through the shared linear relation. None is unrestricted, and zero
    explicitly fixes all output-mask bits to zero.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordXorLinearSATModel(
        ...     ToySpeck(3), maximum_weight=1, nonzero_input="plaintext",
        ...     fixed_inputs={"key": 0},
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "nonzero_external_mask" in formula.provenance)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordXorLinearSATModel",
        "xor_linear",
        "direct word-graph mask composition",
        "Component mask relations and fanout are composed directly as Boolean clauses.",
    )

    def __init__(
        self,
        primitive,
        *,
        maximum_weight,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
        registry=None,
    ) -> None:
        self._shared = WordXorLinearSMTModel(
            primitive,
            maximum_weight=maximum_weight,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_masks=fixed_input_masks,
            output_mask=output_mask,
            fixed_inputs=fixed_inputs,
            registry=registry,
        )
        self.primitive = self._shared.primitive
        self.maximum_weight = self._shared.maximum_weight
        self.nonzero_input = self._shared.nonzero_input
        self.fixed_input_masks = self._shared.fixed_input_masks
        self.fixed_inputs = self._shared.fixed_inputs
        self.output_mask = self._shared.output_mask

    def cnf_formula(self) -> CNFFormula:
        """Return the complete weighted linear trail formula."""

        formula = self._shared.smt_formula()
        return _cnf(
            formula,
            _component_applications(
                self.primitive,
                self.model_provenance,
                ((ModularAdd, ModularAddXorLinearSATModel.model_provenance),),
            ),
        )

    def decode_characteristic(self, assignment):
        """Decode and independently validate a complete SAT assignment."""

        return self._shared.decode_characteristic(assignment)

    def check_characteristic(self, trail) -> bool:
        """Recheck component masks, fanout, signs, and the weight bound."""

        return self._shared.check_characteristic(trail)

    def enumerate_trails(self, solver, *, limit=1000):
        """Enumerate distinct semantic characteristics until UNSAT or ``limit``."""

        formula = self.cnf_formula()
        metadata = _enumeration_metadata(
            self,
            formula,
            solver,
            (
                ("fixed_inputs", repr(tuple(sorted(self.fixed_inputs.items())))),
                ("output_mask", repr(self.output_mask)),
            ),
        )
        return _enumerate(self, formula, solver, WordXorLinearEnumeration, metadata, limit)


@dataclass(frozen=True, slots=True)
class SharedDifferencePairedXorDifferentialLinearSATTrail(_TerminalMixin, _PlotMixin):
    """Two shared-input differential prefixes joined to one linear suffix.

    The objective is both differential weights plus twice the linear weight.

    EXAMPLES::

        >>> from types import SimpleNamespace
        >>> trail = SharedDifferencePairedXorDifferentialLinearSATTrail(
        ...     SimpleNamespace(total_weight=5), SimpleNamespace(total_weight=3)
        ... )
        >>> trail.total_weight
        11

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The paired differential weight and twice the linear weight form the objective.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> pair = SharedDifferencePairedSATTrail(t, t)
        >>> result = SharedDifferencePairedXorDifferentialLinearSATTrail(pair, t)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The paired differential weight and twice the linear weight form the objective.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> pair = SharedDifferencePairedSATTrail(t, t)
        >>> result = SharedDifferencePairedXorDifferentialLinearSATTrail(pair, t)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    paired_differential: SharedDifferencePairedSATTrail
    linear: Any

    @property
    def total_weight(self):
        """Return both differential weights plus twice the linear weight."""

        return self.paired_differential.total_weight + 2 * self.linear.total_weight


class SharedDifferencePairedWordXorDifferentialLinearSATModel:
    """Recover the legacy paired-input differential-linear SAT composition.

    Two exact differential characteristics share an external input difference
    and obey the recovered modular-add output exclusions. A mask entering the
    suffix may be active only where both prefix output differences are zero.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = SharedDifferencePairedWordXorDifferentialLinearSATModel(
        ...     Speck(number_of_rounds=3), prefix_rounds=2,
        ...     paired_differential_maximum_weight=16,
        ...     linear_maximum_weight=16,
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, formula.provenance.count("paired_differential_linear_boundary"))
        (True, 64)
    """

    model_provenance = _unaudited_model(
        ConstraintBackend.SAT,
        "SharedDifferencePairedWordXorDifferentialLinearSATModel",
        "shared_difference_paired_input_differential_linear",
        "two shared-input differential prefixes joined to one linear suffix",
        "Recovered from legacy CLAASP; its high-order interpretation and boundary provenance remain unaudited.",
    )

    def __init__(
        self,
        primitive,
        *,
        prefix_rounds: int,
        paired_differential_maximum_weight: int,
        linear_maximum_weight: int,
        maximum_total_weight: int | None = None,
        fixed_total_weight: int | None = None,
        input_difference: int | None = None,
        output_mask: int | None = None,
    ) -> None:
        if not isinstance(prefix_rounds, int) or isinstance(prefix_rounds, bool):
            raise ValueError("prefix_rounds must be an integer")
        if not 0 < prefix_rounds < len(primitive.graph.rounds):
            raise ValueError("the differential prefix and linear suffix must both be nonempty")
        if maximum_total_weight is not None and fixed_total_weight is not None:
            raise ValueError("choose maximum_total_weight or fixed_total_weight, not both")
        for weight in (
            paired_differential_maximum_weight,
            linear_maximum_weight,
            maximum_total_weight,
            fixed_total_weight,
        ):
            if weight is not None and (
                not isinstance(weight, int) or isinstance(weight, bool) or weight < 0
            ):
                raise ValueError("weight bounds must be nonnegative integers")
        block_width = sum(
            unit_array.array_type.unit_count * unit_array.array_type.unit_type.width
            for name, unit_array in primitive.graph.input_arrays.items()
            if name == "plaintext"
        )
        if not block_width:
            raise NotImplementedError("paired differential-linear SAT assembly requires plaintext")
        for value, label in ((input_difference, "input difference"), (output_mask, "output mask")):
            if value is not None and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < 1 << block_width
            ):
                raise ValueError(f"{label} must fit the primitive block width")
        self.primitive = primitive
        self.prefix_rounds = prefix_rounds
        self.paired_differential_maximum_weight = paired_differential_maximum_weight
        self.linear_maximum_weight = linear_maximum_weight
        self.maximum_total_weight = maximum_total_weight
        self.fixed_total_weight = fixed_total_weight
        self.input_difference = input_difference
        self.output_mask = output_mask
        self._formula: CNFFormula | None = None
        self._maps: dict[str, dict[str, str]] = {}

    def cnf_formula(self) -> CNFFormula:
        """Return the complete paired differential-linear formula."""

        prefix = slice_rounds(self.primitive, 0, self.prefix_rounds - 1).primitive
        suffix = slice_rounds(
            self.primitive, self.prefix_rounds, len(self.primitive.graph.rounds) - 1
        ).primitive
        fixed_differences = {"key": 0} if "key" in prefix.graph.input_arrays else {}
        if self.input_difference is not None:
            fixed_differences["plaintext"] = self.input_difference
        self._paired = SharedDifferencePairedWordXorDifferentialSATModel(
            prefix,
            maximum_total_weight=self.paired_differential_maximum_weight,
            nonzero_input="plaintext" if self.input_difference is None else None,
            fixed_input_differences=fixed_differences,
        )
        fixed_masks = {name: 0 for name in suffix.graph.input_arrays if name != "state"}
        self._linear = WordXorLinearSATModel(
            suffix,
            maximum_weight=self.linear_maximum_weight,
            fixed_input_masks=fixed_masks,
        )
        paired_formula = self._paired.cnf_formula()
        linear_formula = self._linear.cnf_formula()
        subformulas = (("paired", paired_formula), ("linear", linear_formula))
        variables: list[str] = []
        indices: dict[str, int] = {}
        clauses: list[tuple[int, ...]] = []
        provenance: list[str] = []
        applications: list[ConstraintModelApplication] = []
        maps: dict[str, dict[str, str]] = {}

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(literals, label):
            clauses.append(tuple(literals))
            provenance.append(label)

        for namespace, formula in subformulas:
            mapping = {name: allocate(f"{namespace}_{name}") for name in formula.variables}
            remap = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            for clause, label in zip(formula.clauses, formula.provenance):
                add(
                    (remap[abs(literal)] * (1 if literal > 0 else -1) for literal in clause),
                    label,
                )
            applications.extend(formula.constraint_models)
            maps[namespace] = mapping

        linear_input = self._linear._shared._unit_arrays["state"]
        for side, model in (("left", self._paired.left_model), ("right", self._paired.right_model)):
            paired_output = model._shared._output
            if len(paired_output) != len(linear_input):
                raise ValueError("paired differential-linear boundary widths disagree")
            for difference, mask in zip(paired_output, linear_input):
                add(
                    (
                        -indices[maps["paired"][self._paired._maps[side][difference]]],
                        -indices[maps["linear"][mask]],
                    ),
                    "paired_differential_linear_boundary",
                )

        linear_output = tuple(maps["linear"][name] for name in self._linear._shared._output)
        if self.output_mask is None:
            add(
                (indices[name] for name in linear_output),
                "nonzero_paired_differential_linear_output_mask",
            )
        else:
            for bit, name in enumerate(linear_output):
                value = self.output_mask & (1 << (len(linear_output) - 1 - bit))
                add(
                    ((indices[name] if value else -indices[name]),),
                    "fixed_paired_differential_linear_output_mask",
                )

        differential_weights = [
            maps["paired"][name]
            for name in paired_formula.variables
            if name.startswith(("left_weight_", "right_weight_"))
        ]
        linear_weights = [
            maps["linear"][name] for name in linear_formula.variables if name.startswith("weight_")
        ]
        objective_weights = differential_weights + linear_weights + linear_weights
        bound = (
            self.fixed_total_weight
            if self.fixed_total_weight is not None
            else self.maximum_total_weight
        )
        if bound is not None:
            _at_most(objective_weights, bound, allocate, indices, add, "__paired_dl_weight")
        if self.fixed_total_weight is not None:
            if self.fixed_total_weight > len(objective_weights):
                impossible = allocate("__paired_dl_impossible_weight")
                add((indices[impossible],), "paired_dl_fixed_weight")
                add((-indices[impossible],), "paired_dl_fixed_weight")
            else:
                complements = []
                for position, name in enumerate(objective_weights):
                    complement = allocate(f"__paired_dl_weight_complement_{position}")
                    add((indices[name], indices[complement]), "paired_dl_fixed_weight")
                    add((-indices[name], -indices[complement]), "paired_dl_fixed_weight")
                    complements.append(complement)
                _at_most(
                    complements,
                    len(objective_weights) - self.fixed_total_weight,
                    allocate,
                    indices,
                    add,
                    "__paired_dl_lower_weight",
                )

        applications.append(ConstraintModelApplication(self.model_provenance))
        self._maps = maps
        self._formula = CNFFormula(
            tuple(variables), tuple(clauses), tuple(provenance), tuple(applications)
        )
        return self._formula

    def decode_trail(self, assignment) -> SharedDifferencePairedXorDifferentialLinearSATTrail:
        """Decode and independently check the paired prefix and shared boundary."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid paired differential-linear SAT witness")
        paired_assignment = {
            local: assignment[global_name] for local, global_name in self._maps["paired"].items()
        }
        linear_assignment = {
            local: assignment[global_name] for local, global_name in self._maps["linear"].items()
        }
        paired = self._paired.decode_trail(paired_assignment)
        linear = self._linear.decode_characteristic(linear_assignment)
        state_mask = dict(linear.input_masks)["state"]
        width = len(self._linear._shared._unit_arrays["state"])
        mask_bits = tuple((state_mask >> (width - bit - 1)) & 1 for bit in range(width))
        for difference in (paired.left.output_difference, paired.right.output_difference):
            difference_bits = tuple((difference >> (width - bit - 1)) & 1 for bit in range(width))
            if any(mask and active for mask, active in zip(mask_bits, difference_bits)):
                raise ValueError("paired differential-linear boundary is incompatible")
        trail = SharedDifferencePairedXorDifferentialLinearSATTrail(paired, linear)
        if self.fixed_total_weight is not None and trail.total_weight != self.fixed_total_weight:
            raise ValueError("paired differential-linear trail changed its fixed weight")
        if self.maximum_total_weight is not None and trail.total_weight > self.maximum_total_weight:
            raise ValueError("paired differential-linear trail exceeds its total-weight bound")
        return trail


@dataclass(frozen=True, slots=True)
class WordWindowedProbabilisticXorDifferentialLinearSATTrail(_TerminalMixin, _PlotMixin):
    """An exact differential, windowed probabilistic truncated middle, and linear suffix.

    EXAMPLES::

        >>> from types import SimpleNamespace
        >>> trail = WordWindowedProbabilisticXorDifferentialLinearSATTrail(
        ...     SimpleNamespace(total_weight=2),
        ...     SimpleNamespace(weight=0.41),
        ...     SimpleNamespace(total_weight=3),
        ... )
        >>> (trail.legacy_objective_weight, trail.middle_weight)
        (8, 0.41)

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The middle estimate is shown separately from differential plus twice-linear objective weights.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> from claasp.semantics.cryptanalysis import ProbabilisticTruncatedTrail, TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse("0")
        >>> middle = ProbabilisticTruncatedTrail(p, p, ())
        >>> result = WordWindowedProbabilisticXorDifferentialLinearSATTrail(t, middle, t)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The middle estimate is shown separately from differential plus twice-linear objective weights.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> from claasp.semantics.cryptanalysis import ProbabilisticTruncatedTrail, TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse("0")
        >>> middle = ProbabilisticTruncatedTrail(p, p, ())
        >>> result = WordWindowedProbabilisticXorDifferentialLinearSATTrail(t, middle, t)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    differential: Any
    middle: WindowedProbabilisticTruncatedTrail
    linear: Any

    @property
    def legacy_objective_weight(self):
        """Return the historical differential-plus-twice-linear objective."""

        return self.differential.total_weight + 2 * self.linear.total_weight

    @property
    def middle_weight(self):
        """Return the recovered windowed probabilistic truncated middle estimate separately."""

        return self.middle.weight


class WordWindowedProbabilisticXorDifferentialLinearSATModel:
    """Compose exact, windowed probabilistic truncated, and linear Word-graph SAT searches.

    The middle uses the recovered look-ahead-window modular-add encoding. Its
    estimated weight is reported separately because the legacy objective did
    not consistently account for that fixed-point quantity.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = WordWindowedProbabilisticXorDifferentialLinearSATModel(
        ...     Speck(number_of_rounds=3), prefix_rounds=1, middle_rounds=1,
        ...     differential_maximum_weight=16,
        ...     middle_maximum_scaled_weight=100,
        ...     linear_maximum_weight=16,
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "differential_to_truncated_exact" in formula.provenance)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordWindowedProbabilisticXorDifferentialLinearSATModel",
        "differential_linear",
        "round-sliced differential, windowed-probabilistic-truncated, and linear composition",
        "Direct namespacing and wiring; the nested middle relation retains the unresolved source status.",
    )

    def __init__(
        self,
        primitive,
        *,
        prefix_rounds: int,
        middle_rounds: int,
        differential_maximum_weight: int,
        middle_maximum_scaled_weight: int | None,
        linear_maximum_weight: int,
        input_difference: int | None = None,
        output_mask: int | None = None,
    ) -> None:
        counts = (prefix_rounds, middle_rounds)
        if any(
            not isinstance(value, int) or isinstance(value, bool) or value <= 0 for value in counts
        ):
            raise ValueError("prefix_rounds and middle_rounds must be positive integers")
        if prefix_rounds + middle_rounds >= len(primitive.graph.rounds):
            raise ValueError("the differential, middle, and linear slices must all be nonempty")
        for weight in (
            differential_maximum_weight,
            middle_maximum_scaled_weight,
            linear_maximum_weight,
        ):
            if weight is not None and (
                not isinstance(weight, int) or isinstance(weight, bool) or weight < 0
            ):
                raise ValueError("weight bounds must be nonnegative integers")
        block_width = (
            primitive.graph.input_arrays["plaintext"].array_type.unit_count
            * primitive.graph.input_arrays["plaintext"].array_type.unit_type.width
        )
        for value, label in ((input_difference, "input difference"), (output_mask, "output mask")):
            if value is not None and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < 1 << block_width
            ):
                raise ValueError(f"{label} must fit the primitive block width")
        self.primitive = primitive
        self.prefix_rounds = prefix_rounds
        self.middle_rounds = middle_rounds
        self.differential_maximum_weight = differential_maximum_weight
        self.middle_maximum_scaled_weight = middle_maximum_scaled_weight
        self.linear_maximum_weight = linear_maximum_weight
        self.input_difference = input_difference
        self.output_mask = output_mask
        self._formula: CNFFormula | None = None
        self._maps: dict[str, dict[str, str]] = {}

    def cnf_formula(self) -> CNFFormula:
        """Return the complete windowed probabilistic differential-linear formula."""

        prefix_end = self.prefix_rounds - 1
        middle_end = prefix_end + self.middle_rounds
        prefix = slice_rounds(self.primitive, 0, prefix_end).primitive
        suffix = slice_rounds(
            self.primitive, middle_end + 1, len(self.primitive.graph.rounds) - 1
        ).primitive
        fixed_differences = {"key": 0} if "key" in prefix.graph.input_arrays else {}
        if self.input_difference is not None:
            fixed_differences["plaintext"] = self.input_difference
        self._prefix = WordXorDifferentialSATModel(
            prefix,
            maximum_weight=self.differential_maximum_weight,
            nonzero_input="plaintext" if self.input_difference is None else None,
            fixed_input_differences=fixed_differences,
        )
        middle = slice_rounds(self.primitive, prefix_end + 1, middle_end).primitive
        self._middle = WordWindowedProbabilisticTruncatedSATModel(
            middle,
            None,
            None,
            maximum_scaled_weight=self.middle_maximum_scaled_weight,
        )
        fixed_masks = {name: 0 for name in suffix.graph.input_arrays if name != "state"}
        self._linear = WordXorLinearSATModel(
            suffix,
            maximum_weight=self.linear_maximum_weight,
            fixed_input_masks=fixed_masks,
        )
        subformulas = (
            ("differential", self._prefix.cnf_formula()),
            ("middle", self._middle.cnf_formula()),
            ("linear", self._linear.cnf_formula()),
        )
        variables: list[str] = []
        indices: dict[str, int] = {}
        clauses: list[tuple[int, ...]] = []
        provenance: list[str] = []
        applications: list[ConstraintModelApplication] = []
        maps: dict[str, dict[str, str]] = {}

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def add(literals, label):
            clauses.append(tuple(literals))
            provenance.append(label)

        for namespace, formula in subformulas:
            mapping = {name: allocate(f"{namespace}_{name}") for name in formula.variables}
            remap = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            for clause, label in zip(formula.clauses, formula.provenance):
                add(
                    (remap[abs(literal)] * (1 if literal > 0 else -1) for literal in clause),
                    label,
                )
            applications.extend(formula.constraint_models)
            maps[namespace] = mapping

        middle_input = self._middle.input_pairs
        prefix_output = self._prefix._shared._output
        if len(prefix_output) != len(middle_input):
            raise ValueError("upper windowed probabilistic truncated boundary widths disagree")
        upper = XorDifferentialToTruncatedSATModel(len(prefix_output)).cnf_formula()
        upper_mapping = {
            **{
                f"difference_{bit}": maps["differential"][name]
                for bit, name in enumerate(prefix_output)
            },
            **{
                f"truncated_{bit}_{field}": maps["middle"][pair[position]]
                for bit, pair in enumerate(middle_input)
                for position, field in enumerate(("unknown", "value"))
            },
        }
        self._append_connector(upper, upper_mapping, indices, add, applications)

        middle_output = self._middle.output_pairs
        linear_input = self._linear._shared._unit_arrays["state"]
        if len(middle_output) != len(linear_input):
            raise ValueError("lower windowed probabilistic truncated boundary widths disagree")
        lower = TruncatedToXorLinearSATModel(len(linear_input)).cnf_formula()
        lower_mapping = {
            **{
                f"truncated_{bit}_{field}": maps["middle"][pair[position]]
                for bit, pair in enumerate(middle_output)
                for position, field in enumerate(("unknown", "value"))
            },
            **{f"mask_{bit}": maps["linear"][name] for bit, name in enumerate(linear_input)},
        }
        self._append_connector(lower, lower_mapping, indices, add, applications)

        linear_output = tuple(maps["linear"][name] for name in self._linear._shared._output)
        if self.output_mask is None:
            add(
                (indices[name] for name in linear_output),
                "nonzero_semi_differential_linear_output_mask",
            )
        else:
            for bit, name in enumerate(linear_output):
                value = self.output_mask & (1 << (len(linear_output) - 1 - bit))
                add(
                    ((indices[name] if value else -indices[name]),),
                    "fixed_semi_differential_linear_output_mask",
                )

        applications.append(ConstraintModelApplication(self.model_provenance))
        self._maps = maps
        self._formula = CNFFormula(
            tuple(variables), tuple(clauses), tuple(provenance), tuple(applications)
        )
        return self._formula

    @staticmethod
    def _append_connector(formula, mapping, indices, add, applications):
        remap = {
            position: indices[mapping[name]] for position, name in enumerate(formula.variables, 1)
        }
        for clause, label in zip(formula.clauses, formula.provenance):
            add(
                (remap[abs(literal)] * (1 if literal > 0 else -1) for literal in clause),
                label,
            )
        applications.extend(formula.constraint_models)

    def decode_trail(self, assignment) -> WordWindowedProbabilisticXorDifferentialLinearSATTrail:
        """Decode all sections and independently check both connectors."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid windowed probabilistic differential-linear SAT witness")

        def project(namespace):
            return {
                local: assignment[global_name]
                for local, global_name in self._maps[namespace].items()
            }

        differential = self._prefix.decode_characteristic(project("differential"))
        middle = self._middle.decode_trail(project("middle"))
        linear = self._linear.decode_characteristic(project("linear"))
        if any(bit is TruncatedBit.UNKNOWN for bit in middle.input_pattern.bits):
            raise ValueError("upper windowed probabilistic truncated boundary is not exact")
        if differential.output_difference != int(str(middle.input_pattern), 2):
            raise ValueError("upper windowed probabilistic truncated boundary values disagree")
        state_mask = dict(linear.input_masks)["state"]
        mask_bits = tuple(
            (state_mask >> (len(middle.output_pattern.bits) - bit - 1)) & 1
            for bit in range(len(middle.output_pattern.bits))
        )
        if any(
            bit is TruncatedBit.UNKNOWN and mask
            for bit, mask in zip(middle.output_pattern.bits, mask_bits)
        ):
            raise ValueError("lower windowed probabilistic truncated boundary is incompatible")
        return WordWindowedProbabilisticXorDifferentialLinearSATTrail(differential, middle, linear)


@dataclass(frozen=True, slots=True)
class WordDeterministicXorDifferentialLinearSATTrail(_TerminalMixin, _PlotMixin):
    """One decoded differential, deterministic-truncated, and linear witness.

    The objective is the characteristic convention used by the legacy SAT
    search: differential weight plus twice the linear-correlation weight. The
    deterministic middle contributes no probability estimate.

    EXAMPLES::

        >>> from types import SimpleNamespace
        >>> trail = WordDeterministicXorDifferentialLinearSATTrail(
        ...     SimpleNamespace(total_weight=2),
        ...     SimpleNamespace(),
        ...     SimpleNamespace(total_weight=3),
        ... )
        >>> trail.total_weight
        8

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Differential and twice-linear contributions express the P_D * C_L² model score.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> result = WordDeterministicXorDifferentialLinearSATTrail(t, None, t)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Differential and twice-linear contributions express the P_D * C_L² model score.

    EXAMPLES::

        >>> from claasp.representations.constraints.smt.word_xor_differential import WordXorDifferentialCharacteristic
        >>> t = WordXorDifferentialCharacteristic((('plaintext', 1),), 1, (), ())
        >>> result = WordDeterministicXorDifferentialLinearSATTrail(t, None, t)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    differential: Any
    middle: WordDeterministicTruncatedCharacteristic
    linear: Any

    @property
    def total_weight(self):
        """Return differential weight plus twice the linear weight."""

        return self.differential.total_weight + 2 * self.linear.total_weight


class WordDeterministicXorDifferentialLinearSATModel:
    """Compose exact, truncated, and linear SAT searches over round slices.

    This recovered strategy keeps all three submodels independently decodable.
    The upper connector converts the prefix output difference to an exact
    truncated state; the lower connector forces masks to zero only at unknown
    middle bits.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> model = WordDeterministicXorDifferentialLinearSATModel(
        ...     Speck(number_of_rounds=3), prefix_rounds=1, middle_rounds=1,
        ...     differential_maximum_weight=16, linear_maximum_weight=16,
        ... )
        >>> formula = model.cnf_formula()
        >>> (formula.variable_count > 0, "differential_to_truncated_exact" in formula.provenance)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordDeterministicXorDifferentialLinearSATModel",
        "differential_linear",
        "round-sliced differential, deterministic-truncated, and linear composition",
        "Direct namespacing and wiring of independently declared component and trail relations.",
    )

    def __init__(
        self,
        primitive,
        *,
        prefix_rounds: int,
        middle_rounds: int,
        differential_maximum_weight: int | None,
        linear_maximum_weight: int | None,
        input_difference: int | None = None,
        output_mask: int | None = None,
    ) -> None:
        counts = (prefix_rounds, middle_rounds)
        if any(
            not isinstance(value, int) or isinstance(value, bool) or value <= 0 for value in counts
        ):
            raise ValueError("prefix_rounds and middle_rounds must be positive integers")
        if prefix_rounds + middle_rounds >= len(primitive.graph.rounds):
            raise ValueError("the differential, middle, and linear slices must all be nonempty")
        for weight in (differential_maximum_weight, linear_maximum_weight):
            if weight is not None and (
                not isinstance(weight, int) or isinstance(weight, bool) or weight < 0
            ):
                raise ValueError("weight bounds must be nonnegative integers")
        block_width = sum(
            unit_array.array_type.unit_count * _truncated_width(unit_array.array_type)
            for name, unit_array in primitive.graph.input_arrays.items()
            if name == "plaintext"
        )
        if not block_width:
            raise NotImplementedError("differential-linear SAT assembly requires plaintext")
        for value, label in ((input_difference, "input difference"), (output_mask, "output mask")):
            if value is not None and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < 1 << block_width
            ):
                raise ValueError(f"{label} must fit the primitive block width")
        self.primitive = primitive
        self.prefix_rounds = prefix_rounds
        self.middle_rounds = middle_rounds
        self.suffix_rounds = len(primitive.graph.rounds) - prefix_rounds - middle_rounds
        self.differential_maximum_weight = differential_maximum_weight
        self.linear_maximum_weight = linear_maximum_weight
        self.input_difference = input_difference
        self.output_mask = output_mask
        self._formula: CNFFormula | None = None
        self._maps: dict[str, dict[str, str]] = {}

    @staticmethod
    def _zero_pattern(unit_array):
        return "0" * (unit_array.array_type.unit_count * _truncated_width(unit_array.array_type))

    def cnf_formula(self) -> CNFFormula:
        """Return the complete round-sliced differential-linear formula."""

        prefix_end = self.prefix_rounds - 1
        middle_end = prefix_end + self.middle_rounds
        prefix_primitive = slice_rounds(self.primitive, 0, prefix_end).primitive
        middle_primitive = slice_rounds(self.primitive, self.prefix_rounds, middle_end).primitive
        suffix_primitive = slice_rounds(
            self.primitive, middle_end + 1, len(self.primitive.graph.rounds) - 1
        ).primitive

        prefix_fixed = {"key": 0} if "key" in prefix_primitive.graph.input_arrays else {}
        if self.input_difference is not None:
            prefix_fixed["plaintext"] = self.input_difference
        self._prefix = WordXorDifferentialSATModel(
            prefix_primitive,
            maximum_weight=self.differential_maximum_weight,
            nonzero_input="plaintext" if self.input_difference is None else None,
            fixed_input_differences=prefix_fixed,
        )
        middle_fixed = {
            name: self._zero_pattern(unit_array)
            for name, unit_array in middle_primitive.graph.input_arrays.items()
            if name != "state"
        }
        self._middle = WordDeterministicTruncatedSATModel(
            middle_primitive, fixed_input_patterns=middle_fixed
        )
        suffix_fixed = {name: 0 for name in suffix_primitive.graph.input_arrays if name != "state"}
        self._linear = WordXorLinearSATModel(
            suffix_primitive,
            maximum_weight=self.linear_maximum_weight,
            fixed_input_masks=suffix_fixed,
        )
        subformulas = (
            ("differential", self._prefix.cnf_formula()),
            ("middle", self._middle.cnf_formula()),
            ("linear", self._linear.cnf_formula()),
        )

        variables: list[str] = []
        indices: dict[str, int] = {}
        clauses: list[tuple[int, ...]] = []
        provenance: list[str] = []
        applications = []
        maps = {}

        def allocate(name):
            if name not in indices:
                variables.append(name)
                indices[name] = len(variables)
            return name

        def append_formula(namespace, formula):
            mapping = {name: allocate(f"{namespace}_{name}") for name in formula.variables}
            remap = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            for clause, label in zip(formula.clauses, formula.provenance):
                clauses.append(
                    tuple(remap[abs(literal)] * (1 if literal > 0 else -1) for literal in clause)
                )
                provenance.append(label)
            applications.extend(formula.constraint_models)
            maps[namespace] = mapping

        for namespace, formula in subformulas:
            append_formula(namespace, formula)

        def append_connector(formula, mapping):
            remap = {
                position: indices[mapping[name]]
                for position, name in enumerate(formula.variables, 1)
            }
            for clause, label in zip(formula.clauses, formula.provenance):
                clauses.append(
                    tuple(remap[abs(literal)] * (1 if literal > 0 else -1) for literal in clause)
                )
                provenance.append(label)
            applications.extend(formula.constraint_models)

        prefix_output = self._prefix._shared._output
        middle_input = self._middle._unit_arrays["state"]
        if len(prefix_output) != len(middle_input):
            raise ValueError("upper differential-linear boundary widths disagree")
        upper = XorDifferentialToTruncatedSATModel(len(prefix_output)).cnf_formula()
        append_connector(
            upper,
            {
                **{
                    f"difference_{bit}": maps["differential"][name]
                    for bit, name in enumerate(prefix_output)
                },
                **{
                    f"truncated_{bit}_{field}": maps["middle"][pair[position]]
                    for bit, pair in enumerate(middle_input)
                    for position, field in enumerate(("unknown", "value"))
                },
            },
        )

        middle_output = self._middle._output
        linear_input = self._linear._shared._unit_arrays["state"]
        if len(middle_output) != len(linear_input):
            raise ValueError("lower differential-linear boundary widths disagree")
        lower = TruncatedToXorLinearSATModel(len(linear_input)).cnf_formula()
        append_connector(
            lower,
            {
                **{
                    f"truncated_{bit}_{field}": maps["middle"][pair[position]]
                    for bit, pair in enumerate(middle_output)
                    for position, field in enumerate(("unknown", "value"))
                },
                **{f"mask_{bit}": maps["linear"][name] for bit, name in enumerate(linear_input)},
            },
        )

        linear_output = tuple(maps["linear"][name] for name in self._linear._shared._output)
        if self.output_mask is None:
            clauses.append(tuple(indices[name] for name in linear_output))
            provenance.append("nonzero_differential_linear_output_mask")
        else:
            for bit, name in enumerate(linear_output):
                value = self.output_mask & (1 << (len(linear_output) - 1 - bit))
                clauses.append(((indices[name] if value else -indices[name]),))
                provenance.append("fixed_differential_linear_output_mask")

        applications.append(ConstraintModelApplication(self.model_provenance))
        self._maps = maps
        self._formula = CNFFormula(
            tuple(variables), tuple(clauses), tuple(provenance), tuple(applications)
        )
        return self._formula

    def decode_trail(self, assignment) -> WordDeterministicXorDifferentialLinearSATTrail:
        """Decode all three sections and independently check both connectors."""

        if self._formula is None:
            raise ValueError("build the formula before decoding")
        if not self._formula.is_satisfied(assignment):
            raise ValueError("invalid differential-linear SAT witness")

        def project(namespace):
            return {
                local: assignment[global_name]
                for local, global_name in self._maps[namespace].items()
            }

        differential = self._prefix.decode_characteristic(project("differential"))
        middle = self._middle.decode_characteristic(project("middle"))
        linear = self._linear.decode_characteristic(project("linear"))
        middle_input = dict(middle.input_patterns)["state"]
        if any(bit is TruncatedBit.UNKNOWN for bit in middle_input.bits):
            raise ValueError("upper differential-linear boundary is not exact")
        if differential.output_difference != int(str(middle_input), 2):
            raise ValueError("upper differential-linear boundary values disagree")
        state_mask = dict(linear.input_masks)["state"]
        mask_bits = tuple(
            (state_mask >> (len(middle.output_pattern.bits) - bit - 1)) & 1
            for bit in range(len(middle.output_pattern.bits))
        )
        if any(
            bit is TruncatedBit.UNKNOWN and mask
            for bit, mask in zip(middle.output_pattern.bits, mask_bits)
        ):
            raise ValueError("lower differential-linear boundary is incompatible")
        return WordDeterministicXorDifferentialLinearSATTrail(differential, middle, linear)


class WordXorDifferentialNativeXorSATModel(WordXorDifferentialSATModel):
    """Lower complete differential trails with verified native XOR records.

    Only clause groups that exactly equal a canonical parity relation are
    replaced. Expanding the native records therefore reconstructs the ordinary
    CNF formula exactly, while CryptoMiniSat can consume the compact form.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordXorDifferentialNativeXorSATModel(ToySpeck(2), fixed_weight=1)
        >>> formula = model.cnf_formula()
        >>> (formula.native_xor_count > 0, formula.expanded_cnf().clause_count)
        (True, 484)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordXorDifferentialNativeXorSATModel",
        "xor_differential",
        "canonical parity groups as CryptoMiniSat native XOR records",
        "Each replaced parity group is verified against its complete ordinary-CNF expansion.",
    )

    def cnf_formula(self) -> NativeXorCNFFormula:
        """Return the complete trail formula with exact native parity records."""

        formula = _native_xor_formula(super().cnf_formula())
        result = replace(
            formula,
            constraint_models=tuple(
                item for item in formula.constraint_models if item.model != self.model_provenance
            )
            + (
                ConstraintModelApplication(
                    self.model_provenance,
                    tuple(
                        str(component.component_id) for component in self.primitive.graph.components
                    ),
                ),
            ),
        )
        self._formula = result
        return result


class WordXorLinearNativeXorSATModel(WordXorLinearSATModel):
    """Lower complete linear trails with verified native XOR records.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordXorLinearNativeXorSATModel(ToySpeck(3), maximum_weight=1)
        >>> formula = model.cnf_formula()
        >>> (formula.native_xor_count > 0, formula.clause_count < 706)
        (True, True)
    """

    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "WordXorLinearNativeXorSATModel",
        "xor_linear",
        "canonical parity groups as CryptoMiniSat native XOR records",
        "Each replaced parity group is verified against its complete ordinary-CNF expansion.",
    )

    def cnf_formula(self) -> NativeXorCNFFormula:
        """Return the complete trail formula with exact native parity records."""

        formula = _native_xor_formula(super().cnf_formula())
        return replace(
            formula,
            constraint_models=tuple(
                item for item in formula.constraint_models if item.model != self.model_provenance
            )
            + (
                ConstraintModelApplication(
                    self.model_provenance,
                    tuple(
                        str(component.component_id) for component in self.primitive.graph.components
                    ),
                ),
            ),
        )


__all__ = [
    "NWindowSATStrategy",
    "SpeckImpossibleSATTrail",
    "WindowedProbabilisticTruncatedModularAddTransition",
    "SharedDifferencePairedSATTrail",
    "SharedDifferencePairedXorDifferentialLinearSATTrail",
    "SharedDifferencePairedWordXorDifferentialLinearSATModel",
    "SharedDifferencePairedWordXorDifferentialSATModel",
    "WindowedProbabilisticTruncatedTrail",
    "WordDeterministicTruncatedCharacteristic",
    "WordDeterministicTruncatedEnumeration",
    "WordDeterministicTruncatedNativeXorSATModel",
    "WordDeterministicTruncatedSATModel",
    "WordProbabilisticTruncatedSATModel",
    "WordWindowedProbabilisticTruncatedSATModel",
    "WordXorDifferentialNativeXorSATModel",
    "WordXorDifferentialSATModel",
    "WordXorLinearNativeXorSATModel",
    "WordXorLinearSATModel",
    "WordWindowedProbabilisticXorDifferentialLinearSATModel",
    "WordWindowedProbabilisticXorDifferentialLinearSATTrail",
]
