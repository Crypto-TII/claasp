"""Capability-based exact optimization of weighted graph characteristics."""

from dataclasses import dataclass, replace
from fractions import Fraction
from math import isnan
from subprocess import TimeoutExpired
from time import perf_counter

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
from claasp.drivers.solvers import KissatSolver, SatStatus, SolverInconclusiveError
from claasp.graph import as_selection
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _direct_model,
)
from claasp.representations.constraints.sat import (
    WordXorDifferentialSATModel,
    WordXorLinearSATModel,
)
from claasp.representations.constraints.sat._optimization import (
    BINARY,
    FROM_ABOVE,
    FROM_BELOW,
    INCONCLUSIVE,
    ORDERS,
    minimize_integer,
)
from claasp.representations.constraints.smt._probability_encoding import (
    _comparison_clauses,
    _probability,
)
from claasp.representations.constraints.smt._sbox_encoding import _transition_counts
from claasp.semantics.cryptanalysis import (
    Trail,
    TrailComponentTransition,
    TrailKind,
    TrailRoundTransition,
    TrailSearchMetadata,
    TrailSearchResult,
    XorDifference,
    XorMask,
)
from claasp.unit_types import BinaryExtensionField, Bit, Word


class TrailSearchCapabilityError(NotImplementedError):
    """An exact trail backend cannot model the first reported graph feature.

    EXAMPLES::

        >>> isinstance(TrailSearchCapabilityError("gap"), NotImplementedError)
        True
    """


@dataclass(frozen=True, slots=True)
class InputPolicy:
    """Resolved active and fixed external inputs for one search."""

    nonzero_input: str
    fixed_patterns: dict[str, int]


_EXACT_COMPONENTS = (
    Add,
    BinaryAffineMap,
    BitVectorSBox,
    ModularAdd,
    ModularSubtract,
    BitwiseAnd,
    BitwiseOr,
    BitwiseNot,
    Xor,
    Identity,
    LinearMap,
    Rotate,
    Shift,
    SBox,
    Permutation,
    Constant,
)


def _require_exact_trail_capability(primitive, kind: TrailKind, *, backend="sat") -> None:
    """Reject the first unsupported unit_type/component with actionable context.

    EXAMPLES::

        >>> from claasp.primitives import Simon
        >>> _require_exact_trail_capability(Simon(number_of_rounds=1), TrailKind.XOR_DIFFERENTIAL)
    """

    for name, unit_array in primitive.graph.input_arrays.items():
        if not isinstance(unit_array.array_type.unit_type, (Bit, Word, BinaryExtensionField)):
            raise _capability_error(
                primitive,
                kind,
                f"input {name!r} unit_type {type(unit_array.array_type.unit_type).__name__}",
                backend,
            )
    if primitive.graph.output is None:
        raise _capability_error(primitive, kind, "missing primitive output", backend)
    if not isinstance(
        primitive.graph.output.array_type.unit_type, (Bit, Word, BinaryExtensionField)
    ):
        raise _capability_error(
            primitive,
            kind,
            f"output unit_type {type(primitive.graph.output.array_type.unit_type).__name__}",
            backend,
        )
    for component in primitive.graph.components:
        if not isinstance(component.output_type.unit_type, (Bit, Word, BinaryExtensionField)):
            reason = f"component {component.component_id!r} unit_type {type(component.output_type.unit_type).__name__}"
            raise _capability_error(primitive, kind, reason, backend)
        if not isinstance(component, _EXACT_COMPONENTS):
            reason = f"component {component.component_id!r} ({type(component).__name__})"
            raise _capability_error(primitive, kind, reason, backend)
        if isinstance(component, (BitVectorSBox, SBox)):
            try:
                output_width = (
                    component.output_type.unit_count
                    if isinstance(component, BitVectorSBox)
                    else component.output_type.unit_type.encoded_bit_size
                )
                _transition_counts(tuple(component.table), kind, output_width)
            except NotImplementedError as error:
                raise _capability_error(
                    primitive,
                    kind,
                    f"component {component.component_id!r} ({type(component).__name__}): {error}",
                    backend,
                ) from error
        if isinstance(component, Add) and not isinstance(
            component.output_type.unit_type, (Bit, BinaryExtensionField)
        ):
            raise _capability_error(
                primitive,
                kind,
                f"component {component.component_id!r} Add unit_type "
                f"{type(component.output_type.unit_type).__name__}",
                backend,
            )
        if isinstance(component, LinearMap) and not isinstance(
            component.output_type.unit_type, (Bit, BinaryExtensionField)
        ):
            raise _capability_error(
                primitive,
                kind,
                f"component {component.component_id!r} LinearMap unit_type "
                f"{type(component.output_type.unit_type).__name__}",
                backend,
            )
        if (
            isinstance(component, (ModularAdd, ModularSubtract, BitwiseAnd, BitwiseOr))
            and len(component.inputs) != 2
        ):
            reason = f"component {component.component_id!r} ({type(component).__name__}) arity {len(component.inputs)}"
            raise _capability_error(primitive, kind, reason, backend)


def require_word_sat_capability(primitive, kind: TrailKind) -> None:
    """Compatibility name for the unit_type-generic exact SAT capability check.

    EXAMPLES::

        >>> from claasp.primitives import Simon
        >>> from claasp.semantics.cryptanalysis import TrailKind
        >>> require_word_sat_capability(Simon(number_of_rounds=1), TrailKind.XOR_DIFFERENTIAL)
    """

    _require_exact_trail_capability(primitive, kind, backend="sat")


def _capability_error(primitive, kind, reason, backend="sat"):
    return TrailSearchCapabilityError(
        f"primitive {primitive.family_name!r}, analysis {kind.value!r}, backend {backend!r}: "
        f"first unsupported feature is {reason}"
    )


def resolve_input_policy(
    primitive, nonzero_input, fixed_patterns, *, add_key_tweak_defaults=True
) -> InputPolicy:
    """Choose one active data input and zero default key/tweak patterns."""

    names = tuple(primitive.graph.input_arrays)
    if nonzero_input is None:
        if "plaintext" in names:
            nonzero_input = "plaintext"
        elif len(names) == 1:
            nonzero_input = names[0]
        else:
            candidates = tuple(
                name for name in names if "key" not in name.lower() and "tweak" not in name.lower()
            )
            if len(candidates) != 1:
                raise ValueError(
                    f"cannot choose a unique active input for {primitive.family_name!r}; "
                    f"set nonzero_input explicitly from {names!r}"
                )
            nonzero_input = candidates[0]
    if nonzero_input not in primitive.graph.input_arrays:
        raise ValueError(f"unknown nonzero input {nonzero_input!r}; choose from {names!r}")
    resolved = dict(fixed_patterns or {})
    for name in names:
        if (
            add_key_tweak_defaults
            and name != nonzero_input
            and ("key" in name.lower() or "tweak" in name.lower())
        ):
            resolved.setdefault(name, 0)
    if resolved.get(nonzero_input) == 0:
        raise ValueError(f"nonzero input {nonzero_input!r} cannot be fixed to zero")
    return InputPolicy(nonzero_input, resolved)


def optimize_word_characteristic(
    primitive,
    kind: TrailKind,
    *,
    backend="sat",
    solver=None,
    constraints=None,
    matsui_bounds=None,
    log_file=None,
    nonzero_input=None,
    fixed_input_differences=None,
    fixed_input_masks=None,
    fixed_inputs=None,
    output_difference=None,
    search: "_WeightSearch | None" = None,
) -> TrailSearchResult:
    """Optimize exact characteristic probabilities and prove the optimum.

    ``search`` bundles the validated order of the weight queries
    (``"binary"``, ``"from_below"`` or ``"from_above"``) with the
    ``minimum_weight``, ``maximum_weight``, ``target_weight`` and
    ``timeout_seconds`` limits documented by ``Analysis.find_optimal_trail``;
    ``None`` is the default binary search without limits.

    EXAMPLES::

        >>> try:
        ...     optimize_word_characteristic()
        ... except TypeError:
        ...     print("configuration required")
        configuration required
    """

    from claasp.analysis._search_progress import _SearchLog
    from claasp.analysis.constraints import _trail_constraints
    from claasp.representations.constraints.sat._matsui_bounds import (
        _round_weights,
        _validated_bounds,
    )

    if search is None:
        search = _WeightSearch.validated(BINARY, None, None, None, None)
    bounds = _validated_bounds(matsui_bounds, len(primitive.graph.rounds))
    log = _SearchLog(log_file, primitive.family_name, kind.value)
    if bounds is not None:
        log.context["matsui_bounds"] = bounds[1:]
    if search.strategy != BINARY:
        log.context["strategy"] = search.strategy
    constraints = _trail_constraints(constraints, primitive)
    targeted_inputs = {item.target for item in constraints._items}
    _require_exact_trail_capability(primitive, kind, backend=backend)
    fixed = fixed_input_differences if kind is TrailKind.XOR_DIFFERENTIAL else fixed_input_masks
    policy = resolve_input_policy(
        primitive,
        nonzero_input,
        fixed,
        add_key_tweak_defaults=kind is TrailKind.XOR_DIFFERENTIAL,
    )
    for name in targeted_inputs:
        if name not in (fixed or {}):
            policy.fixed_patterns.pop(name, None)
    resolved_fixed_inputs = dict(fixed_inputs or {})
    if kind is TrailKind.XOR_LINEAR and fixed_input_masks is None:
        for name in primitive.graph.input_arrays:
            if (
                name not in targeted_inputs
                and name != policy.nonzero_input
                and ("key" in name.lower() or "tweak" in name.lower())
            ):
                resolved_fixed_inputs.setdefault(name, 0)
    if solver is not None and search.timeout_seconds is not None:
        raise ValueError(
            "timeout_seconds configures the default solver; set the cut-off on the supplied solver"
        )
    selected_solver = (
        _solver_for_backend(backend, search.timeout_seconds) if solver is None else solver
    )
    if not callable(getattr(selected_solver, "solve", None)):
        raise TypeError("solver must provide a solve(formula) method")
    started = perf_counter()

    def build(bound):
        if kind is TrailKind.XOR_DIFFERENTIAL:
            return WordXorDifferentialSATModel(
                primitive,
                maximum_weight=bound,
                constraints=constraints,
                nonzero_input=policy.nonzero_input,
                fixed_input_differences=policy.fixed_patterns,
                output_difference=output_difference,
            )
        options = {
            "constraints": constraints,
            "maximum_weight": bound,
            "nonzero_input": policy.nonzero_input,
            "fixed_input_masks": policy.fixed_patterns,
        }
        if resolved_fixed_inputs:
            options["fixed_inputs"] = resolved_fixed_inputs
        return WordXorLinearSATModel(primitive, **options)

    initial_model = build(None)
    initial_formula = initial_model.cnf_formula()
    if initial_model._shared._probability_bits:
        if bounds is not None:
            raise NotImplementedError("Matsui SAT bounds require integral transition weights")
        if search.is_customized:
            raise NotImplementedError(
                "search strategies, weight bounds and timeout_seconds require integral "
                "transition weights"
            )
        return _optimize_probability_characteristic(
            primitive,
            kind,
            backend,
            selected_solver,
            policy,
            initial_model,
            initial_formula,
            started,
            log,
        )
    weights = _round_weights(initial_model) if bounds is not None else ()
    queries = _WeightQueries(selected_solver, initial_model, initial_formula, weights, bounds, log)
    outcome = search.run(queries.query, len(initial_model._shared._weight_names))
    if outcome.weight is None:
        if queries.undecided:
            raise SolverInconclusiveError(
                "solver did not complete the search for a nonzero characteristic"
            )
        raise search.no_trail_error(outcome, kind.value, primitive.family_name)
    _, best_formula, best = outcome.witness
    trail = _trail(primitive, kind, policy.nonzero_input, best)
    components, rounds = _evidence(primitive, kind, initial_model._shared, best)
    version = getattr(selected_solver, "version", None)
    technique_backend = "sat" if backend == "auto" else backend
    metadata = TrailSearchMetadata(
        f"exact {technique_backend.upper()} optimization {search.description(outcome)}"
        + (f"; caller-certified Matsui window bounds {bounds[1:]!r}" if bounds is not None else ""),
        "Kissat" if isinstance(selected_solver, KissatSolver) else type(selected_solver).__name__,
        version() if callable(version) else None,
        max(queries.runtime, perf_counter() - started),
        queries.peak_memory,
    )
    log.conclude(outcome)
    return TrailSearchResult(
        trail,
        float(outcome.lower),
        metadata,
        components,
        _constraint_models(best_formula.constraint_models, backend, kind),
        rounds,
        input_patterns=_external_patterns(primitive, kind, best),
    )


# A per-query cut-off surfaces from the drivers as subprocess.TimeoutExpired.
_CUT_OFF_ERRORS = (TimeoutExpired, TimeoutError)


@dataclass(frozen=True, slots=True)
class _WeightSearch:
    """Validated order and limits of one integral weight minimization.

    Build it with :meth:`validated`, which rejects an unknown ``strategy``,
    negative or non-integral weight limits, ``minimum_weight >
    maximum_weight`` and a non-positive ``timeout_seconds``.
    """

    strategy: str
    minimum_weight: int | None
    maximum_weight: int | None
    target_weight: int | None
    timeout_seconds: float | None

    @classmethod
    def validated(cls, strategy, minimum_weight, maximum_weight, target_weight, timeout_seconds):
        value = getattr(strategy, "value", strategy)
        if value not in ORDERS:
            raise ValueError(
                f"unsupported trail-search strategy {strategy!r}; choose one of "
                + ", ".join(ORDERS)
            )
        for name, weight in (
            ("minimum_weight", minimum_weight),
            ("maximum_weight", maximum_weight),
            ("target_weight", target_weight),
        ):
            if weight is not None and (type(weight) is not int or weight < 0):
                raise ValueError(f"{name} must be a nonnegative integer or None")
        if None not in (minimum_weight, maximum_weight) and minimum_weight > maximum_weight:
            raise ValueError("minimum_weight must not exceed maximum_weight")
        if timeout_seconds is not None and (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or isnan(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive")
        return cls(value, minimum_weight, maximum_weight, target_weight, timeout_seconds)

    @property
    def is_customized(self) -> bool:
        return self.strategy != BINARY or any(
            value is not None
            for value in (
                self.minimum_weight,
                self.maximum_weight,
                self.target_weight,
                self.timeout_seconds,
            )
        )

    def run(self, query, ceiling):
        return minimize_integer(
            query,
            self.strategy,
            lower=self.minimum_weight or 0,
            upper=self.maximum_weight,
            target=self.target_weight,
            ceiling=ceiling,
        )

    def no_trail_error(self, outcome, kind, family):
        if outcome.cut_off:
            return TimeoutError(
                f"the query of weight at most {outcome.cut_off_bound} ended without an answer "
                f"(cut off) before any {kind} characteristic was found"
            )
        limit = self.maximum_weight if self.strategy != FROM_BELOW else outcome.lower - 1
        if limit is None:
            return RuntimeError(f"no nonzero {kind} characteristic exists for {family!r}")
        return RuntimeError(
            f"no nonzero {kind} characteristic of weight at most {limit} exists for {family!r}"
        )

    def description(self, outcome):
        order = {
            BINARY: "by binary search",
            FROM_BELOW: "from below",
            FROM_ABOVE: "from above",
        }[self.strategy]
        if outcome.cut_off:
            return (
                f"{order}; stopped when the query of weight at most {outcome.cut_off_bound} "
                f"was cut off; weight {outcome.lower} is a proved lower bound"
            )
        if not outcome.proved:
            return (
                f"{order}; stopped at target weight {self.target_weight}; "
                f"weight {outcome.lower} is a proved lower bound"
            )
        if self.minimum_weight is not None and outcome.lower == self.minimum_weight:
            return f"{order}; optimum meets the caller-certified minimum weight"
        return f"{order}; immediate lower bound proved UNSAT"


class _WeightQueries:
    """Checked weight-at-most queries sharing one propagation formula."""

    def __init__(self, solver, model, formula, weights, bounds, log):
        self.solver, self.model, self.formula = solver, model, formula
        self.weights, self.bounds, self.log = weights, bounds, log
        self.runtime, self.peak_memory = 0.0, None
        # True when the last query ended because the solver answered UNKNOWN
        # rather than because a time cut-off stopped it.
        self.undecided = False

    def query(self, bound):
        from claasp.representations.constraints.sat._matsui_bounds import _bounded_formula

        formula = (
            self.formula
            if bound is None
            else _bounded_formula(
                self.formula, self.model._shared._weight_names, self.weights, bound, self.bounds
            )
        )
        try:
            result = self.solver.solve(formula)
        except _CUT_OFF_ERRORS as error:
            self.log.record_cut_off(bound, getattr(error, "timeout", None))
            self.undecided = False
            return INCONCLUSIVE
        self.runtime += result.runtime_seconds
        measured = getattr(result, "peak_memory_bytes", None)
        if measured is not None:
            self.peak_memory = max(self.peak_memory or 0, measured)
        status = _status(result)
        if status is SatStatus.UNSATISFIABLE:
            self.log.record(bound, result)
            return None
        if status is not SatStatus.SATISFIABLE:
            self.log.record(bound, result)
            self.undecided = True
            return INCONCLUSIVE
        if not formula.is_satisfied(result.assignment):
            raise RuntimeError("solver returned an invalid bounded trail witness")
        characteristic = self.model.decode_characteristic(result.assignment)
        if not self.model.check_characteristic(characteristic):
            raise RuntimeError("decoded SAT characteristic failed independent validation")
        weight = int(characteristic.total_weight)
        self.log.record(bound, result, weight=weight)
        return weight, (self.model, formula, characteristic)


def _optimize_probability_characteristic(
    primitive,
    kind,
    backend,
    solver,
    policy,
    model,
    formula,
    started,
    log,
):
    """Maximize an exact dyadic numerator, proving strict improvement UNSAT."""
    bits = model._shared._probability_bits
    denominator = model._shared._probability_denominator
    runtime, peak_memory = 0.0, None

    def solve(minimum):
        nonlocal runtime, peak_memory
        extra: list[tuple[int, ...]] = []
        for clause in _comparison_clauses(bits, minimum):
            extra.extend((clause,) if clause else ((1,), (-1,)))
        bounded = replace(
            formula,
            clauses=formula.clauses + tuple(extra),
            provenance=formula.provenance + ("exact_probability_bound",) * len(extra),
        )
        solved = solver.solve(bounded)
        log.record(minimum, solved, objective="probability_numerator_at_least")
        runtime += solved.runtime_seconds
        measured = getattr(solved, "peak_memory_bytes", None)
        if measured is not None:
            peak_memory = max(peak_memory or 0, measured)
        if _decided(solved, "exact probability optimization") is SatStatus.UNSATISFIABLE:
            return None
        if not bounded.is_satisfied(solved.assignment):
            raise RuntimeError("solver returned an invalid probability-bound witness")
        characteristic = model.decode_characteristic(solved.assignment)
        if not model.check_characteristic(characteristic):
            raise RuntimeError("decoded characteristic failed independent validation")
        product = _probability(characteristic.steps) * denominator
        encoded = sum(
            (
                int(bit)
                if isinstance(bit, bool)
                else int(bool(solved.assignment[formula.variables[abs(bit) - 1]]) == (bit > 0))
            )
            << position
            for position, bit in enumerate(bits)
        )
        if product.denominator != 1 or encoded != product.numerator:
            raise RuntimeError("probability objective disagrees with independent transition counts")
        return product.numerator, characteristic

    from claasp.representations.constraints.sat._optimization import maximize_integer

    lower, best = maximize_integer(solve, denominator)
    trail = _trail(primitive, kind, policy.nonzero_input, best)
    components, rounds = _evidence(primitive, kind, model._shared, best)
    version = getattr(solver, "version", None)
    metadata = TrailSearchMetadata(
        "exact dyadic probability-product optimization by binary search; "
        "strict improvement proved UNSAT (or probability one reached)",
        "Kissat" if isinstance(solver, KissatSolver) else type(solver).__name__,
        version() if callable(version) else None,
        max(runtime, perf_counter() - started),
        peak_memory,
    )
    return TrailSearchResult(
        trail,
        trail.total_weight,
        metadata,
        components,
        _constraint_models(formula.constraint_models, backend, kind),
        rounds,
        input_patterns=_external_patterns(primitive, kind, best),
    )


def _solver_for_backend(backend, timeout_seconds=None):
    if backend in ("auto", "sat"):
        return KissatSolver(timeout_seconds=timeout_seconds)
    if backend == "smt":
        from claasp.drivers.solvers import Z3Solver

        return Z3Solver(timeout_seconds=timeout_seconds)
    if backend == "milp":
        from claasp.drivers.solvers import GLPKSolver

        return GLPKSolver(timeout_seconds=timeout_seconds)
    if backend == "cp":
        from claasp.drivers.solvers import MiniZincSolver

        return MiniZincSolver(timeout_seconds=timeout_seconds)
    raise ValueError(f"unsupported exact trail backend {backend!r}")


def _decided(result, purpose):
    """Return SATISFIABLE or UNSATISFIABLE, or raise when the solver did not decide."""
    status = _status(result)
    if status is None:
        raise SolverInconclusiveError(f"solver did not complete {purpose}")
    return status


def _status(result):
    status = getattr(result, "status", None)
    if status is SatStatus.SATISFIABLE or getattr(result, "is_satisfiable", False):
        return SatStatus.SATISFIABLE
    if status is SatStatus.UNSATISFIABLE or getattr(status, "value", None) in {
        "unsatisfiable",
        "infeasible",
    }:
        return SatStatus.UNSATISFIABLE
    return None


def _constraint_models(sat_models, backend, kind, *, semantics=None):
    if backend in ("auto", "sat"):
        return sat_models
    selected = ConstraintBackend(backend)
    meaning = kind.value if semantics is None else semantics
    translated = _direct_model(
        selected,
        f"ExactEncodedGraph{meaning.title().replace('_', '')}{backend.upper()}Adapter",
        meaning,
        "exact translation of the shared Boolean characteristic relation",
        "The backend consumes a semantics-checked CNF relation through an exact "
        f"Boolean-to-{backend.upper()} translation.",
    )
    return (
        *sat_models,
        ConstraintModelApplication(translated),
    )


def _trail(primitive, kind, active_input, characteristic):
    pattern = XorDifference if kind is TrailKind.XOR_DIFFERENTIAL else XorMask
    inputs = dict(
        characteristic.input_differences
        if kind is TrailKind.XOR_DIFFERENTIAL
        else characteristic.input_masks
    )
    output = (
        characteristic.output_difference
        if kind is TrailKind.XOR_DIFFERENTIAL
        else characteristic.output_mask
    )
    return Trail(
        kind,
        pattern(
            inputs[active_input],
            primitive.graph.input_arrays[active_input].array_type.encoded_bit_size,
        ),
        pattern(output, primitive.graph.output.array_type.encoded_bit_size),
        characteristic.steps,
    )


def _packed(names, assignment):
    value = 0
    for name in names:
        value = (value << 1) | assignment[name]
    return value


def _evidence(primitive, kind, model, characteristic):
    pattern = XorDifference if kind is TrailKind.XOR_DIFFERENTIAL else XorMask
    assignment = dict(characteristic.semantic_assignment)
    steps = {step.component_id: step.transition for step in characteristic.steps}
    round_by_id = {
        component.component_id: primitive_round.number
        for primitive_round in primitive.graph.rounds
        for component in primitive_round.components
    }
    components = []
    for component in primitive.graph.components:
        output_names = model._unit_arrays[component.component_id]
        operand_groups = (
            model._operands[component.component_id]
            if kind is TrailKind.XOR_DIFFERENTIAL
            else model._edges[component.component_id]
        )
        input_names = tuple(name for group in operand_groups for name in group)
        local = steps.get(f"{component.component_id}[0]")
        components.append(
            TrailComponentTransition(
                round_by_id[component.component_id],
                component.component_id,
                type(component).__name__,
                pattern(_packed(input_names, assignment), len(input_names))
                if input_names
                else None,
                pattern(_packed(output_names, assignment), len(output_names)),
                local if local is not None and component.output_type.unit_count == 1 else None,
            )
        )
    rounds = []
    boundaries = dict(primitive.graph.round_output_boundaries)
    for primitive_round in primitive.graph.rounds:
        selections = boundaries.get(primitive_round.number)
        if selections is None:
            selections = (
                primitive.graph.output
                if primitive_round is primitive.graph.rounds[-1]
                else primitive_round.components[-1].output,
            )
        output_pattern = _round_output_pattern(
            primitive, kind, model, assignment, primitive_round.number, selections, round_by_id
        )
        ratio, sign = Fraction(1), 1
        for step in characteristic.steps:
            if round_by_id[step.component_id.split("[")[0]] == primitive_round.number:
                ratio *= Fraction(step.transition.numerator, step.transition.denominator)
                sign *= step.transition.sign
        rounds.append(
            TrailRoundTransition(
                primitive_round.number,
                output_pattern,
                ratio.numerator,
                ratio.denominator,
                sign,
            )
        )
    return tuple(components), tuple(rounds)


def _round_output_pattern(
    primitive, kind, model, assignment, round_number, selections, round_by_id
):
    sources = tuple(
        source
        for selection in selections
        for source in primitive.graph.selection_bit_sources(as_selection(selection))
    )
    if kind is TrailKind.XOR_DIFFERENTIAL:
        names = tuple(model._unit_arrays[source_id][bit] for source_id, bit in sources)
        return XorDifference(_packed(names, assignment), len(names))

    # A source mask sums every consumer, including operations inside this round.
    # The mask at the round cut sums only consumers beyond the boundary.
    masks = dict.fromkeys(sources, 0)
    for component in primitive.graph.components:
        if round_by_id[component.component_id] <= round_number:
            continue
        for selection, names in zip(component.inputs, model._edges[component.component_id]):
            for source, name in zip(primitive.graph.selection_bit_sources(selection), names):
                if source in masks:
                    masks[source] ^= assignment[name]
    for source, name in zip(
        primitive.graph.selection_bit_sources(primitive.graph.output), model._output
    ):
        if source in masks:
            masks[source] ^= assignment[name]
    value = 0
    for source in sources:
        value = (value << 1) | masks[source]
    return XorMask(value, len(sources))


__all__ = [
    "TrailSearchCapabilityError",
    "optimize_word_characteristic",
    "require_word_sat_capability",
]


def _external_patterns(primitive, kind, characteristic):
    linear = kind is TrailKind.XOR_LINEAR
    pattern_type = XorMask if linear else XorDifference
    inputs = characteristic.input_masks if linear else characteristic.input_differences
    return tuple(
        (name, pattern_type(value, primitive.graph.input_arrays[name].array_type.encoded_bit_size))
        for name, value in inputs
    )
