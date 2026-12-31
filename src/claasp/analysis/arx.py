"""Reviewed ARX differential trail search.

The differential search works on any graph whose rounds all have the
two-word ARX shape of the Speck family: a state of two equally wide words
``(L, R)`` and a round

.. math::

    L' = (L \\ggg \\alpha) \\boxplus R \\oplus k, \\qquad R' = (R \\lll \\beta) \\oplus L'

for per-round rotation amounts and an optional key injection. The shape is
recognised from the graph wiring, not from the primitive name, so Speck at
every block size and any other cipher built this way are all searched by the
same code.
"""

from dataclasses import dataclass
from fractions import Fraction
from time import perf_counter

from claasp.analysis._matsui import (
    MatsuiEdge,
    matsui_branch_and_bound,
    modular_add_differences_above,
)
from claasp.analysis._trail_propagation import xor_differential_propagation
from claasp.components import ModularAdd, Rotate, Xor
from claasp.drivers.solvers import KissatSolver, SatStatus, SolverInconclusiveError
from claasp.graph import Primitive
from claasp.representations.constraints.sat import CNFFormula
from claasp.semantics.cryptanalysis import (
    ModularAddTransitionSemantics,
    ModularAddXorLinearSemantics,
    Trail,
    TrailKind,
    TrailRoundTransition,
    TrailSearchMetadata,
    TrailSearchResult,
    TrailStep,
    XorDifference,
    XorMask,
)
from claasp.unit_types import Word


@dataclass(frozen=True, slots=True)
class _ArxRound:
    """One two-word ARX round, named by its state addition and rotations."""

    addition_id: str
    alpha: int
    beta: int


@dataclass(frozen=True, slots=True)
class ArxShape:
    """The two-word ARX wiring a graph was found to have."""

    state_input: str
    width: int
    rounds: tuple[_ArxRound, ...]


def _bit_sources(graph, component):
    return tuple(tuple(graph.selection_bit_sources(selection)) for selection in component.inputs)


def _produced_bits(component, width):
    return tuple((component.component_id, bit) for bit in range(width))


def _unique(candidates):
    found = [item for index, item in zip(range(2), candidates)]
    return found[0] if len(found) == 1 else None


def _arx_round_shape(graph, round_components, left, right, width):
    """Return one round's shape and its output words, or ``None``."""

    alpha = _unique(
        item
        for item in round_components
        if isinstance(item, Rotate) and _bit_sources(graph, item) == (left,)
    )
    beta = _unique(
        item
        for item in round_components
        if isinstance(item, Rotate) and _bit_sources(graph, item) == (right,)
    )
    if alpha is None or beta is None:
        return None
    addition = _unique(
        item
        for item in round_components
        if isinstance(item, ModularAdd)
        and _bit_sources(graph, item) == (_produced_bits(alpha, width), right)
    )
    if addition is None:
        return None
    # Follow any round-key injection; a key difference of zero leaves the
    # addition output and the next left word with the same difference.
    produced = _produced_bits(addition, width)
    while True:
        injection = _unique(
            item
            for item in round_components
            if isinstance(item, Xor)
            and produced in _bit_sources(graph, item)
            and _produced_bits(beta, width) not in _bit_sources(graph, item)
        )
        if injection is None:
            break
        produced = _produced_bits(injection, width)
    combined = _unique(
        item
        for item in round_components
        if isinstance(item, Xor)
        and set(_bit_sources(graph, item)) == {_produced_bits(beta, width), produced}
    )
    if combined is None:
        return None
    shape = _ArxRound(
        addition.component_id,
        alpha.amount if alpha.direction == "right" else (width - alpha.amount) % width,
        beta.amount if beta.direction == "left" else (width - beta.amount) % width,
    )
    return shape, produced, _produced_bits(combined, width)


def _arx_shape(primitive: Primitive) -> ArxShape:
    """Recognise the two-word ARX wiring of a graph, by structure alone."""

    graph = primitive.graph
    names = [name for name in graph.input_arrays if name != "key"]
    state = graph.input_arrays[names[0]] if len(names) == 1 else None
    if (
        state is None
        or not isinstance(state.array_type.unit_type, Word)
        or state.array_type.unit_count != 2
        or not graph.rounds
    ):
        raise NotImplementedError(_SHAPE_MESSAGE)
    width = state.array_type.unit_type.width
    left = tuple((names[0], bit) for bit in range(width))
    right = tuple((names[0], bit) for bit in range(width, 2 * width))
    rounds = []
    for round_ in graph.rounds:
        found = _arx_round_shape(graph, round_.components, left, right, width)
        if found is None:
            raise NotImplementedError(_SHAPE_MESSAGE)
        shape, left, right = found
        rounds.append(shape)
    output = graph.output
    if output is None or tuple(graph.selection_bit_sources(output)) != left + right:
        raise NotImplementedError(_SHAPE_MESSAGE)
    return ArxShape(names[0], width, tuple(rounds))


_SHAPE_MESSAGE = (
    "the ARX search needs a graph whose rounds all read a two-word state as "
    "(L >>> alpha) + R, (R <<< beta) xor L'"
)


def supports_arx_search(primitive: Primitive) -> bool:
    """Say whether this graph has the two-word ARX shape the search needs."""

    return arx_search_size(primitive) is not None


def arx_search_size(primitive: Primitive) -> tuple[int, int] | None:
    """Return the word width and round count of an ARX graph, else ``None``."""

    try:
        shape = _arx_shape(primitive)
    except NotImplementedError:
        return None
    return shape.width, len(shape.rounds)


class _SatWeightSearch:
    """Binary search over the maximum trail weight, counting solver effort."""

    def __init__(self, solver, bounded, runtime, peak_memory):
        self._solver = solver
        self._bounded = bounded
        self.runtime = runtime
        self.peak_memory = peak_memory

    def _solve(self, model):
        solved = self._solver.solve(_cnf(model.smt_formula()))
        self.runtime += solved.runtime_seconds
        if solved.peak_memory_bytes is not None:
            self.peak_memory = max(self.peak_memory or 0, solved.peak_memory_bytes)
        return solved

    def narrow(self, best_model, best):
        """Return the best model, its characteristic and the proven bound."""

        lower_bound, upper_bound = 0, int(best.total_weight)
        while lower_bound < upper_bound:
            candidate_bound = (lower_bound + upper_bound) // 2
            model = self._bounded(candidate_bound)
            solved = self._solve(model)
            if solved.status is SatStatus.UNSATISFIABLE:
                lower_bound = candidate_bound + 1
                continue
            if solved.status is not SatStatus.SATISFIABLE:
                raise SolverInconclusiveError(
                    "SAT solver did not complete the differential-trail search"
                )
            best = model.decode_characteristic(solved.assignment)
            best_model = model
            upper_bound = min(candidate_bound, int(best.total_weight))
        return best_model, best, lower_bound

    def reconstruct(self, best_model, best, bound):
        """Re-solve at the proven bound when the incumbent sits above it."""

        if best.total_weight == bound:
            return best_model, best
        model = self._bounded(bound)
        solved = self._solve(model)
        if solved.status is not SatStatus.SATISFIABLE:
            raise RuntimeError("SAT optimum could not be reconstructed")
        return model, model.decode_characteristic(solved.assignment)


def find_arx_xor_differential(
    primitive: Primitive,
    solver: object | None = None,
) -> TrailSearchResult:
    """Find the exact optimum of a two-word ARX graph with SAT.

    Kissat is the default. The search first obtains a feasible trail, then
    uses binary search over the maximum trail weight. An unsatisfiable bound
    immediately below the returned weight proves optimality.
    """

    started = perf_counter()
    shape = _arx_shape(primitive)
    from claasp.representations.constraints.smt import WordXorDifferentialSMTModel

    selected_solver = KissatSolver() if solver is None else solver
    if not hasattr(selected_solver, "solve"):
        raise TypeError("solver must provide a solve(formula) method")

    fixed_inputs = {name: 0 for name in primitive.graph.input_arrays if name != shape.state_input}
    feasible_model = WordXorDifferentialSMTModel(
        primitive,
        nonzero_input=shape.state_input,
        fixed_input_differences=fixed_inputs,
    )
    feasible = selected_solver.solve(_cnf(feasible_model.smt_formula()))
    runtime = feasible.runtime_seconds
    peak_memory = feasible.peak_memory_bytes
    if feasible.status is not SatStatus.SATISFIABLE:
        if feasible.status is SatStatus.UNSATISFIABLE:
            raise RuntimeError("no nonzero ARX XOR-differential trail exists")
        raise SolverInconclusiveError("SAT solver did not complete the differential-trail search")

    def bounded(maximum_weight):
        return WordXorDifferentialSMTModel(
            primitive,
            maximum_weight=maximum_weight,
            nonzero_input=shape.state_input,
            fixed_input_differences=fixed_inputs,
        )

    search = _SatWeightSearch(selected_solver, bounded, runtime, peak_memory)
    best_model = feasible_model
    best = feasible_model.decode_characteristic(feasible.assignment)
    best_model, best, lower_bound = search.narrow(best_model, best)
    best_model, best = search.reconstruct(best_model, best, lower_bound)
    runtime, peak_memory = search.runtime, search.peak_memory

    trail = _trail_from_sat_characteristic(shape, best)
    version_method = getattr(selected_solver, "version", None)
    metadata = TrailSearchMetadata(
        "SAT optimization by binary search over the differential-weight bound",
        solver="Kissat"
        if isinstance(selected_solver, KissatSolver)
        else type(selected_solver).__name__,
        solver_version=version_method() if callable(version_method) else None,
        runtime_seconds=runtime,
        peak_memory_bytes=peak_memory,
    )
    propagation = xor_differential_propagation(
        primitive,
        trail,
        input_differences=dict(best.input_differences),
    )
    # Include Python-side model construction and witness validation in the
    # reported runtime rather than only the subprocess CPU time.
    metadata = TrailSearchMetadata(
        metadata.technique,
        metadata.solver,
        metadata.solver_version,
        max(runtime, perf_counter() - started),
        peak_memory,
    )
    if not best_model.check_characteristic(best):
        raise RuntimeError("SAT solver returned an invalid differential characteristic")
    constraint_models = best_model.smt_formula().constraint_models
    return TrailSearchResult(
        trail,
        float(lower_bound),
        metadata,
        propagation.components,
        constraint_models,
        propagation.rounds,
    )


def _find_arx_xor_differential_bounded(
    primitive: Primitive,
    shape: ArxShape,
) -> TrailSearchResult:
    """Return a dependency-free incumbent witness, without an optimality proof."""

    started = perf_counter()
    width = shape.width
    semantics = ModularAddTransitionSemantics(width)
    known_lower_bound = 1.0

    best = None
    # Sparse inputs provide a deterministic incumbent for the exact search.
    # Taking the most probable transition at each round is sufficient here:
    # this helper supplies a witness, while Matsui search proves optimality.
    candidates = tuple((1 << bit, 0) for bit in range(width)) + tuple(
        (0, 1 << bit) for bit in range(width)
    )
    for left, right in candidates:
        state = (left, right)
        steps = []
        for round_shape in shape.rounds:
            rotated_left = _rotate_right(state[0], round_shape.alpha, width)
            transition = semantics.possible_transitions(rotated_left, state[1])[0]
            steps.append(TrailStep(round_shape.addition_id, transition))
            next_left = transition.output_pattern.value
            state = (
                next_left,
                _rotate_left(state[1], round_shape.beta, width) ^ next_left,
            )
        trail = Trail(
            TrailKind.XOR_DIFFERENTIAL,
            XorDifference((left << width) | right, 2 * width),
            XorDifference((state[0] << width) | state[1], 2 * width),
            tuple(steps),
        )
        if best is None or trail.total_weight < best.total_weight:
            best = trail
        if trail.total_weight == known_lower_bound:
            return _bounded_differential_result(primitive, shape, trail, known_lower_bound, started)
    if best is None:
        raise RuntimeError("no nonzero ARX trail was found")
    return _bounded_differential_result(primitive, shape, best, known_lower_bound, started)


@dataclass(frozen=True, slots=True)
class _ArxMatsuiRound:
    input_state: tuple[int, int]
    output_state: tuple[int, int]
    step: TrailStep


def _matsui_successors(shape, semantics):
    """Return the Matsui successor generator of one ARX shape."""

    width = shape.width

    def candidates_of(round_index, state, strict_minimum):
        """Branch over both addends in the first round, over the output later."""

        if round_index == 0:
            return modular_add_differences_above(width, strict_minimum)
        left, right = state
        return modular_add_differences_above(
            width,
            strict_minimum,
            left=_rotate_right(left, shape.rounds[round_index].alpha, width),
            right=right,
        )

    def edge_of(round_shape, input_state, candidate):
        """Turn one addition candidate into its boundary and trail step."""

        next_left = candidate.output
        next_right = _rotate_left(input_state[1], round_shape.beta, width) ^ next_left
        transition = semantics.xor_differential(candidate.left, candidate.right, candidate.output)
        if Fraction(transition.numerator, transition.denominator) != candidate.probability:
            raise RuntimeError("partial xdp+ search disagrees with exact transition semantics")
        output_state = (next_left, next_right)
        return MatsuiEdge(
            output_state,
            candidate.probability,
            _ArxMatsuiRound(
                input_state,
                output_state,
                TrailStep(round_shape.addition_id, transition),
            ),
        )

    def successors(round_index, state, strict_minimum):
        round_shape = shape.rounds[round_index]
        for candidate in candidates_of(round_index, state, strict_minimum):
            if round_index:
                input_state = state
            else:
                input_state = (
                    _rotate_left(candidate.left, round_shape.alpha, width),
                    candidate.right,
                )
                if input_state == (0, 0):
                    continue
            yield edge_of(round_shape, input_state, candidate)

    return successors


def _find_arx_xor_differential_matsui(primitive: Primitive) -> TrailSearchResult:
    """Prove the exact optimum of a two-word ARX graph without a solver.

    The search follows Matsui's round recursion and uses the monotone partial
    xdp+ bound of Biryukov--Velichkov--Le Corre inside each modular addition.
    A sparse search supplies only the initial feasible incumbent. Optimality
    follows from exhaustive low-bit-first exploration of every transition
    that could improve it, with exact rational probability comparisons.
    """

    started = perf_counter()
    shape = _arx_shape(primitive)
    width = shape.width
    semantics = ModularAddTransitionSemantics(width)
    seed = _find_arx_xor_differential_bounded(primitive, shape).trail
    if not check_arx_trail(primitive, seed):
        raise RuntimeError("the Matsui incumbent failed independent validation")
    seed_rounds = _arx_round_records(shape, seed)
    incumbent_probability = _trail_probability(seed)

    successors = _matsui_successors(shape, semantics)

    number_of_rounds = len(primitive.graph.rounds)
    outcome = matsui_branch_and_bound(
        rounds=number_of_rounds,
        initial_state=(0, 0),
        incumbent_probability=incumbent_probability,
        incumbent_payload=seed_rounds,
        # Probability one is a safe bound for every unsearched suffix.
        suffix_probability_bounds=(Fraction(1),) * (number_of_rounds + 1),
        successors=successors,
    )
    records = outcome.payload
    mask = (1 << width) - 1
    trail = Trail(
        TrailKind.XOR_DIFFERENTIAL,
        XorDifference((records[0].input_state[0] << width) | records[0].input_state[1], 2 * width),
        XorDifference(
            (records[-1].output_state[0] << width) | records[-1].output_state[1],
            2 * width,
        ),
        tuple(record.step for record in records),
    )
    if trail.output_pattern.value & ~((mask << width) | mask):
        raise RuntimeError("Matsui search produced an out-of-range state")
    if _trail_probability(trail) != outcome.probability or not check_arx_trail(primitive, trail):
        raise RuntimeError("Matsui search produced an invalid ARX trail")
    statistics = outcome.statistics
    metadata = TrailSearchMetadata(
        "exact Matsui branch-and-bound with monotone partial xdp+ bounds "
        f"({statistics.visited_nodes} round nodes; nested partial-carry pruning)",
        runtime_seconds=perf_counter() - started,
    )
    propagation = xor_differential_propagation(
        primitive,
        trail,
        input_differences=_input_differences(primitive, shape, trail),
    )
    return TrailSearchResult(
        trail,
        trail.total_weight,
        metadata,
        propagation.components,
        round_transitions=propagation.rounds,
    )


def _arx_round_records(shape: ArxShape, trail: Trail) -> tuple[_ArxMatsuiRound, ...]:
    width = shape.width
    mask = (1 << width) - 1
    state = (trail.input_pattern.value >> width, trail.input_pattern.value & mask)
    records = []
    for round_shape, step in zip(shape.rounds, trail.steps):
        next_state = (
            step.transition.output_pattern.value,
            _rotate_left(state[1], round_shape.beta, width) ^ step.transition.output_pattern.value,
        )
        records.append(_ArxMatsuiRound(state, next_state, step))
        state = next_state
    return tuple(records)


def _trail_probability(trail: Trail) -> Fraction:
    probability = Fraction(1)
    for step in trail.steps:
        probability *= Fraction(step.transition.numerator, step.transition.denominator)
    return probability


def check_arx_trail(primitive: Primitive, trail: Trail) -> bool:
    """Independently check every addition and the deterministic ARX wiring."""

    try:
        shape = _arx_shape(primitive)
    except NotImplementedError:
        return False
    width = shape.width
    if trail.kind is not TrailKind.XOR_DIFFERENTIAL or len(trail.steps) != len(shape.rounds):
        return False
    if tuple(step.component_id for step in trail.steps) != tuple(
        round_shape.addition_id for round_shape in shape.rounds
    ):
        return False
    semantics = ModularAddTransitionSemantics(width)
    if any(not semantics.check(step.transition) for step in trail.steps):
        return False
    mask = (1 << width) - 1
    left, right = trail.input_pattern.value >> width, trail.input_pattern.value & mask
    for round_shape, step in zip(shape.rounds, trail.steps):
        expected_input = (_rotate_right(left, round_shape.alpha, width) << width) | right
        if step.transition.input_pattern.value != expected_input:
            return False
        left = step.transition.output_pattern.value
        right = _rotate_left(right, round_shape.beta, width) ^ left
    return trail.output_pattern.value == (left << width) | right


def find_four_round_speck_xor_linear(primitive: Primitive) -> TrailSearchResult:
    """Restore and verify the legacy four-round Speck linear optimum."""

    started = perf_counter()
    width = _validate_speck_linear_slice(primitive)
    semantics = ModularAddXorLinearSemantics(width)
    boundary_masks = (
        (0x40B0, 0x10C1),
        (0x0080, 0x4001),
        (0x0000, 0x0001),
        (0x0004, 0x0004),
        (0x2C10, 0x2010),
    )
    steps = []
    for round_number, ((left, right), (next_left, next_right)) in enumerate(
        zip(boundary_masks, boundary_masks[1:])
    ):
        addition, alpha_component, beta_component = _state_round_components(
            primitive,
            round_number,
        )
        alpha, beta = alpha_component.amount, beta_component.amount
        add_left = _rotate_right(left, alpha, width)
        add_right = right ^ _rotate_right(next_right, beta, width)
        add_output = next_left ^ next_right
        steps.append(
            TrailStep(
                addition.component_id,
                semantics.xor_linear(add_left, add_right, add_output),
            )
        )
    trail = Trail(
        TrailKind.XOR_LINEAR,
        XorMask((boundary_masks[0][0] << width) | boundary_masks[0][1], 2 * width),
        XorMask((boundary_masks[-1][0] << width) | boundary_masks[-1][1], 2 * width),
        tuple(steps),
    )
    round_transitions = tuple(
        TrailRoundTransition(
            round_number,
            XorMask((output[0] << width) | output[1], 2 * width),
            step.transition.numerator,
            step.transition.denominator,
            step.transition.sign,
        )
        for round_number, (output, step) in enumerate(zip(boundary_masks[1:], steps))
    )
    return TrailSearchResult(
        trail,
        3.0,
        TrailSearchMetadata(
            "fixed-trail verification with exact modular-addition correlations",
            runtime_seconds=perf_counter() - started,
        ),
        round_transitions=round_transitions,
    )


def _bounded_differential_result(primitive, shape, trail, lower_bound, started):
    metadata = TrailSearchMetadata(
        "bounded enumeration over single-bit inputs and exact modular-addition transitions",
        runtime_seconds=perf_counter() - started,
    )
    propagation = xor_differential_propagation(
        primitive,
        trail,
        input_differences=_input_differences(primitive, shape, trail),
    )
    return TrailSearchResult(
        trail,
        lower_bound,
        metadata,
        propagation.components,
        round_transitions=propagation.rounds,
    )


def _cnf(formula) -> CNFFormula:
    return CNFFormula(
        formula.variables,
        formula.assertions,
        formula.provenance,
        formula.constraint_models,
    )


def _input_differences(primitive, shape: ArxShape, trail: Trail) -> dict[str, int]:
    """Give the state its trail difference and every other input zero."""

    differences = dict.fromkeys(primitive.graph.input_arrays, 0)
    differences[shape.state_input] = trail.input_pattern.value
    return differences


def _trail_from_sat_characteristic(shape: ArxShape, characteristic) -> Trail:
    state_additions = {round_shape.addition_id for round_shape in shape.rounds}
    steps = tuple(
        TrailStep(step.component_id.removesuffix("[0]"), step.transition)
        for step in characteristic.steps
        if step.component_id.removesuffix("[0]") in state_additions
    )
    state = dict(characteristic.input_differences)[shape.state_input]
    return Trail(
        TrailKind.XOR_DIFFERENTIAL,
        XorDifference(state, 2 * shape.width),
        XorDifference(characteristic.output_difference, 2 * shape.width),
        steps,
    )


def check_speck_linear_trail(primitive: Primitive, trail: Trail) -> bool:
    """Independently check modular-add correlations and backward mask wiring."""

    plaintext = primitive.graph.input_arrays.get("plaintext")
    if (
        primitive.family_name != "speck"
        or plaintext is None
        or not isinstance(plaintext.array_type.unit_type, Word)
    ):
        return False
    width = plaintext.array_type.unit_type.width
    if trail.kind is not TrailKind.XOR_LINEAR or len(trail.steps) != len(primitive.graph.rounds):
        return False
    if trail.input_pattern.width != 2 * width or trail.output_pattern.width != 2 * width:
        return False
    expected_ids = tuple(
        _state_round_components(primitive, round_number)[0].component_id
        for round_number in range(len(primitive.graph.rounds))
    )
    if tuple(step.component_id for step in trail.steps) != expected_ids:
        return False
    semantics = ModularAddXorLinearSemantics(width)
    if any(not semantics.check(step.transition) for step in trail.steps):
        return False
    mask = (1 << width) - 1
    left = trail.input_pattern.value >> width
    right = trail.input_pattern.value & mask
    for round_number, step in enumerate(trail.steps):
        _, alpha_component, beta_component = _state_round_components(
            primitive,
            round_number,
        )
        alpha, beta = alpha_component.amount, beta_component.amount
        add_left = step.transition.input_pattern.value >> width
        add_right = step.transition.input_pattern.value & mask
        add_output = step.transition.output_pattern.value
        if add_left != _rotate_right(left, alpha, width):
            return False
        # Solve m = left' xor right' and the mask propagation through ROL.
        rotated_next_right = right ^ add_right
        next_right = _rotate_left(rotated_next_right, beta, width)
        next_left = add_output ^ next_right
        left, right = next_left, next_right
    return trail.output_pattern.value == (left << width) | right


def _validate_speck_linear_slice(primitive: Primitive) -> int:
    plaintext = primitive.graph.input_arrays.get("plaintext")
    if (
        primitive.family_name != "speck"
        or len(primitive.graph.rounds) != 4
        or plaintext is None
        or not isinstance(plaintext.array_type.unit_type, Word)
        or plaintext.array_type.unit_type.width != 16
    ):
        raise NotImplementedError(
            "the reviewed ARX linear slice currently supports four-round Speck32/64"
        )
    return 16


def _state_round_components(primitive: Primitive, round_number: int):
    """Return the state addition and rotations by graph structure, not ids."""

    components = primitive.graph.rounds[round_number].components
    addition = next((item for item in components if isinstance(item, ModularAdd)), None)
    rotations = tuple(item for item in components if isinstance(item, Rotate))[:2]
    if addition is None or len(rotations) != 2:
        raise ValueError(f"Speck round {round_number} lacks its ARX state operations")
    return addition, rotations[0], rotations[1]


def _rotate_left(value: int, amount: int, width: int) -> int:
    mask = (1 << width) - 1
    return ((value << amount) | (value >> (width - amount))) & mask


def _rotate_right(value: int, amount: int, width: int) -> int:
    mask = (1 << width) - 1
    return ((value >> amount) | (value << (width - amount))) & mask
