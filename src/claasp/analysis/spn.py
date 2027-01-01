"""Exact SPN trail search over typed primitive graphs.

The substitution layer and the bit permutation of every round are read from
the graph wiring, so any substitution-permutation primitive built from
S-boxes over a bit state is searched, whatever its family is called.
"""

from dataclasses import dataclass
from fractions import Fraction
from time import perf_counter

from claasp.analysis._trail_propagation import xor_differential_propagation
from claasp.components import BitVectorSBox, Permutation
from claasp.graph import Primitive
from claasp.semantics.cryptanalysis import (
    SBoxTransitionSemantics,
    Trail,
    TrailKind,
    TrailRoundTransition,
    TrailSearchMetadata,
    TrailSearchResult,
    TrailStep,
    XorDifference,
    XorMask,
)
from claasp.unit_types import Bit


@dataclass(frozen=True, slots=True)
class _SpnRound:
    """One substitution layer and the bit permutation that follows it."""

    sbox_ids: tuple[str, ...]
    tables: tuple[tuple[int, ...], ...]
    widths: tuple[int, ...]
    offsets: tuple[int, ...]
    permutation: tuple[int, ...] | None


@dataclass(frozen=True, slots=True)
class SpnShape:
    """The substitution-permutation wiring a graph was found to have."""

    state_input: str
    width: int
    rounds: tuple[_SpnRound, ...]


def _bit_sources(graph, component):
    return tuple(tuple(graph.selection_bit_sources(selection)) for selection in component.inputs)


def _produced_bits(component, width):
    return tuple((component.component_id, bit) for bit in range(width))


def _is_injection(graph, component, state) -> bool:
    """Return whether ``component`` adds something of the state's own width to it."""

    width = len(state)
    sources = _bit_sources(graph, component)
    others = [entry for entry in sources if entry != state]
    if len(sources) < 2 or len(others) != len(sources) - 1:
        return False
    return not any(len(entry) != width or set(entry) & set(state) for entry in others)


def _follow_injections(graph, components, state):
    """Walk past every round-key injection that leaves the state width alone.

    A key difference of zero, and a key mask of zero, pass through such an
    injection unchanged, so the trail state is the same on both sides of it.
    """

    width = len(state)
    seen: set[str] = set()
    while True:
        injection = next(
            (
                item
                for item in components
                if item.component_id not in seen and _is_injection(graph, item, state)
            ),
            None,
        )
        if injection is None:
            return state
        seen.add(injection.component_id)
        state = _produced_bits(injection, width)


def _sbox_layer(graph, components, state):
    """Return the S-boxes that tile ``state`` in order, or ``None``."""

    positions = {bit: index for index, bit in enumerate(state)}
    layer = []
    for item in components:
        if not isinstance(item, BitVectorSBox):
            continue
        sources = _bit_sources(graph, item)
        if len(sources) != 1 or item.output_bit_size != len(sources[0]):
            continue
        indices = [positions.get(bit) for bit in sources[0]]
        if any(index is None for index in indices):
            continue
        if indices != list(range(indices[0], indices[0] + len(indices))):
            continue
        layer.append((indices[0], item))
    layer.sort(key=lambda entry: entry[0])
    covered = 0
    for start, item in layer:
        if start != covered:
            return None
        covered += item.output_bit_size
    return tuple(layer) if covered == len(state) else None


def _spn_shape(primitive: Primitive) -> SpnShape:
    """Recognise the substitution-permutation wiring of a graph, by structure."""

    graph = primitive.graph
    names = [name for name in graph.input_arrays if name != "key"]
    array = graph.input_arrays[names[0]] if len(names) == 1 else None
    if array is None or not isinstance(array.array_type.unit_type, Bit):
        raise NotImplementedError("SPN trail search needs one bit-array state input")
    width = array.array_type.unit_count
    state = tuple((names[0], bit) for bit in range(width))
    rounds = []
    for round_object in graph.rounds:
        components = tuple(round_object.components)
        state = _follow_injections(graph, components, state)
        layer = _sbox_layer(graph, components, state)
        if layer is None:
            raise NotImplementedError("SPN trail search needs a full S-box layer per round")
        produced: list[tuple[str, int]] = []
        for _, item in layer:
            produced.extend(_produced_bits(item, item.output_bit_size))
        state = tuple(produced)
        permutation = None
        for item in components:
            if isinstance(item, Permutation) and _bit_sources(graph, item) == (state,):
                permutation = tuple(item.mapping)
                state = _produced_bits(item, width)
                break
        rounds.append(
            _SpnRound(
                tuple(item.component_id for _, item in layer),
                tuple(tuple(item.table) for _, item in layer),
                tuple(item.output_bit_size for _, item in layer),
                tuple(start for start, _ in layer),
                permutation,
            )
        )
    if not rounds:
        raise NotImplementedError("SPN trail search needs at least one round")
    return SpnShape(names[0], width, tuple(rounds))


def supports_spn_search(primitive: Primitive) -> bool:
    """Return whether ``primitive`` has a searchable SPN wiring.

    EXAMPLES::

        >>> from claasp.analysis.spn import supports_spn_search
        >>> from claasp.primitives import Present, Speck
        >>> supports_spn_search(Present(number_of_rounds=2))
        True
        >>> supports_spn_search(Speck(number_of_rounds=2))
        False
    """

    try:
        _spn_shape(primitive)
    except NotImplementedError:
        return False
    return True


def spn_search_size(primitive: Primitive) -> tuple[int, int, int] | None:
    """Return ``(state width, widest S-box, rounds)``, or ``None``.

    EXAMPLES::

        >>> from claasp.analysis.spn import spn_search_size
        >>> from claasp.primitives import Present
        >>> spn_search_size(Present(number_of_rounds=3))
        (64, 4, 3)
    """

    try:
        shape = _spn_shape(primitive)
    except NotImplementedError:
        return None
    return shape.width, max(max(item.widths) for item in shape.rounds), len(shape.rounds)


def _permute(value: int, width: int, mapping: tuple[int, ...] | None) -> int:
    """Move every bit of an MSB-first state through a bit permutation."""

    if mapping is None:
        return value
    output = 0
    for output_position, input_position in enumerate(mapping):
        bit = (value >> (width - 1 - input_position)) & 1
        output |= bit << (width - 1 - output_position)
    return output


def _probability(transition) -> Fraction:
    return Fraction(transition.numerator, transition.denominator)


def _is_trivial(transition) -> bool:
    return transition.input_pattern.value == 0 and transition.output_pattern.value == 0


def _sbox_rows(table: tuple[int, ...], kind: TrailKind):
    """Return each input pattern's transitions, and all of them, best first."""

    semantics = SBoxTransitionSemantics(table)
    size = 1 << semantics.width
    rows = []
    for value in range(size):
        choices = [
            transition
            for output in range(size)
            if (
                transition := (
                    semantics.xor_differential(value, output)
                    if kind is TrailKind.XOR_DIFFERENTIAL
                    else semantics.xor_linear(value, output)
                )
            ).is_possible
        ]
        choices.sort(key=lambda item: (-_probability(item), item.output_pattern.value))
        rows.append(tuple(choices))
    free = sorted(
        ((value, transition) for value, choices in enumerate(rows) for transition in choices),
        key=lambda item: (-_probability(item[1]), item[0], item[1].output_pattern.value),
    )
    return tuple(rows), tuple(free)


def _sbox_tables(shape: SpnShape, kind: TrailKind):
    tables: dict[tuple[int, ...], tuple] = {}
    for round_shape in shape.rounds:
        for table in round_shape.tables:
            if table not in tables:
                tables[table] = _sbox_rows(table, kind)
    return tables


def _slice_shift(shape: SpnShape, round_shape: _SpnRound, position: int) -> int:
    return shape.width - round_shape.offsets[position] - round_shape.widths[position]


def _spn_seed(shape: SpnShape, suffix, tables):
    """Return a feasible trail: one chosen S-box, then the best of each round.

    The result is only the first incumbent. It bounds the branch-and-bound
    from below; optimality comes from the exhaustion that follows, never
    from this trail.
    """

    best = None
    first = suffix[0]
    for position, table in enumerate(first.tables):
        shift = _slice_shift(shape, first, position)
        for value in range(1, 1 << first.widths[position]):
            for transition in tables[table][0][value]:
                state = _permute(
                    transition.output_pattern.value << shift, shape.width, first.permutation
                )
                steps, probability, state = _greedy_continuation(shape, suffix[1:], tables, state)
                steps = (TrailStep(first.sbox_ids[position], transition), *steps)
                probability *= _probability(transition)
                if best is None or probability > best[0]:
                    best = (probability, value << shift, state, steps)
    if best is None:
        raise RuntimeError("no nonzero SPN trail was found")
    return best


def _greedy_continuation(shape: SpnShape, rounds, tables, state):
    """Take each round's best transition per S-box, from ``state`` onwards."""

    steps: list[TrailStep] = []
    probability = Fraction(1)
    for round_shape in rounds:
        output = 0
        for position, table in enumerate(round_shape.tables):
            shift = _slice_shift(shape, round_shape, position)
            value = (state >> shift) & ((1 << round_shape.widths[position]) - 1)
            choice = tables[table][0][value][0]
            if not _is_trivial(choice):
                steps.append(TrailStep(round_shape.sbox_ids[position], choice))
            probability *= _probability(choice)
            output |= choice.output_pattern.value << shift
        state = _permute(output, shape.width, round_shape.permutation)
    return tuple(steps), probability, state


def _candidates(shape: SpnShape, round_shape: _SpnRound, position: int, tables, state):
    """Return one S-box's ``(input pattern, transition)`` choices, best first.

    A ``state`` of ``None`` means the first round's input pattern is still
    free, so every input pattern of this S-box is a candidate.
    """

    rows, free = tables[round_shape.tables[position]]
    if state is None:
        return free
    shift = _slice_shift(shape, round_shape, position)
    value = (state >> shift) & ((1 << round_shape.widths[position]) - 1)
    return tuple((value, transition) for transition in rows[value])


def _extended(steps, round_shape: _SpnRound, position: int, transition):
    """Record a transition as a trail step unless it is the trivial one."""

    if _is_trivial(transition):
        return steps
    return (*steps, TrailStep(round_shape.sbox_ids[position], transition))


@dataclass(frozen=True, slots=True)
class _Partial:
    """A trail under construction: probability, steps and input pattern."""

    probability: Fraction
    steps: tuple[TrailStep, ...]
    origin: int


@dataclass(slots=True)
class _SpnBranchAndBound:
    """The search of one suffix: its shape, its bounds and its incumbent."""

    shape: SpnShape
    suffix: tuple[_SpnRound, ...]
    tables: dict
    bounds: list[Fraction]
    best: tuple
    nodes: int = 0

    def run(self):
        self.visit(0, 0, _Partial(Fraction(1), (), 0))
        return self.best, self.nodes

    def visit(self, index: int, state: int, partial: _Partial) -> None:
        """Record a finished trail, or start the layer of round ``index``."""

        if index == len(self.suffix):
            if partial.origin and partial.probability > self.best[0]:
                self.best = (partial.probability, partial.origin, state, partial.steps)
            return
        self.nodes += 1
        self.assign(index, 0, state, partial, (0, 0))

    def assign(self, index: int, position: int, state: int, partial: _Partial, layer) -> None:
        """Choose one S-box transition of round ``index`` and recurse."""

        round_shape = self.suffix[index]
        output, pattern = layer
        if position == len(round_shape.sbox_ids):
            next_state = _permute(output, self.shape.width, round_shape.permutation)
            finished = _Partial(partial.probability, partial.steps, partial.origin or pattern)
            self.visit(index + 1, next_state, finished)
            return
        shift = _slice_shift(self.shape, round_shape, position)
        known = None if index == 0 and not partial.origin else state
        remaining = self.bounds[len(self.suffix) - index - 1]
        for value, transition in _candidates(self.shape, round_shape, position, self.tables, known):
            probability = partial.probability * _probability(transition)
            # Candidates come best first and no later S-box can raise the
            # product, so the first failure ends this row.
            if probability * remaining <= self.best[0]:
                break
            steps = _extended(partial.steps, round_shape, position, transition)
            self.assign(
                index,
                position + 1,
                state,
                _Partial(probability, steps, partial.origin),
                (
                    output | (transition.output_pattern.value << shift),
                    pattern | (value << shift),
                ),
            )


def _spn_search(shape: SpnShape, suffix, tables, bounds, incumbent):
    """Prove the best trail of ``suffix``, pruned by proved suffix bounds."""

    return _SpnBranchAndBound(shape, tuple(suffix), tables, bounds, incumbent).run()


def _spn_optimum(shape: SpnShape, kind: TrailKind):
    """Prove each suffix optimum in turn, every one bounding the next search.

    Matsui's inductive bound needs an upper bound on every suffix. The exact
    optimum of the last ``k`` rounds is the tightest such bound, so the
    search runs over growing suffixes and keeps what it proved.
    """

    tables = _sbox_tables(shape, kind)
    bounds = [Fraction(1)]
    outcome = None
    nodes = 0
    for length in range(1, len(shape.rounds) + 1):
        suffix = shape.rounds[-length:]
        outcome, visited = _spn_search(
            shape, suffix, tables, bounds, _spn_seed(shape, suffix, tables)
        )
        bounds.append(outcome[0])
        nodes += visited
    assert outcome is not None
    return outcome, nodes


def _spn_round_states(shape: SpnShape, trail: Trail) -> tuple[int, ...] | None:
    """Replay a trail's S-box steps and return each round's output pattern."""

    width = shape.width
    steps = {step.component_id: step for step in trail.steps}
    if len(steps) != len(trail.steps):
        return None
    state = trail.input_pattern.value
    states = []
    for round_shape in shape.rounds:
        output = 0
        for position, component_id in enumerate(round_shape.sbox_ids):
            size = round_shape.widths[position]
            shift = _slice_shift(shape, round_shape, position)
            value = (state >> shift) & ((1 << size) - 1)
            step = steps.pop(component_id, None)
            if step is None:
                if value:
                    return None
                continue
            if step.transition.input_pattern.value != value:
                return None
            output |= step.transition.output_pattern.value << shift
        state = _permute(output, width, round_shape.permutation)
        states.append(state)
    return tuple(states) if not steps else None


def _check_spn(primitive: Primitive, trail: Trail, kind: TrailKind) -> bool:
    """Recompute every S-box transition and replay the SPN wiring."""

    try:
        shape = _spn_shape(primitive)
    except NotImplementedError:
        return False
    if trail.kind is not kind or trail.input_pattern.value == 0:
        return False
    if trail.input_pattern.width != shape.width or trail.output_pattern.width != shape.width:
        return False
    components = {component.component_id: component for component in primitive.graph.components}
    for step in trail.steps:
        component = components.get(step.component_id)
        if not isinstance(component, BitVectorSBox):
            return False
        semantics = SBoxTransitionSemantics(component.table, output_width=component.output_bit_size)
        if step.transition.kind is not kind or not semantics.check(step.transition):
            return False
    states = _spn_round_states(shape, trail)
    return states is not None and states[-1] == trail.output_pattern.value


def check_spn_trail(primitive: Primitive, trail: Trail) -> bool:
    """Independently recompute DDT transitions and SPN wiring in ``trail``.

    EXAMPLES::

        >>> from claasp.analysis.spn import check_spn_trail, find_spn_xor_differential
        >>> from claasp.primitives import Present
        >>> primitive = Present(number_of_rounds=2)
        >>> check_spn_trail(primitive, find_spn_xor_differential(primitive).trail)
        True
    """

    return _check_spn(primitive, trail, TrailKind.XOR_DIFFERENTIAL)


def check_spn_linear_trail(primitive: Primitive, trail: Trail) -> bool:
    """Independently recompute LAT entries and SPN wiring in ``trail``.

    EXAMPLES::

        >>> from claasp.analysis.spn import check_spn_linear_trail, find_spn_xor_linear
        >>> from claasp.primitives import Present
        >>> primitive = Present(number_of_rounds=3)
        >>> check_spn_linear_trail(primitive, find_spn_xor_linear(primitive).trail)
        True
    """

    return _check_spn(primitive, trail, TrailKind.XOR_LINEAR)


def find_spn_xor_differential(primitive: Primitive) -> TrailSearchResult:
    """Prove the exact XOR-differential optimum of an SPN graph.

    The S-box layer and the bit permutation of every round are read from the
    wiring. A branch-and-bound over S-box DDT transitions then proves the
    optimum of growing suffixes, each proved optimum bounding the longer
    search that follows it, with exact rational probabilities throughout.

    EXAMPLES::

        >>> from claasp.analysis.spn import find_spn_xor_differential
        >>> from claasp.primitives import Present
        >>> result = find_spn_xor_differential(Present(number_of_rounds=2))
        >>> (result.trail.total_weight, result.is_optimal)
        (4.0, True)
    """

    started = perf_counter()
    shape = _spn_shape(primitive)
    (_, origin, output, steps), nodes = _spn_optimum(shape, TrailKind.XOR_DIFFERENTIAL)
    trail = Trail(
        TrailKind.XOR_DIFFERENTIAL,
        XorDifference(origin, shape.width),
        XorDifference(output, shape.width),
        steps,
    )
    if not check_spn_trail(primitive, trail):
        raise RuntimeError("the SPN differential search produced an invalid trail")
    metadata = TrailSearchMetadata(
        "exact branch-and-bound over S-box DDT transitions "
        f"({nodes} round nodes; proved suffix bounds)",
        runtime_seconds=perf_counter() - started,
    )
    differences = {shape.state_input: origin}
    if "key" in primitive.graph.input_arrays:
        differences["key"] = 0
    propagation = xor_differential_propagation(primitive, trail, input_differences=differences)
    return TrailSearchResult(
        trail,
        trail.total_weight,
        metadata,
        propagation.components,
        round_transitions=propagation.rounds,
    )


def find_spn_xor_linear(primitive: Primitive) -> TrailSearchResult:
    """Prove the exact XOR-linear optimum of an SPN graph.

    The search is the differential one with the S-box LAT in place of its
    DDT: masks pass through a round-key injection unchanged and through the
    bit permutation with it, so the same round recursion and the same proved
    suffix bounds apply, and every correlation keeps its exact sign.

    EXAMPLES::

        >>> from claasp.analysis.spn import find_spn_xor_linear
        >>> from claasp.primitives import Present
        >>> result = find_spn_xor_linear(Present(number_of_rounds=3))
        >>> (result.trail.total_weight, result.is_optimal)
        (4.0, True)
    """

    started = perf_counter()
    shape = _spn_shape(primitive)
    (_, origin, output, steps), nodes = _spn_optimum(shape, TrailKind.XOR_LINEAR)
    trail = Trail(
        TrailKind.XOR_LINEAR,
        XorMask(origin, shape.width),
        XorMask(output, shape.width),
        steps,
    )
    if not check_spn_linear_trail(primitive, trail):
        raise RuntimeError("the SPN linear search produced an invalid trail")
    metadata = TrailSearchMetadata(
        "exact branch-and-bound over S-box LAT transitions "
        f"({nodes} round nodes; proved suffix bounds)",
        runtime_seconds=perf_counter() - started,
    )
    states = _spn_round_states(shape, trail)
    assert states is not None
    by_round = {
        component_id: index
        for index, item in enumerate(shape.rounds)
        for component_id in item.sbox_ids
    }
    ratios = [Fraction(1)] * len(shape.rounds)
    signs = [1] * len(shape.rounds)
    for step in trail.steps:
        index = by_round[step.component_id]
        ratios[index] *= _probability(step.transition)
        signs[index] *= step.transition.sign
    return TrailSearchResult(
        trail,
        trail.total_weight,
        metadata,
        round_transitions=tuple(
            TrailRoundTransition(
                round_number,
                XorMask(state, shape.width),
                ratios[round_number].numerator,
                ratios[round_number].denominator,
                signs[round_number],
            )
            for round_number, state in enumerate(states)
        ),
    )
