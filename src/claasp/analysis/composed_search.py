"""Automatic searches over declared impossible and differential-linear models."""

from dataclasses import dataclass, replace
from fractions import Fraction
from subprocess import TimeoutExpired

from claasp._result_presentation import ImpossiblePlotMixin as _ImpossiblePlotMixin
from claasp._result_presentation import ImpossibleTerminalMixin as _ImpossibleTerminalMixin
from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp.drivers.solvers import KissatSolver, SatStatus
from claasp.representations.constraints.sat._optimization import (
    BINARY,
    FROM_ABOVE,
    FROM_BELOW,
    INCONCLUSIVE,
    minimize_integer,
)


@dataclass(frozen=True, slots=True)
class ImpossibleCandidate:
    """A checked contradiction at one internal round boundary.

    EXAMPLES::

        >>> ImpossibleCandidate(1, None, "bitwise").middle_round
        1
    """

    middle_round: int
    trail: object
    representation: str


@dataclass(frozen=True, slots=True)
class ImpossibleSearchResult(_ImpossibleTerminalMixin, _ImpossiblePlotMixin):
    """Candidates and explicit exhaustion status for the selected split search.

    EXAMPLES::

        >>> ImpossibleSearchResult((), (), True, "exhausted UNSAT").found
        False

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Print the full retained forward/backward round trail in a single difference
    column. The middle boundary appears twice, once per direction; ``!`` marks
    contradictory bit/word positions in a row between them. ``details=True`` adds component
    evidence. The default ``value_format="binary"`` uses MSB-first ``0b``
    patterns for both exact and partial values. Explicit ``"hex"`` formats known
    values in hexadecimal; ``"underscore_one"`` prints zero as ``_`` and
    ``"dot_one"`` as ``.``. Named key inputs are hidden in text and plots unless
    ``include_key=True``. Unknown
    ``?`` and abstract nonzero words ``*`` remain distinct from exact values. Graph boundary labels match
    ``middle_round`` (for AES these include the initial key/round graph offset).

    Requires Kissat for this runnable end-to-end example::

        >>> from claasp.primitives import Speck
        >>> result = Speck(number_of_rounds=6).analysis.search_impossible_differentials()  # doctest: +SKIP
        >>> result.to_terminal(value_format="underscore_one")  # doctest: +SKIP
        >>> result.to_terminal(details=True, value_format="binary")  # doctest: +SKIP
        >>> figure = result.plot(show=False, save_to="impossible.png")  # doctest: +SKIP

    Presentation also works without a solver from already retained evidence::

        >>> from claasp.representations.constraints.sat import WordImpossibleSATTrail
        >>> from claasp.semantics.cryptanalysis import ImpossiblePropagationBoundary, TruncatedXorDifference
        >>> boundary = ImpossiblePropagationBoundary(TruncatedXorDifference.parse('01?'), TruncatedXorDifference.parse('00?'))
        >>> witness = WordImpossibleSATTrail(None, None, boundary, (), middle_round=2)
        >>> result = ImpossibleSearchResult((ImpossibleCandidate(2, witness, 'bitwise'),), (2,), False, 'candidate limit')
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(value_format="underscore_one", file=output)
        >>> '_1?' in output.getvalue(), output.getvalue().count('.!.')
        (True, 1)
        >>> artifact = result.plot(show=False)
        >>> artifact.series[-1][1]
        (0.0, 1.0, 0.0)
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)

    EXAMPLES::

        >>> from io import StringIO
        >>> stream = StringIO()
        >>> ImpossibleSearchResult((), (1,), False, 'solver unknown').to_terminal(file=stream)
        >>> 'solver unknown' in stream.getvalue()
        True

    Plotting
    ~~~~~~~~

    An interrupted search has no invented candidate or probability.

    EXAMPLES::

        >>> result = ImpossibleSearchResult((), (1,), False, 'solver unknown')
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    candidates: tuple[ImpossibleCandidate, ...]
    attempted_rounds: tuple[int, ...]
    complete: bool
    termination: str
    representation: str | None = None

    @property
    def found(self) -> bool:
        """Return whether at least one checked model contradiction was found."""
        return bool(self.candidates)

    def require_complete(self) -> "ImpossibleSearchResult":
        """Reject a bounded enumeration before claiming full exhaustion."""
        if not self.complete:
            raise RuntimeError("impossible search is incomplete: " + self.termination)
        return self


def search_impossible_differentials(
    primitive,
    *,
    middle_round=None,
    split_order=None,
    input_pattern=None,
    output_pattern=None,
    active_input="plaintext",
    zero_difference_inputs=None,
    representation="auto",
    solver=None,
    limit=1,
) -> ImpossibleSearchResult:
    """Search all internal splits or a selected split, retaining checked witnesses.

    A finite limit is not an exhaustion certificate. Wordwise candidates carry
    the existing model's abstract interpretation rather than a new concrete
    probability claim. Unsupported operations fail explicitly.
    ``representation='auto'`` uses wordwise propagation for finite-field input
    units (including AES bytes), and bitwise propagation for Bit/Word graphs.
    Candidates explicitly record the representation. Automatic splits use
    published internal graph boundaries. AES split 2 follows encryption round
    one; graph round 0 contains key expansion/initial AddRoundKey and has no
    published cut. Existing AES round observations retain their indexing.
    A complete empty result excludes candidates only in the selected truncated
    model; it is not a proof that the primitive has no impossible differential.
    Requires Kissat; these examples run in its integration job. A one-candidate
    limit finds a checked contradiction but does not exhaust the search.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> result = ToySpeck(3).analysis.search_impossible_differentials(limit=1)  # doctest: +SKIP
        >>> result.found, result.complete  # doctest: +SKIP
        (True, False)
        >>> result.candidates[0].trail.boundary.is_impossible  # doctest: +SKIP
        True

    AES byte graphs select a wordwise model automatically. Requires Kissat::

        >>> from claasp.primitives import AES
        >>> result = AES(number_of_rounds=2).analysis.search_impossible_differentials()
        >>> result.representation, result.candidates[0].representation, result.complete
        ('wordwise', 'wordwise', False)
        >>> bool(result.candidates[0].trail.middle.contradictory_positions)
        True
    """
    from claasp.representations.constraints.sat import (
        WordImpossibleSATModel,
        WordwiseImpossibleSATModel,
    )

    if type(limit) is not int or limit <= 0:
        raise ValueError("limit must be a positive integer")
    if active_input not in primitive.graph.input_arrays:
        raise ValueError("active_input must name a primitive input")
    available = tuple(
        number + 1
        for number, _ in primitive.graph.round_output_boundaries
        if number + 1 < len(primitive.graph.rounds)
    )
    if len(primitive.graph.rounds) > 1 and not available:
        raise NotImplementedError("impossible search requires a published internal round boundary")
    if middle_round is not None and split_order is not None:
        raise ValueError("choose middle_round or split_order")
    splits = (
        ((middle_round,) if middle_round is not None else available)
        if split_order is None
        else tuple(split_order)
    )
    if len(set(splits)) != len(splits) or any(
        type(value) is not int or value not in available for value in splits
    ):
        raise ValueError("splits must be distinct published internal round boundaries")
    if representation not in {"auto", "bitwise", "wordwise"}:
        raise ValueError("representation must be auto, bitwise or wordwise")
    if representation == "auto":
        from claasp.unit_types import BinaryExtensionField

        selected = primitive.graph.input_arrays.get(active_input)
        representation = (
            "wordwise"
            if selected is not None
            and isinstance(selected.array_type.unit_type, BinaryExtensionField)
            else "bitwise"
        )
    from claasp.analysis._impossible_capabilities import _require_impossible_capability

    _require_impossible_capability(primitive, representation)
    zeros = (
        tuple(name for name in primitive.graph.input_arrays if name != active_input)
        if zero_difference_inputs is None
        else tuple(zero_difference_inputs)
    )
    solver = KissatSolver() if solver is None else solver
    candidates: list[ImpossibleCandidate] = []
    attempted: list[int] = []
    for split in splits:
        attempted.append(split)
        options = dict(active_input=active_input, zero_difference_inputs=zeros)
        model: WordImpossibleSATModel | WordwiseImpossibleSATModel
        if representation == "bitwise":
            model = WordImpossibleSATModel(
                primitive,
                split,
                input_pattern=input_pattern,
                output_pattern=output_pattern,
                **options,
            )
        else:
            model = WordwiseImpossibleSATModel(
                primitive,
                split,
                input_differences=input_pattern,
                output_differences=output_pattern,
                **options,
            )
        formula = model.cnf_formula()
        blocks: list[tuple[int, ...]] = []
        # Block external pattern pairs, not irrelevant auxiliary assignments.
        if representation == "bitwise":
            names = tuple(
                model._forward_map[name]
                for pair in model.forward_model._unit_arrays[active_input]
                for name in pair
            ) + tuple(
                model._backward_map[name]
                for pair in model.backward_model._unit_arrays["output"]
                for name in pair
            )
        else:
            names = tuple(
                model._forward_map[name]
                for word in model.forward_model._unit_arrays[active_input]
                for group in word
                for name in group
            ) + tuple(
                model._backward_map[name]
                for word in model.backward_model._unit_arrays["output"]
                for group in word
                for name in group
            )
        indices = {name: index for index, name in enumerate(formula.variables, 1)}
        while True:
            query = replace(
                formula,
                clauses=formula.clauses + tuple(blocks),
                provenance=formula.provenance + ("external_pattern_block",) * len(blocks),
            )
            run = solver.solve(query)
            if run.status is SatStatus.UNSATISFIABLE:
                break
            if run.status is not SatStatus.SATISFIABLE:
                return ImpossibleSearchResult(
                    tuple(candidates), tuple(attempted), False, run.status.value, representation
                )
            if run.assignment is None or not query.is_satisfied(run.assignment):
                raise RuntimeError("solver returned an invalid impossible-search witness")
            if len(candidates) == limit:
                return ImpossibleSearchResult(
                    tuple(candidates), tuple(attempted), False, "candidate limit", representation
                )
            trail = model.decode_trail(run.assignment)
            candidates.append(ImpossibleCandidate(split, trail, representation))
            blocks.append(
                tuple(-indices[name] if run.assignment[name] else indices[name] for name in names)
            )
            # A one-candidate query is a search, not an exhaustive enumeration.
            if len(candidates) == limit:
                return ImpossibleSearchResult(
                    tuple(candidates), tuple(attempted), False, "candidate limit", representation
                )
    return ImpossibleSearchResult(
        tuple(candidates), tuple(attempted), True, "exhausted UNSAT", representation
    )


@dataclass(frozen=True, slots=True)
class XorDifferentialLinearSearchResult(_PlotMixin):
    """Exact optimum of a declared characteristic score, not measured correlation.

    score = differential component probability * linear component correlation².
    A deterministic-truncated middle provides support constraints, not a
    probability estimate. Optimality is relative to these constraints.

    EXAMPLES::

        >>> XorDifferentialLinearSearchResult(None, None, None, (), True).found
        False

    Plotting
    ~~~~~~~~

    The objective is P_D * C_L²; the middle has no probability estimate.

    EXAMPLES::

        >>> result = XorDifferentialLinearSearchResult(None, None, None, (), False)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    trail: object | None
    partition: tuple[int, int, int] | None
    score: Fraction | None
    attempted_partitions: tuple[tuple[int, int, int], ...]
    complete: bool

    @property
    def found(self) -> bool:
        """Return whether a checked composed characteristic was found."""
        return self.trail is not None

    def require_complete(self) -> "XorDifferentialLinearSearchResult":
        """Reject an unfinished search before claiming model optimality."""
        if not self.complete:
            raise RuntimeError("differential-linear optimization is incomplete")
        return self

    def to_terminal(self, *, file=None):
        """Print the selected partition and exact model score."""
        print("Differential-linear characteristic search", file=file)
        print(f"partition: {self.partition}", file=file)
        print(f"component-product score: {self.score}", file=file)
        print(f"model optimization complete: {self.complete}", file=file)


def _objective_formula(model):
    from claasp.representations.constraints.sat import CNFFormula
    from claasp.representations.constraints.smt._probability_encoding import (
        _encode_probability_product,
    )

    formula = model.cnf_formula()
    variables, clauses, provenance = (
        list(formula.variables),
        list(formula.clauses),
        list(formula.provenance),
    )
    indices = {name: index for index, name in enumerate(variables, 1)}

    def allocate(name):
        if name not in indices:
            variables.append(name)
            indices[name] = len(variables)
        return name

    def add(clause, label):
        clauses.append(tuple(clause))
        provenance.append(label)

    factors, weights = [], []
    for namespace, local, copies in (
        ("differential", model._prefix._shared, 1),
        ("linear", model._linear._shared, 2),
    ):
        mapping = model._maps[namespace]
        if local._probability_bits:
            bits = tuple(
                bit
                if isinstance(bit, bool)
                else indices[mapping[local._formula.variables[abs(bit) - 1]]]
                * (1 if bit > 0 else -1)
                for bit in local._probability_bits
            )
            factors.extend([(local._probability_denominator.bit_length() - 1, bits)] * copies)
        else:
            weights.extend([mapping[name] for name in local._weight_names] * copies)
    bits, denominator = _encode_probability_product(factors, weights, allocate, indices, add)
    return (
        CNFFormula(tuple(variables), tuple(clauses), tuple(provenance), formula.constraint_models),
        bits,
        denominator,
    )


def find_optimal_xor_differential_linear_trail(
    primitive,
    *,
    prefix_rounds=None,
    middle_rounds=None,
    input_difference=None,
    output_mask=None,
    solver=None,
    log_file=None,
    strategy=BINARY,
    timeout_seconds=None,
) -> XorDifferentialLinearSearchResult:
    """Optimize all valid partitions using exact integer probability products.

    Specify prefix_rounds/middle_rounds to restrict the declared model search.
    Default execution uses the optional Kissat executable. No sampled or
    ``log_file`` appends exact probability-bound queries as JSON lines. No
    whole-primitive correlation is inferred from the characteristic score.

    ``strategy`` is ``"binary"`` (bisect the score of each partition) or
    ``"from_above"`` (find one characteristic, then ask for a strictly
    better score until UNSAT), as in ``TrailSearchStrategy``; ``"from_below"``
    is rejected because scores are not integral weights. ``timeout_seconds``
    cuts off each query of the default solver: the first cut-off ends the
    search with the best characteristic found and ``complete=False``.

    Requires Kissat; these examples run in its integration job. The score is
    P_D * C_L**2 for this characteristic model, not a measured whole-primitive
    correlation. require_complete() is needed before claiming model optimality.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> result = ToySpeck(3).analysis.find_optimal_xor_differential_linear_trail().require_complete()  # doctest: +SKIP
        >>> result.partition, result.score  # doctest: +SKIP
        ((1, 1, 1), Fraction(1, 1))
    """
    from claasp.analysis._search_progress import _SearchLog
    from claasp.representations.constraints.sat import (
        WordDeterministicXorDifferentialLinearSATModel,
    )

    order = getattr(strategy, "value", strategy)
    if order == FROM_BELOW:
        raise NotImplementedError(
            "the from_below strategy requires integral weights; use binary or from_above"
        )
    if order not in (BINARY, FROM_ABOVE):
        raise ValueError(
            f"unsupported trail-search strategy {strategy!r}; choose binary or from_above"
        )
    if solver is not None and timeout_seconds is not None:
        raise ValueError(
            "timeout_seconds configures the default solver; set the cut-off on the supplied solver"
        )
    log = _SearchLog(log_file, primitive.family_name, "xor_differential_linear")
    if order != BINARY:
        log.context["strategy"] = order
    count = len(primitive.graph.rounds)
    for value in (prefix_rounds, middle_rounds):
        if value is not None and (type(value) is not int or value <= 0):
            raise ValueError("partition lengths must be positive integers")
    partitions = tuple(
        (prefix, middle, count - prefix - middle)
        for prefix in range(1, count - 1)
        for middle in range(1, count - prefix)
        if (prefix_rounds is None or prefix == prefix_rounds)
        and (middle_rounds is None or middle == middle_rounds)
    )
    if not partitions:
        raise ValueError("the selected partition needs nonempty prefix, middle and suffix")
    solver = KissatSolver(timeout_seconds=timeout_seconds) if solver is None else solver
    maximize = _bisect_score if order == BINARY else _ascend_score
    best, best_partition, best_score, attempted = None, None, None, []
    for prefix, middle, suffix in partitions:
        attempted.append((prefix, middle, suffix))
        log.context["partition"] = (prefix, middle, suffix)
        model = WordDeterministicXorDifferentialLinearSATModel(
            primitive,
            prefix_rounds=prefix,
            middle_rounds=middle,
            differential_maximum_weight=None,
            linear_maximum_weight=None,
            input_difference=input_difference,
            output_mask=output_mask,
        )
        queries = _ScoreQueries(solver, model, log)
        lower, witness, finished = maximize(queries.solve, queries.denominator)
        if witness is not None:
            score = Fraction(lower, queries.denominator)
            if best_score is None or score > best_score:
                best, best_partition, best_score = witness, (prefix, middle, suffix), score
        if not finished:
            return XorDifferentialLinearSearchResult(
                best, best_partition, best_score, tuple(attempted), False
            )
    return XorDifferentialLinearSearchResult(
        best, best_partition, best_score, tuple(attempted), True
    )


class _ScoreQueries:
    """Checked score-at-least queries on one differential-linear partition."""

    def __init__(self, solver, model, log):
        self.solver, self.model, self.log = solver, model, log
        self.formula, self.bits, self.denominator = _objective_formula(model)

    def solve(self, threshold):
        from claasp.representations.constraints.smt._probability_encoding import (
            _comparison_clauses,
            _probability,
        )

        extra: list[tuple[int, ...]] = []
        for clause in _comparison_clauses(self.bits, threshold):
            extra.extend((clause,) if clause else ((1,), (-1,)))
        query = replace(
            self.formula,
            clauses=self.formula.clauses + tuple(extra),
            provenance=self.formula.provenance + ("composed_probability_bound",) * len(extra),
        )
        try:
            run = self.solver.solve(query)
        except (TimeoutExpired, TimeoutError) as error:
            self.log.record_cut_off(
                threshold, getattr(error, "timeout", None), objective=_SCORE_OBJECTIVE
            )
            return INCONCLUSIVE
        self.log.record(threshold, run, objective=_SCORE_OBJECTIVE)
        if run.status is SatStatus.UNSATISFIABLE:
            return None
        if run.status is not SatStatus.SATISFIABLE:
            return INCONCLUSIVE
        if run.assignment is None or not query.is_satisfied(run.assignment):
            raise RuntimeError("invalid composed optimization witness")
        trail = self.model.decode_trail(run.assignment)
        score = _probability(trail.differential.steps) * _probability(trail.linear.steps) ** 2
        product = score * self.denominator
        encoded = sum(
            (
                int(bit)
                if isinstance(bit, bool)
                else int(bool(run.assignment[self.formula.variables[abs(bit) - 1]]) == (bit > 0))
            )
            << index
            for index, bit in enumerate(self.bits)
        )
        if product.denominator != 1 or encoded != product.numerator or encoded < threshold:
            raise RuntimeError("composed objective disagrees with exact transition products")
        return encoded, trail


_SCORE_OBJECTIVE = "probability_numerator_at_least"


def _bisect_score(solve, denominator):
    lower, upper, witness = 0, denominator, None
    while lower < upper:
        threshold = (lower + upper + 1) // 2
        found = solve(threshold)
        if found is INCONCLUSIVE:
            return lower, witness, False
        if found is None:
            upper = threshold - 1
            continue
        if found[0] > upper:
            raise RuntimeError("composed objective disagrees with exact transition products")
        lower, witness = found
    return lower, witness, True


def _ascend_score(solve, denominator):
    # A score numerator n is the integral weight denominator - n: ascending
    # scores is a descent from above in that weight.
    def at_most(bound):
        found = solve(1 if bound is None else denominator - bound)
        if found is None or found is INCONCLUSIVE:
            return found
        return denominator - found[0], found[1]

    outcome = minimize_integer(at_most, FROM_ABOVE, ceiling=denominator)
    if outcome.weight is None:
        return 0, None, not outcome.cut_off
    return denominator - outcome.weight, outcome.witness, not outcome.cut_off
