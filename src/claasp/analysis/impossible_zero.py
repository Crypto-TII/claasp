"""Endpoint proofs for impossible differences and zero-correlation hulls.

An UNSAT result for the exact differential support model excludes every
positive-probability characteristic. An UNSAT result for the exact linear
support model excludes every nonzero-correlation characteristic, which is a
sufficient certificate for a zero-correlation hull for every fixed key.
SAT is a counterexample to these certificates; it does not establish a
nonzero whole-hull correlation because linear trails may cancel.
"""

from __future__ import annotations

import pathlib
from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import dataclass, replace
from itertools import product
from typing import TYPE_CHECKING, TextIO

from claasp.drivers.solvers import KissatSolver, SatStatus, SolverInconclusiveError

if TYPE_CHECKING:
    from claasp.drivers.renderers.presentation import FigureArtifact


_IMPOSSIBLE_DIFFERENTIAL = "impossible differential"
_ZERO_CORRELATION_HULL = "zero-correlation linear hull"
_LIMIT_POSITIVE = "limit must be positive"


@dataclass(frozen=True, slots=True)
class EndpointProof:
    """One fixed endpoint pair and a completed support-model SAT query.

    ``verified`` means UNSAT, so the pair is a proven distinguisher within
    the exact component model. A SAT witness is retained as ``counterexample``.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> proof = verify_impossible_differential(Identity(2), 1, 2)
        >>> proof.verified, proof.input_pattern, proof.output_pattern
        (True, 1, 2)
        >>> from io import StringIO
        >>> output = StringIO(); proof.to_terminal(file=output)
        >>> 'verified' in output.getvalue()
        True
    """

    kind: str
    input_pattern: int
    output_pattern: int
    rounds: int
    verified: bool
    active_input: str
    counterexample: object | None = None

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print the retained endpoint certificate without another solver call."""
        import sys

        stream = sys.stdout if file is None else file
        state = "verified" if self.verified else "counterexample found"
        print(
            f"{self.kind}: {self.input_pattern:#x} -> {self.output_pattern:#x}; "
            f"{self.rounds} rounds; {state}",
            file=stream,
        )

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the two endpoint masks and proof state from retained data."""
        from claasp.drivers.renderers.presentation import (
            FigureArtifact,
            _finish_figure,
            _matplotlib,
        )
        from claasp.provenance import DriverIdentity, DriverKind

        pyplot = _matplotlib()
        figure, axis = pyplot.subplots(figsize=(6, 3))
        axis.bar((0, 1), (self.input_pattern.bit_count(), self.output_pattern.bit_count()))
        axis.set_xticks((0, 1), ("input", "output"))
        axis.set_ylabel("Active bits")
        axis.set_title(f"{self.kind}: {'verified' if self.verified else 'counterexample'}")
        figure.tight_layout()
        _finish_figure(figure, show=show, save_to=save_to)
        return FigureArtifact(
            figure,
            "endpoint_proof",
            (
                (
                    "active bits",
                    (float(self.input_pattern.bit_count()), float(self.output_pattern.bit_count())),
                ),
            ),
            DriverIdentity("matplotlib", DriverKind.RENDERER),
        )

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render this endpoint proof as a plot."""
        return self.plot(show=show, save_to=save_to)


@dataclass(frozen=True, slots=True)
class EndpointSearchResult:
    """Verified endpoint pairs, with explicit bounded-enumeration status.

    EXAMPLES::

        >>> result = find_zero_correlation_linear_hulls(
        ...     __import__('claasp').primitives.Identity(2), limit=2)
        >>> len(result.proofs), result.complete
        (2, False)
    """

    proofs: tuple[EndpointProof, ...]
    examined_pairs: int
    complete: bool
    termination: str

    def require_complete(self) -> EndpointSearchResult:
        """Reject a result stopped by the requested limit."""
        if not self.complete:
            raise RuntimeError("endpoint enumeration is incomplete: " + self.termination)
        return self

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print retained pairs and the enumeration status."""
        import sys

        stream = sys.stdout if file is None else file
        print(
            f"{len(self.proofs)} verified pairs; {self.examined_pairs} examined; {self.termination}",
            file=stream,
        )
        for proof in self.proofs:
            proof.to_terminal(file=stream)

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot endpoint weights for the retained verified pairs."""
        from claasp.drivers.renderers.presentation import (
            FigureArtifact,
            _finish_figure,
            _matplotlib,
        )
        from claasp.provenance import DriverIdentity, DriverKind

        pyplot = _matplotlib()
        figure, axis = pyplot.subplots(figsize=(6, 3))
        weights = tuple(
            float(p.input_pattern.bit_count() + p.output_pattern.bit_count()) for p in self.proofs
        )
        axis.bar(tuple(range(len(weights))), weights)
        axis.set(xlabel="Retained pair", ylabel="Total active bits", title=self.termination)
        figure.tight_layout()
        _finish_figure(figure, show=show, save_to=save_to)
        return FigureArtifact(
            figure,
            "endpoint_search",
            (("endpoint weight", weights),),
            DriverIdentity("matplotlib", DriverKind.RENDERER),
        )

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


def _selected_primitive(primitive, rounds):
    total = len(primitive.graph.rounds)
    if rounds is None:
        return primitive, total
    if type(rounds) is not int or not 1 <= rounds <= total:
        raise ValueError(f"rounds must be an integer in range(1, {total + 1})")
    if rounds == total:
        return primitive, rounds
    from claasp.transformations.slicing import reduce_rounds

    return reduce_rounds(primitive, rounds).primitive, rounds


def _active_input(primitive, active_input):
    names = tuple(primitive.graph.input_arrays)
    if active_input is None:
        if "plaintext" in names:
            active_input = "plaintext"
        elif len(names) == 1:
            active_input = names[0]
    if active_input not in names:
        raise ValueError(f"active_input must name one of {names!r}")
    return active_input


def _widths(primitive, active_input):
    source = primitive.graph.input_arrays[active_input]
    target = primitive.graph.output
    if source is None or target is None:
        raise ValueError("primitive endpoints are unavailable")
    input_width = source.array_type.encoded_bit_size
    output_width = target.array_type.encoded_bit_size
    if input_width is None or output_width is None:
        raise ValueError("primitive endpoints must have fixed bit widths")
    return input_width, output_width


def _validate_pair(primitive, active_input, source, target):
    input_width, output_width = _widths(primitive, active_input)
    for value, width, label in ((source, input_width, "input"), (target, output_width, "output")):
        if type(value) is not int or not 0 <= value < 1 << width:
            raise ValueError(f"{label} pattern must fit {width} bits")


class _EndpointOracle:
    """One exact support model whose two endpoints are fixed per query.

    The model is built once with the active input and the output left free;
    each query fixes their bits, so a sweep does not rebuild the model.
    """

    def __init__(self, primitive, active_input, *, rounds, linear):
        from claasp.representations.constraints.sat import (
            WordXorDifferentialSATModel,
            WordXorLinearSATModel,
        )

        self.rounds = rounds
        self.active_input = active_input
        self.kind = _ZERO_CORRELATION_HULL if linear else _IMPOSSIBLE_DIFFERENTIAL
        self.model: WordXorLinearSATModel | WordXorDifferentialSATModel
        if linear:
            # Every other input mask stays free, so UNSAT covers every fixed key.
            self.model = WordXorLinearSATModel(primitive, maximum_weight=None)
        else:
            # All other external differences are zero. This includes the key in
            # the usual single-key differential setting.
            self.model = WordXorDifferentialSATModel(
                primitive,
                fixed_input_differences={
                    name: 0 for name in primitive.graph.input_arrays if name != active_input
                },
            )
        self.formula = self.model.cnf_formula()
        shared = self.model._shared
        self._endpoints = (shared._unit_arrays[active_input], shared._output)

    def assumptions(self, source, target):
        """Return the endpoint bit values, or None when they contradict each other."""
        values: dict[str, int] = {}
        for names, value in zip(self._endpoints, (source, target)):
            width = len(names)
            for position, name in enumerate(names):
                bit = (value >> (width - 1 - position)) & 1
                if values.setdefault(name, bit) != bit:
                    return None
        return values

    def proof(self, source, target, solver):
        """Solve one pair and independently validate a SAT witness."""
        assumptions = self.assumptions(source, target)
        if assumptions is None:
            return self.record(source, target, True)
        indices = {name: index for index, name in enumerate(self.formula.variables, 1)}
        units = tuple(
            (indices[name] if bit else -indices[name],) for name, bit in assumptions.items()
        )
        formula = replace(
            self.formula,
            clauses=self.formula.clauses + units,
            provenance=self.formula.provenance + ("fixed_endpoint",) * len(units),
        )
        run = (KissatSolver() if solver is None else solver).solve(formula)
        if run.status is SatStatus.UNSATISFIABLE:
            return self.record(source, target, True)
        if run.status is not SatStatus.SATISFIABLE:
            raise SolverInconclusiveError("endpoint proof requires a completed SAT or UNSAT result")
        if run.assignment is None or not formula.is_satisfied(run.assignment):
            raise RuntimeError("solver returned an invalid endpoint witness")
        counterexample = self.model.decode_characteristic(run.assignment)
        if not self.model.check_characteristic(counterexample):
            raise RuntimeError("endpoint witness failed independent validation")
        return self.record(source, target, False, counterexample)

    def is_impossible(self, source, target, check_sat_assuming):
        """Decide one pair in an incremental session without a witness."""
        assumptions = self.assumptions(source, target)
        if assumptions is None:
            return True
        status = check_sat_assuming(assumptions)
        if status is SatStatus.UNSATISFIABLE:
            return True
        if status is not SatStatus.SATISFIABLE:
            raise SolverInconclusiveError("endpoint proof requires a completed SAT or UNSAT result")
        return False

    def record(self, source, target, verified, counterexample=None):
        """Return the endpoint proof record of one decided pair."""
        return EndpointProof(
            self.kind, source, target, self.rounds, verified, self.active_input, counterexample
        )


def _verify(primitive, source, target, *, rounds, active_input, solver, linear):
    primitive, rounds = _selected_primitive(primitive, rounds)
    active_input = _active_input(primitive, active_input)
    _validate_pair(primitive, active_input, source, target)
    oracle = _EndpointOracle(primitive, active_input, rounds=rounds, linear=linear)
    return oracle.proof(source, target, solver)


def verify_impossible_differential(
    primitive, input_diff, output_diff, rounds=None, *, active_input=None, solver=None
):
    """Prove a fixed pair impossible by UNSAT of exact differential support.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> verify_impossible_differential(Identity(2), 1, 2).verified
        True
    """
    return _verify(
        primitive,
        input_diff,
        output_diff,
        rounds=rounds,
        active_input=active_input,
        solver=solver,
        linear=False,
    )


def verify_zero_correlation_linear_hull(
    primitive, input_mask, output_mask, rounds=None, *, active_input=None, solver=None
):
    """Prove zero correlation by excluding every nonzero trail for all keys.

    A SAT result is inconclusive about the hull: distinct trails can cancel.
    Key input masks remain unrestricted, so UNSAT covers every fixed key.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> verify_zero_correlation_linear_hull(Identity(2), 1, 2).verified
        True
    """
    return _verify(
        primitive,
        input_mask,
        output_mask,
        rounds=rounds,
        active_input=active_input,
        solver=solver,
        linear=True,
    )


def _nonzero_endpoint_domain(width, selected):
    end = 1 << width
    if selected is None:
        return range(1, end), end - 1
    supplied = (selected,) if type(selected) is int else tuple(selected)
    if any(type(value) is not int or not 0 <= value < end for value in supplied):
        raise ValueError(f"candidate patterns must fit {width} bits")
    values = tuple(sorted(set(supplied) - {0}))
    return values, len(values)


def _bounded_endpoint_pairs(
    input_width, output_width, input_candidates, output_candidates, maximum_pairs
):
    if type(maximum_pairs) is not int or maximum_pairs <= 0:
        raise ValueError("maximum_pairs must be a positive integer")
    sources, input_count = _nonzero_endpoint_domain(input_width, input_candidates)
    targets, output_count = _nonzero_endpoint_domain(output_width, output_candidates)
    count = input_count * output_count
    if count > maximum_pairs:
        raise ValueError(
            "candidate domain exceeds maximum_pairs; restrict input_candidates or output_candidates"
        )
    pairs: Iterable[tuple[int, int]] = product(sources, targets) if count else ()
    return pairs, count


def _find_pairs(
    primitive,
    *,
    linear,
    rounds=None,
    input_candidates=None,
    output_candidates=None,
    active_input=None,
    solver=None,
    limit=None,
    maximum_pairs=65536,
    minimize_weight=False,
):
    selected, rounds = _selected_primitive(primitive, rounds)
    active_input = _active_input(selected, active_input)
    input_width, output_width = _widths(selected, active_input)
    pairs, count = _bounded_endpoint_pairs(
        input_width, output_width, input_candidates, output_candidates, maximum_pairs
    )
    if limit is not None and (type(limit) is not int or limit <= 0):
        raise ValueError("limit must be a positive integer or None")
    if minimize_weight:
        pairs = iter(
            sorted(pairs, key=lambda pair: (pair[0].bit_count() + pair[1].bit_count(), pair))
        )
    if not count:
        return EndpointSearchResult((), 0, True, "exhausted")
    oracle = _EndpointOracle(selected, active_input, rounds=rounds, linear=linear)
    with ExitStack() as stack:
        decide = _pair_decider(oracle, solver, stack)
        return _sweep_pairs(oracle, decide, pairs, count, limit)


def _sweep_pairs(oracle, decide, pairs, count, limit):
    """Record the proved pairs in order, stopping once ``limit`` proofs are found."""
    proofs = []
    examined = 0
    for source, target in pairs:
        examined += 1
        if not decide(source, target):
            continue
        proofs.append(oracle.record(source, target, True))
        if limit is not None and len(proofs) >= limit:
            complete = examined == count
            reason = "exhausted" if complete else "result limit"
            return EndpointSearchResult(tuple(proofs), examined, complete, reason)
    return EndpointSearchResult(tuple(proofs), examined, True, "exhausted")


def _pair_decider(oracle, solver, stack):
    # A driver with an incremental session keeps one solver process for the
    # whole sweep and passes each pair's endpoint bits as assumptions.
    if callable(getattr(solver, "incremental", None)):
        session = stack.enter_context(solver.incremental(oracle.formula))
        check_sat_assuming = getattr(session, "check_sat_assuming", None)
        if callable(check_sat_assuming):
            return lambda source, target: oracle.is_impossible(source, target, check_sat_assuming)
    return lambda source, target: oracle.proof(source, target, solver).verified


def find_impossible_differentials(
    primitive,
    *,
    rounds=None,
    input_candidates=None,
    output_candidates=None,
    active_input=None,
    solver=None,
    limit=None,
    maximum_pairs=65536,
    representation="bitwise",
):
    """Enumerate proven concrete endpoint pairs over a bounded candidate domain.

    ``representation`` accepts ``bitwise`` and ``wordwise`` input notation;
    every proof uses the same exact bit-level support model. The candidate
    domain must be explicit or small enough to fit ``maximum_pairs``.

    The exact support model is built once for the sweep and every pair fixes
    its endpoint bits, with no bound on the trail weight. A pair is reported
    when no characteristic connects it.

    ``solver`` is the SAT driver deciding each pair; ``None`` uses
    ``KissatSolver()``. A driver with an incremental session, such as
    ``Z3Solver()``, keeps one solver process for the whole sweep and passes
    each pair's endpoint bits as assumptions, which hold for that pair only.
    Other drivers solve one formula per pair and validate every SAT witness.

    Applicability: every other external difference is zero, so with
    ``plaintext`` active this is the single-key setting.

    Side effects: runs the solver executable once per pair, or once per sweep
    for an incremental session.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> result = find_impossible_differentials(Identity(2), limit=2)
        >>> len(result.proofs), result.complete
        (2, False)
    """
    if representation not in {"bitwise", "wordwise"}:
        raise ValueError("representation must be bitwise or wordwise")
    return _find_pairs(
        primitive,
        linear=False,
        rounds=rounds,
        input_candidates=input_candidates,
        output_candidates=output_candidates,
        active_input=active_input,
        solver=solver,
        limit=limit,
        maximum_pairs=maximum_pairs,
    )


def find_zero_correlation_linear_hulls(
    primitive,
    *,
    rounds=None,
    input_candidates=None,
    output_candidates=None,
    active_input=None,
    solver=None,
    limit=None,
    maximum_pairs=65536,
    representation="bitwise",
):
    """Enumerate fixed-mask hulls certified zero by absent trail support.

    The exact support model is built once for the sweep and every pair fixes
    its endpoint bits, with no bound on the trail weight. A pair is reported
    when no characteristic connects it.

    ``solver`` is the SAT driver deciding each pair; ``None`` uses
    ``KissatSolver()``. A driver with an incremental session, such as
    ``Z3Solver()``, keeps one solver process for the whole sweep and passes
    each pair's endpoint bits as assumptions, which hold for that pair only.
    Other drivers solve one formula per pair and validate every SAT witness.

    Applicability: every other input mask stays free, so an UNSAT pair has
    zero correlation for every fixed key.

    Side effects: runs the solver executable once per pair, or once per sweep
    for an incremental session.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> len(find_zero_correlation_linear_hulls(Identity(2), limit=2).proofs)
        2
    """
    if representation not in {"bitwise", "wordwise"}:
        raise ValueError("representation must be bitwise or wordwise")
    return _find_pairs(
        primitive,
        linear=True,
        rounds=rounds,
        input_candidates=input_candidates,
        output_candidates=output_candidates,
        active_input=active_input,
        solver=solver,
        limit=limit,
        maximum_pairs=maximum_pairs,
    )


def find_impossible_differential(
    primitive,
    *,
    rounds=None,
    input_candidates=None,
    output_candidates=None,
    active_input=None,
    solver=None,
    minimize_weight=False,
    maximum_pairs=65536,
):
    """Find one proven pair; optionally minimize total endpoint Hamming weight.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> find_impossible_differential(Identity(2)).verified
        True
    """
    result = _find_pairs(
        primitive,
        linear=False,
        rounds=rounds,
        input_candidates=input_candidates,
        output_candidates=output_candidates,
        active_input=active_input,
        solver=solver,
        limit=1,
        maximum_pairs=maximum_pairs,
        minimize_weight=minimize_weight,
    )
    return result.proofs[0] if result.proofs else None


def find_zero_correlation_linear_hull(
    primitive,
    *,
    rounds=None,
    input_candidates=None,
    output_candidates=None,
    active_input=None,
    solver=None,
    minimize_weight=False,
    maximum_pairs=65536,
):
    """Find one certified zero hull; optionally minimize endpoint Hamming weight.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> find_zero_correlation_linear_hull(Identity(2)).verified
        True
    """
    result = _find_pairs(
        primitive,
        linear=True,
        rounds=rounds,
        input_candidates=input_candidates,
        output_candidates=output_candidates,
        active_input=active_input,
        solver=solver,
        limit=1,
        maximum_pairs=maximum_pairs,
        minimize_weight=minimize_weight,
    )
    return result.proofs[0] if result.proofs else None


def find_longest_impossible_differential(primitive, **options):
    """Find the highest tested prefix round count with a certified pair.

    The search descends from the primitive's full round count. Candidate
    endpoints and ``maximum_pairs`` bound every round's exact search.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> find_longest_impossible_differential(Identity(2)).rounds
        1
    """
    options.pop("rounds", None)
    for rounds in range(len(primitive.graph.rounds), 0, -1):
        proof = find_impossible_differential(primitive, rounds=rounds, **options)
        if proof is not None:
            return proof
    return None


def find_longest_zero_correlation_linear_hull(primitive, **options):
    """Find the highest tested prefix round count with a certified zero hull.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> find_longest_zero_correlation_linear_hull(Identity(2)).rounds
        1
    """
    options.pop("rounds", None)
    for rounds in range(len(primitive.graph.rounds), 0, -1):
        proof = find_zero_correlation_linear_hull(primitive, rounds=rounds, **options)
        if proof is not None:
            return proof
    return None


def find_truncated_impossible_differentials(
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
    limit=1000,
):
    """Enumerate model-certified truncated endpoint pairs and their traces.

    Unknown bits and abstract nonzero words describe sets of concrete pairs.
    A finite ``limit`` does not certify that the returned set is complete.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> result = find_truncated_impossible_differentials(ToySpeck(3), limit=1)
        >>> result.found and not result.complete
        True
    """
    from claasp.analysis.composed_search import search_impossible_differentials

    return search_impossible_differentials(
        primitive,
        middle_round=middle_round,
        split_order=split_order,
        input_pattern=input_pattern,
        output_pattern=output_pattern,
        active_input=active_input,
        zero_difference_inputs=zero_difference_inputs,
        representation=representation,
        solver=solver,
        limit=limit,
    )


def find_impossible_differential_trails(primitive, **options):
    """Enumerate checked forward/backward contradiction traces.

    The retained ``ImpossibleSearchResult`` exposes ``complete`` and each
    candidate's round-by-round forward and backward states.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> find_impossible_differential_trails(ToySpeck(3), limit=1).found
        True
    """
    return find_truncated_impossible_differentials(primitive, **options)


def find_impossible_differential_trail(
    primitive,
    *,
    input_diff=None,
    output_diff=None,
    middle_round=None,
    active_input=None,
    solver=None,
):
    """Return one miss-in-the-middle trace for fixed concrete endpoints.

    ``None`` means this deterministic truncated model found no trace at the
    searched splits. Use :func:`verify_impossible_differential` for an exact
    endpoint proof independent of the chosen split.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> trace = find_impossible_differential_trail(
        ...     ToySpeck(2), input_diff=1, output_diff=2)
        >>> trace.boundary.is_impossible
        True
    """
    active_input = _active_input(primitive, active_input)
    input_width, output_width = _widths(primitive, active_input)
    if input_diff is None or output_diff is None:
        raise ValueError("input_diff and output_diff are required for a fixed trail")
    _validate_pair(primitive, active_input, input_diff, output_diff)
    if input_diff == 0 or output_diff == 0:
        raise ValueError("miss-in-the-middle search requires nonzero endpoints")
    result = find_truncated_impossible_differentials(
        primitive,
        middle_round=middle_round,
        input_pattern=f"{input_diff:0{input_width}b}",
        output_pattern=f"{output_diff:0{output_width}b}",
        active_input=active_input,
        representation="bitwise",
        solver=solver,
        limit=1,
    )
    return result.candidates[0].trail if result.candidates else None


def find_differential_contradiction_point(
    primitive,
    input_diff,
    output_diff,
    rounds=None,
    *,
    middle_round=None,
    active_input=None,
    solver=None,
):
    """Locate a checked deterministic contradiction for an endpoint pair.

    Return ``(middle_round, contradictory_positions)`` or ``None`` if this
    truncated propagation model finds no middle contradiction.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> middle, positions = find_differential_contradiction_point(ToySpeck(2), 1, 2)
        >>> middle >= 1 and bool(positions)
        True
    """
    selected, _ = _selected_primitive(primitive, rounds)
    trail = find_impossible_differential_trail(
        selected,
        input_diff=input_diff,
        output_diff=output_diff,
        middle_round=middle_round,
        active_input=active_input,
        solver=solver,
    )
    if trail is None:
        return None
    return trail.middle_round, trail.boundary.contradictory_positions


@dataclass(frozen=True, slots=True)
class LinearContradictionTrace:
    """Complete finite mask frontiers at a miss-in-the-middle boundary.

    Each frontier contains every middle mask supported by at least one
    nonzero-correlation characteristic in its direction. Disjoint frontiers
    prove that no complete nonzero-correlation trail connects the endpoints.
    This is a set-valued round trace, because no complete trail exists.

    EXAMPLES::

        >>> trace = LinearContradictionTrace(1, (1,), (2,), 1, 2, 2)
        >>> trace.is_contradictory
        True
        >>> trace.to_plot(show=False).kind
        'linear_contradiction'
    """

    middle_round: int
    forward_masks: tuple[int, ...]
    backward_masks: tuple[int, ...]
    input_mask: int
    output_mask: int
    rounds: int

    @property
    def is_contradictory(self) -> bool:
        """Return whether the complete frontiers are disjoint."""
        return not set(self.forward_masks).intersection(self.backward_masks)

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print retained middle-mask sets and their contradiction status."""
        import sys

        stream = sys.stdout if file is None else file
        print(
            f"linear boundary {self.middle_round}: {self.input_mask:#x} -> {self.output_mask:#x}",
            file=stream,
        )
        print(f"forward masks: {self.forward_masks}", file=stream)
        print(f"backward masks: {self.backward_masks}", file=stream)
        print(f"disjoint: {self.is_contradictory}", file=stream)

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the two complete middle-mask frontiers."""
        from claasp.drivers.renderers.presentation import (
            FigureArtifact,
            _finish_figure,
            _matplotlib,
        )
        from claasp.provenance import DriverIdentity, DriverKind

        pyplot = _matplotlib()
        figure, axis = pyplot.subplots(figsize=(7, 3))
        axis.scatter(self.forward_masks, (0,) * len(self.forward_masks), label="forward")
        axis.scatter(self.backward_masks, (1,) * len(self.backward_masks), label="backward")
        axis.set(xlabel="Middle mask", yticks=(0, 1), yticklabels=("forward", "backward"))
        axis.set_title(f"Linear contradiction at round {self.middle_round}")
        figure.tight_layout()
        _finish_figure(figure, show=show, save_to=save_to)
        return FigureArtifact(
            figure,
            "linear_contradiction",
            (
                ("forward", tuple(float(value) for value in self.forward_masks)),
                ("backward", tuple(float(value) for value in self.backward_masks)),
            ),
            DriverIdentity("matplotlib", DriverKind.RENDERER),
        )

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


def _checked_middle_boundary(primitive, middle, rounds, maximum_middle_masks):
    from claasp.transformations.slicing import slice_rounds

    prefix = slice_rounds(primitive, 0, middle - 1).primitive
    suffix = slice_rounds(primitive, middle, rounds - 1).primitive
    state = suffix.graph.input_arrays.get("state")
    output = prefix.graph.output
    if state is None or output is None:
        raise NotImplementedError("linear middle search requires a published state input")
    width = output.array_type.encoded_bit_size
    state_width = state.array_type.encoded_bit_size
    if width is None or state_width is None:
        raise ValueError("linear middle-state widths must be fixed")
    if width != state_width:
        raise ValueError("linear middle-state widths do not align")
    if (1 << width) > maximum_middle_masks:
        raise ValueError("middle mask domain exceeds maximum_middle_masks")
    return prefix, suffix, width


def _linear_mask_supported(primitive, masks, output_mask, solver):
    from claasp.representations.constraints.sat import WordXorLinearSATModel

    model = WordXorLinearSATModel(
        primitive, maximum_weight=None, fixed_input_masks=masks, output_mask=output_mask
    )
    status = solver.solve(model.cnf_formula()).status
    if status not in (SatStatus.SATISFIABLE, SatStatus.UNSATISFIABLE):
        raise SolverInconclusiveError("linear frontier search requires completed SAT queries")
    return status is SatStatus.SATISFIABLE


def _linear_frontiers(prefix, suffix, width, active_input, input_mask, output_mask, solver):
    forward = []
    backward = []
    for mask in range(1 << width):
        if _linear_mask_supported(prefix, {active_input: input_mask}, mask, solver):
            forward.append(mask)
        if _linear_mask_supported(suffix, {"state": mask}, output_mask, solver):
            backward.append(mask)
    return tuple(forward), tuple(backward)


def find_zero_correlation_linear_trail(
    primitive,
    input_mask,
    output_mask,
    rounds=None,
    *,
    active_input=None,
    solver=None,
    maximum_middle_masks=256,
):
    """Find complete disjoint linear-mask frontiers at one internal cut.

    This bounded search returns ``None`` if it finds no disjoint frontier.
    It raises before search if any middle boundary exceeds the declared mask
    limit. A complete frontier proof is sufficient for zero hull correlation.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> find_zero_correlation_linear_trail(ToySpeck(2), 1, 2).is_contradictory
        True
    """
    selected, rounds = _selected_primitive(primitive, rounds)
    active_input = _active_input(selected, active_input)
    _validate_pair(selected, active_input, input_mask, output_mask)
    if type(maximum_middle_masks) is not int or maximum_middle_masks <= 0:
        raise ValueError("maximum_middle_masks must be positive")
    if rounds < 2:
        return None
    driver = KissatSolver() if solver is None else solver
    for middle in range(1, rounds):
        prefix, suffix, width = _checked_middle_boundary(
            selected, middle, rounds, maximum_middle_masks
        )
        forward, backward = _linear_frontiers(
            prefix, suffix, width, active_input, input_mask, output_mask, driver
        )
        trace = LinearContradictionTrace(middle, forward, backward, input_mask, output_mask, rounds)
        if trace.is_contradictory:
            return trace
    return None


def find_linear_contradiction_point(
    primitive,
    input_mask,
    output_mask,
    rounds=None,
    *,
    active_input=None,
    solver=None,
    maximum_middle_masks=256,
):
    """Return the first split with disjoint complete mask frontiers, if any.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> find_linear_contradiction_point(ToySpeck(2), 1, 2)
        1
    """
    trace = find_zero_correlation_linear_trail(
        primitive,
        input_mask,
        output_mask,
        rounds,
        active_input=active_input,
        solver=solver,
        maximum_middle_masks=maximum_middle_masks,
    )
    return None if trace is None else trace.middle_round


@dataclass(frozen=True, slots=True)
class TruncatedCluster:
    """A pair of 0/1/? patterns whose every concrete expansion is certified.

    ``unknown_count`` is the number of don't-care positions across both
    endpoints. Each endpoint contains at least one fixed one bit.

    EXAMPLES::

        >>> cluster = TruncatedCluster('1?', '?1', 2, 'impossible differential')
        >>> cluster.unknown_count
        2
        >>> cluster.to_plot(show=False).kind
        'truncated_cluster'
    """

    input_pattern: str
    output_pattern: str
    unknown_count: int
    kind: str

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print the retained wildcard pair."""
        import sys

        print(
            f"{self.kind}: {self.input_pattern} -> {self.output_pattern} ({self.unknown_count} unknown bits)",
            file=sys.stdout if file is None else file,
        )

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot fixed and unknown bits in the retained pair."""
        from claasp.drivers.renderers.presentation import (
            FigureArtifact,
            _finish_figure,
            _matplotlib,
        )
        from claasp.provenance import DriverIdentity, DriverKind

        pyplot = _matplotlib()
        figure, axis = pyplot.subplots(figsize=(6, 3))
        values = (float(self.input_pattern.count("?")), float(self.output_pattern.count("?")))
        axis.bar((0, 1), values)
        axis.set(xticks=(0, 1), xticklabels=("input", "output"), ylabel="Unknown bits")
        figure.tight_layout()
        _finish_figure(figure, show=show, save_to=save_to)
        return FigureArtifact(
            figure,
            "truncated_cluster",
            (("unknown bits", values),),
            DriverIdentity("matplotlib", DriverKind.RENDERER),
        )

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


@dataclass(frozen=True, slots=True)
class ClusterSearchResult:
    """All retained maximum-wildcard clusters and the proved optimum.

    EXAMPLES::

        >>> cluster = TruncatedCluster('1?', '?1', 2, 'impossible differential')
        >>> result = ClusterSearchResult((cluster,), 2, True, 9)
        >>> result.maximum_unknown_count
        2
    """

    clusters: tuple[TruncatedCluster, ...]
    maximum_unknown_count: int | None
    complete: bool
    examined_pairs: int

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print optimum and retained ties."""
        import sys

        stream = sys.stdout if file is None else file
        print(
            f"maximum unknown bits: {self.maximum_unknown_count}; complete: {self.complete}",
            file=stream,
        )
        for cluster in self.clusters:
            cluster.to_terminal(file=stream)

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the first retained optimal cluster."""
        if not self.clusters:
            raise ValueError("no cluster was found")
        return self.clusters[0].plot(show=show, save_to=save_to)

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


def _pattern_expansions(pattern):
    values: tuple[int, ...] = (0,)
    for symbol in pattern:
        values = tuple(
            (value << 1) | bit
            for value in values
            for bit in ((0, 1) if symbol == "?" else (int(symbol),))
        )
    return values


def _checked_pattern_count(input_width, output_width, maximum_patterns):
    if type(maximum_patterns) is not int or maximum_patterns <= 0:
        raise ValueError("maximum_patterns must be positive")
    count = (3**input_width - 2**input_width) * (3**output_width - 2**output_width)
    if count > maximum_patterns:
        raise ValueError("ternary pattern domain exceeds maximum_patterns")
    return count


def _ternary_patterns(width):
    return ("".join(chars) for chars in product("01?", repeat=width) if "1" in chars)


def _is_certified_pattern(source_pattern, target_pattern, proven):
    return all(
        (source, target) in proven
        for source, target in product(
            _pattern_expansions(source_pattern), _pattern_expansions(target_pattern)
        )
    )


def _find_clusters(
    primitive,
    *,
    linear,
    rounds=None,
    active_input=None,
    solver=None,
    maximum_pairs=1024,
    maximum_patterns=10000,
    limit=1,
):
    selected, rounds = _selected_primitive(primitive, rounds)
    active_input = _active_input(selected, active_input)
    input_width, output_width = _widths(selected, active_input)
    if type(limit) is not int or limit <= 0:
        raise ValueError(_LIMIT_POSITIVE)
    _checked_pattern_count(input_width, output_width, maximum_patterns)
    pairs = _find_pairs(
        selected,
        linear=linear,
        active_input=active_input,
        solver=solver,
        maximum_pairs=maximum_pairs,
    ).require_complete()
    proven = {(item.input_pattern, item.output_pattern) for item in pairs.proofs}
    best = -1
    clusters = []
    kind = "zero-correlation linear" if linear else _IMPOSSIBLE_DIFFERENTIAL
    for source_pattern, target_pattern in product(
        _ternary_patterns(input_width), _ternary_patterns(output_width)
    ):
        unknown = source_pattern.count("?") + target_pattern.count("?")
        if unknown < best:
            continue
        if _is_certified_pattern(source_pattern, target_pattern, proven):
            cluster = TruncatedCluster(source_pattern, target_pattern, unknown, kind)
            if unknown > best:
                best = unknown
                clusters = [cluster]
            else:
                clusters.append(cluster)
    clusters.sort(key=lambda item: (item.input_pattern, item.output_pattern))
    return ClusterSearchResult(
        tuple(clusters[:limit]),
        None if best < 0 else best,
        len(clusters) <= limit,
        pairs.examined_pairs,
    )


def find_impossible_differential_clusters(primitive, **options):
    """Prove and maximize wildcard positions over a bounded exact domain.

    Every concrete endpoint pair represented by a returned cluster has been
    independently certified impossible. ``complete`` reports whether all
    optimal ties were retained under ``limit``.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> find_impossible_differential_clusters(Identity(2)).maximum_unknown_count
        1
    """
    return _find_clusters(primitive, linear=False, **options)


def find_zero_correlation_linear_clusters(primitive, **options):
    """Prove and maximize wildcard positions for zero-correlation mask pairs.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> find_zero_correlation_linear_clusters(Identity(2)).maximum_unknown_count
        1
    """
    return _find_clusters(primitive, linear=True, **options)


@dataclass(frozen=True, slots=True)
class TruncatedHullSearchResult:
    """Proved wildcard mask pairs and explicit enumeration completeness.

    EXAMPLES::

        >>> cluster = TruncatedCluster('1?', '?1', 2, 'zero-correlation linear')
        >>> result = TruncatedHullSearchResult((cluster,), 1, True)
        >>> result.require_complete().patterns[0].unknown_count
        2
    """

    patterns: tuple[TruncatedCluster, ...]
    examined_patterns: int
    complete: bool

    def require_complete(self) -> TruncatedHullSearchResult:
        """Reject an enumeration stopped by ``limit``."""
        if not self.complete:
            raise RuntimeError("truncated hull enumeration is incomplete")
        return self

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print retained wildcard pairs and the enumeration status."""
        import sys

        stream = sys.stdout if file is None else file
        print(f"{len(self.patterns)} truncated zero hulls; complete: {self.complete}", file=stream)
        for item in self.patterns:
            item.to_terminal(file=stream)

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the first retained wildcard pair."""
        if not self.patterns:
            raise ValueError("no truncated hull was found")
        return self.patterns[0].plot(show=show, save_to=save_to)

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


def find_truncated_zero_correlation_linear_hulls(
    primitive,
    *,
    rounds=None,
    active_input=None,
    solver=None,
    limit=1000,
    maximum_pairs=1024,
    maximum_patterns=10000,
):
    """Enumerate 0/1/? mask pairs whose every expansion is certified zero.

    This is exact bounded enumeration over the full external mask domains.
    A finite ``limit`` marks the result incomplete when more patterns remain.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> result = find_truncated_zero_correlation_linear_hulls(Identity(2))
        >>> result.require_complete().patterns[0].unknown_count >= 1
        True
    """
    selected, _ = _selected_primitive(primitive, rounds)
    active_input = _active_input(selected, active_input)
    input_width, output_width = _widths(selected, active_input)
    if type(limit) is not int or limit <= 0:
        raise ValueError(_LIMIT_POSITIVE)
    pattern_count = _checked_pattern_count(input_width, output_width, maximum_patterns)
    exact = _find_pairs(
        selected,
        linear=True,
        active_input=active_input,
        solver=solver,
        maximum_pairs=maximum_pairs,
    ).require_complete()
    proven = {(item.input_pattern, item.output_pattern) for item in exact.proofs}
    retained = []
    examined = 0
    for source, target in product(_ternary_patterns(input_width), _ternary_patterns(output_width)):
        examined += 1
        if "?" not in source + target:
            continue
        if _is_certified_pattern(source, target, proven):
            retained.append(
                TruncatedCluster(
                    source,
                    target,
                    source.count("?") + target.count("?"),
                    "zero-correlation linear",
                )
            )
            if len(retained) == limit:
                return TruncatedHullSearchResult(
                    tuple(retained), examined, examined == pattern_count
                )
    return TruncatedHullSearchResult(tuple(retained), examined, True)


@dataclass(frozen=True, slots=True)
class LinearTraceSearchResult:
    """Retained complete-frontier traces and a bounded search status.

    EXAMPLES::

        >>> trace = LinearContradictionTrace(1, (1,), (2,), 1, 2, 2)
        >>> result = LinearTraceSearchResult((trace,), 1, True)
        >>> len(result.traces)
        1
    """

    traces: tuple[LinearContradictionTrace, ...]
    examined_pairs: int
    complete: bool

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print retained linear contradiction traces."""
        import sys

        stream = sys.stdout if file is None else file
        print(f"{len(self.traces)} linear traces; complete: {self.complete}", file=stream)
        for trace in self.traces:
            trace.to_terminal(file=stream)

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the first retained complete-frontier trace."""
        if not self.traces:
            raise ValueError("no linear trace was found")
        return self.traces[0].plot(show=show, save_to=save_to)

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


def find_zero_correlation_linear_trails(
    primitive,
    *,
    rounds=None,
    input_candidates=None,
    output_candidates=None,
    active_input=None,
    solver=None,
    limit=1,
    maximum_pairs=1024,
    maximum_middle_masks=256,
):
    """Enumerate bounded complete-frontier miss-in-the-middle certificates.

    Each returned trace proves disjoint mask support at one published round
    boundary. Some zero hulls have no such local certificate and are omitted.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> find_zero_correlation_linear_trails(
        ...     ToySpeck(2), input_candidates=(1,), output_candidates=(2,)).traces[0].is_contradictory
        True
    """
    if type(limit) is not int or limit <= 0:
        raise ValueError(_LIMIT_POSITIVE)
    selected, _ = _selected_primitive(primitive, rounds)
    pairs = _find_pairs(
        selected,
        linear=True,
        input_candidates=input_candidates,
        output_candidates=output_candidates,
        active_input=active_input,
        solver=solver,
        maximum_pairs=maximum_pairs,
    ).require_complete()
    traces = []
    examined = 0
    for pair in pairs.proofs:
        examined += 1
        trace = find_zero_correlation_linear_trail(
            selected,
            pair.input_pattern,
            pair.output_pattern,
            active_input=active_input,
            solver=solver,
            maximum_middle_masks=maximum_middle_masks,
        )
        if trace is not None:
            traces.append(trace)
            if len(traces) == limit:
                return LinearTraceSearchResult(
                    tuple(traces), examined, examined == len(pairs.proofs)
                )
    return LinearTraceSearchResult(tuple(traces), examined, True)


@dataclass(frozen=True, slots=True)
class ZeroCorrelationBasis:
    """Independent mask-pair generators with every nonzero span member proved.

    The basis is greedy in candidate order. Its dimension is not claimed to
    be maximal among all possible mask pairs.

    EXAMPLES::

        >>> basis = ZeroCorrelationBasis(((1, 2),), ((1, 2),), 1)
        >>> basis.dimension
        1
        >>> basis.to_plot(show=False).kind
        'zero_correlation_basis'
    """

    generators: tuple[tuple[int, int], ...]
    span: tuple[tuple[int, int], ...]
    rounds: int

    @property
    def dimension(self) -> int:
        """Number of independent generators."""
        return len(self.generators)

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print retained generators and the checked span size."""
        import sys

        print(
            f"zero-correlation basis: dimension {self.dimension}; {len(self.span)} checked nonzero pairs",
            file=sys.stdout if file is None else file,
        )

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the active-bit weight of each verified generator."""
        from claasp.drivers.renderers.presentation import (
            FigureArtifact,
            _finish_figure,
            _matplotlib,
        )
        from claasp.provenance import DriverIdentity, DriverKind

        pyplot = _matplotlib()
        figure, axis = pyplot.subplots(figsize=(6, 3))
        weights = tuple(float(a.bit_count() + b.bit_count()) for a, b in self.generators)
        axis.bar(tuple(range(len(weights))), weights)
        axis.set(xlabel="Generator", ylabel="Total active bits")
        figure.tight_layout()
        _finish_figure(figure, show=show, save_to=save_to)
        return FigureArtifact(
            figure,
            "zero_correlation_basis",
            (("generator weight", weights),),
            DriverIdentity("matplotlib", DriverKind.RENDERER),
        )

    def to_plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Render the retained result as a plot."""
        return self.plot(show=show, save_to=save_to)


def find_multidimensional_zero_correlation_basis(
    primitive,
    candidates,
    rounds=None,
    *,
    active_input=None,
    solver=None,
    maximum_dimension=8,
):
    """Greedily build a basis after proving every nonzero XOR combination.

    A zero-correlation pair need not imply that XOR combinations of pairs
    have zero correlation. Every newly created span member is checked by the
    exact linear support model before the generator is retained.

    EXAMPLES::

        >>> from claasp.primitives import Identity
        >>> basis = find_multidimensional_zero_correlation_basis(
        ...     Identity(2), ((1, 2), (2, 1)))
        >>> basis.dimension, len(basis.span)
        (1, 1)
    """
    selected, rounds = _selected_primitive(primitive, rounds)
    active_input = _active_input(selected, active_input)
    if type(maximum_dimension) is not int or maximum_dimension <= 0:
        raise ValueError("maximum_dimension must be positive")
    generators: list[tuple[int, int]] = []
    span = {(0, 0)}
    oracle: _EndpointOracle | None = None
    for pair in candidates:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("candidates must contain (input_mask, output_mask) pairs")
        source, target = pair
        _validate_pair(selected, active_input, source, target)
        if pair in span or len(generators) == maximum_dimension:
            continue
        additions = {(a ^ source, b ^ target) for a, b in span}
        if oracle is None:
            oracle = _EndpointOracle(selected, active_input, rounds=rounds, linear=True)
        if all(oracle.proof(a, b, solver).verified for a, b in sorted(additions - {(0, 0)})):
            generators.append(pair)
            span.update(additions)
    return ZeroCorrelationBasis(tuple(generators), tuple(sorted(span - {(0, 0)})), rounds)
