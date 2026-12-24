"""Signed quasidifferential trails and fixed-key differential probabilities.

This analysis retains the distinction between a key-averaged characteristic
and the signed trails whose complete sum recovers a fixed-key probability.
Resource-limited enumeration is explicitly incomplete, never a probability
proof. Solver witnesses and objective values are independently checked.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from fractions import Fraction
from itertools import islice, product
from math import log2
from types import MappingProxyType

from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp._result_presentation import TerminalMixin as _TerminalMixin
from claasp.analysis.facade import TrailSearchBackend
from claasp.drivers.solvers import KissatSolver, SatStatus, Z3Solver
from claasp.representations.constraints.sat.quasidifferential import (
    QuasidifferentialSATModel,
    _packed,
)
from claasp.semantics.cryptanalysis.quasidifferential import QuasidifferentialTransition


@dataclass(frozen=True, slots=True)
class QuasidifferentialTrail(_PlotMixin):
    """One independently checked signed trail, including key-mask information.

    EXAMPLES::

        >>> result = QuasidifferentialTrail('toy', {}, {}, 1, 0, (), Fraction(-1, 2))
        >>> (result.coefficient, result.weight, result.is_optimal)
        (Fraction(-1, 2), 1.0, False)

    Plotting
    ~~~~~~~~

    Local signed factors and their cumulative product retain negative signs; they are not probabilities.

    EXAMPLES::

        >>> from fractions import Fraction
        >>> result = QuasidifferentialTrail('example', {}, {}, 1, 0, (), Fraction(-1, 2))
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    primitive: str
    input_differences: Mapping[str, int]
    input_masks: Mapping[str, int]
    output_difference: int
    output_mask: int
    steps: tuple[tuple[str, QuasidifferentialTransition], ...]
    coefficient: Fraction
    is_optimal: bool = False

    @property
    def weight(self):
        """Return -log2 of the magnitude for display; optimization stays exact."""
        return -log2(abs(self.coefficient))

    def to_terminal(self, *, details=False, file=None):
        """Print a compact signed-trail report, optionally with every local factor.

        EXAMPLES::

            >>> from io import StringIO
            >>> output = StringIO()
            >>> QuasidifferentialTrail('toy', {}, {}, 1, 0, (), Fraction(-1, 2)).to_terminal(file=output)
            >>> '-1/2' in output.getvalue()
            True
        """
        from claasp.presentation import Table, TableColumn, TableRow, render_terminal_table

        rows = [
            ("primitive", self.primitive),
            ("signed coefficient", str(self.coefficient)),
            ("weight", f"{self.weight:g}"),
            ("proved optimal", self.is_optimal),
            ("output difference", hex(self.output_difference)),
            ("output mask", hex(self.output_mask)),
        ]
        print(
            render_terminal_table(
                Table(
                    (TableColumn("field", "Field"), TableColumn("value", "Value")),
                    tuple(TableRow.of(*row) for row in rows),
                )
            ),
            file=file,
        )
        if details:
            columns = (
                "Component",
                "Input differences",
                "Output difference",
                "Input masks",
                "Output mask",
                "Coefficient",
            )
            detail_rows = tuple(
                TableRow.of(
                    name,
                    ",".join(hex(value) for value in step.input_differences),
                    hex(step.output_difference),
                    ",".join(hex(value) for value in step.input_masks),
                    hex(step.output_mask),
                    str(step.coefficient),
                )
                for name, step in self.steps
            )
            print(
                render_terminal_table(
                    Table(
                        tuple(TableColumn(str(i), name) for i, name in enumerate(columns)),
                        detail_rows,
                    )
                ),
                file=file,
            )


@dataclass(frozen=True, slots=True)
class QuasidifferentialEnumeration(_TerminalMixin, _PlotMixin):
    """A trail set with an explicit completeness verdict.

    EXAMPLES::

        >>> QuasidifferentialEnumeration((), True).require_complete().trails
        ()

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Signed coefficients are displayed per retained trail with explicit completeness.

    EXAMPLES::

        >>> result = QuasidifferentialEnumeration((), False, 'trail limit')
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Signed coefficients are displayed per retained trail with explicit completeness.

    EXAMPLES::

        >>> result = QuasidifferentialEnumeration((), False, 'trail limit')
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    trails: tuple[QuasidifferentialTrail, ...]
    complete: bool
    diagnostic: str | None = None

    def require_complete(self):
        """Reject a truncated set before using it as a complete trail sum."""
        if not self.complete:
            raise RuntimeError(self.diagnostic or "incomplete quasidifferential enumeration")
        return self


@dataclass(frozen=True, slots=True)
class FixedKeyProbabilityResult(_PlotMixin):
    """A signed partial sum, with exact probability exposed only on completion.

    EXAMPLES::

        >>> result = FixedKeyProbabilityResult(Fraction(1, 2), True, 2)
        >>> result.probability
        Fraction(1, 2)

    Plotting
    ~~~~~~~~

    Signed partial sums may be negative; only complete enumeration can establish a probability.

    EXAMPLES::

        >>> from fractions import Fraction
        >>> result = FixedKeyProbabilityResult(Fraction(-1, 4), False, 2, 'trail limit')
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    signed_sum: Fraction
    complete: bool
    trail_count: int
    diagnostic: str | None = None
    key_averaged: bool = False
    trails: tuple[QuasidifferentialTrail, ...] = ()
    event: str = "differential"
    difference_constraints: tuple[tuple[str, int | str | None], ...] = ()

    @property
    def probability(self):
        """Return the exact probability only after exhaustive, unbounded enumeration."""
        self.require_complete()
        if not 0 <= self.signed_sum <= 1:
            raise RuntimeError("complete signed sum is not a probability")
        return self.signed_sum

    def require_complete(self):
        """Prevent a truncated or weight-limited estimate from becoming a proof."""
        if not self.complete:
            raise RuntimeError(self.diagnostic or "fixed-key probability sum is incomplete")
        return self

    def to_terminal(self, *, file=None):
        """Print the signed sum together with its completeness and trail count.

        EXAMPLES::

            >>> from io import StringIO
            >>> output = StringIO()
            >>> FixedKeyProbabilityResult(Fraction(1, 2), False, 1, 'trail limit').to_terminal(file=output)
            >>> 'False' in output.getvalue() and 'trail limit' in output.getvalue()
            True
        """
        from claasp.presentation import Table, TableColumn, TableRow, render_terminal_table

        rows = (
            TableRow.of("signed sum", str(self.signed_sum)),
            TableRow.of("event", self.event),
            TableRow.of("complete", self.complete),
            TableRow.of("trails", self.trail_count),
            TableRow.of("key averaged", self.key_averaged),
            TableRow.of("diagnostic", self.diagnostic or "-"),
        )
        print(
            render_terminal_table(
                Table((TableColumn("field", "Field"), TableColumn("value", "Value")), rows)
            ),
            file=file,
        )


_DEFAULT_INPUT_NAME = "plaintext"


def _print_field_table(rows, file):
    from claasp.presentation import Table, TableColumn, TableRow, render_terminal_table

    table = Table(
        (TableColumn("field", "Field"), TableColumn("value", "Value")),
        tuple(TableRow.of(*row) for row in rows),
    )
    print(render_terminal_table(table), file=file)


def _gf2_rank(equations):
    """Return the rank of ``(row, value)`` equations over GF(2) and whether they are solvable."""
    pivots: dict[int, tuple[int, int]] = {}
    solvable = True
    for row, value in equations:
        while row:
            leading = row.bit_length() - 1
            if leading not in pivots:
                pivots[leading] = (row, value)
                break
            pivot_row, pivot_value = pivots[leading]
            row ^= pivot_row
            value ^= pivot_value
        if not row and value:
            solvable = False
    return len(pivots), solvable


def _key_mask_basis(masks):
    """Return an echelon basis of ``masks`` and each mask's coordinates in it."""
    pivots: dict[int, int] = {}
    for mask in sorted(set(masks) - {0}, reverse=True):
        row = mask
        while row:
            leading = row.bit_length() - 1
            if leading not in pivots:
                pivots[leading] = row
                break
            row ^= pivots[leading]
    basis = [pivots[leading] for leading in sorted(pivots, reverse=True)]
    coordinates = {}
    for mask in set(masks):
        row, digits = mask, []
        for vector in basis:
            digit = (row >> (vector.bit_length() - 1)) & 1
            digits.append(digit)
            if digit:
                row ^= vector
        coordinates[mask] = tuple(digits)
    return basis, coordinates


def _dyadic_weight(coefficient):
    """Return ``w`` when ``|coefficient| = 2^-w``, otherwise raise ``ValueError``."""
    magnitude = abs(coefficient)
    if magnitude.numerator != 1 or magnitude.denominator & (magnitude.denominator - 1):
        raise ValueError(
            f"coefficient {coefficient} is not a power of two; deterministic trail bases need dyadic coefficients"
        )
    return magnitude.denominator.bit_length() - 1


@dataclass(frozen=True, slots=True)
class QuasidifferentialTrailBasis:
    """A basis of the deterministic trails of one characteristic, and its weak-key class.

    The trails of a characteristic whose absolute coefficient equals its
    probability ``2^-weight`` form a vector space (Beyne and Rijmen, CRYPTO
    2022, Theorem 4.2), so ``dimension`` of them stand for all
    ``2^dimension``. A basis trail with key mask ``m`` and a negative sign
    gives the equation ``m . k = 1``, a positive one ``m . k = 0``. For the
    keys solving every equation the trails add up to
    ``probability_in_class = 2^(dimension - weight)``; for every other key
    they cancel. Key masks pack the secret inputs in graph order, the first
    secret input in the most significant bits. ``characteristic`` is
    ``None`` when no characteristic of that weight satisfies the constraints,
    which gives every key probability zero.

    EXAMPLES::

        >>> basis = QuasidifferentialTrailBasis(5, None, (), ((0b01, 1), (0b10, 0)), 2, True)
        >>> (basis.dimension, basis.weak_key_fraction, basis.probability_in_class)
        (0, Fraction(0, 1), Fraction(0, 1))
        >>> found = QuasidifferentialTrailBasis(3, 'characteristic', ('t1',), ((0b11, 1),), 1, True)
        >>> (found.dimension, found.weak_key_fraction, found.probability_in_class)
        (1, Fraction(1, 2), Fraction(1, 4))
        >>> from io import StringIO
        >>> output = StringIO()
        >>> found.to_terminal(file=output)
        >>> 'weak-key fraction' in output.getvalue()
        True
    """

    weight: int
    characteristic: QuasidifferentialTrail | None
    trails: tuple[QuasidifferentialTrail, ...]
    key_equations: tuple[tuple[int, int], ...]
    key_rank: int
    solvable: bool

    @property
    def dimension(self):
        """Return the number of basis trails."""
        return len(self.trails)

    @property
    def weak_key_fraction(self):
        """Return the share of keys solving every key equation."""
        if self.characteristic is None or not self.solvable:
            return Fraction(0)
        return Fraction(1, 1 << self.key_rank)

    @property
    def probability_in_class(self):
        """Return the probability ``2^(dimension - weight)`` given to the weak keys."""
        if self.characteristic is None or not self.solvable:
            return Fraction(0)
        return Fraction(1 << self.dimension, 1 << self.weight)

    def to_terminal(self, *, file=None):
        """Print the fields of this result as a two-column table."""
        _print_field_table(self._terminal_rows(), file)

    def _terminal_rows(self):
        return (
            ("weight", self.weight),
            ("dimension", self.dimension),
            ("key rank", self.key_rank),
            ("weak-key fraction", str(self.weak_key_fraction)),
            ("probability in class", str(self.probability_in_class)),
        )


def combine_deterministic_trail_bases(bases):
    """Return ``{probability: share of keys}`` from the bases of one differential.

    For one key a differential's probability is the sum, over its
    characteristics, of ``probability_in_class`` for the characteristics whose
    weak-key class contains that key (Beyne, Neyt and Sajjad, ToSC 2026(3),
    Section 3.2). Shares follow from the ranks of the joined key equations by
    inclusion-exclusion, so the cost is ``2^len(bases)``. The bases must use
    the same key packing, as those of one primitive do.

    EXAMPLES::

        >>> first = QuasidifferentialTrailBasis(8, 'c1', ('t',), ((0b01111, 1),), 1, True)
        >>> second = QuasidifferentialTrailBasis(
        ...     12, 'c2', ('t',) * 3, ((0b00011, 0), (0b01100, 1), (0b10000, 0)), 3, True)
        >>> combine_deterministic_trail_bases([first, second])
        {Fraction(0, 1): Fraction(1, 2), Fraction(1, 128): Fraction(3, 8), Fraction(5, 512): Fraction(1, 8)}
    """
    bases = tuple(bases)
    subsets = 1 << len(bases)
    shares = []
    for subset in range(subsets):
        equations = [
            equation
            for index, basis in enumerate(bases)
            if subset >> index & 1
            for equation in basis.key_equations
        ]
        rank, solvable = _gf2_rank(equations)
        shares.append(Fraction(1, 1 << rank) if solvable else Fraction(0))
    _exclusive_shares(shares, len(bases))
    distribution: dict[Fraction, Fraction] = {}
    for subset, share in enumerate(shares):
        if share:
            probability = _subset_probability(bases, subset)
            distribution[probability] = distribution.get(probability, Fraction(0)) + share
    return dict(sorted(distribution.items()))


def _exclusive_shares(shares, count):
    """Turn, in place, the share of keys in at least the classes of each subset into exactly them."""
    for index in range(count):
        for subset in range(1 << count):
            if not subset >> index & 1:
                shares[subset] -= shares[subset | 1 << index]


def _subset_probability(bases, subset):
    """Return the summed ``probability_in_class`` of the bases selected by ``subset``."""
    return sum(
        (basis.probability_in_class for index, basis in enumerate(bases) if subset >> index & 1),
        Fraction(0),
    )


@dataclass(frozen=True, slots=True)
class FixedKeyProbabilityDistribution:
    """How the probability of a differential spreads over the keys, from trail bases.

    ``distribution`` maps each probability to the share of keys that get it.
    Only deterministic trails of characteristics up to the weight bound are
    counted, so it is an estimate. ``complete`` is ``False`` when
    ``maximum_characteristics`` stopped the listing of characteristics.

    EXAMPLES::

        >>> result = FixedKeyProbabilityDistribution(
        ...     (), {Fraction(0): Fraction(1, 2), Fraction(1, 8): Fraction(1, 2)}, True)
        >>> result.average_probability
        Fraction(1, 16)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> 'share 1/2' in output.getvalue()
        True
    """

    bases: tuple[QuasidifferentialTrailBasis, ...]
    distribution: Mapping[Fraction, Fraction]
    complete: bool

    @property
    def average_probability(self):
        """Return the probability averaged over the keys."""
        return sum(
            (probability * share for probability, share in self.distribution.items()), Fraction(0)
        )

    def to_terminal(self, *, file=None):
        """Print the fields of this result as a two-column table."""
        _print_field_table(self._terminal_rows(), file)

    def _terminal_rows(self):
        rows: list[tuple[str, object]] = [
            ("characteristics", len(self.bases)),
            ("complete", self.complete),
        ]
        rows.extend(
            (f"probability {probability}", f"share {share}")
            for probability, share in self.distribution.items()
        )
        return tuple(rows)


@dataclass(frozen=True, slots=True)
class QuasidifferentialKeyDependence:
    """Whether, and how, the probability given by a set of trails depends on the key.

    The key masks of the trails split the keys into ``2^key_mask_rank``
    classes of equal size, each with one signed sum (Beyne and Rijmen,
    CRYPTO 2022, Theorem 4.1). ``distribution`` maps each probability to the
    share of keys that get it; it is ``None`` when the rank exceeds the bound
    given, and the verdicts are then ``None``. Unless ``complete``, the
    trails cover only a weight window or a truncated listing, and the verdict
    holds for that window only. Key masks pack the secret inputs in graph
    order, the first secret input in the most significant bits.

    EXAMPLES::

        >>> result = QuasidifferentialKeyDependence(
        ...     (), 0b11, 1, Fraction(1, 128), {Fraction(0): Fraction(1, 2), Fraction(1, 64): Fraction(1, 2)}, True)
        >>> (result.key_dependent, result.key_independent, result.impossible)
        (True, False, False)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> 'key mask rank' in output.getvalue()
        True
    """

    trails: tuple[QuasidifferentialTrail, ...]
    key_mask: int
    key_mask_rank: int
    average_probability: Fraction
    distribution: Mapping[Fraction, Fraction] | None
    complete: bool
    diagnostic: str | None = None
    input_difference: int | None = None
    output_difference: int | None = None

    @property
    def key_dependent(self):
        """Return whether keys get different probabilities, or ``None`` if undecided."""
        return None if self.distribution is None else len(self.distribution) > 1

    @property
    def key_independent(self):
        """Return whether every key gets the same probability, or ``None`` if undecided."""
        dependent = self.key_dependent
        return None if dependent is None else not dependent

    @property
    def impossible(self):
        """Return whether every key gets probability zero."""
        return self.distribution is not None and set(self.distribution) == {Fraction(0)}

    def to_terminal(self, *, file=None):
        """Print the fields of this result as a two-column table."""
        _print_field_table(self._terminal_rows(), file)

    def _terminal_rows(self):
        return (
            (
                "input difference",
                "-" if self.input_difference is None else hex(self.input_difference),
            ),
            (
                "output difference",
                "-" if self.output_difference is None else hex(self.output_difference),
            ),
            ("trails", len(self.trails)),
            ("key mask rank", self.key_mask_rank),
            ("key dependent", self.key_dependent),
            ("impossible", self.impossible),
            ("average probability", str(self.average_probability)),
            ("complete", self.complete),
            ("diagnostic", self.diagnostic or "-"),
        )


@dataclass(frozen=True, slots=True)
class KeyIndependentDifferentialSearch:
    """The outcome of a search for a differential with a key-independent probability.

    ``found`` is the first checked differential whose probability is the
    same nonzero value for every key, or ``None``. ``checked`` lists every
    verdict in search order, the found one last. A ``None`` result says
    nothing about differentials that were not checked.

    EXAMPLES::

        >>> search = KeyIndependentDifferentialSearch(None, ())
        >>> search.impossible_differentials
        ()
        >>> from io import StringIO
        >>> output = StringIO()
        >>> search.to_terminal(file=output)
        >>> 'checked' in output.getvalue()
        True
    """

    found: QuasidifferentialKeyDependence | None
    checked: tuple[QuasidifferentialKeyDependence, ...]

    @property
    def impossible_differentials(self):
        """Return the checked differentials of probability zero for every key."""
        return tuple(result for result in self.checked if result.impossible)

    def to_terminal(self, *, file=None):
        """Print the fields of this result as a two-column table."""
        _print_field_table(self._terminal_rows(), file)

    def _terminal_rows(self):
        found = self.found
        return (
            ("checked", len(self.checked)),
            (
                "found",
                "-"
                if found is None
                else f"{found.input_difference:#x} -> {found.output_difference:#x}",
            ),
            ("probability", "-" if found is None else str(found.average_probability)),
            ("impossible", len(self.impossible_differentials)),
        )


class _IncompleteSolve(RuntimeError):
    pass


_QUASIDIFFERENTIAL_BACKENDS = (
    TrailSearchBackend.AUTO,
    TrailSearchBackend.SAT,
    TrailSearchBackend.SMT,
)


def _selected_solver(backend, solver):
    """Return the solver a quasidifferential query runs on.

    The model is one CNF formula for every backend: ``'sat'`` solves it with
    Kissat, ``'smt'`` and ``'auto'`` with Z3. An explicit ``solver`` must
    provide ``solve(formula)`` and takes precedence over the backend default.
    """
    try:
        selected = (
            backend if isinstance(backend, TrailSearchBackend) else TrailSearchBackend(backend)
        )
    except (TypeError, ValueError) as error:
        raise ValueError(_unsupported_backend(backend)) from error
    if selected not in _QUASIDIFFERENTIAL_BACKENDS:
        raise ValueError(_unsupported_backend(backend))
    if solver is not None:
        if not hasattr(solver, "solve"):
            raise TypeError("solver must provide a solve(formula) method")
        return solver
    return KissatSolver() if selected is TrailSearchBackend.SAT else Z3Solver()


def _unsupported_backend(backend):
    supported = ", ".join(repr(item.value) for item in _QUASIDIFFERENTIAL_BACKENDS)
    return f"unsupported quasidifferential backend {backend!r}; choose one of {supported}"


def _solve(model, formula, solver):
    solved = solver.solve(formula)
    if solved.status is SatStatus.UNSATISFIABLE:
        return None
    if solved.status is not SatStatus.SATISFIABLE:
        raise _IncompleteSolve("solver did not complete the quasidifferential query")
    assignment = solved.assignment
    if assignment is None or not formula.is_satisfied(assignment):
        raise RuntimeError("solver returned an invalid quasidifferential witness")
    steps, coefficient = model.decode(assignment)
    variables = model.base_formula.variables
    differences = {
        name: _packed(model.differences[name], assignment, variables)
        for name in model.primitive.graph.input_arrays
    }
    masks = {
        name: _packed(model.masks[name], assignment, variables)
        for name in model.primitive.graph.input_arrays
    }
    trail = QuasidifferentialTrail(
        model.primitive.family_name,
        MappingProxyType(differences),
        MappingProxyType(masks),
        _packed(model.output_differences, assignment, variables),
        _packed(model.output_masks, assignment, variables),
        steps,
        coefficient,
    )
    return trail, assignment


def _extended(formula, clauses, label="quasidifferential_query"):
    """Return ``formula`` with extra clauses over its variable indices."""
    if not clauses:
        return formula
    clauses = tuple(clauses)
    return replace(
        formula,
        clauses=formula.clauses + clauses,
        provenance=formula.provenance + (label,) * len(clauses),
    )


def _lowest_weight(model, selected, extra=()):
    """Return a proved optimal trail of ``model`` with ``extra`` clauses, or None."""
    found = _solve(model, _extended(model.cnf_formula(), extra), selected)
    if found is None:
        return None
    optimize = _maximize_probability if model.factors else _minimize_cost
    return replace(optimize(model, selected, extra, found), is_optimal=True)


def _maximize_probability(model, selected, extra, found):
    """Binary search on the exact probability numerator of a fractional model."""

    def query(score):
        return _solve(model, _extended(model.cnf_formula(minimum_score=score), extra), selected)

    denominator = model.probability_denominator
    if denominator is None:
        raise RuntimeError("fractional quasidifferential model has no probability denominator")
    best = found[0]
    lower = int(abs(best.coefficient) * denominator)
    upper = denominator
    while lower < upper:
        threshold = (lower + upper + 1) // 2
        found = query(threshold)
        if found is None:
            upper = threshold - 1
        else:
            best = found[0]
            lower = int(abs(best.coefficient) * denominator)
    if lower < denominator and query(lower + 1) is not None:
        raise RuntimeError("strict improvement was not proved infeasible")
    return best


def _minimize_cost(model, selected, extra, found):
    """Binary search on the integer cost of a power-of-two model."""

    def query(cost):
        return _solve(model, _extended(model.cnf_formula(maximum_cost=cost), extra), selected)

    def cost_of(assignment):
        return sum(bool(assignment[name]) for name in model.weights)

    best, assignment = found
    lower, upper = 0, cost_of(assignment)
    while lower < upper:
        threshold = (lower + upper) // 2
        found = query(threshold)
        if found is None:
            lower = threshold + 1
        else:
            best, assignment = found
            upper = cost_of(assignment)
    if lower and query(lower - 1) is not None:
        raise RuntimeError("strict improvement was not proved infeasible")
    return best


def _literal_variable(model, literal):
    return model.base_formula.variables[abs(literal) - 1]


def _literal_value(model, assignment, literal):
    return bool(assignment[_literal_variable(model, literal)]) == (literal > 0)


def _is_literal(bit):
    return isinstance(bit, int) and not isinstance(bit, bool)


def _mask_literals(model):
    """Return every mask literal: each wire bit and each read of a forked wire."""
    literals: dict[int, None] = {}
    for bits in model.masks.values():
        for bit in bits:
            for literal in (bit, *model.reads.get(bit, ())):
                if _is_literal(literal):
                    literals[literal] = None
    return tuple(literals)


def _difference_literals(model):
    return tuple(
        literal for bits in model.differences.values() for literal in bits if _is_literal(literal)
    )


def _zero_mask_clause(literal):
    return (-literal,)


def _pins(model, assignment, literals):
    """Name the values of ``literals`` so that another model can fix them."""
    return {
        _literal_variable(model, literal): bool(assignment[_literal_variable(model, literal)])
        for literal in literals
    }


def _pin_clauses(model, pins):
    indices = {name: index for index, name in enumerate(model.base_formula.variables, 1)}
    return tuple((indices[name] if value else -indices[name],) for name, value in pins.items())


def _blocking_clause(model, characteristic, ends, input_name):
    """Exclude the input and output differences of ``characteristic``."""
    width = len(model.differences[input_name])
    values = (characteristic.input_differences[input_name] << len(model.output_differences)) | (
        characteristic.output_difference
    )
    total = width + len(model.output_differences)
    clause = []
    for index, literal in enumerate(ends):
        bit = (values >> (total - 1 - index)) & 1
        if _is_literal(literal):
            clause.append(-literal if bit else literal)
    return tuple(clause)


def _characteristics(model, selected, limit):
    """List the characteristics of ``model``, as trails with every mask zero.

    Returns ``(characteristic, pins)`` pairs, the pins naming every difference
    variable, and whether the listing is complete.
    """
    differences = _difference_literals(model)
    clauses = [_zero_mask_clause(literal) for literal in _mask_literals(model)]
    found_list: list[tuple[QuasidifferentialTrail, dict[str, bool]]] = []
    while True:
        found = _solve(model, _extended(model.cnf_formula(), clauses), selected)
        if found is None:
            return tuple(found_list), True
        if limit is not None and len(found_list) == limit:
            return tuple(found_list), False
        characteristic, assignment = found
        found_list.append((characteristic, _pins(model, assignment, differences)))
        clauses.append(
            tuple(
                -literal if _literal_value(model, assignment, literal) else literal
                for literal in differences
            )
        )


def _trail_basis(model, selected, weight, pins=None):
    """Return the deterministic trail basis of the characteristic ``model`` admits."""
    masks = _mask_literals(model)
    formula = _extended(model.cnf_formula(), _pin_clauses(model, pins or {}))
    found = _solve(model, _extended(formula, [_zero_mask_clause(m) for m in masks]), selected)
    if found is None:
        return QuasidifferentialTrailBasis(weight, None, (), (), 0, False)
    characteristic, assignment = found
    differences = _pins(model, assignment, _difference_literals(model))
    formula = _extended(formula, _pin_clauses(model, differences))
    leading: list[int] = []
    trails = []
    while len(leading) < len(masks):
        taken = set(leading)
        clauses = [_zero_mask_clause(masks[index]) for index in leading]
        clauses.append(tuple(m for index, m in enumerate(masks) if index not in taken))
        found = _solve(model, _extended(formula, clauses), selected)
        if found is None:
            break
        trail, assignment = found
        leading.append(
            max(
                index
                for index, literal in enumerate(masks)
                if _literal_value(model, assignment, literal)
            )
        )
        trails.append(trail)
    return _basis_result(model, weight, characteristic, tuple(trails))


def _packed_key_mask(primitive, trail):
    """Pack the key masks of ``trail``, the first secret input most significant."""
    mask = 0
    for name in primitive.graph.secret_inputs:
        width = primitive.graph.input_arrays[name].array_type.encoded_bit_size
        mask = (mask << width) | trail.input_masks[name]
    return mask


def _basis_result(model, weight, characteristic, trails):
    equations = tuple(
        (_packed_key_mask(model.primitive, trail), int(trail.coefficient < 0)) for trail in trails
    )
    rank, solvable = _gf2_rank(equations)
    return QuasidifferentialTrailBasis(weight, characteristic, trails, equations, rank, solvable)


def _key_dependence(trails, key_mask, maximum_rank, *, complete, diagnostic):
    """Classify ``trails`` by the parities of their key masks."""
    if not trails:
        distribution = {Fraction(0): Fraction(1)} if complete else None
        return QuasidifferentialKeyDependence(
            trails, 0, 0, Fraction(0), distribution, complete, diagnostic or "no trail found"
        )
    records = [(key_mask(trail), trail.coefficient) for trail in trails]
    involved = 0
    for mask, _ in records:
        involved |= mask
    basis, coordinates = _key_mask_basis([mask for mask, _ in records])
    average = sum((coefficient for mask, coefficient in records if not mask), Fraction(0))
    if len(basis) > maximum_rank:
        return QuasidifferentialKeyDependence(
            trails,
            involved,
            len(basis),
            average,
            None,
            complete,
            f"key masks of rank {len(basis)} exceed maximum_key_mask_rank={maximum_rank}",
        )
    distribution = _key_class_distribution(records, coordinates, len(basis))
    return QuasidifferentialKeyDependence(
        trails, involved, len(basis), average, distribution, complete, diagnostic
    )


def _key_class_distribution(records, coordinates, rank):
    """Sum the signed ``records`` for each of the ``2^rank`` key classes."""
    counts: dict[Fraction, int] = {}
    for parities in product((0, 1), repeat=rank):
        total = Fraction(0)
        for mask, coefficient in records:
            parity = sum(d & p for d, p in zip(coordinates[mask], parities)) & 1
            total += -coefficient if parity else coefficient
        counts[total] = counts.get(total, 0) + 1
    classes = 1 << rank
    return {probability: Fraction(count, classes) for probability, count in sorted(counts.items())}


class QuasidifferentialAnalysis:
    """Search signed QDT trails and sum them for a specified fixed key.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
        >>> analysis.model().cnf_formula().variable_count > 0
        True
    """

    def __init__(self, primitive):
        self.primitive = primitive

    def model(self, **constraints):
        """Build the solver-independent Boolean model without running a solver.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> QuasidifferentialAnalysis(Speck(number_of_rounds=1)).model().weights != []
            True
        """
        return QuasidifferentialSATModel(self.primitive, **constraints)

    def find_one_trail(self, *, backend=TrailSearchBackend.AUTO, solver=None, **constraints):
        """Return one checked trail, or None after a proved infeasible query.

        The model is one CNF formula whatever the backend: ``backend='sat'``
        solves it with Kissat, ``'smt'`` and the default ``'auto'`` with Z3,
        and any other backend raises ``ValueError``. An explicit ``solver``
        with ``solve(formula)`` overrides the backend default. Other keyword
        options are those of ``QuasidifferentialSATModel``. The default
        solvers run the ``kissat`` or ``z3`` executable.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
            >>> result = analysis.find_one_trail(backend='sat')  # doctest: +SKIP
            >>> result.coefficient != 0  # doctest: +SKIP
            True
            >>> analysis.find_one_trail(backend='milp')
            Traceback (most recent call last):
            ...
            ValueError: unsupported quasidifferential backend 'milp'; choose one of 'auto', 'sat', 'smt'
        """
        selected = _selected_solver(backend, solver)
        model = self.model(**constraints)
        found = _solve(model, model.cnf_formula(), selected)
        return None if found is None else found[0]

    def find_lowest_weight_trail(
        self, *, backend=TrailSearchBackend.AUTO, solver=None, **constraints
    ):
        """Prove an optimum using integer costs or exact dyadic products.

        ``backend`` and ``solver`` select the solver as in :meth:`find_one_trail`;
        the optimum and its optimality proof do not depend on the choice.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
            >>> result = analysis.find_lowest_weight_trail(backend='sat')  # doctest: +SKIP
            >>> result.is_optimal  # doctest: +SKIP
            True
        """
        selected = _selected_solver(backend, solver)
        model = self.model(**constraints)
        best = _lowest_weight(model, selected)
        if best is None:
            raise ValueError("no quasidifferential trail satisfies the constraints")
        return best

    def enumerate_trails(
        self,
        *,
        maximum_trails=10000,
        backend=TrailSearchBackend.AUTO,
        solver=None,
        **constraints,
    ):
        """Enumerate complete projected trails, with an explicit resource-limit result.

        Each trail found is excluded by a clause over every model variable
        before the next query: the differences and the masks of every wire,
        including each read of a forked wire. Trails that differ only in how
        the mask of a wire splits between the inputs of a nonlinear component
        are therefore all listed, so complete sums are exact. ``backend`` and
        ``solver`` select the solver as in :meth:`find_one_trail`.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
            >>> result = analysis.enumerate_trails(maximum_trails=1, backend='sat')  # doctest: +SKIP
            >>> len(result.trails) <= 1  # doctest: +SKIP
            True
            >>> analysis.enumerate_trails(maximum_trails=0)
            Traceback (most recent call last):
            ...
            ValueError: maximum_trails must be positive
        """
        if (
            not isinstance(maximum_trails, int)
            or isinstance(maximum_trails, bool)
            or maximum_trails < 1
        ):
            raise ValueError("maximum_trails must be positive")
        selected = _selected_solver(backend, solver)
        model = self.model(**constraints)
        formula = model.cnf_formula()
        trails: list[QuasidifferentialTrail] = []
        while True:
            try:
                found = _solve(model, formula, selected)
            except _IncompleteSolve as error:
                return QuasidifferentialEnumeration(tuple(trails), False, str(error))
            if found is None:
                return QuasidifferentialEnumeration(tuple(trails), True)
            if len(trails) == maximum_trails:
                return QuasidifferentialEnumeration(tuple(trails), False, "maximum_trails reached")
            trail, assignment = found
            trails.append(trail)
            blocking = tuple(
                -index if assignment[model.base_formula.variables[index - 1]] else index
                for index in model.projection
            )
            formula = _extended(formula, (blocking,), "projected_qdt_blocking")

    def find_deterministic_trail_basis(
        self, weight, *, backend=TrailSearchBackend.AUTO, solver=None, **constraints
    ):
        """Return a basis of the deterministic trails of one characteristic.

        ``weight`` is the integer weight of the characteristic; its
        deterministic trails are those of absolute coefficient ``2^-weight``.
        The characteristic is the first trail found with every mask zero,
        including the mask of each read of a forked wire, under
        ``constraints`` (normally ``fixed_differences`` fixing it); every
        difference is then fixed to it. Each further query asks for a trail
        with a zero mask on the leading mask bit of every basis trail found and
        a nonzero mask elsewhere, so it lies outside their span, and the basis
        is complete when none is left: ``dimension + 2`` solver calls in all
        (Beyne, Neyt and Sajjad, ToSC 2026(3), Section 3.1). ``backend`` and
        ``solver`` are as in :meth:`find_one_trail`.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1
            >>> analysis = QuasidifferentialAnalysis(ToySPN1(number_of_rounds=2))
            >>> basis = analysis.find_deterministic_trail_basis(8, backend='sat', fixed_differences={
            ...     'plaintext': 0x09, 'key': 0, 'xor_0_6': 0x3d})  # doctest: +SKIP
            >>> (basis.dimension, basis.key_rank, basis.weak_key_fraction)  # doctest: +SKIP
            (3, 3, Fraction(1, 8))
            >>> analysis.find_deterministic_trail_basis(2.5)
            Traceback (most recent call last):
            ...
            ValueError: weight must be a nonnegative integer
        """
        if not isinstance(weight, int) or isinstance(weight, bool) or weight < 0:
            raise ValueError("weight must be a nonnegative integer")
        selected = _selected_solver(backend, solver)
        return _trail_basis(self.model(fixed_weight=weight, **constraints), selected, weight)

    def estimate_fixed_key_probability_distribution(
        self,
        input_difference,
        output_difference,
        *,
        maximum_weight,
        input_name=_DEFAULT_INPUT_NAME,
        fixed_differences=None,
        maximum_characteristics=None,
        backend=TrailSearchBackend.AUTO,
        solver=None,
        maximum_table_entries=1 << 20,
    ):
        """Estimate how a differential's fixed-key probability spreads over the keys.

        Every characteristic of weight at most ``maximum_weight`` joining the
        two differences gets a basis of its deterministic trails
        (:meth:`find_deterministic_trail_basis`), and the weak-key classes are
        joined by ``combine_deterministic_trail_bases``. Heavier trails
        are left out, so this is an estimate; :meth:`estimate_fixed_key_probability`
        sums every trail for one key. Key differences are zero and public
        differences other than ``input_name`` are zero.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1
            >>> analysis = QuasidifferentialAnalysis(ToySPN1(number_of_rounds=2))
            >>> result = analysis.estimate_fixed_key_probability_distribution(
            ...     0x09, 0x29, maximum_weight=8, backend='sat')  # doctest: +SKIP
            >>> result.distribution[Fraction(1, 8)]  # doctest: +SKIP
            Fraction(1, 32)
            >>> analysis.estimate_fixed_key_probability_distribution(
            ...     0x09, 0x29, maximum_weight=8, maximum_characteristics=0)
            Traceback (most recent call last):
            ...
            ValueError: maximum_characteristics must be positive
        """
        if maximum_characteristics is not None and (
            not isinstance(maximum_characteristics, int)
            or isinstance(maximum_characteristics, bool)
            or maximum_characteristics < 1
        ):
            raise ValueError("maximum_characteristics must be positive")
        selected = _selected_solver(backend, solver)
        differences = self._differential_differences(
            input_difference, output_difference, input_name, fixed_differences
        )
        options = {
            "fixed_differences": differences,
            "output_difference": output_difference,
            "nonzero_input": False,
            "maximum_table_entries": maximum_table_entries,
        }
        characteristics, complete = _characteristics(
            self.model(maximum_weight=maximum_weight, **options), selected, maximum_characteristics
        )
        bases = []
        for characteristic, pins in characteristics:
            weight = _dyadic_weight(characteristic.coefficient)
            model = self.model(fixed_weight=weight, **options)
            bases.append(_trail_basis(model, selected, weight, pins))
        return FixedKeyProbabilityDistribution(
            tuple(bases), combine_deterministic_trail_bases(bases), complete
        )

    def key_dependence_of_trails(self, trails, *, maximum_key_mask_rank=20):
        """Split the keys into classes by the key masks of ``trails`` and sum each class.

        Two keys giving the same parity to every key mask get the same signed
        sum, so ``2^rank`` sums decide the distribution, with ``rank`` that of
        the key masks. The sums are exact rationals, so a probability of zero
        is an exact cancellation. Above ``maximum_key_mask_rank`` the
        distribution is not computed and the verdicts are ``None``. The trails
        must come from one enumeration with key masks free, such as
        :meth:`enumerate_trails`; ``complete`` is ``False`` in the result.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
            >>> trails = (
            ...     QuasidifferentialTrail('toy', {}, {'key': 0}, 0, 0, (), Fraction(1, 128)),
            ...     QuasidifferentialTrail('toy', {}, {'key': 0b11}, 0, 0, (), Fraction(1, 128)),
            ... )
            >>> result = analysis.key_dependence_of_trails(trails)
            >>> (result.key_mask_rank, result.key_dependent, result.average_probability)
            (1, True, Fraction(1, 128))
            >>> result.distribution
            {Fraction(0, 1): Fraction(1, 2), Fraction(1, 64): Fraction(1, 2)}
        """
        return _key_dependence(
            tuple(trails), self._key_mask, maximum_key_mask_rank, complete=False, diagnostic=None
        )

    def check_differential_key_dependence(
        self,
        input_difference,
        output_difference,
        *,
        maximum_weight=None,
        maximum_trails=10000,
        maximum_key_mask_rank=20,
        input_name=_DEFAULT_INPUT_NAME,
        fixed_differences=None,
        backend=TrailSearchBackend.AUTO,
        solver=None,
        maximum_table_entries=1 << 20,
    ):
        """Decide whether a differential's probability depends on the key.

        Every trail joining the two differences, over every characteristic, is
        enumerated with key masks free and classified by
        :meth:`key_dependence_of_trails`. Without ``maximum_weight`` and with a
        complete listing the verdict is exact. A weight bound or a truncated
        listing makes it relative to the trails found: ``complete`` is then
        ``False``. Extra ``fixed_differences`` on internal components restrict
        the check to the matching characteristics. A complete listing with no
        trail is an impossible differential; an incomplete one decides nothing.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1
            >>> analysis = QuasidifferentialAnalysis(ToySPN1(number_of_rounds=2))
            >>> result = analysis.check_differential_key_dependence(
            ...     0x09, 0x29, backend='sat')  # doctest: +SKIP
            >>> (result.complete, result.key_dependent)  # doctest: +SKIP
            (True, True)
            >>> analysis.check_differential_key_dependence(0x40, 0x29)
            Traceback (most recent call last):
            ...
            ValueError: probability estimation requires complete input/output differences
        """
        self._differential_differences(
            input_difference, output_difference, input_name, fixed_differences
        )
        secret = tuple(self.primitive.graph.secret_inputs)
        result = self.estimate_fixed_key_probability(
            input_difference,
            output_difference,
            dict.fromkeys(secret, 0) if secret else None,
            input_name=input_name,
            maximum_trails=maximum_trails,
            backend=backend,
            solver=solver,
            maximum_weight=maximum_weight,
            fixed_differences=fixed_differences,
            maximum_table_entries=maximum_table_entries,
        )
        return replace(
            _key_dependence(
                result.trails,
                self._key_mask,
                maximum_key_mask_rank,
                complete=result.complete,
                diagnostic=result.diagnostic,
            ),
            input_difference=input_difference,
            output_difference=output_difference,
        )

    def find_key_independent_differential(
        self,
        *,
        candidates=None,
        maximum_candidates=8,
        extra_weight=0,
        maximum_trails=10000,
        maximum_key_mask_rank=20,
        input_name=_DEFAULT_INPUT_NAME,
        backend=TrailSearchBackend.AUTO,
        solver=None,
        maximum_table_entries=1 << 20,
    ):
        """Search for a differential whose probability is the same for every key.

        Candidates are checked one at a time with
        :meth:`check_differential_key_dependence`, over the trails of weight at
        most the candidate's lowest characteristic weight plus
        ``extra_weight``, and the search stops at the first key-independent
        differential of nonzero probability. Without ``candidates``, they are
        the differentials of ``input_name`` in order of increasing
        characteristic weight, each with distinct ends, under a single key
        (key differences zero); otherwise ``candidates`` lists
        ``(input_difference, output_difference)`` pairs. Differentials of
        probability zero for every key are reported, never returned as
        found. At most ``maximum_candidates`` are checked; the verdicts are
        relative to the weight window.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1
            >>> analysis = QuasidifferentialAnalysis(ToySPN1(number_of_rounds=2))
            >>> search = analysis.find_key_independent_differential(
            ...     maximum_candidates=4, backend='sat')  # doctest: +SKIP
            >>> search.found is None or search.found.key_independent  # doctest: +SKIP
            True
            >>> analysis.find_key_independent_differential(maximum_candidates=0)
            Traceback (most recent call last):
            ...
            ValueError: maximum_candidates must be positive
        """
        if (
            not isinstance(maximum_candidates, int)
            or isinstance(maximum_candidates, bool)
            or maximum_candidates < 1
        ):
            raise ValueError("maximum_candidates must be positive")
        selected = _selected_solver(backend, solver)
        pairs = (
            self._differentials_by_weight(input_name, selected, maximum_table_entries)
            if candidates is None
            else self._weighted_candidates(candidates, input_name, selected, maximum_table_entries)
        )
        checked = []
        for input_difference, output_difference, weight in islice(pairs, maximum_candidates):
            result = self.check_differential_key_dependence(
                input_difference,
                output_difference,
                maximum_weight=None if weight is None else weight + extra_weight,
                maximum_trails=maximum_trails,
                maximum_key_mask_rank=maximum_key_mask_rank,
                input_name=input_name,
                solver=selected,
                maximum_table_entries=maximum_table_entries,
            )
            checked.append(result)
            if result.key_independent and not result.impossible:
                return KeyIndependentDifferentialSearch(result, tuple(checked))
        return KeyIndependentDifferentialSearch(None, tuple(checked))

    def _key_mask(self, trail):
        return _packed_key_mask(self.primitive, trail)

    def _single_key_differences(self, input_name):
        if input_name not in self.primitive.graph.input_arrays or (
            input_name in self.primitive.graph.secret_inputs
        ):
            raise ValueError("input_name must select a public input")
        return dict.fromkeys(
            (name for name in self.primitive.graph.input_arrays if name != input_name), 0
        )

    def _differentials_by_weight(self, input_name, selected, maximum_table_entries):
        model = self.model(
            fixed_differences=self._single_key_differences(input_name),
            maximum_table_entries=maximum_table_entries,
        )
        ends = model.differences[input_name] + tuple(model.output_differences)
        exclusions = [_zero_mask_clause(literal) for literal in _mask_literals(model)]
        while True:
            characteristic = _lowest_weight(model, selected, exclusions)
            if characteristic is None:
                return
            yield (
                characteristic.input_differences[input_name],
                characteristic.output_difference,
                _dyadic_weight(characteristic.coefficient),
            )
            exclusions.append(_blocking_clause(model, characteristic, ends, input_name))

    def _weighted_candidates(self, candidates, input_name, selected, maximum_table_entries):
        for input_difference, output_difference in candidates:
            differences = self._differential_differences(
                input_difference, output_difference, input_name, None
            )
            model = self.model(
                fixed_differences=differences,
                output_difference=output_difference,
                nonzero_input=False,
                maximum_table_entries=maximum_table_entries,
            )
            zero = [_zero_mask_clause(literal) for literal in _mask_literals(model)]
            characteristic = _lowest_weight(model, selected, zero)
            weight = None if characteristic is None else _dyadic_weight(characteristic.coefficient)
            yield input_difference, output_difference, weight

    def _differential_differences(
        self, input_difference, output_difference, input_name, fixed_differences
    ):
        secret = tuple(self.primitive.graph.secret_inputs)
        if input_name not in self.primitive.graph.input_arrays or input_name in secret:
            raise ValueError("input_name must select a public input")
        for value, width in (
            (
                input_difference,
                self.primitive.graph.input_arrays[input_name].array_type.encoded_bit_size,
            ),
            (output_difference, self.primitive.graph.output.array_type.encoded_bit_size),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << width:
                raise ValueError(
                    "probability estimation requires complete input/output differences"
                )
        differences = dict(fixed_differences or {})
        for name in self.primitive.graph.input_arrays:
            differences.setdefault(name, 0)
        if input_name in (fixed_differences or {}) and differences[input_name] != input_difference:
            raise ValueError("conflicting input difference")
        differences[input_name] = input_difference
        if any(differences[name] != 0 for name in secret):
            raise ValueError("fixed-key probability requires zero key differences")
        return differences

    def estimate_fixed_key_probability(
        self,
        input_difference,
        output_difference,
        key=None,
        *,
        input_name="plaintext",
        maximum_trails=10000,
        backend=TrailSearchBackend.AUTO,
        solver=None,
        maximum_weight=None,
        minimum_weight=None,
        fixed_differences=None,
        maximum_table_entries=1 << 20,
    ):
        """Sum signed trails with the key-mask phase, retaining completeness.

        This averages over the public input values. All public differences
        except ``input_name`` are zero. The key may be a packed integer for
        one secret input, or a mapping for multiple secret inputs. With
        ``key=None`` the result is averaged over keys: nonzero key masks
        contribute zero. A weight cap makes the full-probability claim
        incomplete. Extra fixed differences select a characteristic event.
        ``backend`` and ``solver`` select the solver as in :meth:`find_one_trail`.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
            >>> result = analysis.estimate_fixed_key_probability(1, 1, 0, maximum_trails=10)  # doctest: +SKIP
            >>> result.complete  # doctest: +SKIP
            True
        """
        secret = tuple(self.primitive.graph.secret_inputs)
        averaged = key is None
        if averaged:
            key = {}
        elif isinstance(key, int) and not isinstance(key, bool):
            if len(secret) != 1:
                raise ValueError("use a key mapping unless exactly one secret input exists")
            key = {secret[0]: key}
        else:
            key = dict(key)
        if not averaged and set(key) != set(secret):
            raise ValueError("key mapping must cover exactly the secret inputs")
        for name, value in key.items():
            width = self.primitive.graph.input_arrays[name].array_type.encoded_bit_size
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << width:
                raise ValueError("key value does not fit its input")
        differences = self._differential_differences(
            input_difference, output_difference, input_name, fixed_differences
        )
        enumeration = self.enumerate_trails(
            maximum_trails=maximum_trails,
            backend=backend,
            solver=solver,
            fixed_differences=differences,
            output_difference=output_difference,
            maximum_weight=maximum_weight,
            minimum_weight=minimum_weight,
            maximum_table_entries=maximum_table_entries,
            nonzero_input=False,
        )
        total = Fraction(0)
        for trail in enumeration.trails:
            if averaged and any(trail.input_masks[name] for name in secret):
                continue
            parity = (
                sum((trail.input_masks[name] & value).bit_count() for name, value in key.items())
                & 1
            )
            total += (-1 if parity else 1) * trail.coefficient
        complete = enumeration.complete and maximum_weight is None and minimum_weight in (None, 0)
        diagnostic = enumeration.diagnostic
        if maximum_weight is not None or minimum_weight not in (None, 0):
            diagnostic = "weight-limited sum; not a complete fixed-key probability"
        result = FixedKeyProbabilityResult(
            total,
            complete,
            len(enumeration.trails),
            diagnostic,
            averaged,
            enumeration.trails,
            "constrained differential"
            if any(
                name not in self.primitive.graph.input_arrays for name in (fixed_differences or {})
            )
            else "differential",
            tuple(sorted(differences.items())),
        )
        if complete and not 0 <= total <= 1:
            raise RuntimeError("complete signed sum is not a probability")
        return result


__all__ = [
    "QuasidifferentialAnalysis",
    "QuasidifferentialTrailBasis",
    "FixedKeyProbabilityDistribution",
    "QuasidifferentialKeyDependence",
    "KeyIndependentDifferentialSearch",
    "combine_deterministic_trail_bases",
    "QuasidifferentialTrail",
    "QuasidifferentialEnumeration",
    "FixedKeyProbabilityResult",
]
