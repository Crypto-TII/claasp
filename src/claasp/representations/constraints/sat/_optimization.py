"""Shared exact objective search for weighted Boolean propagation models."""

from dataclasses import dataclass


def maximize_integer(solve, maximum):
    """Maximize a bounded integer through checked at-least witness queries.

    ``solve(bound)`` returns ``(attained_value, witness)`` or None after UNSAT.
    Solver UNKNOWN, witness validation and logging belong to the caller. A
    strict improvement query can certify an optimum before all denominator
    bits have been bisected. The final improving bound is also checked.
    """
    lower, upper, best = 0, maximum, None
    while lower < upper:
        candidate = (lower + upper + 1) // 2
        feasible = solve(candidate)
        if feasible is None:
            upper = candidate - 1
            continue
        lower, best = feasible
        if not candidate <= lower <= upper:
            raise RuntimeError("objective witness contradicts its bound or an earlier UNSAT query")
        if lower < maximum:
            improvement = solve(lower + 1)
            if improvement is None:
                upper = lower
                break
            improved, best = improvement
            if not lower < improved <= upper:
                raise RuntimeError("objective witness contradicts its strict improvement bound")
            lower = improved
    if best is None:
        raise RuntimeError("no feasible nonzero characteristic exists")
    if lower < maximum and solve(lower + 1) is not None:
        raise RuntimeError("strictly improving objective bound was not proved UNSAT")
    return lower, best


# Returned by a ``solve`` callback when a query ended without an answer,
# for example because a per-query time cut-off stopped the solver.
INCONCLUSIVE = object()

# Query orders of :func:`minimize_integer`; the values of TrailSearchStrategy.
BINARY, FROM_BELOW, FROM_ABOVE = "binary", "from_below", "from_above"
ORDERS = (BINARY, FROM_BELOW, FROM_ABOVE)


@dataclass(frozen=True, slots=True)
class WeightSearchOutcome:
    """The state reached by :func:`minimize_integer`.

    ``lower`` is the largest weight below which no witness exists (proved by
    UNSAT queries, or the caller's starting lower bound). ``weight`` and
    ``witness`` are the lightest witness found, or None when no witness was
    found. ``cut_off_bound`` is the bound of the query that ended without an
    answer and stopped the search, or None when every query was answered.
    """

    lower: int
    weight: int | None = None
    witness: object = None
    cut_off: bool = False
    cut_off_bound: int | None = None

    @property
    def proved(self) -> bool:
        """Whether the witness is proved to have the lowest weight."""
        return self.weight is not None and self.lower >= self.weight


def minimize_integer(solve, order, *, lower=0, upper=None, target=None, ceiling):
    """Minimize an integral weight through checked at-most queries.

    ``solve(bound)`` returns ``(weight, witness)`` for a witness of weight at
    most ``bound`` (``None`` means unbounded), None after UNSAT, or
    :data:`INCONCLUSIVE`. ``order`` is ``"binary"`` (bisect between the
    proved lower bound and the lightest witness), ``"from_below"`` (query
    ``lower, lower + 1, ...`` up to ``upper`` or ``ceiling``) or
    ``"from_above"`` (query one less than the lightest witness until UNSAT).
    The search stops at the first inconclusive query and once a witness of
    weight at most ``target`` is found.
    """
    if order not in ORDERS:
        raise ValueError(f"unknown weight search order {order!r}")
    if order == FROM_BELOW:
        return _from_below(solve, lower, ceiling if upper is None else upper)
    first = solve(upper)
    if first is INCONCLUSIVE:
        return WeightSearchOutcome(lower, cut_off=True, cut_off_bound=upper)
    if first is None:
        return WeightSearchOutcome(lower)
    weight, witness = _checked(first, upper, lower)
    return _descend(solve, order, lower, weight, witness, target)


def _descend(solve, order, lower, weight, witness, target):
    while lower < weight and (target is None or weight > target):
        bound = weight - 1 if order == FROM_ABOVE else (lower + weight) // 2
        found = solve(bound)
        if found is INCONCLUSIVE:
            return WeightSearchOutcome(lower, weight, witness, True, bound)
        if found is None:
            lower = bound + 1
        else:
            weight, witness = _checked(found, bound, lower)
    return WeightSearchOutcome(lower, weight, witness)


def _from_below(solve, lower, stop):
    for bound in range(lower, stop + 1):
        found = solve(bound)
        if found is INCONCLUSIVE:
            return WeightSearchOutcome(bound, cut_off=True, cut_off_bound=bound)
        if found is not None:
            weight, witness = _checked(found, bound, bound)
            return WeightSearchOutcome(bound, weight, witness)
    return WeightSearchOutcome(max(lower, stop + 1))


def _checked(found, bound, lower):
    weight, witness = found
    if bound is not None and weight > bound:
        raise RuntimeError(f"a witness of weight {weight} violates its bound {bound}")
    if weight < lower:
        raise RuntimeError(f"a witness of weight {weight} contradicts the lower bound {lower}")
    return weight, witness
