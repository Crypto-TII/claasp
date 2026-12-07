"""Shared exact objective search for weighted Boolean propagation models."""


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
