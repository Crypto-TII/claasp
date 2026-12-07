"""Boolean encodings of exact quadratic Fourier sums and derivative ranks.

Elimination combines the complete local relation. It introduces no trail
boundaries at the internal gates used to calculate a rank or a Gauss sum.
"""

from claasp.representations.constraints.sat._boolean import _negate
from claasp.semantics.cryptanalysis._circle_algebra import bits


def _gate_weight(builder, value, weights, prefix):
    if value is False:
        return
    name = builder.allocate(f"{prefix}_{len(weights)}")
    builder.equal(builder.indices[name], value)
    weights.append(name)


def _blocks(terms):
    groups: list[set[int]] = []
    for term, value in terms.items():
        if value is False or term.bit_count() != 2:
            continue
        support = set(bits(term))
        touched = [group for group in groups if group & support]
        groups = [group for group in groups if group not in touched]
        groups.append(support.union(*touched))
    return tuple(tuple(sorted(group)) for group in groups)


def encode_gauss_sum(builder, terms, weights, prefix):
    """Require a nonzero quadratic sum and return its signed phase literal.

    One enabled pivot pair contributes correlation 1/2. Isolated linear terms
    must vanish. The conditional Schur complement updates the whole quadratic
    polynomial before choosing the next pivot, rather than multiplying local
    gate correlations. Static independent variable blocks are eliminated apart.
    """
    sign = terms.get(0, False)
    blocks = _blocks(terms)
    grouped = {i for group in blocks for i in group}
    for term, value in terms.items():
        if term.bit_count() == 1 and next(bits(term)) not in grouped:
            builder.require(_negate(value), "circle_affine_radical")
    for block_number, group in enumerate(blocks):
        linear = {i: terms.get(1 << i, False) for i in group}
        quad = {
            (i, j): terms.get((1 << i) | (1 << j), False) for i in group for j in group if i < j
        }
        active = {i: True for i in group}
        for i in group:
            picked = False
            for j in group:
                if j <= i:
                    continue
                pivot = builder.and_((active[i], active[j], quad[i, j], _negate(picked)))
                if pivot is False:
                    continue
                # Eliminate xi*xj + xi*A + xj*B by replacing it with A*B.
                remaining = [k for k in group if k not in (i, j)]
                a = {k: quad[min(i, k), max(i, k)] for k in remaining}
                b = {k: quad[min(j, k), max(j, k)] for k in remaining}
                li, lj = linear[i], linear[j]
                sign = builder.xor((sign, builder.and_((pivot, li, lj))))
                for k in remaining:
                    correction = builder.xor(
                        (
                            builder.and_((li, b[k])),
                            builder.and_((lj, a[k])),
                            builder.and_((a[k], b[k])),
                        )
                    )
                    linear[k] = builder.xor((linear[k], builder.and_((pivot, correction))))
                for position, k in enumerate(remaining):
                    for l in remaining[position + 1 :]:
                        correction = builder.xor(
                            (builder.and_((a[k], b[l])), builder.and_((a[l], b[k])))
                        )
                        quad[min(k, l), max(k, l)] = builder.xor(
                            (quad[min(k, l), max(k, l)], builder.and_((pivot, correction)))
                        )
                active[j] = builder.and_((active[j], _negate(pivot)))
                picked = builder.or_((picked, pivot))
            _gate_weight(builder, picked, weights, f"{prefix}_{block_number}")
            isolated = builder.and_((active[i], _negate(picked)))
            builder.require(_negate(builder.and_((isolated, linear[i]))), "circle_affine_radical")
            active[i] = False
    return sign


def encode_linear_system(builder, rows, rhs, weights, prefix):
    """Require solvability and encode minus log2 of the solution fraction."""
    rows = [list(row) for row in rows]
    rhs = list(rhs)
    if not rows:
        return
    columns = len(rows[0])
    used = [False] * len(rows)
    for column in range(columns):
        picked = False
        for index in range(len(rows)):
            pivot = builder.and_((_negate(used[index]), rows[index][column], _negate(picked)))
            if pivot is False:
                continue
            reference = tuple(rows[index])
            reference_rhs = rhs[index]
            for other in range(len(rows)):
                if other == index:
                    continue
                eliminate = builder.and_((pivot, _negate(used[other]), rows[other][column]))
                if eliminate is False:
                    continue
                rows[other] = [
                    builder.xor((value, builder.and_((eliminate, source))))
                    for value, source in zip(rows[other], reference)
                ]
                rhs[other] = builder.xor((rhs[other], builder.and_((eliminate, reference_rhs))))
            used[index] = builder.or_((used[index], pivot))
            picked = builder.or_((picked, pivot))
        _gate_weight(builder, picked, weights, prefix)
    for index in range(len(rows)):
        builder.require(
            _negate(builder.and_((_negate(used[index]), rhs[index]))),
            "circle_derivative_consistency",
        )
