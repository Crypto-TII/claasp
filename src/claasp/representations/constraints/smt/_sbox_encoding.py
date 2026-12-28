"""Exact CNF relations for differential and linear lookup-table transitions."""

from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache
from math import gcd
from types import SimpleNamespace

from claasp.semantics import XOR_DIFFERENTIAL, XOR_LINEAR
from claasp.semantics.cryptanalysis import SBoxTransitionSemantics, TrailKind


@dataclass(frozen=True, slots=True)
class _LookupTable:
    """One lookup relation as its allowed rows over Boolean variable names.

    Each row lists the input bits, the output bits and then one bit per
    distinct weight-threshold variable, all MSB first. A CP model can state the
    rows as a table constraint next to the clauses that encode the same
    relation. ``clauses`` are the relation's own clauses as ``(name, polarity)``
    literals and ``auxiliary`` the helper variables only they use, so a MILP
    can replace them by row selectors and recover the helpers afterwards.
    """

    names: tuple[str, ...]
    rows: tuple[tuple[int, ...], ...]
    input_width: int
    clauses: tuple[tuple[tuple[str, bool], ...], ...] = ()
    auxiliary: tuple[str, ...] = ()


class _NonIntegralTransitionWeightError(NotImplementedError):
    """A lookup table has exact probabilities not representable by integer weights."""


@lru_cache(maxsize=None)
def _transition_counts(table: tuple[int, ...], kind: TrailKind, output_width: int | None = None):
    semantics = SBoxTransitionSemantics(table, output_width)
    if kind is TrailKind.XOR_DIFFERENTIAL:
        counts: dict[tuple[int, int], int] = {}
        for source in range(1 << semantics.width):
            for value, output in enumerate(table):
                target = output ^ table[value ^ source]
                counts[source, target] = counts.get((source, target), 0) + 1
        transitions = tuple(
            (source, target, count) for (source, target), count in sorted(counts.items())
        )
    else:
        rows = semantics.walsh_correlation_table()
        transitions = tuple(
            (source, target, abs(count))
            for source, row in enumerate(rows)
            for target, count in enumerate(row)
            if count
        )
    return semantics, transitions


@lru_cache(maxsize=None)
def _weighted_transitions(table: tuple[int, ...], kind: TrailKind, output_width: int | None = None):
    semantics, transitions = _transition_counts(table, kind, output_width)
    weighted: list[tuple[int, int, int]] = []
    for source, target, count in transitions:
        ratio = Fraction(len(table), count)
        if ratio.denominator != 1 or ratio.numerator & (ratio.numerator - 1):
            raise _NonIntegralTransitionWeightError(
                f"{kind.value} lookup transition count {count}/{len(table)} "
                "has a non-integral exact weight"
            )
        weighted.append((source, target, ratio.numerator.bit_length() - 1))
    return semantics, tuple(weighted)


def _require_integral_sbox_weights(table, kind, output_width=None):
    """Validate that every possible transition has an exact integer weight."""

    _weighted_transitions(tuple(table), kind, output_width)


def _add_sbox_relation(
    table,
    kind,
    input_names,
    output_names,
    prefix,
    allocate,
    indices,
    add,
    probability_factors=None,
    lookup_tables=None,
    weighted=None,
):
    """Add support and an exact unary weight or dyadic numerator relation.

    When ``lookup_tables`` is a list, an integer-weight relation is also
    appended to it as a ``_LookupTable``; the clauses are added either way.
    ``weighted`` replaces the transitions derived from ``table`` with explicit
    ``(input, output, weight)`` triples, such as those of a semantic override;
    their support is then encoded pair by pair.
    """

    if lookup_tables is None:
        return _encode_sbox_relation(
            table,
            kind,
            input_names,
            output_names,
            prefix,
            allocate,
            indices,
            add,
            probability_factors,
            None,
            weighted,
        )
    allocated: list[str] = []
    local: list[tuple[int, ...]] = []

    def recording_allocate(name):
        allocated.append(name)
        return allocate(name)

    def recording_add(clause, label):
        local.append(tuple(clause))
        add(clause, label)

    pending: list[tuple] = []
    thresholds = _encode_sbox_relation(
        table,
        kind,
        input_names,
        output_names,
        prefix,
        recording_allocate,
        indices,
        recording_add,
        probability_factors,
        pending,
        weighted,
    )
    if pending:
        names, rows = pending[0]
        known = tuple(input_names) + tuple(output_names) + tuple(allocated)
        literal_names = {indices[name]: name for name in known}
        lookup_tables.append(
            _LookupTable(
                names,
                rows,
                len(input_names),
                tuple(
                    tuple((literal_names[abs(literal)], literal > 0) for literal in clause)
                    for clause in local
                ),
                tuple(name for name in allocated if name not in names),
            )
        )
    return thresholds


def _encode_sbox_relation(
    table,
    kind,
    input_names,
    output_names,
    prefix,
    allocate,
    indices,
    add,
    probability_factors,
    lookup_tables,
    weighted,
):
    if weighted is None:
        try:
            semantics, assignments = _weighted_transitions(tuple(table), kind, len(output_names))
        except _NonIntegralTransitionWeightError:
            if probability_factors is None:
                raise
            return _add_probability_relation(
                table,
                kind,
                input_names,
                output_names,
                prefix,
                allocate,
                indices,
                add,
                probability_factors,
            )
    else:
        semantics = SimpleNamespace(width=len(input_names), output_width=len(output_names))
        assignments = tuple(weighted)
    if len(input_names) != semantics.width or len(output_names) != semantics.output_width:
        raise ValueError("lookup relation variables do not match its encoded widths")

    signatures, threshold_names = _threshold_variables(assignments, prefix, allocate)
    encoded_assignments = tuple(
        _bits(source, semantics.width) + _bits(target, semantics.output_width)
        for source, target, _ in assignments
    )
    if lookup_tables is not None:
        _record_lookup_rows(
            lookup_tables,
            assignments,
            encoded_assignments,
            threshold_names,
            tuple(input_names) + tuple(output_names),
        )

    _add_lookup_support(
        semantics,
        assignments,
        table,
        kind if weighted is None else None,
        input_names,
        output_names,
        prefix,
        allocate,
        indices,
        add,
    )

    if kind is TrailKind.XOR_DIFFERENTIAL:
        possible = (True,) * len(assignments)
        for number, (signature, name) in enumerate(signatures.items()):
            _encode_partial_predicate(
                encoded_assignments,
                possible,
                signature,
                input_names + output_names,
                name,
                f"{prefix}_{number}",
                allocate,
                indices,
                add,
            )
    else:
        _add_lookup_weights(
            encoded_assignments, signatures, input_names + output_names, kind, indices, add
        )
    return tuple(threshold_names)


def _threshold_variables(assignments, prefix, allocate):
    """Allocate one variable per distinct "weight exceeds threshold" signature."""

    maximum = max(weight for _, _, weight in assignments)
    signatures: dict[tuple[bool, ...], str] = {}
    threshold_names: list[str] = []
    for threshold in range(maximum):
        signature = tuple(weight > threshold for _, _, weight in assignments)
        if signature not in signatures:
            signatures[signature] = allocate(f"weight_{prefix}_{len(signatures)}")
        threshold_names.append(signatures[signature])
    return signatures, threshold_names


def _record_lookup_rows(lookup_tables, assignments, encoded_assignments, threshold_names, names):
    distinct = tuple(dict.fromkeys(threshold_names))
    rows = []
    for (_, _, weight), encoded in zip(assignments, encoded_assignments):
        exceeded = {name: int(weight > threshold) for threshold, name in enumerate(threshold_names)}
        rows.append(encoded + tuple(exceeded[name] for name in distinct))
    lookup_tables.append((names + distinct, tuple(rows)))


def _add_lookup_weights(encoded_assignments, signatures, names, kind, indices, add):
    """Fix every threshold variable on each allowed pair (non-differential kinds)."""

    for position, encoded in enumerate(encoded_assignments):
        forbid = tuple(
            -indices[name] if value else indices[name] for name, value in zip(names, encoded)
        )
        for signature, name in signatures.items():
            add(
                forbid + ((indices[name] if signature[position] else -indices[name]),),
                f"{kind.value}_lookup_weight",
            )


def _add_lookup_support(
    semantics,
    assignments,
    table,
    kind,
    input_names,
    output_names,
    prefix,
    allocate,
    indices,
    add,
):
    if kind is TrailKind.XOR_DIFFERENTIAL:
        _add_differential_support(
            tuple(table), input_names, output_names, prefix, allocate, indices, add
        )
    else:
        # Explicit support: forbid every pair outside the relation. ``kind`` is
        # None for override transitions, whose label names no table property.
        label = "lookup_support" if kind is None else f"{kind.value}_lookup_support"
        names = tuple(input_names) + tuple(output_names)
        for source, target in _unsupported_pairs(semantics, assignments):
            encoded = _bits(source, semantics.width) + _bits(target, semantics.output_width)
            add(
                tuple(
                    -indices[name] if value else indices[name]
                    for name, value in zip(names, encoded)
                ),
                label,
            )


def _bits(value, width):
    return tuple((value >> (width - 1 - bit)) & 1 for bit in range(width))


def _unsupported_pairs(semantics, assignments):
    supported = {(source, target) for source, target, _ in assignments}
    return (
        (source, target)
        for source in range(1 << semantics.width)
        for target in range(1 << semantics.output_width)
        if (source, target) not in supported
    )


def _add_probability_relation(
    table,
    kind,
    input_names,
    output_names,
    prefix,
    allocate,
    indices,
    add,
    factors,
):
    semantics, counts = _transition_counts(tuple(table), kind, len(output_names))
    if len(input_names) != semantics.width:
        raise ValueError("lookup relation variables do not match its encoded widths")
    divisor = gcd(*(count for _, _, count in counts))
    denominator = len(table) // divisor
    exponent = denominator.bit_length() - 1
    assignments = tuple((source, target, count // divisor) for source, target, count in counts)
    _add_lookup_support(
        semantics,
        assignments,
        table,
        kind,
        input_names,
        output_names,
        prefix,
        allocate,
        indices,
        add,
    )
    names = tuple(allocate(f"probability_{prefix}_{bit}") for bit in range(exponent + 1))
    factors.append((exponent, tuple(indices[name] for name in names)))
    for source, target, numerator in assignments:
        values = tuple(
            (source >> (len(input_names) - 1 - bit)) & 1 for bit in range(len(input_names))
        ) + tuple((target >> (len(output_names) - 1 - bit)) & 1 for bit in range(len(output_names)))
        forbid = tuple(
            -indices[name] if value else indices[name]
            for name, value in zip(input_names + output_names, values)
        )
        for bit, name in enumerate(names):
            add(
                (*forbid, indices[name] if numerator & (1 << bit) else -indices[name]),
                "exact_lookup_numerator",
            )
    return ()


def _add_differential_support(
    table, differences, output_differences, prefix, allocate, indices, add
):
    """Encode ``S(x) xor S(x xor difference)`` with existential concrete values."""

    input_width = len(differences)
    output_width = len(output_differences)
    left = tuple(allocate(f"{prefix}_witness_left_{bit}") for bit in range(input_width))
    right = tuple(allocate(f"{prefix}_witness_right_{bit}") for bit in range(input_width))
    left_output = tuple(
        allocate(f"{prefix}_witness_left_output_{bit}") for bit in range(output_width)
    )
    right_output = tuple(
        allocate(f"{prefix}_witness_right_output_{bit}") for bit in range(output_width)
    )
    for first, difference, second in zip(left, differences, right):
        a, b, c = indices[first], indices[difference], indices[second]
        add((-a, -b, -c), "lookup_witness_xor")
        add((a, b, -c), "lookup_witness_xor")
        add((a, -b, c), "lookup_witness_xor")
        add((-a, b, c), "lookup_witness_xor")
    for first, second, difference in zip(left_output, right_output, output_differences):
        a, b, c = indices[first], indices[second], indices[difference]
        add((-a, -b, -c), "lookup_witness_xor")
        add((a, b, -c), "lookup_witness_xor")
        add((a, -b, c), "lookup_witness_xor")
        add((-a, b, c), "lookup_witness_xor")

    for concrete, value in enumerate(table):
        bits = tuple((concrete >> (input_width - 1 - bit)) & 1 for bit in range(input_width))
        for names, outputs in ((left, left_output), (right, right_output)):
            forbid = tuple(
                -indices[name] if encoded else indices[name] for name, encoded in zip(names, bits)
            )
            for bit, name in enumerate(outputs):
                expected = (value >> (output_width - 1 - bit)) & 1
                add(
                    forbid + ((indices[name] if expected else -indices[name]),),
                    "lookup_witness_value",
                )


def _encode_partial_predicate(
    assignments,
    possible,
    signature,
    variable_names,
    result_name,
    prefix,
    allocate,
    indices,
    add,
):
    """Encode a predicate only on supported transitions using its sparse polarity."""

    true_positions = tuple(
        position for position, value in enumerate(signature) if possible[position] and value
    )
    false_positions = tuple(
        position for position, value in enumerate(signature) if possible[position] and not value
    )
    selected, complement = (
        (true_positions, False)
        if len(true_positions) <= len(false_positions)
        else (false_positions, True)
    )
    selectors = []
    for number, position in enumerate(selected):
        selector = allocate(f"predicate_{prefix}_{number}")
        selectors.append(selector)
        expected_literals = tuple(
            indices[name] if value else -indices[name]
            for name, value in zip(variable_names, assignments[position])
        )
        for literal in expected_literals:
            add((-indices[selector], literal), "lookup_weight_predicate")
        add(
            (indices[selector], *(-literal for literal in expected_literals)),
            "lookup_weight_predicate",
        )
    predicate = allocate(f"predicate_{prefix}_sparse")
    for selector in selectors:
        add((-indices[selector], indices[predicate]), "lookup_weight_predicate")
    add(
        (-indices[predicate], *(indices[selector] for selector in selectors)),
        "lookup_weight_predicate",
    )
    if complement:
        add((indices[result_name], indices[predicate]), "lookup_weight_predicate")
        add((-indices[result_name], -indices[predicate]), "lookup_weight_predicate")
    else:
        add((-indices[result_name], indices[predicate]), "lookup_weight_predicate")
        add((indices[result_name], -indices[predicate]), "lookup_weight_predicate")


class _ProviderSemantics:
    """Expose an override provider through the lookup-table checking interface."""

    def __init__(self, provider):
        self.provider = provider

    def xor_differential(self, source, target):
        return self.provider.transition((source,), target)

    def xor_linear(self, source, target):
        return self.provider.transition((source,), target)


def _override_provider(registry, component, kind):
    """Return the registry's provider for a lookup component, or None without a binding."""

    if registry is None:
        return None
    semantics = XOR_DIFFERENTIAL if kind is TrailKind.XOR_DIFFERENTIAL else XOR_LINEAR
    try:
        return registry.provider(component, semantics)
    except NotImplementedError:
        return None


def _lookup_semantics(registry, component, kind, output_width):
    """Return the transition semantics that rechecks one lookup component."""

    provider = _override_provider(registry, component, kind)
    if provider is None:
        return SBoxTransitionSemantics(component.table, output_width)
    return _ProviderSemantics(provider)


def _override_transitions(registry, component, kind, input_width, output_width):
    """Enumerate an override's possible transitions with integer weights, or None."""

    provider = _override_provider(registry, component, kind)
    if provider is None:
        return None
    weighted = []
    for source in range(1 << input_width):
        for target in range(1 << output_width):
            transition = provider.transition((source,), target)
            if not transition.is_possible:
                continue
            weight = transition.weight
            if weight != int(weight):
                raise NotImplementedError(
                    f"override for {component.component_id!r} has a non-integral weight {weight}"
                )
            weighted.append((source, target, int(weight)))
    if not weighted:
        raise ValueError(f"override for {component.component_id!r} allows no transition")
    return tuple(weighted)


def _require_lookup_overrides_only(primitive, registry, kind):
    """Reject registry overrides the generic models would silently ignore.

    The generic models take only lookup-table (S-box) semantics from a
    registry; every other component keeps its native exact encoding. A binding
    that would replace the provider of such a component is therefore refused.
    """

    if registry is None:
        return
    from claasp.components import BitVectorSBox, SBox
    from claasp.semantics.cryptanalysis import default_component_semantics

    semantics = XOR_DIFFERENTIAL if kind is TrailKind.XOR_DIFFERENTIAL else XOR_LINEAR
    defaults = default_component_semantics()
    for component in primitive.graph.components:
        if isinstance(component, (BitVectorSBox, SBox)):
            continue
        try:
            provider = registry.provider(component, semantics)
        except NotImplementedError:
            continue
        try:
            default = defaults.provider(component, semantics)
        except NotImplementedError:
            default = None
        if type(provider) is not type(default):
            raise NotImplementedError(
                f"generic models take only S-box semantics from a registry; "
                f"{component.component_id!r} ({type(component).__name__}) is overridden"
            )


def _complete_lookup_auxiliaries(lookup_tables, assignment):
    """Return ``assignment`` with every lookup relation's helper variables filled in.

    The table columns must already be assigned. Each relation's helpers are
    found by unit propagation and, where a choice remains (a concrete
    differential witness), by a small search over that relation's own clauses.
    """

    completed = dict(assignment)
    for table in lookup_tables:
        if not table.auxiliary:
            continue
        values = {name: bool(completed[name]) for name in table.names}
        solution = _solve_local(table.clauses, values, table.auxiliary)
        if solution is None:
            raise ValueError("lookup columns admit no consistent helper assignment")
        completed.update({name: int(solution[name]) for name in table.auxiliary})
    return completed


def _solve_local(clauses, values, free):
    """Search a small clause set for values of ``free`` extending ``values``."""

    values = _propagate(clauses, dict(values))
    if values is None:
        return None
    branch = next((name for name in free if name not in values), None)
    if branch is None:
        return values
    for choice in (False, True):
        solution = _solve_local(clauses, {**values, branch: choice}, free)
        if solution is not None:
            return solution
    return None


def _propagate(clauses, values):
    """Apply unit propagation in place; return None on a falsified clause."""

    changed = True
    while changed:
        changed = False
        for clause in clauses:
            unknown = _open_literals(clause, values)
            if unknown is None:
                continue
            if not unknown:
                return None
            if len(unknown) == 1:
                values[unknown[0][0]] = unknown[0][1]
                changed = True
    return values


def _open_literals(clause, values):
    """Return the unassigned literals of ``clause``, or None when it is satisfied."""

    if any(values.get(name) == polarity for name, polarity in clause if name in values):
        return None
    return [(name, polarity) for name, polarity in clause if name not in values]
