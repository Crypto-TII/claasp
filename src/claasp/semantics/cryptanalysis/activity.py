"""Component-table activity feasibility, independent of primitive wiring."""

from dataclasses import dataclass
from fractions import Fraction

from .trails import SBoxTransitionSemantics


@dataclass(frozen=True, slots=True)
class WordwiseActiveSBoxEvidence:
    """Reviewed exact and lower-bound active-S-box sequences.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import WordwiseActiveSBoxEvidence
        >>> WordwiseActiveSBoxEvidence().aes_exact
        (1, 5, 9, 25)
    """

    aes_exact: tuple[int, ...] = (1, 5, 9, 25)
    ublock_decomposed_lower_bounds: tuple[int, ...] = (1, 6)
    ublock_consolidated_lower_bounds: tuple[int, ...] = (1, 8, 9)
    ublock_published_exact: tuple[int, ...] = (1, 8, 13)
    claim_kind: str = "mixed-exact-and-lower-bound"

    def __post_init__(self) -> None:
        if self.claim_kind != "mixed-exact-and-lower-bound":
            raise ValueError("wordwise evidence must distinguish exact values from lower bounds")


def legacy_wordwise_active_sbox_evidence() -> WordwiseActiveSBoxEvidence:
    """Return fixed active-S-box evidence with its claim distinction intact.

    AES values are the Rijndael wide-trail bound.  uBlock's decomposed and
    consolidated values are deliberately retained as model lower bounds; the
    published exact values are stored separately and never inferred from them.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import legacy_wordwise_active_sbox_evidence
        >>> legacy_wordwise_active_sbox_evidence().ublock_published_exact
        (1, 8, 13)
    """

    return WordwiseActiveSBoxEvidence()


def branch_number_activity_table(input_units, output_units, branch_number):
    """Return the legacy branch-bound abstraction in MSB-first row order.

    A branch number is a caller-supplied proven bound. These rows are a
    necessary condition only: for a general matrix a retained row need not
    have a concrete field-valued witness.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import branch_number_activity_table
        >>> branch_number_activity_table(1, 1, 2)
        ((0, 0), (1, 1))
    """
    for size in (input_units, output_units, branch_number):
        if not isinstance(size, int) or isinstance(size, bool) or size < 1:
            raise ValueError("unit counts and branch number must be positive integers")
    total = input_units + output_units
    if branch_number > total:
        raise ValueError("branch number exceeds the combined unit count")
    if total > 16:
        raise ValueError("explicit activity tables are limited to 16 units")
    return tuple(
        tuple((value >> bit) & 1 for bit in reversed(range(total)))
        for value in range(1 << total)
        if value == 0 or value.bit_count() >= branch_number
    )


def possible_active_sbox_counts(tables, weight, *, maximum_active=None):
    """Return counts whose exact DDT probabilities multiply to ``2**-weight``.

    This is a table-only necessary condition, not a whole-primitive trail
    claim. Zero input differences are inactive and excluded. Non-dyadic
    entries are compared rationally without rounding logarithms.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import possible_active_sbox_counts
        >>> possible_active_sbox_counts([(0, 1)], 0, maximum_active=2)
        frozenset({0, 1, 2})
    """
    if not isinstance(weight, int) or isinstance(weight, bool) or weight < 0:
        raise ValueError("weight must be a nonnegative integer")
    if maximum_active is not None and (
        not isinstance(maximum_active, int)
        or isinstance(maximum_active, bool)
        or maximum_active < 0
    ):
        raise ValueError("maximum_active must be a nonnegative integer")
    probabilities = set()
    for table in tables:
        semantics = SBoxTransitionSemantics(table)
        for alpha in range(1, len(semantics.table)):
            for beta in range(len(semantics.table)):
                transition = semantics.xor_differential(alpha, beta)
                if transition.numerator:
                    probabilities.add(Fraction(transition.numerator, transition.denominator))
    target = Fraction(1, 1 << weight)
    if maximum_active is None:
        if Fraction(1) in probabilities:
            raise ValueError("probability-one active transitions require maximum_active")
        maximum_active = 0
        if probabilities:
            bound = max(probabilities)
            product = bound
            while product >= target:
                maximum_active += 1
                product *= bound
    current = {Fraction(1)}
    counts = {0} if weight == 0 else set()
    for count in range(1, maximum_active + 1):
        current = {
            previous * probability
            for previous in current
            for probability in probabilities
            if previous * probability >= target
        }
        if target in current:
            counts.add(count)
        if not current:
            break
    return frozenset(counts)
