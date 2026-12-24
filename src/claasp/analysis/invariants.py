"""Round-constant resistance against invariant attacks.

The method follows Beierle, Canteaut, Leander and Rotella, *Proving
Resistance against Invariant Attacks: How to Choose the Round Constants*,
CRYPTO 2017 (BCLR17, https://eprint.iacr.org/2017/463).

An invariant attack uses a nonconstant Boolean function ``g`` of the state that
every round preserves up to a constant for some (weak) keys. Read a primitive
as substitution layers separated by affine parts ``x -> L x + k_r + c_r``.
Rounds whose round keys are equal up to a constant give differences ``D`` of
their constants; ``W_L(D)`` is the smallest ``L``-invariant subspace containing
them. Translating the state by a vector of ``W_L(D)`` can only change an
invariant kept by the S-box layer and by every affine part by a constant.

The verdict is a proof or the absence of one:

* the dimension criterion (Prop. 2): ``dim W_L(D) >= n - 1`` and one
  substitution layer has no linear invariant ``a . x``;
* the S-box coset check (Algorithm 1): the S-box layer images of points of
  ``Z = (L + I) W_L(D)`` meet every coset of ``Z``.

GF(2) linear algebra uses Python integers as bitsets, so the dimension
criterion needs no optional dependency. Only the coset check uses NumPy.
Ported from develop PR #745 (``invariant_tests.py``).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
from importlib import import_module
from typing import TYPE_CHECKING, TextIO

from claasp.analysis.spn_structure import SpnStructure

if TYPE_CHECKING:
    from claasp.graph import Primitive

_MAX_CODIMENSION = 24
_MAX_SAMPLES_FACTOR = 40
_EXHAUSTIVE_LIMIT = 2**24

# coset check: random-walk steps and batch sizes
_FLIPS_PER_STEP = 8
_SAMPLING_BITS_PER_BATCH = 1 << 24
_MINIMUM_SAMPLING_BATCH = 1024
_ENUMERATION_WORDS_PER_BATCH = 1 << 22
_TRIVIAL = "trivial"
_EXHAUSTIVE = "exhaustive"


class InvariantResistanceVerdict(str, Enum):
    """Proof outcome of the round-constant invariant-resistance check.

    ``NOT_PROVEN`` means that neither argument applies; it does not show that
    an invariant exists.

    EXAMPLES::

        >>> InvariantResistanceVerdict.NOT_PROVEN.value
        'not_proven'
    """

    PROVEN_DIMENSION_CRITERION = "proven_dimension_criterion"
    PROVEN_COSET_CHECK = "proven_coset_check"
    NOT_PROVEN = "not_proven"


class CosetCheckStatus(str, Enum):
    """Summary status of the S-box coset check over the layers tried.

    ``INCOMPLETE`` means that a larger sampling budget may still give a proof;
    ``NOT_PROVEN`` means every point of ``Z`` was evaluated for every distinct
    layer, so no budget can make the check succeed.

    EXAMPLES::

        >>> [status.value for status in CosetCheckStatus]
        ['proven', 'skipped', 'incomplete', 'not_proven']
    """

    PROVEN = "proven"
    SKIPPED = "skipped"
    INCOMPLETE = "incomplete"
    NOT_PROVEN = "not_proven"


@dataclass(frozen=True, slots=True)
class CosetCheckResult:
    """Coverage of the cosets of ``Z`` by S-box layer images.

    ``codimension`` is that of ``Z``, which has ``2**codimension`` cosets.
    ``cosets_hit`` and ``round_number`` describe the layer that succeeded, or
    otherwise the one that met the most cosets; both are ``None`` when no point
    was evaluated. ``samples`` counts the points of ``Z`` evaluated over all
    layers tried.

    EXAMPLES::

        >>> check = CosetCheckResult(CosetCheckStatus.SKIPPED, 25, None, 0, None)
        >>> check.status.value, check.codimension
        ('skipped', 25)
    """

    status: CosetCheckStatus
    codimension: int
    cosets_hit: int | None
    samples: int
    round_number: int | None


@dataclass(frozen=True, slots=True)
class InvariantResistanceResult:
    """Round-constant invariant-resistance verdict and the quantities behind it.

    ``closure_dimension`` is ``dim W_L(D)`` out of ``state_size``.
    ``closure_dimension_per_transition`` lists, for every difference in round
    order, the transition ``(r, r')`` between the substitution layers of rounds
    ``r`` and ``r'`` that contributed it and the dimension once it is added.
    ``transitions_skipped`` lists the transitions whose linear layer differs
    from the most common one; their constants are not used.
    ``linear_invariant_in_every_layer`` is ``True`` when the dimension
    criterion cannot apply; it does not mean that an invariant exists.
    ``coset_check`` is ``None`` when the check was not run.

    EXAMPLES::

        >>> result = InvariantResistanceResult(
        ...     "toy", InvariantResistanceVerdict.NOT_PROVEN, 0, 4, False, None, (), (), 0
        ... )
        >>> result.is_proven
        False
    """

    primitive_family: str
    verdict: InvariantResistanceVerdict
    closure_dimension: int
    state_size: int
    linear_invariant_in_every_layer: bool
    coset_check: CosetCheckResult | None
    closure_dimension_per_transition: tuple[tuple[tuple[int, int], int], ...]
    transitions_skipped: tuple[tuple[int, int], ...]
    seed: int
    max_codimension: int = _MAX_CODIMENSION
    max_samples_factor: int = _MAX_SAMPLES_FACTOR
    exhaustive_limit: int = _EXHAUSTIVE_LIMIT
    method: str = "bclr2017_round_constants"

    @property
    def is_proven(self) -> bool:
        """Return whether no invariant kept by every round exists, for any key.

        EXAMPLES::

            >>> InvariantResistanceResult(
            ...     "toy", InvariantResistanceVerdict.PROVEN_DIMENSION_CRITERION, 4, 4, False, None, (), (), 0
            ... ).is_proven
            True
        """
        return self.verdict is not InvariantResistanceVerdict.NOT_PROVEN

    def to_terminal(self, *, file: TextIO | None = None) -> None:
        """Print the verdict, the closure dimensions and the coset check.

        EXAMPLES::

            >>> from io import StringIO
            >>> output = StringIO()
            >>> InvariantResistanceResult(
            ...     "toy", InvariantResistanceVerdict.NOT_PROVEN, 0, 4, False, None, (), (), 0
            ... ).to_terminal(file=output)
            >>> "not_proven" in output.getvalue()
            True
        """
        from claasp.presentation._rotational_invariants import _invariant_resistance_section
        from claasp.presentation._terminal import to_terminal

        to_terminal(_invariant_resistance_section(self), file=file)


def _apply(columns, vector):
    """``L vector`` for the matrix whose column ``i`` is the bitset ``columns[i]``."""
    result = 0
    while vector:
        low = vector & -vector
        result ^= columns[low.bit_length() - 1]
        vector ^= low
    return result


def _reduce(basis, vector):
    """Reduce ``vector`` by an echelon ``basis`` (pivot: highest bit); zero when in the span."""
    while vector:
        pivot = vector.bit_length() - 1
        if pivot not in basis:
            return vector
        vector ^= basis[pivot]
    return 0


def _insert(basis, vector):
    """Add ``vector`` to ``basis``; return whether the span grew."""
    reduced = _reduce(basis, vector)
    if reduced:
        basis[reduced.bit_length() - 1] = reduced
    return bool(reduced)


def _rank(vectors):
    basis: dict[int, int] = {}
    return sum(_insert(basis, vector) for vector in vectors)


def _invariant_closure(columns, basis, generator):
    """Extend the ``L``-invariant span ``basis`` in place to ``W_L(generator) + V``."""
    pending = [generator]
    while pending:
        vector = pending.pop()
        if _insert(basis, vector):
            pending.append(_apply(columns, vector))


def _bitset(bits):
    return sum(bit << index for index, bit in enumerate(bits))


def _round_constant_closure(structure):
    """``L`` (as columns), the basis of ``W_L(D)``, and the per-transition summary."""
    layers, n = structure.substitution_layers, structure.state_size
    parts = structure.affine_parts[:-1]  # between two substitution layers
    if not parts:
        raise ValueError("the test needs at least two rounds with a substitution layer")
    transitions = [(layers[i].round_number, layers[i + 1].round_number) for i in range(len(parts))]
    linear_layer, _ = Counter(part.linear for part in parts).most_common(1)[0]
    columns = tuple(_bitset(row[i] for row in linear_layer) for i in range(n))
    rank = _rank(columns)
    if rank < n:
        # the constant differences are linear structures of an invariant only when L covers the state
        raise ValueError(
            f"the linear layer between substitution layers has rank {rank} < {n}; "
            "the criterion needs it invertible"
        )
    first_of_key: dict[tuple[tuple[int, ...], ...], int] = {}
    basis: dict[int, int] = {}
    per_transition = []
    skipped = []
    for index, part in enumerate(parts):
        if part.linear != linear_layer:
            skipped.append(transitions[index])
            continue
        constant = _bitset(part.constant)
        if part.key not in first_of_key:
            first_of_key[part.key] = constant
            continue
        _invariant_closure(columns, basis, constant ^ first_of_key[part.key])
        per_transition.append((transitions[index], len(basis)))
    return columns, basis, tuple(per_transition), tuple(skipped)


def _has_linear_invariant(table, size):
    """Whether ``a . x`` is an invariant of the S-box for some ``a != 0``.

    That is ``a . (S(x) + x)`` is constant, so the vectors
    ``S(x) + x + S(0)`` span fewer than ``size`` dimensions.
    """
    basis: dict[int, int] = {}
    for x, y in enumerate(table):
        _insert(basis, y ^ x ^ table[0])
    return len(basis) < size


def _linear_invariant_in_every_layer(layers):
    found: dict[tuple[tuple[int, ...], int], bool] = {}
    for sbox in (sbox for layer in layers for sbox in layer.sboxes):
        key = (sbox.table, len(sbox.positions))
        if key not in found:
            found[key] = _has_linear_invariant(*key)
    return all(
        any(found[(sbox.table, len(sbox.positions))] for sbox in layer.sboxes) for layer in layers
    )


def _reduced_echelon(vectors):
    """Fully reduced echelon basis ``{pivot: vector}`` of the span of ``vectors``."""
    basis: dict[int, int] = {}
    for vector in vectors:
        _insert(basis, vector)
    for pivot in sorted(basis):
        for other in basis:
            if other != pivot and basis[other] >> pivot & 1:
                basis[other] ^= basis[pivot]
    return basis


def _projection(basis, n):
    """Coset index of each unit vector modulo the span of the reduced echelon ``basis``."""
    free = [position for position in range(n) if position not in basis]
    index = {position: slot for slot, position in enumerate(free)}
    columns = [0] * n
    for position in free:
        columns[position] = 1 << index[position]
    for pivot, vector in basis.items():
        rest = vector ^ (1 << pivot)
        value = 0
        while rest:
            low = rest & -rest
            value ^= 1 << index[low.bit_length() - 1]
            rest ^= low
        columns[pivot] = value
    return columns


class _CosetMap:
    """Coset of ``S(z)`` modulo ``Z`` for points ``z`` of ``Z`` given by S-box input words."""

    def __init__(self, numpy, basis, n, sboxes):
        columns = _projection(basis, n)
        vectors = list(basis.values())
        tables, offsets, words = [], [], []
        offset = 0
        for positions, table in sboxes:
            size = len(positions)
            projected = []
            for value in table:
                coset = 0
                for k, position in enumerate(positions):
                    if value >> (size - 1 - k) & 1:
                        coset ^= columns[position]
                projected.append(coset)
            tables.extend(projected)
            offsets.append(offset)
            offset += len(table)
            words.append(
                [
                    sum(
                        (vector >> position & 1) << (size - 1 - k)
                        for k, position in enumerate(positions)
                    )
                    for vector in vectors
                ]
            )
        self.numpy = numpy
        self.table = numpy.array(tables, dtype=numpy.int64)
        self.offsets = numpy.array(offsets, dtype=numpy.int64)[:, None]
        self.basis_words = numpy.array(words, dtype=numpy.int64).reshape(len(sboxes), len(vectors))

    def cosets(self, words):
        return self.numpy.bitwise_xor.reduce(self.table[words + self.offsets], axis=0)


def _uniform_points(coset_map, rng, batch):
    """S-box input words of ``batch`` uniformly random points of ``Z``."""
    np = coset_map.numpy
    values = coset_map.basis_words
    coefficients = rng.integers(0, 2, (values.shape[1], batch)).astype(np.float32)
    # XOR of the selected basis words, one bit plane at a time (exact: sums stay below 2**24)
    words = np.zeros((values.shape[0], batch), dtype=np.int64)
    for bit in range(int(values.max(initial=0)).bit_length()):
        plane = ((values >> bit) & 1).astype(np.float32)
        words |= ((plane @ coefficients).astype(np.int64) & 1) << bit
    return np.asfortranarray(words)


def _sample(coset_map, hit, n, max_samples_factor, seed):
    """Random walks in ``Z`` from uniform points; return the number of points evaluated."""
    rng = coset_map.numpy.random.default_rng(seed)
    dimension = coset_map.basis_words.shape[1]
    budget = max_samples_factor * len(hit)
    batch = min(budget, max(_MINIMUM_SAMPLING_BATCH, _SAMPLING_BITS_PER_BATCH // n))
    words = _uniform_points(coset_map, rng, batch)
    samples = 0
    for _ in range(budget // batch):
        for _ in range(_FLIPS_PER_STEP):
            words ^= coset_map.basis_words[:, rng.integers(0, dimension, batch)]
        hit[coset_map.cosets(words)] = True
        samples += batch
        if hit.all():
            break
    return samples


def _enumerate(coset_map, hit):
    """Every point of ``Z``: binary counter on the low coordinates, Gray code on the high ones."""
    np = coset_map.numpy
    number_of_sboxes, dimension = coset_map.basis_words.shape
    low = min(
        dimension, max(0, (_ENUMERATION_WORDS_PER_BATCH // number_of_sboxes).bit_length() - 1)
    )
    low_words = np.zeros((number_of_sboxes, 1), dtype=np.int64)
    for i in range(low):
        low_words = np.concatenate(
            [low_words, low_words ^ coset_map.basis_words[:, i : i + 1]], axis=1
        )
    high_words = np.zeros((number_of_sboxes, 1), dtype=np.int64)
    samples = since_check = 0
    for counter in range(1 << (dimension - low)):
        if counter:
            i = low + (counter & -counter).bit_length() - 1
            high_words ^= coset_map.basis_words[:, i : i + 1]
        hit[coset_map.cosets(low_words ^ high_words)] = True
        samples += low_words.shape[1]
        since_check += low_words.shape[1]
        if since_check >= hit.size:
            since_check = 0
            if hit.all():
                break
    return samples


@dataclass(frozen=True, slots=True)
class _LayerCheck:
    status: CosetCheckStatus
    method: str | None
    codimension: int
    cosets_hit: int | None
    samples: int


def _layer_coset_check(basis, n, sboxes, options):
    """Algorithm 1 of BCLR17 on one S-box layer ``((positions, table), ...)``."""
    dimension = len(basis)
    codimension = n - dimension
    if codimension == 0:
        return _LayerCheck(CosetCheckStatus.PROVEN, _TRIVIAL, 0, None, 0)
    if codimension > options["max_codimension"]:
        return _LayerCheck(CosetCheckStatus.SKIPPED, None, codimension, None, 0)
    try:
        numpy = import_module("numpy")
    except ImportError as error:  # pragma: no cover - depends on the optional environment
        raise ImportError(
            "The invariant coset check requires: pip install 'claasp[analysis]'"
        ) from error
    coset_map = _CosetMap(numpy, basis, n, sboxes)
    hit = numpy.zeros(1 << codimension, dtype=bool)
    samples, method = 0, None
    if dimension and options["max_samples_factor"]:
        samples += _sample(coset_map, hit, n, options["max_samples_factor"], options["seed"])
        method = "sampling"
    if not hit.all() and 2**dimension <= options["exhaustive_limit"]:
        samples += _enumerate(coset_map, hit)
        method = _EXHAUSTIVE
    cosets_hit = int(numpy.count_nonzero(hit))
    return _LayerCheck(
        CosetCheckStatus.PROVEN if cosets_hit == hit.size else CosetCheckStatus.NOT_PROVEN,
        method,
        codimension,
        cosets_hit if method else None,
        samples,
    )


def _layer_checks(zero_structures, n, layers, options):
    """Check each distinct S-box layer; return ``(checks, early)``.

    ``early`` is the result to report at once when ``Z`` alone decides the check.
    """
    checks: list[tuple[int, _LayerCheck]] = []
    tried = set()
    for layer in layers:
        sboxes = tuple((sbox.positions, sbox.table) for sbox in layer.sboxes)
        if sboxes in tried:
            continue
        tried.add(sboxes)
        check = _layer_coset_check(zero_structures, n, sboxes, options)
        if check.status is CosetCheckStatus.SKIPPED or check.method == _TRIVIAL:  # decided by Z
            return checks, CosetCheckResult(check.status, check.codimension, None, 0, None)
        checks.append((layer.round_number, check))
        if check.status is CosetCheckStatus.PROVEN:
            break
    return checks, None


def _combined_status(reported, checks):
    """Return the overall coset-check status from the per-layer checks."""
    if reported is not None and reported.status is CosetCheckStatus.PROVEN:
        return CosetCheckStatus.PROVEN
    if all(check.method == _EXHAUSTIVE for _, check in checks):
        return CosetCheckStatus.NOT_PROVEN
    return CosetCheckStatus.INCOMPLETE


def _coset_check(basis, columns, n, layers, options):
    """Run the coset check on each distinct S-box layer until one succeeds."""
    zero_structures = _reduced_echelon(
        vector ^ _apply(columns, vector) for vector in basis.values()
    )
    checks, early = _layer_checks(zero_structures, n, layers, options)
    if early is not None:
        return early
    evaluated = [(number, check) for number, check in checks if check.cosets_hit is not None]
    round_number, reported = max(
        evaluated, key=lambda item: item[1].cosets_hit or 0, default=(None, None)
    )
    return CosetCheckResult(
        _combined_status(reported, checks),
        checks[0][1].codimension,
        reported.cosets_hit if reported is not None else None,
        sum(check.samples for _, check in checks),
        round_number,
    )


def _check_budgets(**budgets):
    for name, value in budgets.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer, got {value!r}")


def verify_round_constant_invariant_resistance(
    primitive: Primitive,
    *,
    max_codimension: int = _MAX_CODIMENSION,
    max_samples_factor: int = _MAX_SAMPLES_FACTOR,
    exhaustive_limit: int = _EXHAUSTIVE_LIMIT,
    seed: int = 0,
) -> InvariantResistanceResult:
    """Check whether the round constants exclude invariants kept by every round.

    Parameters:
        primitive: an SPN recognized by :class:`SpnStructure` whose key
            schedule is made of affine operations.
        max_codimension: skip the coset check when ``Z`` has more than
            ``2**max_codimension`` cosets; its memory and time grow with them.
        max_samples_factor: at most this many random points of ``Z`` per coset
            and per distinct S-box layer; ``0`` skips sampling.
        exhaustive_limit: when sampling misses a coset, evaluate every point of
            ``Z`` if there are at most this many; ``0`` skips enumeration.
        seed: seed of the NumPy generator used for sampling.

    Returns:
        An :class:`InvariantResistanceResult`, deterministic for a given seed.

    Raises:
        ValueError: if the primitive is not a supported SPN, its key schedule
            is not affine, it has fewer than two substitution layers, the most
            common linear layer is singular, or a budget is not a non-negative
            integer.

    Applicability:
        The proof covers invariants kept, up to a constant, by the S-box layer
        and by every affine part, for the primitive as CLAASP writes it.
        A ``not_proven`` verdict is not an attack.

    Provenance:
        Prop. 2 and Algorithm 1 of Beierle, Canteaut, Leander and Rotella,
        `Proving Resistance against Invariant Attacks: How to Choose the
        Round Constants <https://eprint.iacr.org/2017/463>`_, CRYPTO 2017.

    Optional dependencies:
        NumPy is imported only when the coset check evaluates S-box layers.

    EXAMPLES::

        >>> from claasp.primitives import Midori, Skinny
        >>> verify_round_constant_invariant_resistance(Skinny()).verdict.value
        'proven_dimension_criterion'
        >>> result = verify_round_constant_invariant_resistance(Midori())
        >>> result.closure_dimension, result.verdict.value, result.coset_check.status.value
        (16, 'not_proven', 'skipped')
    """
    _check_budgets(
        max_codimension=max_codimension,
        max_samples_factor=max_samples_factor,
        exhaustive_limit=exhaustive_limit,
        seed=seed,
    )
    structure = SpnStructure(primitive)
    layers, n = structure.substitution_layers, structure.state_size
    columns, basis, per_transition, skipped = _round_constant_closure(structure)
    linear_everywhere = _linear_invariant_in_every_layer(layers)
    coset_check = None
    if len(basis) >= n - 1 and not linear_everywhere:
        verdict = InvariantResistanceVerdict.PROVEN_DIMENSION_CRITERION
    elif not basis:
        verdict = InvariantResistanceVerdict.NOT_PROVEN
    else:
        options = {
            "max_codimension": max_codimension,
            "max_samples_factor": max_samples_factor,
            "exhaustive_limit": exhaustive_limit,
            "seed": seed,
        }
        coset_check = _coset_check(basis, columns, n, layers, options)
        verdict = (
            InvariantResistanceVerdict.PROVEN_COSET_CHECK
            if coset_check.status is CosetCheckStatus.PROVEN
            else InvariantResistanceVerdict.NOT_PROVEN
        )
    return InvariantResistanceResult(
        primitive.family_name,
        verdict,
        len(basis),
        n,
        linear_everywhere,
        coset_check,
        per_transition,
        skipped,
        seed,
        max_codimension,
        max_samples_factor,
        exhaustive_limit,
    )
