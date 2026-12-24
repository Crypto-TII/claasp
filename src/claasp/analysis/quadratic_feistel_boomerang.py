"""Exact affine and character-sum analysis of quadratic Feistel boomerang windows.

The analysed object is an isolated three-round window of a XOR-Feistel network
``H_k(L, R) = (R xor f(L) xor k, L)`` whose round function ``f`` has algebraic
degree at most two. The quadratic polar identity and the Feistel boomerang
closure (Boukerrou et al., ToSC 2020(1), doi:10.13154/tosc.v2020.i1.331-362;
Bonnetain and Lallemand, ToSC 2023(3), doi:10.46586/tosc.v2023.i3.101-145)
turn the retained event into three binary affine systems. Fixed middle keys
are counted with quadratic Boolean character sums and Walsh inversion
(Carlet, *Boolean Functions for Cryptography and Coding Theory*, 2021,
Section 5.2).
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from operator import index

_JOINT = "joint"
_PROBABILITY = "probability"
_FIBER_COUNTS = "fiber_counts"
_SYSTEMS = ("upper", "lower", _JOINT)


class QuadraticFeistelKeyModel(str, Enum):
    """Name how the middle round key of the window is treated.

    EXAMPLES::

        >>> tuple(member.value for member in QuadraticFeistelKeyModel)
        ('uniform_middle_key', 'fixed_middle_key')
    """

    UNIFORM_MIDDLE_KEY = "uniform_middle_key"
    FIXED_MIDDLE_KEY = "fixed_middle_key"


@dataclass(frozen=True, slots=True)
class AffineSystemCertificate:
    """One binary affine system with its rank, solution or contradiction.

    ``rows`` are ``(coefficient_mask, right_hand_side)`` pairs over the bits
    of one window word. ``contradiction`` is a bit mask selecting rows whose
    XOR is ``0 = 1``; it is ``None`` for a consistent system, which instead
    records one ``solution``.

    EXAMPLES::

        >>> system = AffineSystemCertificate(((1, 0), (1, 1)), 1, False, None, 3)
        >>> system.contradiction_rows()
        ((1, 0), (1, 1))
    """

    rows: tuple[tuple[int, int], ...]
    rank: int
    consistent: bool
    solution: int | None
    contradiction: int | None

    def contradiction_rows(self) -> tuple[tuple[int, int], ...]:
        """Return the rows whose XOR certifies inconsistency (empty if consistent)."""
        if self.contradiction is None:
            return ()
        return tuple(row for i, row in enumerate(self.rows) if self.contradiction >> i & 1)


@dataclass(frozen=True, slots=True)
class QuadraticFeistelWitness:
    """A concrete input and three round keys realising a compatible window.

    EXAMPLES::

        >>> QuadraticFeistelWitness(5, (0, 1, 0), 1, 1, 0).round_keys
        (0, 1, 0)
    """

    plaintext: int
    round_keys: tuple[int, int, int]
    middle_left: int
    middle_right: int
    next_left: int


@dataclass(frozen=True, slots=True)
class QuadraticFeistelBoomerangResult:
    """Exact probability of one retained quadratic Feistel boomerang window.

    ``probability`` is exact for an isolated, unconditioned window with
    uniform data input; it must not be multiplied across overlapping windows.
    For a uniform middle key, ``rank`` is the independent-round-key exponent
    and ``witness`` realises the event with freely chosen keys. For a fixed
    middle key, ``fiber_counts`` lists the quartet counts of every key class,
    selected by ``key_target``. With ``exclude_returning=True`` the returning
    two-point quartets are removed exactly; ``full_probability`` and
    ``returning_probability`` keep both parts.

    EXAMPLES::

        >>> analysis = QuadraticFeistelBoomerangAnalysis(2, (0, 0, 0, 1))
        >>> result = analysis.analyze(2, 0, 0, 2, 1, 0)
        >>> (result.compatible, result.probability, result.rank)
        (True, Fraction(1, 8), 3)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> "probability" in output.getvalue()
        True
    """

    boundary: tuple[int, int, int, int, int, int]
    compatible: bool
    probability: Fraction
    key_model: QuadraticFeistelKeyModel
    exclude_returning: bool = False
    systems: tuple[tuple[str, AffineSystemCertificate], ...] = ()
    rank: int | None = None
    witness: QuadraticFeistelWitness | None = None
    obstruction: str | None = None
    nonzero_word: int | None = None
    middle_round_key: int | None = None
    uniform_middle_key_probability: Fraction | None = None
    overlap_rank: int | None = None
    stacked_rank: int | None = None
    key_target: int | None = None
    fiber_counts: tuple[int, ...] = ()
    full_probability: Fraction | None = None
    returning_probability: Fraction | None = None

    @property
    def key_independent(self) -> bool:
        """Return whether every middle keyword gives the same fixed-key count."""
        return len(set(self.fiber_counts)) <= 1

    def system(self, name: str) -> AffineSystemCertificate:
        """Return the ``upper``, ``lower`` or ``joint`` affine system.

        EXAMPLES::

            >>> analysis = QuadraticFeistelBoomerangAnalysis(2, (0, 0, 0, 1))
            >>> analysis.analyze(1, 0, 0, 2, 0, 0).system("joint").consistent
            False
        """
        return dict(self.systems)[name]

    def to_terminal(self, *, file=None) -> None:
        """Print the event, key model, exact probability and system ranks."""
        print(
            f"Quadratic Feistel window {self.boundary}: "
            f"{'compatible' if self.compatible else 'incompatible'}",
            file=file,
        )
        print(f"key model: {self.key_model.value}", file=file)
        print(f"exclude returning quartets: {self.exclude_returning}", file=file)
        print(f"probability: {self.probability}", file=file)
        if self.obstruction is not None:
            print(f"obstruction: {self.obstruction}", file=file)
        for name, system in self.systems:
            print(f"{name} rank {system.rank}, consistent {system.consistent}", file=file)


class QuadraticFeistelBoomerangAnalysis:
    """Certify three-round retained boomerang windows of a quadratic Feistel network.

    Parameters
        ``word_bits`` is the branch width. ``function`` is the round function,
        given as a callable on unsigned ``word_bits``-bit integers or as a
        lookup table of length ``2**word_bits``. It must have algebraic
        degree at most two; for ``word_bits <= 10`` this is verified
        exhaustively, otherwise it is the caller's assumption.

    Raises
        ``ValueError`` for an invalid width, a function value that does not fit
        the word, or a verified degree above two.

    Applicability
        The window is ``(alpha, beta) -> (gamma, alpha)`` in the upper first
        round, a middle round, and ``(c, d) -> (e, c)`` in the lower last round,
        with the transitions retained on both pairs. Round keys are shared by
        all four executions. Results describe this isolated window only.

    EXAMPLES::

        >>> analysis = QuadraticFeistelBoomerangAnalysis(2, lambda x: (x & 1) * (x >> 1))
        >>> analysis.analyze(2, 0, 0, 2, 1, 0).probability
        Fraction(1, 8)
        >>> analysis.analyze(1, 0, 0, 2, 0, 0).compatible
        False
    """

    def __init__(self, word_bits: int, function: Callable[[int], int] | Sequence[int]) -> None:
        if isinstance(word_bits, bool) or not isinstance(word_bits, int) or word_bits <= 0:
            raise ValueError("word_bits must be a positive integer")
        self.word_bits = word_bits
        if callable(function):
            self._function = function
        else:
            table = tuple(function)
            if len(table) != 1 << word_bits:
                raise ValueError("a lookup-table round function needs 2**word_bits entries")
            self._function = table.__getitem__
        self._evaluate(0)
        if word_bits <= 10 and _degree(self._evaluate, word_bits) > 2:
            raise ValueError("the round function has algebraic degree above two")

    def _evaluate(self, value):
        try:
            output = index(self._function(value))
        except TypeError as error:
            raise ValueError("the round function must return a word-sized integer") from error
        if output < 0 or output >= 1 << self.word_bits:
            raise ValueError("the round function output does not fit word_bits")
        return output

    def _derivative(self, a, x):
        return self._evaluate(x ^ a) ^ self._evaluate(x)

    def _polar(self, a, b):
        return self._derivative(a, b) ^ self._derivative(a, 0)

    def analyze(
        self,
        alpha,
        beta,
        gamma,
        c,
        d,
        e,
        *,
        middle_round_key=None,
        max_overlap=12,
        exclude_returning=False,
    ) -> QuadraticFeistelBoomerangResult:
        """Return the exact probability of the retained window.

        Parameters
            ``alpha``, ``beta`` are the upper input words, ``gamma`` the upper
            left word after the first round, ``c``, ``d`` the lower words after
            the middle round and ``e`` the lower left word after the last
            round. ``middle_round_key=None`` averages over a uniform middle
            key; an integer fixes it and counts with quadratic character sums,
            refusing an upper/lower derivative overlap above ``max_overlap``.
            ``exclude_returning=True`` removes returning two-point quartets and
            requires nonzero external directions.

        Returns
            A ``QuadraticFeistelBoomerangResult``. Compatible uniform-key
            results carry a ``witness``; fixed-key results carry
            ``fiber_counts``.

        Raises
            ``ValueError`` for words outside the width, an invalid key or
            overlap cap, an exceeded cap, or zero external directions with
            ``exclude_returning``.

        EXAMPLES::

            >>> def function(x):
            ...     a, b, c, d, e = [(x >> i) & 1 for i in range(5)]
            ...     return a * c + 2 * b * c + 4 * d * e
            >>> analysis = QuadraticFeistelBoomerangAnalysis(5, function)
            >>> fixed = analysis.analyze(1, 0, 0, 2, 0, 0, middle_round_key=0)
            >>> (fixed.probability, fixed.fiber_counts, fixed.uniform_middle_key_probability)
            (Fraction(3, 8), (24, 8), Fraction(1, 4))
            >>> toy = QuadraticFeistelBoomerangAnalysis(2, (0, 0, 0, 1))
            >>> proper = toy.analyze(0, 1, 1, 0, 1, 1, exclude_returning=True)
            >>> (proper.full_probability, proper.returning_probability, proper.probability)
            (Fraction(1, 1), Fraction(1, 2), Fraction(1, 2))
        """
        boundary = self._boundary((alpha, beta, gamma, c, d, e))
        keyword = self._keyword(middle_round_key, max_overlap)
        if exclude_returning and (
            not (boundary[0] or boundary[1]) or not (boundary[5] or boundary[3])
        ):
            raise ValueError("excluding returning quartets requires nonzero external directions")
        full = self._full_event(boundary, keyword, max_overlap)
        if not exclude_returning:
            return full
        returning = self._returning_event(full, boundary, keyword, max_overlap)
        probability = full.probability - returning[0]
        fibers = full.fiber_counts
        if fibers:
            removed = returning[1] or (0,) * len(fibers)
            fibers = tuple(total - excluded for total, excluded in zip(fibers, removed))
        uniform = full.uniform_middle_key_probability
        if fibers and full.stacked_rank is not None:
            uniform = Fraction(sum(fibers), len(fibers) << (self.word_bits + full.stacked_rank))
        return QuadraticFeistelBoomerangResult(
            boundary,
            probability > 0,
            probability,
            full.key_model,
            True,
            full.systems,
            obstruction=full.obstruction,
            nonzero_word=full.nonzero_word,
            middle_round_key=keyword,
            uniform_middle_key_probability=uniform,
            overlap_rank=full.overlap_rank,
            stacked_rank=full.stacked_rank,
            key_target=full.key_target,
            fiber_counts=fibers,
            full_probability=full.probability,
            returning_probability=returning[0],
        )

    def _boundary(self, words):
        try:
            values = tuple(index(word) for word in words)
        except TypeError as error:
            raise ValueError("differences must be word-sized integers") from error
        if any(isinstance(word, bool) for word in words) or any(
            value < 0 or value >= 1 << self.word_bits for value in values
        ):
            raise ValueError("differences must fit the word size")
        return values

    def _keyword(self, middle_round_key, max_overlap):
        if isinstance(max_overlap, bool) or not isinstance(max_overlap, int) or max_overlap < 0:
            raise ValueError("max_overlap must be a nonnegative integer")
        if middle_round_key is None:
            return None
        if (
            isinstance(middle_round_key, bool)
            or not isinstance(middle_round_key, int)
            or middle_round_key < 0
            or middle_round_key >= 1 << self.word_bits
        ):
            raise ValueError("middle_round_key must fit the word size")
        return middle_round_key

    def _systems(self, boundary):
        alpha, beta, gamma, c, d, e = boundary
        w = self.word_bits
        functions = (
            (lambda r: self._derivative(alpha, r), gamma ^ beta, w),
            (lambda y: self._derivative(c, y), e ^ d, w),
            (
                lambda left: (
                    self._polar(alpha, c ^ self._derivative(d, left))
                    | (self._polar(c, alpha ^ self._derivative(gamma, left)) << w)
                ),
                0,
                2 * w,
            ),
        )
        return tuple(
            (name, _certificate(_affine_rows(function, target, w, width)))
            for name, (function, target, width) in zip(_SYSTEMS, functions)
        )

    def _full_event(self, boundary, keyword, max_overlap):
        model = (
            QuadraticFeistelKeyModel.UNIFORM_MIDDLE_KEY
            if keyword is None
            else QuadraticFeistelKeyModel.FIXED_MIDDLE_KEY
        )
        closure = self._polar(boundary[2], boundary[4])
        if closure:
            return QuadraticFeistelBoomerangResult(
                boundary,
                False,
                Fraction(0),
                model,
                obstruction="middle_second_derivative",
                nonzero_word=closure,
                middle_round_key=keyword,
            )
        systems = self._systems(boundary)
        if not all(system.consistent for _, system in systems):
            return QuadraticFeistelBoomerangResult(
                boundary, False, Fraction(0), model, systems=systems, middle_round_key=keyword
            )
        rank = sum(system.rank for _, system in systems)
        uniform = Fraction(1, 1 << rank)
        if keyword is None:
            return QuadraticFeistelBoomerangResult(
                boundary,
                True,
                uniform,
                model,
                systems=systems,
                rank=rank,
                witness=self._witness(dict(systems)),
                uniform_middle_key_probability=uniform,
            )
        counts = _fixed_key_distribution(
            self._evaluate, self.word_bits, dict(systems), keyword, max_overlap
        )
        probability = counts[_PROBABILITY]
        return QuadraticFeistelBoomerangResult(
            boundary,
            probability > 0,
            probability,
            model,
            systems=systems,
            obstruction=None if probability else "fixed_middle_key",
            middle_round_key=keyword,
            uniform_middle_key_probability=uniform,
            overlap_rank=counts["overlap_rank"],
            stacked_rank=counts["stacked_rank"],
            key_target=counts["key_target"],
            fiber_counts=counts[_FIBER_COUNTS],
        )

    def _witness(self, systems):
        left, right, next_left = (systems[name].solution for name in (_JOINT, "upper", "lower"))
        w = self.word_bits
        return QuadraticFeistelWitness(
            (right << w) | (left ^ self._evaluate(right)),
            (0, next_left ^ right ^ self._evaluate(left), 0),
            left,
            right,
            next_left,
        )

    def _returning_event(self, full, boundary, keyword, max_overlap):
        """Return the returning subevent probability and its fixed-key fibers."""
        alpha, _, gamma, c, d, _ = boundary
        if not full.systems or not all(s.consistent for _, s in full.systems) or gamma != d:
            return Fraction(0), ()
        systems = dict(full.systems)
        extra = _affine_rows(
            lambda left: self._polar(gamma, left),
            alpha ^ c ^ self._derivative(gamma, 0),
            self.word_bits,
            self.word_bits,
        )
        systems[_JOINT] = _certificate(systems[_JOINT].rows + extra)
        if not systems[_JOINT].consistent:
            return Fraction(0), ()
        probability = Fraction(1, 1 << sum(system.rank for system in systems.values()))
        if keyword is None:
            return probability, ()
        counts = _fixed_key_distribution(
            self._evaluate, self.word_bits, systems, keyword, max_overlap
        )
        return counts[_PROBABILITY], counts[_FIBER_COUNTS]


def _degree(function, width):
    """Return the maximum algebraic degree of the output bits by Moebius transform."""
    values = [function(x) for x in range(1 << width)]
    step = 1
    while step < len(values):
        for x in range(len(values)):
            if x & step:
                values[x] ^= values[x ^ step]
        step <<= 1
    return max((x.bit_count() for x, coefficient in enumerate(values) if coefficient), default=0)


def _affine_rows(function, target, input_bits, output_bits):
    """Encode ``g(x) = target`` from zero and basis evaluations of an affine ``g``."""
    offset = function(0) ^ target
    columns = [function(1 << i) ^ function(0) for i in range(input_bits)]
    return tuple(
        (sum(((column >> j) & 1) << i for i, column in enumerate(columns)), (offset >> j) & 1)
        for j in range(output_bits)
    )


def _certificate(rows):
    """Eliminate ``rows`` and keep one solution or an XOR contradiction mask."""
    basis = {}
    contradiction = None
    for row_index, (mask, rhs) in enumerate(rows):
        proof = 1 << row_index
        while mask:
            pivot = mask.bit_length() - 1
            if pivot not in basis:
                basis[pivot] = (mask, rhs, proof)
                break
            row, value, certificate = basis[pivot]
            mask ^= row
            rhs ^= value
            proof ^= certificate
        if mask == 0 and rhs:
            contradiction = proof
    if contradiction is not None:
        return AffineSystemCertificate(tuple(rows), len(basis), False, None, contradiction)
    solution = 0
    for pivot in sorted(basis):
        mask, rhs, _ = basis[pivot]
        solution |= (rhs ^ ((mask & solution).bit_count() & 1)) << pivot
    return AffineSystemCertificate(tuple(rows), len(basis), True, solution, None)


def _affine_space(rows, width):
    """Return reduced rows, one particular solution and a kernel basis."""
    work = [mask | (rhs << width) for mask, rhs in rows]
    pivots = _reduce_in_place(work, width)
    mask = (1 << width) - 1
    reduced = [(row & mask, row >> width) for row in work[: len(pivots)]]
    particular = sum(rhs << column for (_, rhs), column in zip(reduced, pivots))
    return reduced, particular, _kernel_basis(reduced, pivots, width)


def _reduce_in_place(work, width):
    """Bring ``work`` to reduced row echelon form on its low ``width`` bits; return the pivots."""
    pivots: list[int] = []
    for column in range(width):
        rank = len(pivots)
        selected = next((j for j in range(rank, len(work)) if work[j] >> column & 1), None)
        if selected is None:
            continue
        work[rank], work[selected] = work[selected], work[rank]
        for j, row in enumerate(work):
            if j != rank and row >> column & 1:
                work[j] ^= work[rank]
        pivots.append(column)
    return pivots


def _kernel_basis(reduced, pivots, width):
    """Return one kernel vector per free column of the reduced rows."""
    kernel = []
    for column in range(width):
        if column in pivots:
            continue
        vector = 1 << column
        for (row, _), pivot in zip(reduced, pivots):
            vector |= ((row >> column) & 1) << pivot
        kernel.append(vector)
    return kernel


def _character_sum(constant, linear, adjacency):
    """Evaluate a quadratic Boolean character sum by pairwise elimination."""
    rows = list(adjacency)
    active = (1 << len(rows)) - 1
    multiplier = 1
    while True:
        first = next((i for i, row in enumerate(rows) if active >> i & 1 and row & active), None)
        if first is None:
            return _affine_character_sum(constant, linear, active, multiplier)
        adjacent = rows[first] & active
        second = (adjacent & -adjacent).bit_length() - 1
        remaining = active & ~(1 << first | 1 << second)
        a, b = rows[first] & remaining, rows[second] & remaining
        u, v = linear >> first & 1, linear >> second & 1
        constant ^= u & v
        linear = (linear ^ (b if u else 0) ^ (a if v else 0) ^ (a & b)) & remaining
        _substitute_pair(rows, a, b, remaining)
        active = remaining
        multiplier *= 2


def _affine_character_sum(constant, linear, active, multiplier):
    """Return the scaled character sum once no quadratic term is left."""
    if linear & active:
        return 0
    return (-1 if constant else 1) * multiplier * (1 << active.bit_count())


def _substitute_pair(rows, a, b, remaining):
    """Update the remaining quadratic terms after eliminating one variable pair."""
    for i in range(len(rows)):
        if remaining >> i & 1:
            rows[i] = (rows[i] ^ (b if a >> i & 1 else 0) ^ (a if b >> i & 1 else 0)) & remaining


def _fiber_counts(function, particular, kernel, output_bits):
    """Count every output class of a quadratic map on an affine space."""
    constant = function(particular)
    singleton = [function(particular ^ vector) for vector in kernel]
    pairs = [
        (
            i,
            j,
            function(particular ^ kernel[i] ^ kernel[j]) ^ singleton[i] ^ singleton[j] ^ constant,
        )
        for i in range(len(kernel))
        for j in range(i + 1, len(kernel))
    ]
    spectrum = []
    for selector in range(1 << output_bits):
        adjacency = _selected_adjacency(pairs, selector, len(kernel))
        linear = sum(
            (((value ^ constant) & selector).bit_count() & 1) << i
            for i, value in enumerate(singleton)
        )
        spectrum.append(_character_sum((constant & selector).bit_count() & 1, linear, adjacency))
    _walsh_hadamard_in_place(spectrum)
    return tuple(value // len(spectrum) for value in spectrum)


def _selected_adjacency(pairs, selector, size):
    """Return the adjacency rows of the quadratic part selected by ``selector``."""
    adjacency = [0] * size
    for i, j, value in pairs:
        if (value & selector).bit_count() & 1:
            adjacency[i] |= 1 << j
            adjacency[j] |= 1 << i
    return adjacency


def _walsh_hadamard_in_place(spectrum):
    """Apply the unnormalized Walsh-Hadamard butterfly to ``spectrum``."""
    stride = 1
    while stride < len(spectrum):
        for block in range(0, len(spectrum), 2 * stride):
            for j in range(block, block + stride):
                spectrum[j], spectrum[j + stride] = (
                    spectrum[j] + spectrum[j + stride],
                    spectrum[j] - spectrum[j + stride],
                )
        stride *= 2


def _row_space_intersection(upper_rows, lower_rows, width):
    """Return ``(word, rhs)`` relations spanning the overlap of two row spaces."""
    rows = upper_rows + lower_rows
    transposed = [
        (sum(((row >> bit) & 1) << j for j, (row, _) in enumerate(rows)), 0) for bit in range(width)
    ]
    intersection = []
    for relation in _affine_space(transposed, len(rows))[2]:
        word = rhs = 0
        for j, (row, value) in enumerate(rows):
            if relation >> j & 1:
                rhs ^= value
                if j < len(upper_rows):
                    word ^= row
        intersection.append((word, rhs))
    return intersection


def _fixed_key_distribution(function, width, systems, middle_key, max_overlap):
    """Count the fixed-middle-key event on the joint affine left-word space."""
    upper, lower, joint = (_affine_space(systems[name].rows, width) for name in _SYSTEMS)
    intersection = _row_space_intersection(upper[0], lower[0], width)
    overlap = len(intersection)
    if overlap > max_overlap:
        raise ValueError(f"row-space overlap {overlap} exceeds max_overlap {max_overlap}")

    def projected(value):
        output = function(value)
        return sum(((row & output).bit_count() & 1) << j for j, (row, _) in enumerate(intersection))

    counts = (
        _fiber_counts(projected, joint[1], joint[2], overlap) if overlap else (1 << len(joint[2]),)
    )
    target = sum(
        (rhs ^ ((row & middle_key).bit_count() & 1)) << j
        for j, (row, rhs) in enumerate(intersection)
    )
    stacked = len(upper[0]) + len(lower[0]) - overlap
    return {
        _PROBABILITY: Fraction(counts[target], 1 << (width + stacked)),
        "overlap_rank": overlap,
        "stacked_rank": stacked,
        "key_target": target,
        _FIBER_COUNTS: counts,
    }
