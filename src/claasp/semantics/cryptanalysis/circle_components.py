"""Whole-component circle transition relations with exact local coefficients."""

from dataclasses import dataclass
from fractions import Fraction
from functools import cached_property

from claasp.semantics.cryptanalysis._circle_algebra import (
    bits,
    evaluate,
    gauss_sum,
    integer,
    parity,
    reduce_equations,
    substitute,
)
from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace, CircleBasis
from claasp.semantics.cryptanalysis.trails import SBoxTransitionSemantics, TrailKind


@dataclass(frozen=True)
class CircleComponentRelation:
    """An exact local relation for one complete function and two circle bases.

    Supply either a complete raw truth table or LSB-ordered binary affine rows.
    Linear coefficients are signed correlations. Differential coefficients are
    probabilities. Coordinate labels are used internally by constraint models;
    public differential arguments are original packed circle differences.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
        >>> basis = CircleBasis((BinaryBibrace(3, ((2, 1, 0),), (4,)),))
        >>> relation = CircleComponentRelation(basis, basis, rows=(1, 2, 4), offset=1)
        >>> relation.coefficient(TrailKind.XOR_LINEAR, 6, 4)
        Fraction(1, 1)
        >>> relation.coefficient(TrailKind.XOR_DIFFERENTIAL, 2, 6)
        Fraction(1, 1)
    """

    input_basis: CircleBasis
    output_basis: CircleBasis
    table: tuple[int, ...] | None = None
    rows: tuple[int, ...] | None = None
    offset: int = 0

    def __post_init__(self):
        if (self.table is None) == (self.rows is None):
            raise ValueError("supply a complete table or affine rows")
        if self.table is not None:
            object.__setattr__(self, "table", tuple(self.table))
            if len(self.table) != 1 << self.input_basis.width:
                raise ValueError("table must cover the complete input domain")
            for value in self.table:
                integer(value, self.output_basis.width, "table value")
        else:
            assert self.rows is not None
            object.__setattr__(self, "rows", tuple(self.rows))
            if len(self.rows) != self.output_basis.width:
                raise ValueError("one affine row is required per output bit")
            for row in self.rows:
                integer(row, self.input_basis.width, "affine row")
            integer(self.offset, self.output_basis.width, "affine offset")

    def evaluate(self, value):
        """Evaluate the complete function in its original bit representation.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
            >>> b = CircleBasis((BinaryBibrace(2),))
            >>> CircleComponentRelation(b, b, rows=(1, 2), offset=1).evaluate(2)
            3
        """
        integer(value, self.input_basis.width)
        if self.table is not None:
            return self.table[value]
        assert self.rows is not None
        return self.offset ^ sum(parity(row & value) << i for i, row in enumerate(self.rows))

    @cached_property
    def phase_images(self):
        """Input and output character polynomials on the original input bits."""
        if self.rows is None:
            raise ValueError("phase polynomials require an affine map")
        n, m = self.input_basis.width, self.output_basis.width
        raw = tuple(
            frozenset(1 << j for j in bits(row))
            ^ (frozenset((0,)) if self.offset >> i & 1 else frozenset())
            for i, row in enumerate(self.rows)
        )
        before = tuple(self.input_basis.character_polynomial(1 << (n - 1 - i)) for i in range(n))
        after = tuple(
            substitute(self.output_basis.character_polynomial(1 << (m - 1 - i)), raw)
            for i in range(m)
        )
        return before, after

    @cached_property
    def coordinate_images(self):
        """Coordinate-map ANF for an affine component, without truth tables."""
        before, after = self.phase_images
        return tuple(substitute(poly, tuple(reversed(before))) for poly in after)

    def coordinate_table(self, *, maximum_inputs=1 << 12):
        """Return the complete conjugated function under an explicit budget.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
            >>> b = CircleBasis((BinaryBibrace(2),))
            >>> CircleComponentRelation(b, b, rows=(1, 2), offset=1).coordinate_table()
            (1, 0, 3, 2)
        """
        size = 1 << self.input_basis.width
        if size > maximum_inputs:
            raise ValueError("component truth table exceeds maximum_inputs")
        return self._coordinate_values

    @cached_property
    def _coordinate_values(self):
        return tuple(
            self.output_basis.theta(self.evaluate(self.input_basis.theta(x)))
            for x in range(1 << self.input_basis.width)
        )

    def coordinate_coefficient(self, kind, source, target):
        """Check a local coefficient with coordinate-encoded differential labels."""
        kind = TrailKind(kind)
        integer(source, self.input_basis.width, "input pattern")
        integer(target, self.output_basis.width, "output pattern")
        if kind is TrailKind.XOR_LINEAR and self.rows is not None:
            before, after = self.phase_images
            poly: frozenset[int] = frozenset()
            for i, image in enumerate((*before, *after)):
                label = (source << self.output_basis.width) | target
                if label >> (len(before) + len(after) - 1 - i) & 1:
                    poly ^= image
            return gauss_sum(poly)
        if kind is TrailKind.XOR_DIFFERENTIAL and self.rows is not None:
            images = self.coordinate_images
            if all(term.bit_count() <= 2 for poly in images for term in poly):
                equations = []
                for position, poly in enumerate(images):
                    row = 0
                    for term in poly:
                        if term.bit_count() == 2:
                            i, j = bits(term)
                            row ^= ((source >> j & 1) << i) ^ ((source >> i & 1) << j)
                    rhs = (
                        (target >> (len(images) - 1 - position) & 1)
                        ^ evaluate(poly, source)
                        ^ int(0 in poly)
                    )
                    equations.append((row, rhs))
                reduced = reduce_equations(tuple(equations))
                return Fraction(0) if reduced == ((0, 1),) else Fraction(1, 1 << len(reduced))
        table = (
            self._coordinate_values
            if self.table is not None or "_coordinate_values" in self.__dict__
            else self.coordinate_table()
        )
        semantics = SBoxTransitionSemantics(table, self.output_basis.width)
        transition = (
            semantics.xor_differential(source, target)
            if kind is TrailKind.XOR_DIFFERENTIAL
            else semantics.xor_linear(source, target)
        )
        return Fraction(transition.sign * transition.numerator, transition.denominator)

    def coefficient(self, kind, input_pattern, output_pattern):
        """Return the exact probability or signed correlation of a local transition.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
            >>> b = CircleBasis((BinaryBibrace(2),))
            >>> CircleComponentRelation(b, b, rows=(1, 2)).coefficient(TrailKind.XOR_LINEAR, 1, 1)
            Fraction(1, 1)
        """
        kind = TrailKind(kind)
        if kind is TrailKind.XOR_DIFFERENTIAL:
            input_pattern = self.input_basis.theta(input_pattern)
            output_pattern = self.output_basis.theta(output_pattern)
        return self.coordinate_coefficient(kind, input_pattern, output_pattern)


__all__ = ["CircleComponentRelation"]


@dataclass(frozen=True)
class _XorArithmeticRelation:
    """Reuse native carry models when the declared circle operation is XOR."""

    width: int
    subtract: bool = False

    @cached_property
    def input_basis(self):
        return CircleBasis((BinaryBibrace(self.width),) * 2)

    @cached_property
    def output_basis(self):
        return CircleBasis((BinaryBibrace(self.width),))

    def coordinate_coefficient(self, kind, source, target):
        from claasp.semantics.cryptanalysis import (
            ModularAddTransitionSemantics,
            ModularAddXorLinearSemantics,
            ModularSubtractXorLinearSemantics,
        )

        left, right = source >> self.width, source & ((1 << self.width) - 1)
        if kind is TrailKind.XOR_DIFFERENTIAL:
            transition = ModularAddTransitionSemantics(self.width).xor_differential(
                target if self.subtract else left, right, left if self.subtract else target
            )
        else:
            semantics = (
                ModularSubtractXorLinearSemantics if self.subtract else ModularAddXorLinearSemantics
            )
            transition = semantics(self.width).xor_linear(left, right, target)
        return Fraction(transition.sign * transition.numerator, transition.denominator)
