"""Representation-independent contracts for composed cryptanalytic attacks."""

from dataclasses import dataclass
from enum import Enum
from functools import cache
from math import log2

from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp._result_presentation import TerminalMixin as _TerminalMixin
from claasp.semantics.cryptanalysis.trails import Trail, TrailKind, XorDifference
from claasp.semantics.cryptanalysis.truncated import ProbabilisticTruncatedTrail


class BoomerangSwitchTable(str, Enum):
    """Name the local S-box boomerang switch table by its retained differences.

    ``bct`` retains the upper input and lower output differences. ``ubct``
    also retains the upper output, ``lbct`` the lower input, and ``ebct``
    both. The extended tables join the middle S-boxes of multi-round middles.

    Provenance
        BCT: Cid et al., EUROCRYPT 2018, doi:10.1007/978-3-319-78375-8_22.
        UBCT and LBCT: Wang and Peyrin, ToSC 2019(3),
        doi:10.13154/tosc.v2019.i3.142-169. EBCT: Delaune, Derbez and
        Vavrille, ToSC 2020(4), doi:10.46586/tosc.v2020.i4.104-129.

    EXAMPLES::

        >>> tuple(member.value for member in BoomerangSwitchTable)
        ('bct', 'ubct', 'lbct', 'ebct')
    """

    BCT = "bct"
    UBCT = "ubct"
    LBCT = "lbct"
    EBCT = "ebct"

    @property
    def retains_upper_output(self) -> bool:
        """Return whether entries fix the upper output difference.

        EXAMPLES::

            >>> BoomerangSwitchTable.UBCT.retains_upper_output
            True
        """
        return self in (BoomerangSwitchTable.UBCT, BoomerangSwitchTable.EBCT)

    @property
    def retains_lower_input(self) -> bool:
        """Return whether entries fix the lower input difference.

        EXAMPLES::

            >>> BoomerangSwitchTable.LBCT.retains_lower_input
            True
        """
        return self in (BoomerangSwitchTable.LBCT, BoomerangSwitchTable.EBCT)


@dataclass(frozen=True, slots=True)
class BoomerangConnectivity:
    """One exact BCT, UBCT, LBCT or EBCT entry for a bijective lookup table.

    ``input_difference`` is the upper input and ``output_difference`` the
    lower output difference. The optional upper output and lower input
    differences select the extended tables; ``table`` names the result.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import BoomerangConnectivity, XorDifference
        >>> entry = BoomerangConnectivity(XorDifference(1, 2), XorDifference(2, 2), 2)
        >>> (entry.is_possible, entry.weight, entry.table.value)
        (True, 1.0, 'bct')
    """

    input_difference: XorDifference
    output_difference: XorDifference
    count: int
    upper_output_difference: XorDifference | None = None
    lower_input_difference: XorDifference | None = None

    def __post_init__(self) -> None:
        widths = {
            item.width
            for item in (
                self.input_difference,
                self.output_difference,
                self.upper_output_difference,
                self.lower_input_difference,
            )
            if item is not None
        }
        if len(widths) != 1:
            raise ValueError("BCT differences must have equal widths")
        size = 1 << self.input_difference.width
        if (
            not isinstance(self.count, int)
            or isinstance(self.count, bool)
            or not 0 <= self.count <= size
        ):
            raise ValueError("BCT count must lie between zero and the table size")

    @property
    def table(self) -> BoomerangSwitchTable:
        """Return the switch table selected by the retained differences.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis import BoomerangConnectivity, XorDifference
            >>> d = XorDifference(1, 2)
            >>> BoomerangConnectivity(d, d, 2, upper_output_difference=d).table.value
            'ubct'
        """
        upper = self.upper_output_difference is not None
        lower = self.lower_input_difference is not None
        if upper and lower:
            return BoomerangSwitchTable.EBCT
        if upper:
            return BoomerangSwitchTable.UBCT
        return BoomerangSwitchTable.LBCT if lower else BoomerangSwitchTable.BCT

    @property
    def is_possible(self) -> bool:
        """Return whether at least one boomerang quartet exists."""
        return self.count > 0

    @property
    def weight(self) -> float:
        """Return the negative binary logarithm of the local switch probability."""
        return (
            float("inf")
            if not self.count
            else -log2(self.count / (1 << self.input_difference.width))
        )


@cache
def _switch_counts(table: tuple[int, ...]) -> dict[str, dict[tuple[int, ...], int]]:
    """Project every valid local quartet of ``table`` into all four tables."""
    size = len(table)
    inverse = [0] * size
    for source, target in enumerate(table):
        inverse[target] = source
    counts: dict[str, dict[tuple[int, ...], int]] = {
        member.value: {} for member in BoomerangSwitchTable
    }
    for upper_input in range(size):
        for lower_output in range(size):
            for source in range(size):
                first, second = table[source], table[source ^ upper_input]
                third = inverse[first ^ lower_output]
                if third ^ inverse[second ^ lower_output] != upper_input:
                    continue
                upper_output, lower_input = first ^ second, source ^ third
                for name, key in (
                    ("bct", (upper_input, lower_output)),
                    ("ubct", (upper_input, upper_output, lower_output)),
                    ("lbct", (upper_input, lower_input, lower_output)),
                    ("ebct", (upper_input, upper_output, lower_input, lower_output)),
                ):
                    counts[name][key] = counts[name].get(key, 0) + 1
    return counts


class SBoxBoomerangSemantics:
    """Exhaustive boomerang-connectivity semantics for a bijective S-box.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics
        >>> SBoxBoomerangSemantics((0, 2, 3, 1)).connectivity(1, 2).count
        4
    """

    def __init__(self, table) -> None:
        self.table = tuple(table)
        size = len(self.table)
        if size < 2 or size & (size - 1) or sorted(self.table) != list(range(size)):
            raise ValueError("boomerang connectivity requires a bijective power-of-two table")
        self.width = size.bit_length() - 1
        inverse = [0] * size
        for source, target in enumerate(self.table):
            inverse[target] = source
        self.inverse = tuple(inverse)

    def connectivity(
        self,
        input_difference: int,
        output_difference: int,
        *,
        upper_output_difference: int | None = None,
        lower_input_difference: int | None = None,
    ) -> BoomerangConnectivity:
        """Return the exact BCT, UBCT, LBCT or EBCT count by exhaustive evaluation.

        Parameters
            ``input_difference`` and ``output_difference`` are the upper input
            and lower output differences. Supplying ``upper_output_difference``
            and/or ``lower_input_difference`` counts only the quartets whose
            first upper pair and first lower pair have those differences.

        Raises
            ``ValueError`` when a difference does not fit the S-box width.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics
            >>> semantics = SBoxBoomerangSemantics((0, 1))
            >>> semantics.connectivity(1, 1).is_possible
            True
            >>> semantics.connectivity(1, 1, upper_output_difference=1).table.value
            'ubct'
        """

        size = len(self.table)
        values = (
            input_difference,
            output_difference,
            upper_output_difference,
            lower_input_difference,
        )
        if any(value is not None and not 0 <= value < size for value in values):
            raise ValueError("BCT differences must fit the S-box width")
        entry = BoomerangConnectivity(
            XorDifference(input_difference, self.width),
            XorDifference(output_difference, self.width),
            0,
            None
            if upper_output_difference is None
            else XorDifference(upper_output_difference, self.width),
            None
            if lower_input_difference is None
            else XorDifference(lower_input_difference, self.width),
        )
        count = 0
        for source in range(size):
            first, second = self.table[source], self.table[source ^ input_difference]
            third = self.inverse[first ^ output_difference]
            if (
                third ^ self.inverse[second ^ output_difference] == input_difference
                and upper_output_difference in (None, first ^ second)
                and lower_input_difference in (None, source ^ third)
            ):
                count += 1
        return BoomerangConnectivity(
            entry.input_difference,
            entry.output_difference,
            count,
            entry.upper_output_difference,
            entry.lower_input_difference,
        )

    def switch_counts(self, table="bct") -> dict[tuple[int, ...], int]:
        """Return every nonzero entry of one local switch table.

        Keys are ordered upper input, upper output (UBCT/EBCT), lower input
        (LBCT/EBCT) and lower output difference. Values are quartet counts;
        divide by the S-box size for the local probability.

        Raises
            ``ValueError`` for an unknown table name.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics
            >>> present = (12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2)
            >>> SBoxBoomerangSemantics(present).switch_counts("bct")[1, 5]
            16
            >>> semantics = SBoxBoomerangSemantics(present)
            >>> sum(semantics.switch_counts("ebct").values()) == sum(semantics.switch_counts().values())
            True
        """

        return dict(_switch_counts(self.table)[BoomerangSwitchTable(table).value])


@dataclass(frozen=True, slots=True)
class ModularAddBoomerangConnectivity:
    """Exact quartet count for four differences around modular addition.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import (ModularAddBoomerangConnectivity,
        ...     XorDifference)
        >>> zero = XorDifference(0, 2)
        >>> entry = ModularAddBoomerangConnectivity(zero, zero, zero, zero, 16)
        >>> (entry.is_possible, entry.weight)
        (True, -0.0)
    """

    delta_left: XorDifference
    delta_right: XorDifference
    nabla_output: XorDifference
    nabla_right: XorDifference
    count: int

    def __post_init__(self) -> None:
        differences = (self.delta_left, self.delta_right, self.nabla_output, self.nabla_right)
        if len({item.width for item in differences}) != 1:
            raise ValueError("modular-add switch differences must have one width")
        maximum = 1 << (2 * self.delta_left.width)
        if (
            not isinstance(self.count, int)
            or isinstance(self.count, bool)
            or not 0 <= self.count <= maximum
        ):
            raise ValueError("quartet count is outside the modular-add input space")

    @property
    def is_possible(self) -> bool:
        """Return whether at least one modular-add quartet exists."""
        return self.count > 0

    @property
    def weight(self) -> float:
        """Return the exact negative-log quartet probability."""
        size = 1 << (2 * self.delta_left.width)
        return float("inf") if not self.count else -log2(self.count / size)


class ModularAddBoomerangSemantics:
    """Exact boomerang-switch oracle for small modular-add word sizes.

    The exhaustive implementation is deliberately limited to eight-bit words.
    It serves as an independent oracle for optimized bit-automaton lowerings.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import ModularAddBoomerangSemantics
        >>> ModularAddBoomerangSemantics(2).connectivity(0, 0, 0, 0).count
        16
    """

    def __init__(self, width: int) -> None:
        if not isinstance(width, int) or isinstance(width, bool) or not 1 <= width <= 8:
            raise ValueError("the exhaustive modular-add oracle supports widths 1 through 8")
        self.width = width

    def connectivity(self, delta_left, delta_right, nabla_output, nabla_right):
        """Count quartets satisfying the modular-add switch equations.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis import ModularAddBoomerangSemantics
            >>> ModularAddBoomerangSemantics(4).connectivity(1, 0, 1, 0).weight
            1.0
        """

        size, mask = 1 << self.width, (1 << self.width) - 1
        values = (delta_left, delta_right, nabla_output, nabla_right)
        if any(
            not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < size
            for value in values
        ):
            raise ValueError("switch differences must fit the word width")
        count = 0
        for left in range(size):
            for right in range(size):
                output = (left + right) & mask
                paired_output = ((left ^ delta_left) + (right ^ delta_right)) & mask
                lower_right = right ^ nabla_right
                lower_paired_right = (right ^ delta_right) ^ nabla_right
                lower_left = ((output ^ nabla_output) - lower_right) & mask
                lower_paired_left = ((paired_output ^ nabla_output) - lower_paired_right) & mask
                if lower_left ^ lower_paired_left == delta_left:
                    count += 1
        difference = lambda value: XorDifference(value, self.width)
        return ModularAddBoomerangConnectivity(
            difference(delta_left),
            difference(delta_right),
            difference(nabla_output),
            difference(nabla_right),
            count,
        )


class ModularAddBoomerangAutomaton:
    """Exact scalable modular-add switch using carry/borrow states.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import ModularAddBoomerangAutomaton
        >>> ModularAddBoomerangAutomaton(16).connectivity(1, 0, 1, 0).weight
        1.0
    """

    def __init__(self, width: int) -> None:
        if not isinstance(width, int) or isinstance(width, bool) or not 1 <= width <= 64:
            raise ValueError("the modular-add switch automaton supports widths 1 through 64")
        self.width = width

    def connectivity(self, delta_left, delta_right, nabla_output, nabla_right):
        """Count quartets with a sixteen-state least-significant-bit automaton.

        EXAMPLES::

            >>> from claasp.semantics.cryptanalysis import ModularAddBoomerangAutomaton
            >>> ModularAddBoomerangAutomaton(3).connectivity(0, 0, 0, 0).count
            64
        """

        size = 1 << self.width
        values = (delta_left, delta_right, nabla_output, nabla_right)
        if any(
            not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < size
            for value in values
        ):
            raise ValueError("switch differences must fit the word width")
        states = {(0, 0, 0, 0): 1}
        for bit in range(self.width):
            da = (delta_left >> bit) & 1
            dr = (delta_right >> bit) & 1
            no = (nabla_output >> bit) & 1
            nr = (nabla_right >> bit) & 1
            following: dict[tuple[int, int, int, int], int] = {}
            for (carry, paired_carry, borrow, paired_borrow), paths in states.items():
                for left_bit in (0, 1):
                    for right_bit in (0, 1):
                        top = left_bit + right_bit + carry
                        paired_top = (left_bit ^ da) + (right_bit ^ dr) + paired_carry
                        lower_total = ((top & 1) ^ no) - (right_bit ^ nr) - borrow
                        paired_lower_total = (
                            ((paired_top & 1) ^ no) - ((right_bit ^ dr) ^ nr) - paired_borrow
                        )
                        if ((lower_total & 1) ^ (paired_lower_total & 1)) != da:
                            continue
                        state = (
                            top >> 1,
                            paired_top >> 1,
                            int(lower_total < 0),
                            int(paired_lower_total < 0),
                        )
                        following[state] = following.get(state, 0) + paths
            states = following
        count = sum(states.values())
        difference = lambda value: XorDifference(value, self.width)
        return ModularAddBoomerangConnectivity(
            difference(delta_left),
            difference(delta_right),
            difference(nabla_output),
            difference(nabla_right),
            count,
        )


@dataclass(frozen=True, slots=True)
class BoomerangSwitchBoundary:
    """Four XOR differences related by one boomerang switch.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import BoomerangSwitchBoundary, XorDifference
        >>> values = tuple(XorDifference(value, 2) for value in range(4))
        >>> BoomerangSwitchBoundary(*values, 1.5).weight
        1.5
    """

    upper_input: XorDifference
    upper_output: XorDifference
    lower_input: XorDifference
    lower_output: XorDifference
    weight: float

    def __post_init__(self) -> None:
        values = (self.upper_input, self.upper_output, self.lower_input, self.lower_output)
        if len({value.width for value in values}) != 1:
            raise ValueError("boomerang switch differences must have one width")
        if self.weight < 0:
            raise ValueError("boomerang switch weight cannot be negative")


@dataclass(frozen=True, slots=True)
class BoomerangTrail(_TerminalMixin, _PlotMixin):
    """Two differential trails joined by an explicit switch boundary.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import *
        >>> upper = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(1, 2), XorDifference(2, 2), ())
        >>> lower = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(3, 2), XorDifference(0, 2), ())
        >>> switch = BoomerangSwitchBoundary(XorDifference(2, 2), XorDifference(1, 2),
        ...     XorDifference(0, 2), XorDifference(3, 2), 1.5)
        >>> BoomerangTrail(upper, switch, lower).total_weight
        1.5

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The model exponent is twice each outer weight plus the switch weight.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import Trail, TrailKind, XorDifference, BoomerangSwitchBoundary
        >>> t = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(0, 1), XorDifference(0, 1), ())
        >>> d = XorDifference(0, 1)
        >>> switch = BoomerangSwitchBoundary(d, d, d, d, 1.)
        >>> result = BoomerangTrail(t, switch, t)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The model exponent is twice each outer weight plus the switch weight.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import Trail, TrailKind, XorDifference, BoomerangSwitchBoundary
        >>> t = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(0, 1), XorDifference(0, 1), ())
        >>> d = XorDifference(0, 1)
        >>> switch = BoomerangSwitchBoundary(d, d, d, d, 1.)
        >>> result = BoomerangTrail(t, switch, t)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    upper: Trail
    switch: BoomerangSwitchBoundary
    lower: Trail

    def __post_init__(self) -> None:
        if (
            self.upper.kind is not TrailKind.XOR_DIFFERENTIAL
            or self.lower.kind is not TrailKind.XOR_DIFFERENTIAL
        ):
            raise TypeError("boomerang constituents must be XOR-differential trails")
        if self.upper.output_pattern != self.switch.upper_input:
            raise ValueError("upper trail does not meet the switch boundary")
        if self.lower.input_pattern != self.switch.lower_output:
            raise ValueError("lower trail does not leave the switch boundary")

    @property
    def total_weight(self) -> float:
        """Return the boomerang probability exponent ``2p + r + 2q``."""
        return 2 * self.upper.total_weight + self.switch.weight + 2 * self.lower.total_weight


@dataclass(frozen=True, slots=True)
class XorDifferentialLinearTrail(_TerminalMixin, _PlotMixin):
    """Differential prefix, probabilistic connector, and linear suffix.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import *
        >>> differential = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(1, 2), XorDifference(2, 2), ())
        >>> linear = Trail(TrailKind.XOR_LINEAR, XorMask(1, 2), XorMask(2, 2), ())
        >>> connector = ProbabilisticTruncatedTrail(
        ...     TruncatedXorDifference.parse("00"), TruncatedXorDifference.parse("??"), ())
        >>> XorDifferentialLinearTrail(differential, connector, linear).total_weight
        0.0

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The connector contribution is log2(2^(r+1)-1), rather than a plain middle weight.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import Trail, TrailKind, XorDifference, XorMask, ProbabilisticTruncatedTrail, TruncatedXorDifference
        >>> d = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(0, 1), XorDifference(0, 1), ())
        >>> l = Trail(TrailKind.XOR_LINEAR, XorMask(0, 1), XorMask(0, 1), ())
        >>> p = TruncatedXorDifference.parse('0')
        >>> connector = ProbabilisticTruncatedTrail(p, p, ())
        >>> result = XorDifferentialLinearTrail(d, connector, l)
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The connector contribution is log2(2^(r+1)-1), rather than a plain middle weight.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import Trail, TrailKind, XorDifference, XorMask, ProbabilisticTruncatedTrail, TruncatedXorDifference
        >>> d = Trail(TrailKind.XOR_DIFFERENTIAL, XorDifference(0, 1), XorDifference(0, 1), ())
        >>> l = Trail(TrailKind.XOR_LINEAR, XorMask(0, 1), XorMask(0, 1), ())
        >>> p = TruncatedXorDifference.parse('0')
        >>> connector = ProbabilisticTruncatedTrail(p, p, ())
        >>> result = XorDifferentialLinearTrail(d, connector, l)
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    differential: Trail
    connector: ProbabilisticTruncatedTrail
    linear: Trail

    def __post_init__(self) -> None:
        if self.differential.kind is not TrailKind.XOR_DIFFERENTIAL:
            raise TypeError("prefix must be an XOR-differential trail")
        if self.linear.kind is not TrailKind.XOR_LINEAR:
            raise TypeError("suffix must be an XOR-linear trail")
        widths = (
            self.differential.output_pattern.width,
            len(self.connector.input_pattern.bits),
            self.linear.input_pattern.width,
        )
        if len(set(widths)) != 1:
            raise ValueError("differential-linear boundaries must have one width")

    @property
    def total_weight(self) -> float:
        """Return the legacy exact objective ``p + log2(2^(r+1)-1) + 2q``."""

        p, r, q = self.differential.total_weight, self.connector.weight, self.linear.total_weight
        middle = log2((2 ** (r + 1)) - 1)
        return p + middle + 2 * q
