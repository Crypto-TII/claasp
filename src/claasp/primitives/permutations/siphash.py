"""The 256-bit SipRound permutation, separate from the SipHash MAC.

Reference: Jean-Philippe Aumasson and Daniel J. Bernstein, *SipHash: a fast
short-input PRF*, INDOCRYPT 2012, Section 2.1,
https://cr.yp.to/siphash/siphash-20120918.pdf.
"""

from claasp._catalogue_metadata import _entry
from claasp.components import ModularAdd, Rotate, Xor
from claasp.graph import Primitive, PrimitiveKind, UnitArrayType
from claasp.unit_types import Word


class SipHashPermutation(Primitive):
    """Iterate the SipRound permutation on the state ``v0 || v1 || v2 || v3``.

    Parameters
    ----------
    ``number_of_rounds`` is a positive integer (default 4); one round is one
    complete SipRound. The state is four 64-bit words, ``v0`` most significant.

    Raises
    ------
    ``ValueError`` if ``number_of_rounds`` is not a positive integer.

    Applicability
    -------------
    There is no message absorption, key initialization, finalization constant
    or MAC truncation; use :class:`claasp.primitives.SiphashMAC` for SipHash
    itself. Properties found on unrestricted states do not directly transfer
    to SipHash-2-4 or another MAC configuration.

    EXAMPLES::

        >>> from claasp.primitives import SipHashPermutation
        >>> primitive = SipHashPermutation(number_of_rounds=1)
        >>> hex(primitive.evaluate(1 << 192))
        '0x100000000000000000002000100000001000000000000000100000000'
        >>> primitive.evaluate(0)
        0
    """

    def __init__(self, number_of_rounds: int = 4) -> None:
        number_of_rounds = Primitive._validate_positive_integer(
            number_of_rounds, name="number_of_rounds"
        )
        self.number_of_rounds = number_of_rounds
        super().__init__(
            "siphash",
            {"state": UnitArrayType(Word(64), (4,))},
            kind=PrimitiveKind.PERMUTATION,
            provenance=(("reference", "https://cr.yp.to/siphash/siphash-20120918.pdf"),),
        )
        state = self.graph.input("state")
        v0, v1, v2, v3 = (state[index] for index in range(4))
        for _ in range(number_of_rounds):
            self._builder.add_round()
            v0, v1, v2, v3 = self._sip_round(v0, v1, v2, v3)
            self._builder.set_round_output(v0, v1, v2, v3)
        self._builder.set_output((v0, v1, v2, v3))

    def _add(self, left, right):
        return self._builder.add_component(ModularAdd((left, right)))

    def _rotate_xor(self, word, amount, other):
        rotated = self._builder.add_component(Rotate(word, amount, "left"))
        return self._builder.add_component(Xor((rotated, other)))

    def _rotate(self, word, amount):
        return self._builder.add_component(Rotate(word, amount, "left"))

    def _sip_round(self, v0, v1, v2, v3):
        v0 = self._add(v0, v1)
        v1 = self._rotate_xor(v1, 13, v0)
        v0 = self._rotate(v0, 32)
        v2 = self._add(v2, v3)
        v3 = self._rotate_xor(v3, 16, v2)
        v0 = self._add(v0, v3)
        v3 = self._rotate_xor(v3, 21, v0)
        v2 = self._add(v2, v1)
        v1 = self._rotate_xor(v1, 17, v2)
        v2 = self._rotate(v2, 32)
        return v0, v1, v2, v3


__all__ = ["SipHashPermutation"]


__catalogue__ = (
    _entry(
        "primitive",
        SipHashPermutation,
        evidence=("tests/unit/primitives/permutations/test_siphash.py",),
    ),
)
