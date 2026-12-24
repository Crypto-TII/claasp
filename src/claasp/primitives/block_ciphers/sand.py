"""SAND-64/128 and SAND-128/128 AND-RX Feistel block ciphers.

Reference: Shiyao Chen, Yanhong Fan, Ling Sun, Yong Fu, Haibo Zhou, Yongqing
Li, Meiqin Wang, Weijia Wang and Chun Guo, *SAND: an AND-RX Feistel
lightweight block cipher supporting S-box-based security evaluations*,
Designs, Codes and Cryptography 90, 155--198 (2022),
https://doi.org/10.1007/s10623-021-00970-9. The open version,
https://eprint.iacr.org/2021/1560, gives the specification in Section 2,
full-round test vectors in Appendix A and reference code in Appendix B.

The plaintext is ``left || right`` and the master key is
``K[m - 1] || ... || K[0]``, both as the published hexadecimal integers. Each
branch word is processed as four nibble planes of ``n / 8`` bits, which is the
transposed state on which the designers define ``G0``, ``G1`` and ``P``.
"""

from claasp._catalogue_metadata import _entry
from claasp.graph import Primitive

from ._word_graph import bit_and, constant, word_type, xor

PARAMETERS_CONFIGURATION_LIST = [
    {"block_bit_size": 64, "key_bit_size": 128, "number_of_rounds": 48},
    {"block_bit_size": 128, "key_bit_size": 128, "number_of_rounds": 54},
]
_STANDARD_ROUNDS = {64: 48, 128: 54}
_NIBBLE_PERMUTATIONS = {
    64: (7, 4, 1, 6, 3, 0, 5, 2),
    128: (14, 15, 8, 9, 2, 3, 12, 13, 6, 7, 0, 1, 10, 11, 4, 5),
}


class Sand(Primitive):
    """SAND-64/128 or SAND-128/128, optionally reduced to fewer rounds.

    Parameters
    ----------
    ``block_bit_size`` is 64 (default) or 128. ``key_bit_size`` must be 128.
    ``number_of_rounds`` is an integer from one to the standard count; None
    selects 48 rounds for SAND-64 and 54 rounds for SAND-128.

    Each round computes ``left, right = P(G0(left) ^ G1(left <<< 4)) ^ right ^
    k_r, left``. The final branch swap is omitted, as in the designers'
    reference code, so the ciphertext is ``right || left`` after the last
    round; reduced instances follow the same rule. Every round publishes its
    round key and its state in plaintext order; the last round publishes the
    ciphertext order. Round keys come from the linear master-key schedule.

    Raises
    ------
    ``ValueError`` for an unsupported block size, key size or round count.

    Provenance
    ----------
    Both full-round vectors from Appendix A of the open paper are reproduced
    by the unit tests, together with an independent transcription of the
    Appendix B reference code for reduced instances.

    EXAMPLES::

        >>> from claasp.primitives import Sand
        >>> hex(Sand().evaluate(0x0F1F2F3F4F5F6F7F, 0x0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFFF))
        '0x4de90f3b2b5e706b'
        >>> Sand(block_bit_size=128, number_of_rounds=3).number_of_rounds
        3
        >>> Sand(number_of_rounds=49)
        Traceback (most recent call last):
        ...
        ValueError: SAND-64 requires between 1 and 48 rounds
    """

    def __init__(
        self,
        block_bit_size: int = 64,
        key_bit_size: int = 128,
        number_of_rounds: int | None = None,
    ) -> None:
        if block_bit_size not in _STANDARD_ROUNDS or type(block_bit_size) is not int:
            raise ValueError("SAND supports 64- or 128-bit blocks")
        if key_bit_size != 128 or type(key_bit_size) is not int:
            raise ValueError("SAND requires a 128-bit key")
        standard = _STANDARD_ROUNDS[block_bit_size]
        rounds = standard if number_of_rounds is None else number_of_rounds
        if type(rounds) is not int or not 1 <= rounds <= standard:
            raise ValueError(f"SAND-{block_bit_size} requires between 1 and {standard} rounds")
        self.block_bit_size = block_bit_size
        self.key_bit_size = key_bit_size
        self.number_of_rounds = rounds
        width = block_bit_size // 2
        key_words = key_bit_size // width
        self._width = width
        self._permutation = _NIBBLE_PERMUTATIONS[block_bit_size]
        super().__init__(
            "sand",
            {"plaintext": word_type(width, 2), "key": word_type(width, key_words)},
            provenance=(("reference", "https://doi.org/10.1007/s10623-021-00970-9"),),
        )
        plaintext, key = self.graph.input("plaintext"), self.graph.input("key")
        left, right = plaintext[0], plaintext[1]
        round_keys = [key[key_words - 1 - index] for index in range(key_words)]
        for round_number in range(rounds):
            self._builder.add_round()
            if round_number >= key_words:
                round_keys.append(self._next_round_key(round_keys, round_number, key_words))
            round_key = round_keys[round_number]
            self._builder.add_round_key(round_key)
            left, right = xor(self, self._round_function(left), right, round_key), left
            if round_number < rounds - 1:
                self._builder.set_round_output(left, right)
        self._builder.set_round_output(right, left)
        self._builder.set_output((right, left))

    def _planes(self, word, rotation=0):
        """Return the nibble planes x3, x2, x1, x0 of ``word <<< 4 * rotation``."""

        bits = self._builder.unpack_bits(word)
        count = self._width // 4
        return [
            self._builder.pack_bits(
                bits[
                    tuple(
                        (4 * (element + rotation) + plane) % self._width for element in range(count)
                    )
                ],
                count,
            )
            for plane in range(4)
        ]

    def _round_function(self, word):
        x3, x2, x1, x0 = self._planes(word)
        y0 = xor(self, bit_and(self, x3, x2), x0)
        y3 = xor(self, bit_and(self, y0, x1), x3)
        z3, z2, z1, z0 = self._planes(word, rotation=1)
        w2 = xor(self, bit_and(self, z3, z1), z2)
        w1 = xor(self, bit_and(self, w2, z0), z1)
        mixed = (xor(self, y3, z3), xor(self, x2, w2), xor(self, x1, w1), xor(self, y0, z0))
        bits = self._builder.unpack_bits(self._builder.join(*mixed))
        count = self._width // 4
        mapping = [0] * self._width
        for source, target in enumerate(self._permutation):
            for plane in range(4):
                mapping[4 * (count - 1 - target) + plane] = plane * count + count - 1 - source
        return self._builder.pack_bits(bits[tuple(mapping)], self._width)

    def _key_step(self, word):
        """Apply A_n once: rotate nibbles right, then the nibble feedback."""

        bits = self._builder.unpack_bits(word)
        rotated = [(index - 4) % self._width for index in range(self._width)]
        head = self._builder.pack_bits(bits[tuple(rotated[:5])], 5)
        feedback = self._builder.pack_bits(bits[tuple(rotated[i] for i in (5, 6, 7, 4, 7))], 5)
        mixed = self._builder.unpack_bits(xor(self, head, feedback))
        return self._builder.pack_bits(
            self._builder.join(mixed, bits[tuple(rotated[5:])]), self._width
        )

    def _next_round_key(self, round_keys, round_number, key_words):
        transformed = round_keys[-1]
        for _ in range(3):
            transformed = self._key_step(transformed)
        counter = constant(self, self._width, round_number - key_words + 1)
        return xor(self, transformed, round_keys[round_number - key_words], counter)


__all__ = ["Sand"]


__catalogue__ = (
    _entry("primitive", Sand, evidence=("tests/unit/primitives/block_ciphers/test_sand.py",)),
)
