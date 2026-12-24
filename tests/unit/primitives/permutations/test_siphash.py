"""SipRound permutation against an independent transcription of Section 2.1.

Aumasson and Bernstein, *SipHash: a fast short-input PRF*, INDOCRYPT 2012,
https://cr.yp.to/siphash/siphash-20120918.pdf.
"""

import random

import pytest

from claasp import invert_primitive
from claasp.primitives import SipHashPermutation

MASK = (1 << 64) - 1


def _rotate_left(value, amount):
    return ((value << amount) | (value >> (64 - amount))) & MASK


def _reference(state, rounds):
    v0, v1, v2, v3 = ((state >> (64 * (3 - index))) & MASK for index in range(4))
    for _ in range(rounds):
        v0 = (v0 + v1) & MASK
        v1 = _rotate_left(v1, 13) ^ v0
        v0 = _rotate_left(v0, 32)
        v2 = (v2 + v3) & MASK
        v3 = _rotate_left(v3, 16) ^ v2
        v0 = (v0 + v3) & MASK
        v3 = _rotate_left(v3, 21) ^ v0
        v2 = (v2 + v1) & MASK
        v1 = _rotate_left(v1, 17) ^ v2
        v2 = _rotate_left(v2, 32)
    return (v0 << 192) | (v1 << 128) | (v2 << 64) | v3


@pytest.mark.parametrize("rounds", (1, 2))
def test_siprounds_match_reference_and_invert(rounds):
    primitive = SipHashPermutation(number_of_rounds=rounds)
    inverse = invert_primitive(primitive).primitive
    rng = random.Random(20261224)
    for state in (0, 1, (1 << 256) - 1, rng.getrandbits(256), rng.getrandbits(256)):
        expected = _reference(state, rounds)
        assert primitive.evaluate(state) == expected
        assert inverse.evaluate(expected) == state
    assert len(primitive.graph.round_output_boundaries) == rounds


@pytest.mark.parametrize("rounds", (0, -1, True, 1.5))
def test_rejects_invalid_round_counts(rounds):
    with pytest.raises(ValueError, match="positive integer"):
        SipHashPermutation(number_of_rounds=rounds)
