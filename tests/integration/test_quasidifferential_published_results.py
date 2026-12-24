"""Quasidifferential trails reproduced from Beyne and Rijmen, CRYPTO 2022.

Beyne, Rijmen, "Differential Cryptanalysis in the Fixed-Key Model", CRYPTO 2022
(https://eprint.iacr.org/2022/837). The paper assumes independent round keys and
numbers them from 1, so its k_i is the input ``round_key_{i-1}`` of a primitive
without its key schedule. Key masks are the integer value of the round-key mask,
and the weight of a trail is -log2 of its absolute correlation. Every case runs
on both quasidifferential backends and takes at most a few seconds.
"""

import shutil
from fractions import Fraction

import pytest

from claasp.primitives import Simon, Speck
from claasp.transformations import remove_key_schedule

pytestmark = pytest.mark.external

_EXECUTABLES = {"sat": "kissat", "smt": "z3"}


@pytest.fixture(params=sorted(_EXECUTABLES))
def backend(request):
    if shutil.which(_EXECUTABLES[request.param]) is None:
        pytest.skip(f"{_EXECUTABLES[request.param]} is not on PATH")
    return request.param


# Section 8.1, Table 6 and Fig. 5: the first two rounds of the 7-round Speck64
# characteristic of Ankele and Kolbl, as (left right) differences before the
# first round and after each round. It weighs 9 there; no trail weighs 10, and
# one weighs 11, with the mask 18000000 on k1 and a positive sign.
SPECK64_2_ROUNDS = (0x4000409210420040, 0x8202000000120200, 0x0090000000001000)

# Section 8.2, Table 7 row i and Table 18: the 6-round characteristic 0211 0a04 ->
# 850a 9520 of Speck32 (rounds 2 to 8 of the CT-RSA 2014 trail of Biryukov and
# Velichkov). Two trails weigh 15, with the masks 0003 and 0180 on k5 and
# positive signs, and two weigh 17, one of them with the mask 0183 on k5.
SPECK32_6_ROUNDS = (
    0x02110A04,
    0x28000010,
    0x00400000,
    0x80008000,
    0x81008102,
    0x8000840A,
    0x850A9520,
)


def _speck_without_key_schedule(states, block_bit_size, key_bit_size):
    primitive = remove_key_schedule(
        Speck(
            block_bit_size=block_bit_size,
            key_bit_size=key_bit_size,
            number_of_rounds=len(states) - 1,
        )
    ).primitive
    half = block_bit_size // 2
    differences = {"plaintext": states[0]}
    for number, state in enumerate(states[1:]):
        differences[f"xor_{number}_2"] = state >> half
        differences[f"xor_{number}_4"] = state & ((1 << half) - 1)
    return primitive, differences


def _nonzero_key_masks(trail):
    return {name: mask for name, mask in trail.input_masks.items() if mask}


def test_speck64_reproduces_the_trail_of_fig_5(backend):
    primitive, differences = _speck_without_key_schedule(SPECK64_2_ROUNDS, 64, 128)
    result = primitive.analysis.enumerate_xor_quasidifferential_trails(
        backend=backend, fixed_differences=differences, maximum_weight=11, nonzero_input=False
    )
    trails = sorted(result.trails, key=lambda trail: trail.weight)
    assert result.complete
    assert [trail.weight for trail in trails] == [9, 11]
    assert _nonzero_key_masks(trails[0]) == {}
    assert _nonzero_key_masks(trails[1]) == {"round_key_0": 0x18000000}
    assert trails[1].coefficient == Fraction(1, 2**11)


def test_speck32_reproduces_the_trails_of_table_7(backend):
    primitive, differences = _speck_without_key_schedule(SPECK32_6_ROUNDS, 32, 64)
    result = primitive.analysis.enumerate_xor_quasidifferential_trails(
        backend=backend, fixed_differences=differences, maximum_weight=17, nonzero_input=False
    )
    by_weight: dict[float, list] = {}
    for trail in result.trails:
        by_weight.setdefault(trail.weight, []).append(trail)
    assert result.complete
    assert {weight: len(trails) for weight, trails in by_weight.items()} == {13: 1, 15: 2, 17: 2}
    assert _nonzero_key_masks(by_weight[13][0]) == {}
    assert sorted(_nonzero_key_masks(trail)["round_key_4"] for trail in by_weight[15]) == [
        0x0003,
        0x0180,
    ]
    assert {"round_key_4": 0x0183} in [_nonzero_key_masks(trail) for trail in by_weight[17]]
    assert all(trail.coefficient > 0 for weight in (13, 15) for trail in by_weight[weight])


@pytest.mark.parametrize("k5", [0x0000, 0x0001, 0x0080, 0x0081], ids=lambda k5: f"k5={k5:#06x}")
def test_speck32_fixed_key_probability_matches_table_7(k5):
    # (1 + (-1)^(0003 . k5) / 4) (1 + (-1)^(0180 . k5) / 4) 2^-13, up to the
    # trail of weight 17 with mask 0102 that the paper leaves out: it adds
    # (-1)^(0102 . k5) 2^-17 to the published value.
    primitive, differences = _speck_without_key_schedule(SPECK32_6_ROUNDS, 32, 64)
    key = {name: 0 for name in primitive.graph.secret_inputs}
    key["round_key_4"] = k5

    result = primitive.analysis.quasidifferential().estimate_fixed_key_probability(
        SPECK32_6_ROUNDS[0],
        SPECK32_6_ROUNDS[-1],
        key,
        backend="sat" if shutil.which("kissat") else "smt",
        fixed_differences=differences,
        maximum_weight=17,
    )

    def sign(mask):
        return -1 if (mask & k5).bit_count() & 1 else 1

    paper = (1 + Fraction(sign(0x0003), 4)) * (1 + Fraction(sign(0x0180), 4)) * Fraction(1, 2**13)
    assert result.signed_sum - paper == sign(0x0102) * Fraction(1, 2**17)
    assert not result.complete


# Appendix E, Table 24: a 6-round characteristic of Simon32, given as the
# differences (a_i, b_i, c_i) of the bitwise-and of round i, with a_i = L <<< 1
# and b_i = L <<< 8. Its average probability is 2^-21 exactly, and 2^-23 if the
# two operands of the bitwise-and are taken as independent.
SIMON32_6_ROUNDS_AND_DIFFERENCES = (
    (0x0001, 0x0080, 0x0001),
    (0x0000, 0x0000, 0x0000),
    (0x0001, 0x0080, 0x0080),
    (0x0104, 0x8200, 0x0004),
    (0x0419, 0x0C82, 0x0018),
    (0x1150, 0xA808, 0x0100),
)


def _rotate_left(word, amount):
    return ((word << amount) | (word >> (16 - amount))) & 0xFFFF


def _simon32_lefts(and_differences):
    # A round maps (L, R) to (R ^ (L <<< 1 & L <<< 8) ^ (L <<< 2) ^ k, L).
    lefts = [_rotate_left(a, 15) for a, _, _ in and_differences]
    lefts.append(and_differences[-1][2] ^ lefts[-2] ^ _rotate_left(lefts[-1], 2))
    first_right = lefts[1] ^ and_differences[0][2] ^ _rotate_left(lefts[0], 2)
    return lefts, first_right


def test_simon32_average_probability_matches_appendix_e(backend):
    lefts, first_right = _simon32_lefts(SIMON32_6_ROUNDS_AND_DIFFERENCES)
    primitive = remove_key_schedule(Simon(number_of_rounds=6)).primitive
    keys = {name: 0 for name in primitive.graph.secret_inputs}
    differences = {"plaintext": (lefts[0] << 16) | first_right, **keys}
    differences.update({f"round_{number}_xor": left for number, left in enumerate(lefts[1:])})
    result = primitive.analysis.enumerate_xor_quasidifferential_trails(
        backend=backend,
        fixed_differences=differences,
        fixed_masks=keys,
        output_difference=(lefts[-1] << 16) | lefts[-2],
        nonzero_input=False,
    )
    assert result.complete
    assert sum(trail.coefficient for trail in result.trails) == Fraction(1, 2**21)


def test_simon32_round_lists_every_split_of_the_and_input_masks(backend):
    # Appendix E, round 6 of the characteristic of Table 24: the bitwise-and
    # reads two rotations of one word, so four trails differ only in how the
    # mask of that word splits between the two reads. Together they give the
    # exact 2^-6 of the round, not the 2^-8 of a single trail.
    analysis = Simon(number_of_rounds=1).analysis
    result = analysis.enumerate_xor_quasidifferential_trails(
        backend=backend,
        fixed_differences={"plaintext": 0x08A80000},
        output_difference=0x23A008A8,
        nonzero_input=False,
    )
    assert result.complete
    assert len(result.trails) == 4
    assert sum(trail.coefficient for trail in result.trails) == Fraction(1, 2**6)


# Section 8.2, Table 7 row iii and Table 19: the second dominant characteristic,
# of average probability 2^-27, of the 8-round Speck32 differential 1488 1008 ->
# 850a 9520. Its deterministic trails give probability 2^-24 when 0600 . k2 = 0,
# 1800 . k3 = 1 and 0a00 . k2 = 0, and zero for the other 7/8 of the keys.
SPECK32_8_ROUNDS = (
    0x14881008,
    0x00214001,
    0x0E010E04,
    0x38000010,
    0x00400000,
    0x80008000,
    0x81008102,
    0x8000840A,
    0x850A9520,
)


def _span(equations):
    """Return the set of every GF(2) combination of ``(mask, value)`` equations."""
    combinations = {(0, 0)}
    for mask, value in equations:
        combinations |= {(m ^ mask, v ^ value) for m, v in combinations}
    return combinations


def test_speck32_trail_basis_reproduces_the_weak_key_conditions_of_table_7(backend):
    primitive, differences = _speck_without_key_schedule(SPECK32_8_ROUNDS, 32, 64)
    secret = tuple(primitive.graph.secret_inputs)
    basis = primitive.analysis.find_deterministic_xor_quasidifferential_trail_basis(
        27, backend=backend, fixed_differences={**differences, **dict.fromkeys(secret, 0)}
    )

    def packed(round_key_masks):
        # Round key k_i is the input round_key_{i-1}; the first one is most significant.
        return sum(
            mask << (16 * (len(secret) - number)) for number, mask in round_key_masks.items()
        )

    published = ((packed({2: 0x0600}), 0), (packed({3: 0x1800}), 1), (packed({2: 0x0A00}), 0))
    assert (basis.dimension, basis.key_rank) == (3, 3)
    assert _span(basis.key_equations) == _span(published)
    assert basis.weak_key_fraction == Fraction(1, 8)
    assert basis.probability_in_class == Fraction(1, 2**24)


# Beyne, Neyt, Sajjad, "Differential Cryptanalysis of ARADI", ToSC 2026(3),
# Example 2: the 2-round ARADI differential below, with its real key schedule,
# has two characteristics: one of weight 8 and two deterministic trails, one of
# weight 12 and eight. Its probability is 2^-7 + 2^-9 for 1/8 of the keys, 2^-7
# for 3/8 and 0 for the other half. The S-box realization keeps the S-box QDT:
# bit-level AND gates split deterministic trails into cancelling pairs.
@pytest.mark.extended
def test_aradi_weak_key_classes_match_example_2_of_beyne_neyt_sajjad():
    from claasp.primitives import AradiSBox

    analysis = AradiSBox(number_of_rounds=2).analysis.quasidifferential()
    result = analysis.estimate_fixed_key_probability_distribution(
        0x00000000800010000000000080001000,
        0x82801140000000000080104000000000,
        maximum_weight=12,
        backend="sat" if shutil.which("kissat") else "smt",
    )
    assert sorted((basis.weight, basis.dimension, basis.key_rank) for basis in result.bases) == [
        (8, 1, 1),
        (12, 3, 3),
    ]
    assert result.distribution == {
        Fraction(0): Fraction(1, 2),
        Fraction(1, 2**7): Fraction(3, 8),
        Fraction(1, 2**7) + Fraction(1, 2**9): Fraction(1, 8),
    }
