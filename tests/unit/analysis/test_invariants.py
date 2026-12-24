"""Round-constant invariant resistance on published SPNs and small hand-built ones."""

from io import StringIO

import pytest

from claasp import PrimitiveBuilder, UnitArrayType
from claasp.analysis import (
    CosetCheckStatus,
    InvariantResistanceVerdict,
    verify_round_constant_invariant_resistance,
)
from claasp.analysis.invariants import (
    _has_linear_invariant,
    _invariant_closure,
    _layer_coset_check,
    _projection,
    _reduced_echelon,
)
from claasp.components import BitVectorSBox, Constant, Identity, Xor
from claasp.primitives import Keccak, Midori, Present, Skinny
from claasp.unit_types import Bit

PRESENT_SBOX = (12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2)
IDENTITY_SBOX = tuple(range(16))
# keeps the top bit, so it has the linear invariant x_0, yet its images meet both cosets of Z below
COSET_SBOX = (0, 5, 7, 2, 1, 6, 4, 3, 15, 13, 14, 10, 11, 8, 12, 9)
ROTATION = (1, 2, 3, 0)
OPTIONS = {"max_codimension": 24, "max_samples_factor": 40, "exhaustive_limit": 2**24, "seed": 0}


def _spn(tables, constants, mappings=None):
    """4-bit rounds ``x <- P(S(x)) + k + c_r`` with one shared 4-bit key."""
    bits = UnitArrayType(Bit(), (4,))
    builder = PrimitiveBuilder("toy_spn", {"plaintext": bits, "key": bits})
    state, key = builder.input("plaintext"), builder.input("key")
    for table, constant, mapping in zip(tables, constants, mappings or [ROTATION] * len(tables)):
        builder.add_round()
        state = builder.add_component(BitVectorSBox(state, table))
        state = builder.add_component(Identity(state[mapping]))
        state = builder.add_component(Xor((state, key)))
        value = tuple((constant >> (3 - i)) & 1 for i in range(4))
        state = builder.add_component(Xor((state, builder.add_component(Constant(bits, value)))))
    return builder.build(state)


def test_skinny_64_64_matches_bclr17():
    result = verify_round_constant_invariant_resistance(Skinny())
    assert result.verdict is InvariantResistanceVerdict.PROVEN_DIMENSION_CRITERION
    assert (result.closure_dimension, result.state_size) == (64, 64)
    # 31 transitions, 16 distinct key contributions
    assert len(result.closure_dimension_per_transition) == 15
    assert result.closure_dimension_per_transition[4] == ((20, 21), 64)
    assert result.coset_check is None
    assert result.is_proven


def test_midori_64_matches_bclr17():
    result = verify_round_constant_invariant_resistance(Midori())
    assert result.closure_dimension == 16
    assert len(result.closure_dimension_per_transition) == 13  # 15 transitions, 2 key contributions
    assert result.linear_invariant_in_every_layer is False
    assert result.verdict is InvariantResistanceVerdict.NOT_PROVEN
    assert result.coset_check is not None
    assert result.coset_check.status is CosetCheckStatus.SKIPPED
    assert (result.coset_check.codimension, result.coset_check.samples) == (52, 0)


@pytest.mark.extended
def test_keccak_f_100_is_proven_by_the_coset_check():
    result = verify_round_constant_invariant_resistance(Keccak(word_size=4, number_of_rounds=16))
    assert result.closure_dimension == 82
    assert result.coset_check is not None
    assert (result.coset_check.codimension, result.coset_check.status) == (
        20,
        CosetCheckStatus.PROVEN,
    )
    assert result.verdict is InvariantResistanceVerdict.PROVEN_COSET_CHECK


@pytest.mark.parametrize(
    "first_table,linear_everywhere,verdict",
    [
        (PRESENT_SBOX, False, InvariantResistanceVerdict.PROVEN_DIMENSION_CRITERION),
        (IDENTITY_SBOX, True, InvariantResistanceVerdict.NOT_PROVEN),
    ],
)
def test_dimension_criterion_needs_one_layer_without_linear_invariant(
    first_table, linear_everywhere, verdict
):
    # c_0 + c_1 = 0011: its orbit under the rotation spans the even-weight vectors
    result = verify_round_constant_invariant_resistance(
        _spn([first_table, IDENTITY_SBOX, IDENTITY_SBOX], (0, 3, 0))
    )
    assert result.closure_dimension == 3
    assert result.closure_dimension_per_transition == (((1, 2), 3),)
    assert result.linear_invariant_in_every_layer is linear_everywhere
    assert result.verdict is verdict


def test_coset_check_tries_every_distinct_layer_until_one_succeeds():
    result = verify_round_constant_invariant_resistance(
        _spn([IDENTITY_SBOX, COSET_SBOX, COSET_SBOX], (0, 1, 0))
    )
    assert result.closure_dimension == 4
    assert result.linear_invariant_in_every_layer
    check = result.coset_check
    assert check is not None
    assert (check.status, check.codimension, check.cosets_hit, check.round_number) == (
        CosetCheckStatus.PROVEN,
        1,
        2,
        1,
    )
    assert result.verdict is InvariantResistanceVerdict.PROVEN_COSET_CHECK


@pytest.mark.parametrize(
    "options,expected",
    [
        ({}, (CosetCheckStatus.NOT_PROVEN, 1, 0)),  # every point of Z was evaluated
        ({"exhaustive_limit": 0}, (CosetCheckStatus.INCOMPLETE, 1, 0)),
        (
            {"exhaustive_limit": 0, "max_samples_factor": 0},
            (CosetCheckStatus.INCOMPLETE, None, None),
        ),
        ({"max_codimension": 1}, (CosetCheckStatus.SKIPPED, None, None)),
    ],
)
def test_coset_check_status_tells_whether_a_larger_budget_can_help(options, expected):
    result = verify_round_constant_invariant_resistance(
        _spn([IDENTITY_SBOX] * 3, (0, 3, 0)), **options
    )
    check = result.coset_check
    assert check is not None
    assert check.codimension == 2
    observed = (check.status, check.cosets_hit, check.round_number)
    assert observed == expected
    assert result.verdict is InvariantResistanceVerdict.NOT_PROVEN


def test_zero_constant_differences_give_no_proof():
    result = verify_round_constant_invariant_resistance(_spn([PRESENT_SBOX] * 3, (5, 5, 0)))
    assert result.closure_dimension_per_transition == (((1, 2), 0),)
    assert result.closure_dimension == 0
    assert result.coset_check is None
    assert result.verdict is InvariantResistanceVerdict.NOT_PROVEN


def test_transitions_with_another_linear_layer_are_skipped():
    mappings = [(3, 2, 1, 0), ROTATION, ROTATION, ROTATION]
    result = verify_round_constant_invariant_resistance(
        _spn([PRESENT_SBOX] * 4, (0, 0, 5, 0), mappings)
    )
    assert result.transitions_skipped == ((0, 1),)
    assert result.closure_dimension_per_transition == (((2, 3), 2),)  # c_2 + c_1 = 0101


@pytest.mark.parametrize(
    "primitive,match",
    [
        (Present(number_of_rounds=3), "not affine"),
        (_spn([PRESENT_SBOX], (0,)), "at least two rounds"),
        (_spn([PRESENT_SBOX] * 3, (0, 3, 0), [(0, 0, 2, 3)] * 3), "rank 3 < 4"),
    ],
)
def test_unsupported_primitives_are_rejected(primitive, match):
    with pytest.raises(ValueError, match=match):
        verify_round_constant_invariant_resistance(primitive)


@pytest.mark.parametrize(
    "name,value", [("seed", -1), ("max_codimension", 1.5), ("exhaustive_limit", True)]
)
def test_invalid_budgets_are_rejected(name, value):
    primitive = _spn([PRESENT_SBOX] * 3, (0, 3, 0))
    options = {name: value}
    with pytest.raises(ValueError, match=name):
        verify_round_constant_invariant_resistance(primitive, **options)


@pytest.mark.parametrize(
    "table,expected", [(PRESENT_SBOX, False), (IDENTITY_SBOX, True), (COSET_SBOX, True)]
)
def test_linear_invariant_of_an_sbox(table, expected):
    assert _has_linear_invariant(table, 4) is expected


def test_invariant_closure_matches_the_orbit_span():
    rotation = tuple(1 << ((i + 1) % 4) for i in range(4))  # column i: e_i -> e_{i+1}
    for generator, dimension in ((0b0001, 4), (0b1111, 1), (0b0011, 3)):
        basis: dict[int, int] = {}
        _invariant_closure(rotation, basis, generator)
        assert len(basis) == dimension


def test_projection_has_the_subspace_as_kernel():
    basis = _reduced_echelon([0b1100, 0b0110])
    columns = _projection(basis, 4)

    def project(vector):
        value = 0
        for position in range(4):
            if vector >> position & 1:
                value ^= columns[position]
        return value

    span = {0, 0b1100, 0b0110, 0b1010}
    assert {vector for vector in range(16) if project(vector) == 0} == span
    assert {project(vector) for vector in range(16)} == set(range(4))


def test_layer_checks_without_and_with_sampling():
    sboxes = (((0, 1, 2, 3), PRESENT_SBOX),)
    trivial = _layer_coset_check(_reduced_echelon([1, 2, 4, 8]), 4, sboxes, OPTIONS)
    assert (trivial.status, trivial.method, trivial.samples) == ("proven", "trivial", 0)
    zero = _layer_coset_check({}, 4, sboxes, OPTIONS)  # Z = {0}: one point, one coset met
    assert (zero.status, zero.method, zero.cosets_hit, zero.samples) == (
        "not_proven",
        "exhaustive",
        1,
        1,
    )
    basis = _reduced_echelon([0b0011, 0b0110])
    first = _layer_coset_check(basis, 4, sboxes, {**OPTIONS, "exhaustive_limit": 0, "seed": 7})
    assert first == _layer_coset_check(
        basis, 4, sboxes, {**OPTIONS, "exhaustive_limit": 0, "seed": 7}
    )
    assert first.method == "sampling"
    assert first.samples <= 40 * 4


def test_terminal_report_and_facade():
    result = _spn(
        [IDENTITY_SBOX, COSET_SBOX, COSET_SBOX], (0, 1, 0)
    ).analysis.verify_round_constant_invariant_resistance()
    output = StringIO()
    result.to_terminal(file=output)
    text = output.getvalue()
    assert "proven_coset_check" in text
    assert "cosets hit" in text
    assert "1 -> 2" in text


def _apply_sbox_layer(point, sboxes):
    """Reference S-box layer on a bitset (bit p is position p), independent of the coset map."""
    image = point
    for positions, table in sboxes:
        word = 0
        for position in positions:
            word = (word << 1) | (point >> position & 1)
        output = table[word]
        for k, position in enumerate(positions):
            bit = output >> (len(positions) - 1 - k) & 1
            image = image & ~(1 << position) | bit << position
    return image


@pytest.mark.parametrize("generators", [[0b0000_0011], [0b0001_0001, 0b1000_0110]])
def test_enumeration_matches_brute_force_cosets(generators):
    numpy = pytest.importorskip("numpy")
    from claasp.analysis.invariants import _CosetMap, _enumerate

    sboxes = (((0, 1, 2, 3), PRESENT_SBOX), ((4, 5, 6, 7), COSET_SBOX))
    basis = _reduced_echelon(generators)
    columns = _projection(basis, 8)
    points = {0}
    for vector in basis.values():
        points |= {point ^ vector for point in points}
    expected = set()
    for point in points:
        image, coset = _apply_sbox_layer(point, sboxes), 0
        for position in range(8):
            if image >> position & 1:
                coset ^= columns[position]
        expected.add(coset)
    coset_map = _CosetMap(numpy, basis, 8, sboxes)
    hit = numpy.zeros(1 << (8 - len(basis)), dtype=bool)
    assert _enumerate(coset_map, hit) == len(points)
    assert set(numpy.flatnonzero(hit).tolist()) == expected
