"""Legacy CP table activity result, without Sage or a solver."""

import hashlib
from math import log2

import pytest

from claasp.primitives import AES
from claasp.semantics.cryptanalysis import (
    branch_number_activity_table,
    legacy_wordwise_active_sbox_evidence,
    possible_active_sbox_counts,
)


def test_legacy_aes_mix_column_branch_table_matches_every_fixed_row():
    rows = branch_number_activity_table(4, 4, 5)
    assert len(rows) == 94
    entries = bytes(value for row in rows for value in row)
    assert len(entries) == 752
    assert hashlib.sha256(entries).hexdigest() == (
        "9aaf53c337a4130d5858b93e1001988e75b586e928f1593c21750e9bd383ece3"
    )


def test_activity_table_does_not_silently_assume_mds():
    assert len(branch_number_activity_table(4, 4, 3)) == 220
    with pytest.raises(ValueError, match="16"):
        branch_number_activity_table(9, 9, 5)
    with pytest.raises(ValueError, match="combined"):
        branch_number_activity_table(2, 2, 5)


def test_legacy_midori_weight_nine_active_sbox_counts():
    # Midori's Sb0, also used by the legacy default 64-bit configuration.
    table = (12, 10, 13, 3, 14, 11, 15, 7, 8, 9, 1, 5, 0, 2, 4, 6)
    assert possible_active_sbox_counts([table], 9) == {3, 4}
    assert possible_active_sbox_counts([table], 0) == {0}


def _gf256_multiply(left, right):
    result = 0
    for _ in range(8):
        if right & 1:
            result ^= left
        left = ((left << 1) ^ (0x11B if left & 0x80 else 0)) & 0xFF
        right >>= 1
    return result


def _aes_two_round_evidence(table):
    """Derive the legacy two-step AES results by exact DDT/MixColumns enumeration.

    AES's branch number forces at least five active S-boxes over two rounds.
    For every minimum three-to-two column activity pattern, enumeration over
    the inverse MixColumns coefficients counts the weight-30 characteristics.
    """

    ddt = [[0] * 256 for _ in range(256)]
    for source in range(256):
        for alpha in range(256):
            ddt[alpha][table[source] ^ table[source ^ alpha]] += 1
    maximum = max(max(row) for row in ddt[1:])
    input_choices = [
        sum(ddt[alpha][beta] == maximum for alpha in range(1, 256)) for beta in range(256)
    ]
    output_choices = [sum(count == maximum for count in ddt[alpha]) for alpha in range(256)]
    products = {
        coefficient: tuple(_gf256_multiply(value, coefficient) for value in range(256))
        for coefficient in (9, 11, 13, 14)
    }
    inverse = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))
    pattern_counts = [0, 0, 0, 0]
    for third in range(1, 256):
        for fourth in range(1, 256):
            column = tuple(products[row[2]][third] ^ products[row[3]][fourth] for row in inverse)
            zero_positions = [index for index, value in enumerate(column) if value == 0]
            if len(zero_positions) != 1:
                continue
            ways = output_choices[third] * output_choices[fourth]
            for value in column:
                if value:
                    ways *= input_choices[value]
            pattern_counts[zero_positions[0]] += ways
    return {
        "minimum_weight": int(5 * -log2(maximum / 256)),
        "trails_per_minimum_activity_pattern": tuple(pattern_counts),
        "full_activity_weight": int(32 * -log2(ddt[0xFF][0xFF] / 256)),
    }


def test_legacy_two_step_aes_differential_results_are_derived_exactly():
    primitive = AES(number_of_rounds=1)
    table = next(
        component.table
        for component in primitive.graph.components
        if hasattr(component, "table") and len(component.table) == 256
    )

    evidence = _aes_two_round_evidence(tuple(table))

    assert evidence["minimum_weight"] == 30
    assert evidence["trails_per_minimum_activity_pattern"] == (255, 255, 255, 255)
    assert evidence["full_activity_weight"] == 224


def test_wordwise_active_sbox_evidence_keeps_lower_bounds_distinct_from_exact_values():
    evidence = legacy_wordwise_active_sbox_evidence()

    assert evidence.aes_exact == (1, 5, 9, 25)
    assert evidence.ublock_decomposed_lower_bounds == (1, 6)
    assert evidence.ublock_consolidated_lower_bounds == (1, 8, 9)
    assert evidence.ublock_published_exact == (1, 8, 13)
    assert evidence.claim_kind == "mixed-exact-and-lower-bound"


def test_probability_one_active_transitions_need_an_explicit_bound():
    with pytest.raises(ValueError, match="maximum_active"):
        possible_active_sbox_counts([(0, 1)], 0)
    assert possible_active_sbox_counts([(0, 1)], 0, maximum_active=3) == {0, 1, 2, 3}
    assert possible_active_sbox_counts([(0, 1)], 1, maximum_active=3) == set()


@pytest.mark.parametrize("weight", [-1, True, 1.5])
def test_invalid_activity_weight(weight):
    with pytest.raises(ValueError, match="weight"):
        possible_active_sbox_counts([], weight)
