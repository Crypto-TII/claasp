from collections import Counter

import pytest

from claasp.semantics.cryptanalysis import (
    BoomerangConnectivity,
    BoomerangSwitchTable,
    SBoxBoomerangSemantics,
    XorDifference,
)

_TABLE = (0, 5, 3, 2, 6, 1, 4, 7)


def _quartets(table):
    """Enumerate every local quartet from the four-execution definition."""
    size = len(table)
    inverse = {value: source for source, value in enumerate(table)}
    for upper_input in range(size):
        for lower_output in range(size):
            for x0 in range(size):
                x1 = x0 ^ upper_input
                x2 = inverse[table[x0] ^ lower_output]
                x3 = inverse[table[x1] ^ lower_output]
                if x2 ^ x3 == upper_input:
                    yield upper_input, table[x0] ^ table[x1], x0 ^ x2, lower_output


def test_all_switch_tables_match_the_four_execution_definition():
    semantics = SBoxBoomerangSemantics(_TABLE)
    projections = {
        "bct": lambda q: (q[0], q[3]),
        "ubct": lambda q: (q[0], q[1], q[3]),
        "lbct": lambda q: (q[0], q[2], q[3]),
        "ebct": lambda q: q,
    }
    for table, project in projections.items():
        expected = Counter(project(quartet) for quartet in _quartets(_TABLE))
        assert semantics.switch_counts(table) == dict(expected)
        for key, count in expected.items():
            options = {}
            if BoomerangSwitchTable(table).retains_upper_output:
                options["upper_output_difference"] = key[1]
            if BoomerangSwitchTable(table).retains_lower_input:
                options["lower_input_difference"] = key[-2]
            entry = semantics.connectivity(key[0], key[-1], **options)
            assert (entry.count, entry.table.value) == (count, table)


def test_extended_entries_refine_the_bct_and_reject_invalid_input():
    semantics = SBoxBoomerangSemantics(_TABLE)
    bct = semantics.connectivity(1, 1).count
    refined = sum(semantics.connectivity(1, 1, upper_output_difference=u).count for u in range(8))
    assert refined == bct
    assert semantics.connectivity(1, 1, upper_output_difference=0).count == 0
    with pytest.raises(ValueError, match="fit the S-box width"):
        semantics.connectivity(1, 1, lower_input_difference=8)
    with pytest.raises(ValueError):
        semantics.switch_counts("xbct")
    difference = XorDifference(1, 3)
    narrow = XorDifference(1, 2)
    with pytest.raises(ValueError, match="equal widths"):
        BoomerangConnectivity(difference, difference, 1, upper_output_difference=narrow)
    entry = BoomerangConnectivity(
        XorDifference(1, 3),
        XorDifference(1, 3),
        0,
        lower_input_difference=XorDifference(1, 3),
    )
    assert (entry.table, entry.is_possible, entry.weight) == (
        BoomerangSwitchTable.LBCT,
        False,
        float("inf"),
    )
