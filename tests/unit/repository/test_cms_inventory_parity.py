"""Translate legacy CMS dispatch/bound checks into shared-model invariants."""

import re

from claasp.primitives import Speck
from claasp.representations.constraints.cp import WordXorDifferentialCPModel


def test_full_speck_differential_dispatch_and_explicit_bound():
    primitive = Speck(number_of_rounds=22)
    options = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}
    loose = WordXorDifferentialCPModel(primitive, maximum_weight=330, **options).cp_model()
    bounded = WordXorDifferentialCPModel(primitive, maximum_weight=1, **options).cp_model()
    weighted = set(re.findall(r"weight_(modular_add_\d+_\d+)_", loose.constraints[-1]))
    # 22 data-path additions plus the 21 key-schedule additions of the generic graph
    assert len(weighted) == 43

    def relation(query):
        # the weight counter is sized to the bound; every other variable is shared
        return [line for line in query.declarations if "__weight_counter_" not in line]

    assert relation(loose) == relation(bounded)
    assert loose.constraints[-1].endswith("<= 330;")
    assert bounded.constraints[-1].endswith("<= 1;")
