from fractions import Fraction
from itertools import product

import pytest

from claasp.primitives import ChaChaPermutation, Present, Speck, ToySpeck
from claasp.representations.constraints.sat._boomerang_switch import _TABLE
from claasp.representations.constraints.sat.boomerang import BoomerangSATModel
from claasp.semantics.cryptanalysis import (
    ModularAddBoomerangAutomaton,
    ModularAddBoomerangSemantics,
)


def _legacy_accepts(width, values):
    state: tuple[bool, ...] = (True, False, False, False)
    halves = 0
    for bit in range(width - 1):
        bits = tuple((value >> bit) & 1 for value in values)
        columns = [next(row[4:8] for row in rows if tuple(row[:4]) == bits) for rows in _TABLE]
        matrix = [[columns[column][row] for column in range(4)] for row in range(4)]
        following = tuple(
            any(matrix[row][column] and state[column] for column in range(4)) for row in range(4)
        )
        if not any(following):
            return False
        half = any(state[j] and not matrix[j][j] for j in range(4))
        halves += half
        if halves > 1 or (
            not half and any(state[j] and (not matrix[j][j] or not following[j]) for j in range(4))
        ):
            return False
        state = following
    return True


@pytest.mark.parametrize("width", [1, 2, 3])
def test_every_small_legacy_switch_has_independently_counted_probability_at_least_half(width):
    exact = ModularAddBoomerangAutomaton(width)
    exhaustive = ModularAddBoomerangSemantics(width)
    accepted = 0
    for differences in product(range(1 << width), repeat=4):
        if not _legacy_accepts(width, differences):
            continue
        entry = exact.connectivity(*differences)
        assert entry.count == exhaustive.connectivity(*differences).count
        assert Fraction(entry.count, 1 << (2 * width)) >= Fraction(1, 2)
        accepted += 1
    assert accepted == {1: 16, 2: 160, 3: 2176}[width]


@pytest.mark.parametrize(
    "primitive,round_number,switches,state_words",
    [
        (ToySpeck(3), 1, 1, 2),
        (Speck(number_of_rounds=8), 4, 1, 2),
        (ChaChaPermutation(number_of_rounds=8, round_mode="half"), 4, 4, 16),
    ],
)
def test_automatic_cuts_cover_original_speck_and_parallel_chacha_experiments(
    primitive, round_number, switches, state_words
):
    model = BoomerangSATModel(primitive, switch_round=round_number)
    assert len(model.switches) == switches
    assert len(model.pre) == len(model.post) == state_words
    assert primitive.graph.secret_inputs == model.upper.graph.secret_inputs
    formula = model.cnf_formula(maximum_weight=2)
    assert formula.constraint_models[-1].component_ids == model.switches


def test_unsupported_or_dependent_middle_components_fail_explicitly():
    with pytest.raises(NotImplementedError, match="Word graph|does not support"):
        BoomerangSATModel(Present(number_of_rounds=2))
    with pytest.raises(ValueError, match="independent"):
        BoomerangSATModel(ToySpeck(3), components=("modular_add_0_1", "modular_add_1_1"))
    with pytest.raises(ValueError, match="not both"):
        BoomerangSATModel(ToySpeck(3), switch_round=1, components="modular_add_1_1")


def test_repeated_formula_build_is_stable_and_unsupported_bounds_are_rejected():
    model = BoomerangSATModel(ToySpeck(3), switch_round=1)
    assert model.cnf_formula(maximum_weight=3) == model.cnf_formula(maximum_weight=3)
    with pytest.raises(ValueError, match="nonnegative integer"):
        model.cnf_formula(maximum_weight=True)


def test_legacy_halving_flag_is_not_an_exact_probability_threshold():
    # The old heuristic accepts this width-four switch despite its exact 1/4
    # probability. Preserve its search set and report the actual local count.
    differences = (4, 0, 1, 4)
    assert _legacy_accepts(4, differences)
    assert ModularAddBoomerangSemantics(4).connectivity(*differences).count == 64
    assert ModularAddBoomerangAutomaton(4).connectivity(*differences).count == 64


def test_outer_search_windows_are_explicit_and_serialized():
    from claasp.analysis.boomerang_search import BoomerangAnalysis
    from claasp.representations.constraints.sat import NWindowSATStrategy

    model = BoomerangAnalysis(
        ToySpeck(3),
        switch_round=1,
        upper_window=NWindowSATStrategy(window_size=1),
        lower_window=NWindowSATStrategy(window_size=2),
    ).model()
    formula = model.cnf_formula()
    assert any("n_window" in label for label in formula.provenance)


def test_sbox_switch_layer_covers_the_state_and_excludes_zero_bct_entries():
    from claasp.primitives import ToySPN1
    from claasp.representations.constraints.sat.boomerang import SBoxBoomerangSATModel
    from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics

    primitive = ToySPN1(number_of_rounds=2)
    model = SBoxBoomerangSATModel(primitive, components=("round_1_sbox_0", "round_1_sbox_1"))
    formula = model.cnf_formula(maximum_weight=3)
    zero = sum(
        1
        for upper in range(8)
        for lower in range(8)
        if (upper, lower) not in SBoxBoomerangSemantics(model._semantics[0].table).switch_counts()
    )
    assert formula.provenance.count("bct_round_1_sbox_0") == zero
    assert "nonzero_boomerang_output" in formula.provenance
    all_false = dict.fromkeys(formula.variables, False)
    with pytest.raises(ValueError, match="invalid boomerang SAT witness"):
        model.decode(all_false)


def test_sbox_switch_layer_rejects_unsupported_selections():
    from claasp.primitives import ToySPN1
    from claasp.representations.constraints.sat.boomerang import (
        SBoxBoomerangSATModel,
        has_sbox_switch_layer,
    )

    primitive = ToySPN1(number_of_rounds=2)
    with pytest.raises(ValueError, match="not both"):
        SBoxBoomerangSATModel(primitive, switch_round=1, components="round_1_sbox_0")
    with pytest.raises(ValueError, match="zero-based round"):
        SBoxBoomerangSATModel(primitive, switch_round=2)
    with pytest.raises(ValueError, match="distinct S-box"):
        SBoxBoomerangSATModel(primitive, components=("missing",))
    with pytest.raises(NotImplementedError, match="bit-vector S-boxes"):
        SBoxBoomerangSATModel(primitive, components=("round_1_key_add",))
    with pytest.raises(NotImplementedError, match="full-state layer"):
        SBoxBoomerangSATModel(primitive, components="round_1_sbox_0")
    model = SBoxBoomerangSATModel(primitive, switch_round=1)
    with pytest.raises(ValueError, match="nonnegative integer"):
        model.cnf_formula(maximum_weight=-1)
    assert has_sbox_switch_layer(primitive, components="round_1_sbox_0")
    assert not has_sbox_switch_layer(primitive, components="round_1_key_add")
    assert not has_sbox_switch_layer(primitive, switch_round=5)
    assert has_sbox_switch_layer(primitive)
