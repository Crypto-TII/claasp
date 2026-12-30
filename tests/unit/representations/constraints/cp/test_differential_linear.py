"""Unit tests for the generic differential-linear MiniZinc model."""

import pytest

from claasp import PrimitiveBuilder, UnitArrayType
from claasp.components import BitwiseAnd, ModularAdd, Rotate, Xor
from claasp.primitives import Speck, ToySpeck
from claasp.representations.constraints.cp import WordDifferentialLinearCPModel
from claasp.representations.constraints.cp.differential_linear import _runs, _value_key
from claasp.unit_types import Word


def _toy_arx(rounds, *, publish=True, combine=ModularAdd):
    """Return a tiny two-word keyed ARX toy for the generic model walk."""

    word = Word(4)
    builder = PrimitiveBuilder(
        "toy_dl", {"plaintext": UnitArrayType(word, (2,)), "key": UnitArrayType(word, (2,))}
    )
    plaintext = builder.input("plaintext")
    keys = [builder.input("key")[index] for index in range(2)]
    state: list = [plaintext[0], plaintext[1]]
    for number in range(rounds):
        builder.add_round()
        rotated = builder.add_component(Rotate(state[0], 1, "right"))
        combined = builder.add_component(combine((rotated, state[1])))
        keyed = builder.add_component(Xor((combined, keys[number % 2])))
        shifted = builder.add_component(Rotate(state[1], 2, "left"))
        mixed = builder.add_component(Xor((shifted, keyed)))
        state = [keyed, mixed]
        if publish:
            builder.set_round_output(*state)
    return builder.build(tuple(state))


def test_speck_model_states_the_published_pieces():
    model = WordDifferentialLinearCPModel(Speck(number_of_rounds=7), split=(2, 2, 3))
    source = model.cp_model().source()
    assert "solve minimize diffLin_complement + differential_weight + 2 * linear_weight;" in source
    assert "constraint diffLin_corr != 0.0;" in source
    assert "predicate linear_modular_addition_bit" in source
    assert source.count("constraint modular_addition(") == 2 * 15
    assert "if diff_" in source
    assert "then -1.0 else 1.0 endif" in source


def test_split_is_validated():
    speck = Speck(number_of_rounds=7)
    with pytest.raises(ValueError, match="three positive round counts"):
        WordDifferentialLinearCPModel(speck, split=(2, 2))
    with pytest.raises(ValueError, match="three positive round counts"):
        WordDifferentialLinearCPModel(speck, split=(2, 0, 5))
    with pytest.raises(ValueError, match="cover the 7 primitive rounds"):
        WordDifferentialLinearCPModel(speck, split=(2, 2, 2))


def test_weight_bounds_are_optional_linear_constraints():
    model = WordDifferentialLinearCPModel(
        ToySpeck(4), split=(2, 1, 1), upper_maximum_weight=3, lower_maximum_weight=4
    )
    source = model.cp_model().source()
    assert "constraint differential_weight <= 3;" in source
    assert "constraint 2 * linear_weight <= 4;" in source


def test_unsupported_component_is_rejected():
    model = WordDifferentialLinearCPModel(_toy_arx(3, combine=BitwiseAnd), split=(1, 1, 1))
    with pytest.raises(NotImplementedError, match="BitwiseAnd"):
        model.cp_model()


def test_unpublished_round_state_is_rejected():
    unpublished = _toy_arx(3, publish=False)
    with pytest.raises(ValueError, match="does not publish its state after round"):
        WordDifferentialLinearCPModel(unpublished, split=(1, 1, 1))


def test_generic_arx_graph_builds_all_three_parts():
    model = WordDifferentialLinearCPModel(_toy_arx(4), split=(1, 2, 1))
    source = model.cp_model().source()
    assert source.count("constraint modular_addition(") == 3
    assert "constraint linear_modular_addition_bit(" in source
    assert "constraint mid_output_mask[0] = (lin_state[0] = 1);" in source


def test_quadratic_flatzinc_rejects_other_solvers():
    model = WordDifferentialLinearCPModel(ToySpeck(4), split=(2, 1, 1))
    with pytest.raises(ValueError, match="Gurobi or SCIP"):
        model.quadratic_flatzinc(solver="gecode")


def test_compilation_failure_is_reported():
    model = WordDifferentialLinearCPModel(ToySpeck(4), split=(2, 1, 1))
    with pytest.raises(RuntimeError, match="MiniZinc compilation failed"):
        model.quadratic_flatzinc(solver="scip", executable="false")


def test_bit_source_helpers_reject_scattered_reads():
    assert [len(run) for run in _runs((("a", 0), ("a", 1), ("b", 0)))] == [2, 1]
    with pytest.raises(NotImplementedError, match="word-aligned"):
        _value_key((("a", 0), ("b", 0)))
    with pytest.raises(NotImplementedError, match="contiguous"):
        _value_key((("a", 0), ("a", 2)))
