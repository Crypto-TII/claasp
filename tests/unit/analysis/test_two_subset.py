"""Two-subset tables cross-checked using independent direct ANF coefficients."""

from types import SimpleNamespace

import pytest

from claasp.analysis import TwoSubsetDivisionProperty, two_subset_transition_table
from claasp.drivers.solvers import MILPStatus
from claasp.primitives import Present
from claasp.primitives.block_ciphers.ublock.primitive import SBOX


def _direct_relation(table, output_width):
    relation = set()
    for u in range(len(table)):
        reachable = []
        for v in range(1 << output_width):
            for w in range(len(table)):
                if w & u != u:
                    continue
                coefficient = (
                    sum(int(table[x] & v == v) for x in range(len(table)) if x & w == x) % 2
                )
                if coefficient:
                    reachable.append(v)
                    break
        for v in reachable:
            if not any(other != v and other & v == other for other in reachable):
                relation.add((u, v))
    return relation


@pytest.mark.parametrize(
    "table,width",
    [
        (tuple(SBOX), 4),
        ((0, 1, 2, 3), 2),
        ((0, 1, 1, 0), 1),
        ((0, 1, 1, 2, 1, 2, 2, 3), 2),
        ((0, 0, 0, 0), 2),
    ],
)
def test_two_subset_table_matches_direct_coefficients(table, width):
    assert two_subset_transition_table(table, width) == _direct_relation(table, width)


def test_original_ublock_and_full_adder_transition_counts():
    assert len(two_subset_transition_table(SBOX)) == 42
    # Full adder: output order is (sum, carry).
    full_adder = tuple(((x.bit_count() & 1) << 1) | (x.bit_count() >= 2) for x in range(8))
    assert len(two_subset_transition_table(full_adder, 2)) == 11


def test_empty_cube_is_not_mistaken_for_an_integral_distinguisher():
    with pytest.raises(ValueError, match="at least one active bit"):
        TwoSubsetDivisionProperty(Present(number_of_rounds=1)).milp_model([])


def test_unknown_solver_status_does_not_certify_balance():
    class Unknown:
        def solve(self, model):
            return SimpleNamespace(status=MILPStatus.UNKNOWN)

    with pytest.raises(RuntimeError, match="unknown"):
        TwoSubsetDivisionProperty(Present(number_of_rounds=1)).is_balanced_over_cube_scan(
            [0], [0], solver=Unknown()
        )


def test_scan_compiles_once_and_fixes_each_requested_target():
    models = []

    class Feasible:
        def solve(self, model):
            models.append(model)
            return SimpleNamespace(status=MILPStatus.FEASIBLE)

    analysis = TwoSubsetDivisionProperty(Present(number_of_rounds=1))
    assert analysis.is_balanced_over_cube_scan([0, 3], [0, 1], solver=Feasible()) == {
        0: False,
        3: False,
    }
    assert models[0].variables is models[1].variables
    assert models[0].constraints != models[1].constraints


def test_modular_key_injection_is_not_silently_dropped():
    from claasp.primitives import HIGHT

    with pytest.raises(ValueError, match="only for XOR"):
        TwoSubsetDivisionProperty(HIGHT(number_of_rounds=2), key_schedule="removed")
    assert (
        TwoSubsetDivisionProperty(
            HIGHT(number_of_rounds=2), key_schedule="independent"
        ).key_schedule
        == "independent"
    )


def _gf2_rank(vectors):
    rank, rows = 0, list(vectors)
    while rows:
        pivot = rows.pop()
        if pivot:
            rank += 1
            top = pivot.bit_length() - 1
            rows = [row ^ pivot if row >> top & 1 else row for row in rows]
    return rank


def _cut_value(cut, a, b):
    a_plus, a_minus, b_plus, b_minus, _ = cut
    return (
        sum(a >> k & 1 for k in a_plus)
        - sum(a >> k & 1 for k in a_minus)
        + sum(b >> k & 1 for k in b_plus)
        - sum(b >> k & 1 for k in b_minus)
    )


@pytest.mark.parametrize(
    "matrix",
    [
        [[1, 1, 0, 1, 0], [0, 1, 1, 0, 1], [1, 0, 1, 1, 0], [0, 1, 0, 1, 1], [1, 0, 1, 0, 1]],
        [[1, 1, 0, 0, 0], [1, 1, 0, 0, 0], [0, 0, 1, 1, 0], [0, 1, 0, 1, 1], [1, 0, 1, 0, 1]],
    ],
    ids=["invertible", "singular"],
)
def test_zhang_rijmen_cuts_agree_with_the_submatrix_rank(matrix):
    from claasp.analysis.two_subset import _mask_positions, _zhang_rijmen_cuts

    rows = tuple(sum(entry << i for i, entry in enumerate(row)) for row in matrix)
    columns = tuple(sum(matrix[j][i] << j for j in range(5)) for i in range(5))
    steps = [(a, b) for a in range(32) for b in range(32)]
    valid = {
        (a, b)
        for a, b in steps
        if a.bit_count() == b.bit_count()
        and _gf2_rank(rows[j] & a for j in _mask_positions(b)) == b.bit_count()
    }
    for a, b in steps:
        cuts = _zhang_rijmen_cuts(a, b, rows, columns)
        assert (cuts == []) == ((a, b) in valid)
        for cut in cuts:
            assert _cut_value(cut, a, b) < cut[-1]
            assert all(_cut_value(cut, *step) >= cut[-1] for step in valid)


def test_exact_linear_layers_require_a_boolean_option_and_an_spn():
    from claasp.primitives import Simon

    present = Present(number_of_rounds=1)
    with pytest.raises(TypeError, match="bool"):
        TwoSubsetDivisionProperty(present, exact_linear_layers=1)
    simon = Simon(number_of_rounds=2)
    with pytest.raises(ValueError):
        TwoSubsetDivisionProperty(simon, exact_linear_layers=True)
    analysis = Present(number_of_rounds=1).analysis.two_subset_division_property(
        exact_linear_layers=True
    )
    assert analysis.exact_linear_layers
    assert analysis.milp_model([0]).constraints


def test_exact_linear_layers_cut_a_singular_step_and_solve_again():
    from claasp.analysis.two_subset import _ExactLinearLayers

    analysis = TwoSubsetDivisionProperty(Present(number_of_rounds=1), exact_linear_layers=True)
    model, _, wires = analysis._compile((0,), output_bit=0, variable_input="plaintext")
    checker = _ExactLinearLayers(analysis.primitive, analysis._spn_structure, wires)
    (a_variables, b_variables, _), *_ = checker.layers
    singular = {variable.name: 0 for variable in model.variables}
    singular.update(dict.fromkeys(a_variables[:2] + b_variables[:1], 1))
    exact = {variable.name: 0 for variable in model.variables}
    models = []

    class Scripted:
        def solve(self, query):
            models.append(query)
            if len(models) == 1:
                return SimpleNamespace(status=MILPStatus.OPTIMAL, assignment=singular)
            if len(models) == 2:
                return SimpleNamespace(status=MILPStatus.OPTIMAL, assignment=exact)
            return SimpleNamespace(status=MILPStatus.INFEASIBLE, assignment=None)

    assert analysis.is_balanced_over_cube_scan([0, 1], [0], solver=Scripted()) == {
        0: False,
        1: True,
    }
    cut_names = [c.name for c in models[1].constraints if c.name.startswith("zhang_rijmen")]
    assert cut_names
    assert not models[1].is_feasible(singular)
    assert len(models[2].constraints) == len(models[1].constraints)


def test_exact_linear_layers_need_a_witness_to_check():
    class Witnessless:
        def solve(self, query):
            return SimpleNamespace(status=MILPStatus.FEASIBLE, assignment=None)

    analysis = TwoSubsetDivisionProperty(Present(number_of_rounds=1), exact_linear_layers=True)
    solver = Witnessless()
    with pytest.raises(RuntimeError, match="no witness"):
        analysis.is_balanced_over_cube_scan([0], [0], solver=solver)


@pytest.mark.parametrize("name", ["VariableRotate", "VariableShift", "IDEAMultiply"])
def test_components_without_a_two_subset_rule_are_rejected(name):
    import claasp.primitives as primitives

    analysis = TwoSubsetDivisionProperty(getattr(primitives, name)())
    variable_input = next(iter(analysis.primitive.graph.input_arrays))
    with pytest.raises(NotImplementedError, match="no two-subset division rule"):
        analysis.milp_model([0], variable_input=variable_input)
