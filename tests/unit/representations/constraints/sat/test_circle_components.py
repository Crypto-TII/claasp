"""Direct whole-component support, signs and weights against raw character sums."""

import shutil
from dataclasses import replace
from fractions import Fraction
from math import log2
from random import Random

import pytest

from claasp.drivers.solvers import KissatSolver, SatStatus
from claasp.representations.constraints.sat.circle_components import CircleComponentSATModel
from claasp.semantics.cryptanalysis import TrailKind
from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace, CircleBasis
from claasp.semantics.cryptanalysis.circle_components import CircleComponentRelation

pytestmark = pytest.mark.skipif(shutil.which("kissat") is None, reason="requires kissat")
BRACE = BinaryBibrace(3, ((2, 1, 0),), (4,))


def _oracle(relation, kind, a, b):
    size = 1 << relation.input_basis.width
    if kind is TrailKind.XOR_LINEAR:
        return Fraction(
            sum(
                (-1)
                ** (
                    relation.input_basis.character(a, x)
                    ^ relation.output_basis.character(b, relation.evaluate(x))
                )
                for x in range(size)
            ),
            size,
        )
    original_a = relation.input_basis.theta(a)
    original_b = relation.output_basis.theta(b)
    return Fraction(
        sum(
            relation.output_basis.circle(
                relation.evaluate(x), relation.evaluate(relation.input_basis.circle(x, original_a))
            )
            == original_b
            for x in range(size)
        ),
        size,
    )


def _fixed(model, a, b):
    formula = model.cnf_formula()
    indices = {name: i + 1 for i, name in enumerate(formula.variables)}
    clauses = tuple(
        (indices[name] if value >> (len(names) - 1 - i) & 1 else -indices[name],)
        for names, value in ((model.inputs, a), (model.outputs, b))
        for i, name in enumerate(names)
    )
    return replace(
        formula,
        clauses=formula.clauses + clauses,
        provenance=formula.provenance + ("fixed_test_pattern",) * len(clauses),
    )


@pytest.mark.parametrize("kind", tuple(TrailKind))
@pytest.mark.parametrize("rows,offset", [((1, 2, 4), 1), ((4, 1, 2), 0), ((3, 0, 4), 5)])
def test_affine_component_all_mask_pairs_match_complete_truth_tables(kind, rows, offset):
    basis = CircleBasis((BRACE,))
    relation = CircleComponentRelation(basis, basis, rows=rows, offset=offset)
    model = CircleComponentSATModel(relation, kind)
    for a in range(8):
        for b in range(8):
            expected = _oracle(relation, kind, a, b)
            solved = KissatSolver().solve(_fixed(model, a, b))
            assert (solved.status is SatStatus.SATISFIABLE) == bool(expected)
            assert relation.coordinate_coefficient(kind, a, b) == expected
            if expected and not model.factors:
                assert solved.assignment is not None
                assert sum(solved.assignment[name] for name in model.weights) == -log2(
                    abs(expected)
                )
                if kind is TrailKind.XOR_LINEAR:
                    sign = (
                        model.sign
                        if isinstance(model.sign, bool)
                        else (
                            bool(solved.assignment[model.builder.variables[abs(model.sign) - 1]])
                            == (model.sign > 0)
                        )
                    )
                    assert (-1 if sign else 1) == (1 if expected > 0 else -1)


@pytest.mark.parametrize("kind", tuple(TrailKind))
def test_quadratic_two_cell_diffusion_against_independent_enumeration(kind):
    basis = CircleBasis((BRACE, BRACE))
    # F(left,right) = (left XOR right,right), in MSB-first cell order.
    rows = (1, 2, 4, 9, 18, 36)
    relation = CircleComponentRelation(basis, basis, rows=rows, offset=17)
    model = CircleComponentSATModel(relation, kind, maximum_inputs=1)
    rng = Random(912)
    for _ in range(80):
        a, b = rng.randrange(64), rng.randrange(64)
        expected = _oracle(relation, kind, a, b)
        result = KissatSolver().solve(_fixed(model, a, b))
        assert (result.status is SatStatus.SATISFIABLE) == bool(expected)
        if expected:
            assert result.assignment is not None
            assert sum(result.assignment[name] for name in model.weights) == -log2(abs(expected))


@pytest.mark.parametrize("kind", tuple(TrailKind))
def test_wide_affine_relation_needs_no_dense_transition_table(kind):
    cells = 16
    basis = CircleBasis((BRACE,) * cells)
    width = basis.width
    rows = []
    for bit in range(width):
        cell, within = divmod(bit, 3)
        rows.append((1 << bit) if cell % 2 == 0 else ((1 << bit) | (1 << (bit - 3))))
    relation = CircleComponentRelation(basis, basis, rows=tuple(rows))
    model = CircleComponentSATModel(relation, kind, maximum_inputs=1)
    if kind is TrailKind.XOR_LINEAR:
        # A linear query only needs quadratic raw character phases, even when
        # the conjugated value map could contain higher-degree terms.
        assert "coordinate_images" not in relation.__dict__
    if kind is TrailKind.XOR_LINEAR:
        a = int("100" * cells, 2)
        b = int("100000" * (cells // 2), 2)
    else:
        a = b = int("001000" * (cells // 2), 2)
    solved = KissatSolver(timeout_seconds=30).solve(_fixed(model, a, b))
    assert solved.status is SatStatus.SATISFIABLE
    assert solved.assignment is not None
    per_pair = 2 if kind is TrailKind.XOR_LINEAR else 1
    expected_weight = per_pair * (cells // 2)
    assert relation.coordinate_coefficient(kind, a, b) == Fraction(1, 1 << expected_weight)
    assert sum(solved.assignment[name] for name in model.weights) == expected_weight


@pytest.mark.parametrize("kind", tuple(TrailKind))
def test_rectangular_affine_relation_with_distinct_bases(kind):
    before = CircleBasis((BRACE,))
    after = CircleBasis((BinaryBibrace(4, ((2, 1, 0, 0),), (4,)),))
    relation = CircleComponentRelation(before, after, rows=(3, 2, 5, 7), offset=9)
    model = CircleComponentSATModel(relation, kind)
    for a in range(8):
        for b in range(16):
            expected = _oracle(relation, kind, a, b)
            solved = KissatSolver().solve(_fixed(model, a, b))
            assert (solved.status is SatStatus.SATISFIABLE) == bool(expected)
            assert relation.coordinate_coefficient(kind, a, b) == expected
            if expected:
                assert solved.assignment is not None
                assert sum(solved.assignment[name] for name in model.weights) == -log2(
                    abs(expected)
                )


@pytest.mark.parametrize("kind", tuple(TrailKind))
def test_dense_affine_elimination_with_dependent_and_mixed_rows(kind):
    before = CircleBasis((BRACE, BRACE))
    # An XOR output basis keeps the value-coordinate map quadratic for the
    # derivative-rank path; circle output phases exercise dense Gauss sums.
    after = before if kind is TrailKind.XOR_LINEAR else CircleBasis((BinaryBibrace(6),))
    relation = CircleComponentRelation(before, after, rows=(57, 23, 46, 31, 57, 54), offset=41)
    model = CircleComponentSATModel(relation, kind, maximum_inputs=1)
    rng = Random(714)
    for _ in range(96):
        a, b = rng.randrange(64), rng.randrange(64)
        expected = _oracle(relation, kind, a, b)
        solved = KissatSolver().solve(_fixed(model, a, b))
        assert (solved.status is SatStatus.SATISFIABLE) == bool(expected)
        if expected:
            assert solved.assignment is not None
            assert sum(solved.assignment[name] for name in model.weights) == -log2(abs(expected))
