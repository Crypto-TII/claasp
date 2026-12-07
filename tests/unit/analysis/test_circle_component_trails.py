"""Native-component circle search, checked against complete small functions."""

import shutil
from dataclasses import replace
from fractions import Fraction
from math import log2

import pytest

from claasp import Primitive, UnitArrayType
from claasp import components as c
from claasp.analysis.trail_search import TrailSearchCapabilityError
from claasp.drivers.solvers import KissatSolver
from claasp.graph import Component
from claasp.primitives import FeedbackRegister
from claasp.semantics.cryptanalysis import TrailKind
from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace, CircleBasis
from claasp.semantics.cryptanalysis.circle_components import _XorArithmeticRelation
from claasp.unit_types import BinaryExtensionField, Word

KISSAT = pytest.mark.skipif(shutil.which("kissat") is None, reason="requires kissat")
OPERATION = BinaryBibrace(3, ((2, 1, 0),), (4,))


def _flip():
    array = UnitArrayType(Word(3), (1,))
    primitive = Primitive("flip_low_bit", {"plaintext": array})
    b = primitive._builder
    b.add_round()
    one = b.add_component(c.Constant(array, (1,)))
    b.set_output(b.add_component(c.Xor((primitive.graph.input("plaintext"), one))))
    return primitive


@KISSAT
def test_three_bit_perfect_circle_relation_is_not_split_into_four_trails():
    primitive = _flip()
    result = primitive.analysis.find_lowest_weight_circle_linear_trail(
        bibrace=OPERATION,
        backend="sat",
        input_mask=6,
        output_mask=4,
    )
    assert result.weight == 0 and result.is_optimal
    assert result.evaluate_endpoint() == 1
    native = [
        step for step in result.search_result.trail.steps if step.component_id.startswith("xor_")
    ]
    assert len(native) == 1 and native[0].transition.numerator == native[0].transition.denominator
    expanded = primitive.analysis.find_lowest_weight_circle_linear_trail(
        bibrace=OPERATION,
        backend="sat",
        input_mask=6,
        decomposition="expanded",
    )
    assert expanded.weight == 2

    def correlation(function, a, b):
        return Fraction(
            sum((-1) ** ((a & x).bit_count() ^ (b & function(x)).bit_count()) for x in range(8)), 8
        )

    contributions = []
    for middle in range(8):
        coefficient = (
            correlation(OPERATION.theta, 6, middle)
            * correlation(lambda x: x ^ 1, middle, middle)
            * correlation(OPERATION.theta, middle, 4)
        )
        if coefficient:
            contributions.append(coefficient)
    assert contributions == [Fraction(1, 4)] * 4
    assert sum(contributions) == result.evaluate_endpoint()


@KISSAT
def test_three_bit_circle_differential_component_is_deterministic():
    result = _flip().analysis.find_lowest_weight_circle_differential_trail(
        bibrace=OPERATION,
        backend="sat",
        input_difference=2,
        output_difference=6,
    )
    assert result.weight == 0 and result.is_optimal
    assert result.evaluate_endpoint().probability == 1
    solved = KissatSolver().solve(result.model.cnf_formula())
    witness = result.model.decode_characteristic(solved.assignment)
    assert result.model.check_characteristic(witness)
    assert not result.model.check_characteristic(replace(witness, output_pattern=0))


def _component_primitive(name):
    if name == "FeedbackRegister":
        return FeedbackRegister(), "input", BinaryBibrace(4, ((2, 1, 0, 0),), (4,))
    field_names = {"Add", "Multiply", "Power", "BinaryAffineMap"}
    binary_names = {
        "Add",
        "Multiply",
        "Xor",
        "BitwiseAnd",
        "BitwiseOr",
        "ModularAdd",
        "ModularSubtract",
        "ModularMultiply",
        "VariableRotate",
        "VariableShift",
    }
    unit = BinaryExtensionField(4, 0b10011) if name in field_names else Word(4)
    arity = 2 if name in binary_names else 1
    primitive = Primitive(f"component_{name.lower()}", {"plaintext": UnitArrayType(unit, (arity,))})
    b = primitive._builder
    b.add_round()
    x = primitive.graph.input("plaintext")
    inputs = tuple(x[i] for i in range(arity))
    component: Component
    if name == "Constant":
        component = c.Constant(UnitArrayType(unit, (1,)), (3,))
    elif name == "Power":
        component = c.Power(x, 3)
    elif name == "BinaryAffineMap":
        component = c.BinaryAffineMap(
            x, ((1, 1, 0, 0), (0, 1, 0, 0), (0, 0, 1, 1), (0, 0, 0, 1)), 5
        )
    elif name in {"Rotate", "Shift"}:
        component = getattr(c, name)(x, 1, "left")
    elif name in {"VariableRotate", "VariableShift"}:
        component = getattr(c, name)(inputs[0], inputs[1], "right")
    elif name == "SBox":
        component = c.SBox(x, (11, 7, 5, 9, 10, 2, 1, 12, 8, 14, 13, 0, 15, 3, 6, 4))
    elif name == "BitVectorSBox":
        component = c.BitVectorSBox(b.unpack_bits(x), tuple(reversed(range(16))))
    elif name == "LinearMap":
        component = c.LinearMap(
            b.unpack_bits(x), ((1, 1, 0, 0), (0, 1, 0, 0), (0, 0, 1, 1), (0, 0, 0, 1))
        )
    elif name == "Permutation":
        component = c.Permutation(b.unpack_bits(x), (3, 0, 2, 1))
    elif name in binary_names:
        component = getattr(c, name)(inputs)
    else:
        component = getattr(c, name)(x)
    b.set_output(b.add_component(component))
    return primitive, "plaintext", BinaryBibrace(4, ((2, 1, 0, 0),), (4,))


@pytest.mark.parametrize(
    "name",
    [
        "Constant",
        "Identity",
        "Permutation",
        "LinearMap",
        "BinaryAffineMap",
        "Xor",
        "BitwiseNot",
        "BitwiseAnd",
        "BitwiseOr",
        "SBox",
        "BitVectorSBox",
        "Add",
        "Multiply",
        "Power",
        "ModularAdd",
        "ModularSubtract",
        "ModularMultiply",
        "Rotate",
        "Shift",
        "VariableRotate",
        "VariableShift",
        "FeedbackRegister",
    ],
)
@pytest.mark.parametrize("kind", tuple(TrailKind))
@KISSAT
def test_component_types_use_complete_direct_transition_relations(name, kind):
    primitive, input_name, operation = _component_primitive(name)
    n = primitive.graph.input_arrays[input_name].array_type.encoded_bit_size
    m = primitive.graph.output.array_type.encoded_bit_size
    before = CircleBasis((operation,) * (n // operation.width))
    after = CircleBasis((operation,) * (m // operation.width))
    table = tuple(primitive.evaluate(x) for x in range(1 << n))
    a = 1
    if kind is TrailKind.XOR_LINEAR:
        coefficients = [
            Fraction(
                sum(
                    (-1) ** (before.character(a, x) ^ after.character(b, y))
                    for x, y in enumerate(table)
                ),
                len(table),
            )
            for b in range(1 << m)
        ]
        expected = max(abs(value) for value in coefficients)
        query = primitive.analysis.find_lowest_weight_circle_linear_trail
        options = {"input_mask": a}
    else:
        coefficients = [
            Fraction(
                sum(after.circle(y, table[before.circle(x, a)]) == b for x, y in enumerate(table)),
                len(table),
            )
            for b in range(1 << m)
        ]
        expected = max(coefficients)
        query = primitive.analysis.find_lowest_weight_circle_differential_trail
        options = {"input_difference": a}
    if not expected:
        with pytest.raises(RuntimeError, match="no feasible"):
            query(bibrace=operation, input_name=input_name, backend="sat", **options)
        return
    result = query(bibrace=operation, input_name=input_name, backend="sat", **options)
    assert result.is_optimal and result.weight == pytest.approx(-log2(expected))
    assert abs(coefficients[result.output_pattern]) == expected
    signed_product = Fraction(1)
    for step in result.search_result.trail.steps:
        signed_product *= Fraction(
            step.transition.sign * step.transition.numerator, step.transition.denominator
        )
    assert signed_product == coefficients[result.output_pattern]


def test_wide_unsupported_relation_does_not_silently_use_expanded_gate_trails():
    primitive = Primitive("wide_rotate", {"plaintext": UnitArrayType(Word(16), (1,))})
    primitive._builder.add_round()
    primitive._builder.set_output(
        primitive._builder.add_component(c.Rotate(primitive.graph.input("plaintext"), 1, "left"))
    )
    operation = BinaryBibrace(4, ((8, 0, 8, 5),), (5,))
    with pytest.raises(TrailSearchCapabilityError, match="no expanded-graph fallback"):
        primitive.analysis.find_lowest_weight_circle_differential_trail(
            bibrace=operation, backend="sat"
        )


@pytest.mark.parametrize("kind", tuple(TrailKind))
@KISSAT
def test_cell_splitting_selection_uses_a_complete_structural_relation(kind):
    primitive = Primitive("selection", {"plaintext": UnitArrayType(Word(3), (1,))})
    b = primitive._builder
    b.add_round()
    x = b.unpack_bits(primitive.graph.input("plaintext"))
    # Reverse the bits before the native Identity component. The operation
    # does not commute with this permutation, so bit-label aliasing is wrong.
    selected = x[::-1]
    result_selection = b.add_component(c.Identity(selected))
    b.set_output(result_selection)

    def evaluate(value):
        output = primitive.evaluate(value)
        assert isinstance(output, int)
        return output

    a = 1
    coefficients = []
    for target in range(8):
        if kind is TrailKind.XOR_LINEAR:
            coefficient = Fraction(
                sum(
                    (-1) ** (OPERATION.character(a, x) ^ OPERATION.character(target, evaluate(x)))
                    for x in range(8)
                ),
                8,
            )
        else:
            coefficient = Fraction(
                sum(
                    OPERATION.circle(evaluate(x), evaluate(OPERATION.circle(x, a))) == target
                    for x in range(8)
                ),
                8,
            )
        coefficients.append(coefficient)
    query = (
        primitive.analysis.find_lowest_weight_circle_linear_trail
        if kind is TrailKind.XOR_LINEAR
        else primitive.analysis.find_lowest_weight_circle_differential_trail
    )
    options = {"input_mask": a} if kind is TrailKind.XOR_LINEAR else {"input_difference": a}
    result = query(bibrace=OPERATION, backend="sat", **options)
    assert result.weight == pytest.approx(-log2(max(map(abs, coefficients))))
    assert abs(coefficients[result.output_pattern]) == max(map(abs, coefficients))
    assert any(
        step.component == "structural map" for step in result.search_result.component_transitions
    )


@pytest.mark.parametrize("kind", tuple(TrailKind))
@pytest.mark.parametrize("subtract", (False, True))
@KISSAT
def test_word_size_xor_arithmetic_reuses_existing_carry_constraints(kind, subtract):
    primitive = Primitive("wide_arithmetic", {"plaintext": UnitArrayType(Word(32), (2,))})
    b = primitive._builder
    b.add_round()
    x = primitive.graph.input("plaintext")
    operation = c.ModularSubtract if subtract else c.ModularAdd
    b.set_output(b.add_component(operation((x[0], x[1]))))
    query = (
        primitive.analysis.find_lowest_weight_circle_linear_trail
        if kind is TrailKind.XOR_LINEAR
        else primitive.analysis.find_lowest_weight_circle_differential_trail
    )
    result = query(bibrace=BinaryBibrace(32), backend="sat", maximum_component_inputs=1)
    assert result.weight == 0 and result.is_optimal
    assert any(
        isinstance(factor.relation, _XorArithmeticRelation) for factor in result.model.graph.factors
    )


@pytest.mark.parametrize(
    "options,message",
    [
        ({"input_mask": 0}, "nonzero"),
        ({"component_bases": {"absent": CircleBasis((OPERATION,))}}, "unknown component"),
        ({"operand_bases": {("absent", 0): CircleBasis((OPERATION,))}}, "unknown operand"),
        ({"maximum_component_inputs": 0}, "positive integers"),
        ({"decomposition": "typo"}, "decomposition"),
    ],
)
def test_invalid_direct_model_options_are_rejected(options, message):
    with pytest.raises(ValueError, match=message):
        _flip().analysis.find_lowest_weight_circle_linear_trail(
            bibrace=OPERATION, backend="sat", **options
        )


@pytest.mark.parametrize("kind", tuple(TrailKind))
@KISSAT
def test_explicit_native_and_operand_operations_are_retained(kind):
    primitive = _flip()
    native_id = primitive.graph.components[-1].component_id
    basis = CircleBasis((BinaryBibrace(3),))
    query = (
        primitive.analysis.find_lowest_weight_circle_linear_trail
        if kind is TrailKind.XOR_LINEAR
        else primitive.analysis.find_lowest_weight_circle_differential_trail
    )
    result = query(
        bibrace=OPERATION,
        backend="sat",
        component_bases={native_id: basis},
        operand_bases={(native_id, 0): basis},
    )
    assert dict(result.model.component_bases)[native_id] == basis
    assert (native_id, 0, basis) in result.model.operand_bases
    assert result.model.input_basis == CircleBasis((OPERATION,))
    assert result.model.output_basis == CircleBasis((OPERATION,))


@pytest.mark.parametrize(
    "backend, executable",
    [("sat", "kissat"), ("smt", "z3"), ("milp", "glpsol"), ("cp", "minizinc")],
)
@pytest.mark.parametrize("kind", tuple(TrailKind))
def test_direct_regression_uses_shared_solver_backends(backend, executable, kind):
    if shutil.which(executable) is None:
        pytest.skip(f"requires {executable}")
    primitive = _flip()
    if kind is TrailKind.XOR_LINEAR:
        query = primitive.analysis.find_lowest_weight_circle_linear_trail
        patterns = {"input_mask": 6, "output_mask": 4}
    else:
        query = primitive.analysis.find_lowest_weight_circle_differential_trail
        patterns = {"input_difference": 2, "output_difference": 6}
    result = query(bibrace=OPERATION, backend=backend, **patterns)
    assert result.is_optimal and result.weight == 0
    assert all(
        application.model.analysis_kind.startswith("circle_")
        for application in result.search_result.constraint_models
    )


@pytest.mark.parametrize("kind", tuple(TrailKind))
@KISSAT
def test_two_component_optimum_matches_independent_max_product(kind):
    table = (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7)
    operation = BinaryBibrace(4, ((2, 1, 0, 0),), (4,))
    primitive = Primitive("two_lookups", {"plaintext": UnitArrayType(Word(4), (1,))})
    b = primitive._builder
    state = primitive.graph.input("plaintext")
    for _ in range(2):
        b.add_round()
        state = b.add_component(c.SBox(state, table))
    b.set_output(state)
    coefficients = []
    for a in range(16):
        row = []
        for target in range(16):
            if kind is TrailKind.XOR_LINEAR:
                value = Fraction(
                    sum(
                        (-1) ** (operation.character(a, x) ^ operation.character(target, y))
                        for x, y in enumerate(table)
                    ),
                    16,
                )
            else:
                value = Fraction(
                    sum(
                        operation.circle(y, table[operation.circle(x, a)]) == target
                        for x, y in enumerate(table)
                    ),
                    16,
                )
            row.append(value)
        coefficients.append(row)
    input_pattern = 1
    optimum = [
        max(
            abs(coefficients[input_pattern][middle] * coefficients[middle][target])
            for middle in range(16)
        )
        for target in range(16)
    ]
    query = (
        primitive.analysis.find_lowest_weight_circle_linear_trail
        if kind is TrailKind.XOR_LINEAR
        else primitive.analysis.find_lowest_weight_circle_differential_trail
    )
    patterns = (
        {"input_mask": input_pattern}
        if kind is TrailKind.XOR_LINEAR
        else {"input_difference": input_pattern}
    )
    result = query(bibrace=operation, backend="sat", **patterns)
    assert result.weight == pytest.approx(-log2(max(optimum)))
    assert optimum[result.output_pattern] == max(optimum)
    assert result.model.graph.objective_bits  # Exercise the exact fractional product encoding.
    coefficient = Fraction(1)
    for step in result.search_result.trail.steps:
        coefficient *= Fraction(step.transition.numerator, step.transition.denominator)
    assert coefficient == max(optimum)


def test_incomplete_solver_outcome_cannot_be_reported_as_an_optimum():
    from types import SimpleNamespace

    class IncompleteSolver:
        def solve(self, formula):
            return SimpleNamespace(status="unknown", assignment=None)

    with pytest.raises(RuntimeError, match="did not complete"):
        _flip().analysis.find_lowest_weight_circle_linear_trail(
            bibrace=OPERATION, backend="sat", solver=IncompleteSolver()
        )


@pytest.mark.parametrize("name", ("Power", "Multiply", "ModularAdd"))
@pytest.mark.parametrize("kind", tuple(TrailKind))
@KISSAT
def test_parallel_arithmetic_units_are_combined_without_internal_boundaries(name, kind):
    unit = BinaryExtensionField(4, 0b10011) if name in {"Power", "Multiply"} else Word(4)
    arity = 1 if name == "Power" else 2
    primitive = Primitive("parallel_units", {"plaintext": UnitArrayType(unit, (arity * 4,))})
    b = primitive._builder
    b.add_round()
    x = primitive.graph.input("plaintext")
    component = c.Power(x, 3) if name == "Power" else getattr(c, name)((x[:4], x[4:]))
    native = b.add_component(component)
    b.set_output(native)
    operation = BinaryBibrace(4, ((2, 1, 0, 0),), (4,))
    method = (
        "find_lowest_weight_circle_linear_trail"
        if kind is TrailKind.XOR_LINEAR
        else "find_lowest_weight_circle_differential_trail"
    )
    patterns = {"input_mask": 1} if kind is TrailKind.XOR_LINEAR else {"input_difference": 1}
    local_patterns = dict(patterns)
    if kind is TrailKind.XOR_LINEAR and name == "ModularAdd":
        # The low output bit checks the low bit of both operands. A mask
        # selecting only one independent operand has zero correlation.
        patterns = {"input_mask": (1 << 16) | 1}
        local_patterns = {"input_mask": (1 << 4) | 1}
    result = getattr(primitive.analysis, method)(bibrace=operation, backend="sat", **patterns)
    local, input_name, _ = _component_primitive(name)
    reference = getattr(local.analysis, method)(
        bibrace=operation, input_name=input_name, backend="sat", **local_patterns
    )
    assert result.weight == pytest.approx(reference.weight)
    assert len([f for f in result.model.graph.factors if f.owner == native.source_id]) == 4
    assert (
        len(
            [
                step
                for step in result.search_result.trail.steps
                if step.component_id == native.source_id
            ]
        )
        == 1
    )


@pytest.mark.parametrize(
    "options", ({"decomposition": "expanded"}, {"maximum_component_inputs": 1})
)
def test_direct_options_cannot_be_silently_ignored_by_other_search_scopes(options):
    primitive = _flip()
    with pytest.raises(ValueError, match="general solver backend"):
        primitive.analysis.find_lowest_weight_circle_linear_trail(bibrace=OPERATION, **options)
    with pytest.raises(ValueError, match="general solver backend"):
        primitive.analysis.find_lowest_weight_circle_differential_trail(
            bibrace=OPERATION, input_difference=1, **options
        )
    if "maximum_component_inputs" in options:
        with pytest.raises(ValueError, match="direct component decomposition"):
            primitive.analysis.find_lowest_weight_circle_linear_trail(
                bibrace=OPERATION, backend="sat", decomposition="expanded", **options
            )
