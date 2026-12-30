"""Portable whole-graph Boolean monomial reachability models."""

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import project_optimal_pool_monomial_parity
from claasp.components import BitwiseAnd
from claasp.drivers.solvers import GurobiSolutionPoolResult, MILPStatus
from claasp.primitives import Simon
from claasp.representations.constraints.milp import (
    BooleanMonomialGraphMILPModel,
    CubeMonomialFeasibilityMILPModel,
    CubeSuperpolyQuery,
    MonomialDegreeMILPModel,
)
from claasp.unit_types import Word


def test_simon_graph_model_has_a_maximum_degree_objective():
    model = BooleanMonomialGraphMILPModel(Simon(number_of_rounds=1), 0, "plaintext").milp_model()
    assert model.objective_sense.value == "maximize"
    assert len(model.objective.terms) == 32
    assert len(model.variables) == 384


def test_simon_graph_model_can_restrict_degree_to_cube_positions():
    model = BooleanMonomialGraphMILPModel(
        Simon(number_of_rounds=2), 0, "plaintext", (0, 2)
    ).milp_model()
    assert dict(model.objective.terms) == {"wire_plaintext_0": 1.0, "wire_plaintext_2": 1.0}
    assert {constraint.name for constraint in model.constraints} >= {
        "exclude_variable_1",
        "exclude_variable_31",
    }


def test_public_monomial_queries_add_explicit_degree_and_cube_contracts():
    primitive = Simon(number_of_rounds=1)
    degree = MonomialDegreeMILPModel(
        primitive, output_bit=0, variable_input="plaintext"
    ).milp_model()
    cube = CubeMonomialFeasibilityMILPModel(
        primitive,
        output_bit=0,
        variable_input="plaintext",
        cube_positions=(1, 8),
    ).milp_model()
    assert degree.objective_sense.value == "maximize"
    assert cube.objective.terms == ()
    assert {constraint.name for constraint in cube.constraints} >= {"fix_cube_1", "fix_cube_8"}


def test_exact_cube_superpoly_accounts_for_parity_and_key_coefficients():
    primitive = Primitive(
        "and", {"plaintext": UnitArrayType(Word(1), (1,)), "key": UnitArrayType(Word(1), (1,))}
    )
    primitive._builder.add_round()
    primitive._builder.set_output(
        primitive._builder.add_component(
            BitwiseAnd((primitive.graph.input("plaintext"), primitive.graph.input("key")))
        )
    )
    result = CubeSuperpolyQuery(
        primitive,
        output_bit=0,
        cube_input="plaintext",
        cube_positions=(0,),
        symbolic_input="key",
        symbolic_positions=(0,),
    ).compute()
    assert result.truth_table == (0, 1)
    assert result.anf_terms == ((0,),)
    assert result.coefficient((0,)) == 1
    assert result.coefficient(()) == 0


def test_cube_superpoly_dimension_and_positions_are_explicitly_bounded():
    primitive = Simon(number_of_rounds=1)
    with pytest.raises(ValueError, match="dimension"):
        CubeSuperpolyQuery(
            primitive,
            output_bit=0,
            cube_input="plaintext",
            cube_positions=(0, 1),
            symbolic_input="key",
            symbolic_positions=(0,),
            maximum_dimension=2,
        )


def test_complete_solution_pool_projects_full_input_monomials_with_parity():
    compilation = BooleanMonomialGraphMILPModel(Simon(number_of_rounds=1), 0, "plaintext")
    names = {
        f"{input_name}[{bit}]": compilation._wire(input_name, bit)
        for input_name, unit_array in compilation.primitive.graph.input_arrays.items()
        for bit in range(compilation._width(unit_array.array_type))
    }

    def assignment(*active):
        return {
            solver_name: float(public_name in active) for public_name, solver_name in names.items()
        }

    pool = GurobiSolutionPoolResult(
        MILPStatus.OPTIMAL,
        (
            assignment("plaintext[0]", "key[1]"),
            assignment("plaintext[0]", "key[1]"),
            assignment("plaintext[2]", "key[3]", "key[4]"),
        ),
        3.0,
        0.0,
        True,
    )
    result = project_optimal_pool_monomial_parity(compilation, pool)
    assert result.odd_input_monomials == (("plaintext[2]", "key[3]", "key[4]"),)
    assert result.maximum_degree("key") == 2
    assert result.enumerated_paths == 3
    assert result.complete


def test_truncated_solution_pool_cannot_certify_projected_parity():
    compilation = BooleanMonomialGraphMILPModel(Simon(number_of_rounds=1), 0, "plaintext")
    assignment = {
        compilation._wire(input_name, bit): 0.0
        for input_name, unit_array in compilation.primitive.graph.input_arrays.items()
        for bit in range(compilation._width(unit_array.array_type))
    }
    pool = GurobiSolutionPoolResult(MILPStatus.OPTIMAL, (assignment,), 0.0, 0.0, False)
    result = project_optimal_pool_monomial_parity(compilation, pool)
    assert result.termination == "pool_capacity"
    with pytest.raises(RuntimeError, match="incomplete"):
        result.require_complete()


@pytest.mark.parametrize("positions", ((0, 0), (-1,), (32,)))
def test_simon_graph_model_rejects_invalid_variable_positions(positions):
    with pytest.raises(ValueError, match="variable_positions"):
        BooleanMonomialGraphMILPModel(Simon(number_of_rounds=1), 0, "plaintext", positions)


def test_full_adder_lookup_transitions_are_the_weight_rule():
    from claasp.representations.constraints.milp.lowering import _lookup_monomial_transitions

    transitions = _lookup_monomial_transitions((0, 1, 1, 2, 1, 2, 2, 3), 2)
    # a + b + c = s + 2 c', with the output mask ordered (carry, sum)
    expected = {(u, (u.bit_count() >= 2) << 1 | u.bit_count() % 2) for u in range(8)}
    assert len(transitions) == 8
    assert set(transitions) == expected


def test_square_lookup_transitions_match_the_monomial_transition_table():
    from claasp.representations.constraints.milp.lowering import _lookup_monomial_transitions
    from claasp.representations.constraints.polynomial import monomial_transition_table

    present = (12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2)
    table = monomial_transition_table(present)
    expected = {(u, v) for v, inputs in table.items() for u in inputs}
    assert set(_lookup_monomial_transitions(present, 4)) == expected


@pytest.mark.parametrize("carry,feasible", [(1, True), (0, False)])
def test_graph_model_selects_one_exact_transition_of_a_bit_vector_lookup(carry, feasible):
    from claasp.primitives import BitVectorSBox
    from claasp.representations.constraints.milp.lowering import _lookup_monomial_transitions

    table = (0, 1, 1, 2, 1, 2, 2, 3)
    model = BooleanMonomialGraphMILPModel(
        BitVectorSBox(3, table, output_bit_size=2), 1 - carry, "input"
    ).milp_model()
    # the monomial a*b occurs in the carry but not in the sum
    output = 0b10 if carry else 0b01
    witness = {variable.name: 0 for variable in model.variables}
    witness.update(
        dict.fromkeys(
            ("wire_input_0", "wire_input_1", "edge_0_0_0", "edge_0_0_1"),
            1,
        )
    )
    output_wire = f"wire_bit_vector_s_box_0_0_{1 - carry}"
    witness.update({output_wire: 1, f"primitive_output_{1 - carry}": 1})
    transitions = _lookup_monomial_transitions(table, 2)
    if (0b110, output) in transitions:
        witness[f"lookup_0_transition_{transitions.index((0b110, output))}"] = 1
    assert model.is_feasible(witness) is feasible


def _trail_assignment(lowering, trail):
    """Write a semantic monomial trail as a complete MILP assignment."""

    from claasp.graph import GraphPropagation

    semantics = lowering.semantics
    plan = GraphPropagation(lowering.primitive)
    values = {
        f"output_{bit}": trail.output_mask >> (len(semantics.output_reads) - 1 - bit) & 1
        for bit in range(len(semantics.output_reads))
    }
    exponents = {name: 0 for name in lowering.primitive.graph.input_arrays}
    exponents[lowering.variable_input] = trail.input_mask
    for name, width in semantics.widths.items():
        if name in exponents:
            for bit in range(width):
                values[f"wire_{name}_{bit}"] = exponents[name] >> (width - 1 - bit) & 1
    for position, (component, step) in enumerate(zip(plan.components, trail.steps)):
        width = semantics.widths[component.component_id]
        for bit in range(width):
            values[f"wire_{component.component_id}_{bit}"] = (
                step.output_mask >> (width - 1 - bit) & 1
            )
        sizes = [item.array_type.encoded_bit_size or 0 for item in component.inputs]
        total = sum(sizes)
        column = 0
        for operand, size in enumerate(sizes):
            for bit in range(size):
                values[f"edge_{position}_{operand}_{bit}"] = (
                    step.input_mask >> (total - 1 - column) & 1
                )
                column += 1
        rule = semantics.rules[component.component_id]
        if rule.kind == "lookup":
            for index, transition in enumerate(sorted(rule.transitions)):
                values[f"component_{position}_transition_{index}"] = int(
                    transition == (step.input_mask, step.output_mask)
                )
    return values


@pytest.mark.parametrize(("family", "rounds"), (("Present", 2), ("Simon", 2), ("Rectangle", 1)))
def test_monomial_trail_model_accepts_exactly_the_checked_trail(family, rounds):
    from claasp import primitives
    from claasp.analysis import MonomialTrailSemantics
    from claasp.representations.constraints.milp import MonomialTrailMILPModel

    primitive = getattr(primitives, family)(number_of_rounds=rounds)
    trail = MonomialTrailSemantics(primitive).predecessor_trail(1)
    lowering = MonomialTrailMILPModel(primitive, trail.input_mask, trail.output_mask)
    model = lowering.milp_model()
    assignment = _trail_assignment(lowering, trail)

    assert model.is_feasible(assignment)
    decoded = lowering.decode_trail(assignment)
    assert (decoded.input_mask, decoded.steps) == (trail.input_mask, trail.steps)
    assignment[f"wire_plaintext_{lowering.semantics.width - 1}"] ^= 1
    assert not model.is_feasible(assignment)


def test_monomial_trail_model_rejects_out_of_range_boundaries():
    from claasp.representations.constraints.milp import MonomialTrailMILPModel

    with pytest.raises(ValueError, match="output_mask"):
        MonomialTrailMILPModel(Simon(number_of_rounds=1), 0, 1 << 32)
