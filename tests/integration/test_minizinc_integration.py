import shutil
import subprocess

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import AnalysisProblem, FixedValue
from claasp.components import ModularAdd
from claasp.drivers.solvers import CPStatus, MiniZincSolver
from claasp.primitives import AES, BitVectorSBox, Craft, Present, Speck, ToyAES, ToySpeck
from claasp.primitives.block_ciphers.present import PRESENT_SBOX
from claasp.representations.constraints.cp import (
    HybridImpossibleBoundaryCPModel,
    HybridImpossibleCPModel,
    HybridSBoxCPModel,
    HybridXorCPModel,
    ImpossibleBoundaryCPModel,
    MiniZincModel,
    ModularAddBoomerangCPModel,
    ModularAddBoomerangSplitCPModel,
    ModularAddBoomerangTrailCPModel,
    ModularAddDeterministicTruncatedCPModel,
    ProbabilisticTruncatedModularAddCPModel,
    SBoxBoomerangCPModel,
    SBoxBoomerangTrailCPModel,
    SBoxDifferenceCPModel,
    SpeckARXWindowXorDifferentialCPModel,
    SpeckContinuousHeuristicCPModel,
    SpeckContinuousMaskOptimizationCPModel,
    SpeckXorDifferentialCPModel,
    WordActiveSBoxesCPModel,
    WordDeterministicTruncatedCPModel,
    WordDeterministicXorDifferentialLinearCPModel,
    WordFixedActiveSBoxesCPModel,
    WordImpossibleCPModel,
    WordProbabilisticTruncatedCPModel,
    WordWindowedProbabilisticTruncatedCPModel,
    WordWindowedProbabilisticXorDifferentialLinearCPModel,
    WordwiseDeterministicTruncatedCPModel,
    WordwiseDifferenceCPModel,
    WordwiseImpossibleCPModel,
    WordXorDifferentialCPModel,
    WordXorLinearCPModel,
)
from claasp.semantics import (
    PROBABILISTIC_TRUNCATED_XOR,
    XOR_DIFFERENTIAL,
)
from claasp.semantics.cryptanalysis import (
    ImpossiblePropagationBoundary,
    PropagationProblem,
    TruncatedXorDifference,
    WordwiseDifferenceKind,
    WordwiseXorDifference,
    check_probabilistic_truncated_modular_add,
    propagate_single_active_aes_byte,
)
from claasp.unit_types import Word

pytestmark = pytest.mark.external


def test_minizinc_modadd_boomerang_automaton_accepts_exactly_possible_switches():
    possible = ModularAddBoomerangCPModel(
        4, delta_left=1, delta_right=0, nabla_output=1, nabla_right=0
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(possible.cp_model())
    assert solved.status is CPStatus.SATISFIED
    assert possible.decode_connectivity(solved.assignment).count == 128

    impossible = ModularAddBoomerangCPModel(
        2, delta_left=0, delta_right=1, nabla_output=0, nabla_right=1
    )
    rejected = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(
        impossible.cp_model()
    )
    assert rejected.status is CPStatus.UNSATISFIABLE


def test_minizinc_solves_and_decodes_complete_modadd_boomerang_composition():
    def graph(name):
        primitive = Primitive(
            name,
            {
                "left": UnitArrayType(Word(4), (1,)),
                "right": UnitArrayType(Word(4), (1,)),
            },
        )
        primitive._builder.add_round()
        primitive._builder.set_output(
            primitive._builder.add_component(
                ModularAdd((primitive.graph.input("left"), primitive.graph.input("right")))
            )
        )
        return primitive

    options = {
        "maximum_weight": 3,
        "nonzero_input": "left",
        "fixed_input_differences": {"right": 0},
    }
    model = ModularAddBoomerangTrailCPModel(
        WordXorDifferentialCPModel(graph("upper"), **options),
        WordXorDifferentialCPModel(graph("lower"), **options),
        ModularAddBoomerangCPModel(4),
        lower_input="left",
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.upper.output_difference == trail.switch.delta_left.value
    assert dict(trail.lower.input_differences)["left"] == trail.switch.nabla_right.value
    assert trail.total_weight >= trail.search_weight


@pytest.mark.parametrize(
    ("primitive", "switch"),
    (
        (Speck(number_of_rounds=3), {"switch_round": 1}),
        (ToySpeck(3), {"switch_component": "modular_add_1_1"}),
    ),
)
def test_minizinc_solves_automatically_partitioned_boomerang_compositions(primitive, switch):
    model = ModularAddBoomerangSplitCPModel(
        primitive,
        upper_maximum_weight=20,
        lower_maximum_weight=20,
        **switch,
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.switch.is_possible
    assert trail.total_weight >= trail.search_weight


def test_minizinc_continuous_speck_matches_independent_python_heuristic():
    left = (-1.0, -1.0, -1.0, 1.0) + (-1.0,) * 12
    right = (-1.0, 1.0, -1.0, 1.0) + (-1.0,) * 12
    model = SpeckContinuousHeuristicCPModel(left, right, rounds=2)
    solved = MiniZincSolver(solver="gecode", timeout_seconds=30).solve(model.cp_model())
    result = model.decode_result(solved.assignment)
    assert solved.status is CPStatus.SATISFIED
    assert result.claim_kind == "heuristic"
    assert result.values[3] == pytest.approx(0.8497372377, abs=result.tolerance)


def test_minizinc_validates_exact_mask_selection_for_fixed_continuous_speck():
    left = (-1.0, -1.0, -1.0, 1.0) + (-1.0,) * 12
    right = (-1.0, 1.0, -1.0, 1.0) + (-1.0,) * 12
    model = SpeckContinuousMaskOptimizationCPModel(left, right, rounds=2)
    solved = MiniZincSolver(solver="gecode", timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    result = model.decode_optimization(solved.assignment)
    assert result.selected_positions == model.optimal_positions
    assert result.claim_kind == "heuristic"


@pytest.mark.parametrize(
    "forward,backward,expected_bitwise,expected_groups",
    (
        ((0, 2, 2, 2), (1, 2, 2, 2), (0,), ()),
        ((10, 10, 10, 10), (0, 0, 0, 0), (), (0,)),
    ),
)
def test_minizinc_solves_reviewed_hybrid_impossible_boundaries(
    forward, backward, expected_bitwise, expected_groups
):
    model = HybridImpossibleBoundaryCPModel(4, ((0, 1, 2, 3),))
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(
        model.cp_model(forward=forward, backward=backward)
    )
    assert solved.status is CPStatus.SATISFIED
    result = model.decode_boundary(solved.assignment)
    assert (result.bitwise_positions, result.tagged_groups) == (
        expected_bitwise,
        expected_groups,
    )


def test_minizinc_rejects_compatible_hybrid_boundary():
    model = HybridImpossibleBoundaryCPModel(4, ((0, 1, 2, 3),))
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(
        model.cp_model(forward=(10, 10, 10, 10), backward=(10, 10, 10, 10))
    )
    assert solved.status is CPStatus.UNSATISFIABLE


def test_minizinc_preserves_hybrid_tag_through_zero_xor():
    model = HybridXorCPModel(2)
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(
        model.cp_model(left=(10, 0), right=(0, 1), output=(10, 1))
    )
    assert solved.status is CPStatus.SATISFIED
    assert model.decode_transition(solved.assignment) == ((10, 0), (0, 1), (10, 1))


@pytest.mark.parametrize(
    "source,target",
    (
        ((0, 0, 0, 0), (0, 0, 0, 0)),
        ((1, 0, 0, 0), (20, 20, 20, 20)),
        ((10, 10, 10, 10), (20, 20, 20, 20)),
        ((10, 0, 10, 0), (2, 2, 2, 2)),
    ),
)
def test_minizinc_preserves_hybrid_sbox_branches(source, target):
    model = HybridSBoxCPModel(PRESENT_SBOX, output_tag=20)
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(
        model.cp_model(input_pattern=source, output_pattern=target)
    )
    assert solved.status is CPStatus.SATISFIED
    assert model.decode_transition(solved.assignment) == (source, target)


@pytest.mark.parametrize(
    ("primitive", "middle_round", "active_input"),
    (
        (Present(number_of_rounds=2), 1, None),
        (Present(number_of_rounds=4), 2, None),
        (Craft(number_of_rounds=2), 1, "plaintext"),
    ),
)
def test_minizinc_solves_complete_hybrid_impossible_graphs(primitive, middle_round, active_input):
    model = HybridImpossibleCPModel(primitive, middle_round=middle_round, active_input=active_input)
    single_active_bit = (1,) + (0,) * 63
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(
        model.cp_model(
            input_pattern=single_active_bit,
            output_pattern=single_active_bit,
        )
    )
    assert solved.status is CPStatus.SATISFIED
    boundary = model.decode_boundary(solved.assignment)
    assert boundary.bitwise_positions or boundary.tagged_groups


@pytest.mark.parametrize(
    ("rounds", "difference", "weight"),
    # Optima recorded from the former PRESENT-80 key-schedule CP model.
    ((2, 1 << 18, 2), (3, (1 << 18) | (1 << 40), 2), (4, 1 << 79, 0)),
)
def test_minizinc_solves_the_extracted_present_key_schedule(rounds, difference, weight):
    schedule = Present(number_of_rounds=rounds).edit.extract_key_schedule().primitive
    solver = MiniZincSolver(solver=_test_solver(), timeout_seconds=30)
    fixed = {"key": difference}
    model = WordXorDifferentialCPModel(
        schedule, maximum_weight=weight, fixed_input_differences=fixed
    )
    solved = solver.solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    characteristic = model.decode_characteristic(solved.assignment)
    assert dict(characteristic.input_differences)["key"] == difference
    assert characteristic.total_weight <= weight
    if weight:
        lighter = WordXorDifferentialCPModel(
            schedule, maximum_weight=weight - 1, fixed_input_differences=fixed
        )
        assert solver.solve(lighter.cp_model()).status is CPStatus.UNSATISFIABLE


def _active_present_sboxes(characteristic):
    return sum(
        step.component_id.startswith("sbox") and step.transition.input_pattern.value != 0
        for step in characteristic.steps
    )


def test_minizinc_proves_present_two_round_active_sbox_optimum():
    model = WordActiveSBoxesCPModel(
        Present(number_of_rounds=2), nonzero_input="plaintext", fixed_input_differences={"key": 0}
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    characteristic = model.decode_characteristic(solved.assignment)
    assert _active_present_sboxes(characteristic) == 2
    assert model.check_characteristic(characteristic)


def test_minizinc_solves_opt_in_speck_arx_window_search():
    model = SpeckARXWindowXorDifferentialCPModel(
        PropagationProblem(Speck(number_of_rounds=3), XOR_DIFFERENTIAL, maximum_weight=45),
        window_sizes=(3, 3, 3),
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.total_weight <= 45


def test_minizinc_minimizes_weight_at_fixed_present_activity():
    model = WordFixedActiveSBoxesCPModel(
        Present(number_of_rounds=2),
        active_sboxes=2,
        nonzero_input="plaintext",
        fixed_input_differences={"key": 0},
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    characteristic = model.decode_characteristic(solved.assignment)
    assert _active_present_sboxes(characteristic) == 2
    assert characteristic.total_weight == 4


def test_minizinc_preserves_deterministic_truncated_modular_add_relation():
    solver = MiniZincSolver(solver=_test_solver())
    accepted_model = ModularAddDeterministicTruncatedCPModel(4)
    accepted = solver.solve(
        accepted_model.cp_model(left_pattern="0001", right_pattern="0001", output_pattern="???0")
    )
    assert accepted.status is CPStatus.SATISFIED
    assert tuple(map(str, accepted_model.decode_transition(accepted.assignment))) == (
        "0001",
        "0001",
        "???0",
    )

    rejected_model = ModularAddDeterministicTruncatedCPModel(4)
    rejected = solver.solve(
        rejected_model.cp_model(left_pattern="0001", right_pattern="0001", output_pattern="0000")
    )
    assert rejected.status is CPStatus.UNSATISFIABLE


def test_minizinc_preserves_generic_deterministic_truncated_toy_speck_trail():
    solver = MiniZincSolver(solver=_test_solver())
    fixed = {"plaintext": "00000001", "key": "0" * 16}
    model = WordDeterministicTruncatedCPModel(
        ToySpeck(2), fixed_input_patterns=fixed, output_pattern="???0????"
    )
    solved = solver.solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_characteristic(solved.assignment)
    assert str(trail.output_pattern) == "???0????"
    assert model.check_characteristic(trail)

    rejected = WordDeterministicTruncatedCPModel(
        ToySpeck(2), fixed_input_patterns=fixed, output_pattern="00000000"
    )
    assert solver.solve(rejected.cp_model()).status is CPStatus.UNSATISFIABLE


@pytest.mark.parametrize(
    "model",
    (
        WordXorDifferentialCPModel(
            ToySpeck(2),
            fixed_weight=1,
            fixed_input_differences={"key": 0},
            nonzero_input="plaintext",
        ),
        WordXorLinearCPModel(
            ToySpeck(3),
            maximum_weight=1,
            fixed_inputs={"key": 0},
            nonzero_input="plaintext",
        ),
    ),
)
def test_minizinc_preserves_generic_weighted_word_trails(model):
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_characteristic(solved.assignment)
    assert 0 <= trail.total_weight <= 1
    assert model.check_characteristic(trail)


def test_minizinc_preserves_deterministic_differential_linear_composition():
    model = WordDeterministicXorDifferentialLinearCPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        linear_maximum_weight=16,
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.linear.output_mask != 0


def test_minizinc_preserves_windowed_probabilistic_differential_linear_composition():
    model = WordWindowedProbabilisticXorDifferentialLinearCPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        middle_maximum_scaled_weight=None,
        linear_maximum_weight=16,
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.linear.output_mask != 0
    assert trail.middle_weight >= 0


def test_minizinc_preserves_windowed_probabilistic_truncated_speck_trail():
    output_pattern = "???????????????1???????????????1"
    model = WordWindowedProbabilisticTruncatedCPModel(
        Speck(number_of_rounds=2),
        "00000000011111001110000000000000",
        output_pattern,
    )
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert str(trail.output_pattern) == output_pattern
    assert len(trail.transitions) == 2


def _test_solver(*, require_chuffed=False):
    listed = subprocess.run(
        ["minizinc", "--solvers"], text=True, capture_output=True, check=True
    ).stdout.lower()
    if require_chuffed:
        if "chuffed" not in listed:
            pytest.skip("this performance-sensitive regression requires Chuffed")
        return "chuffed"
    for solver in ("chuffed", "gecode", "cp-sat", "coin-bc"):
        if solver in listed:
            return solver
    raise AssertionError("the external test job must provide a MiniZinc solver")


def test_minizinc_all_solution_contract_requires_complete_exhaustion():
    solver = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=10)
    model = MiniZincModel(
        ("var bool: left;", "var bool: right;"),
        ("constraint left != right;",),
    )

    result = solver.solve_all(model).require_complete()

    assert result.status is CPStatus.SATISFIED
    assert result.termination == "exhausted"
    assert {(solution["left"], solution["right"]) for solution in result.solutions} == {
        (False, True),
        (True, False),
    }


def test_minizinc_solves_and_projects_named_values():
    assert shutil.which("minizinc") is not None, "the external test job must install MiniZinc"
    model = MiniZincModel(
        declarations=("var 0..3: x;", "array[1..3] of var 0..1: bits;"),
        constraints=(
            "constraint x = 2;",
            "constraint bits = [1, 0, 1];",
        ),
        provenance=("portable CP foundation fixture",),
    )

    result = MiniZincSolver(solver=_test_solver()).solve(model)

    assert result.status is CPStatus.SATISFIED
    assert result.values == {"x": 2, "bits": [1, 0, 1]}
    assert result.runtime_seconds >= 0


def test_minizinc_reports_unsatisfiable_models():
    model = MiniZincModel(
        declarations=("var 0..1: x;",),
        constraints=("constraint x = 0;", "constraint x = 1;"),
    )

    result = MiniZincSolver(solver=_test_solver()).solve(model)

    assert result.status is CPStatus.UNSATISFIABLE
    assert result.values is None


def test_minizinc_public_trail_search_accepts_a_bit_graph():
    result = BitVectorSBox(2).analysis.find_optimal_trail(
        backend="cp",
        solver=MiniZincSolver(solver=_test_solver(), timeout_seconds=30),
    )

    assert result.is_optimal
    assert result.trail.total_weight == result.lower_bound == 0
    assert "CP" in result.metadata.technique


def test_minizinc_recovers_and_independently_verifies_reduced_speck_key():
    primitive = Speck(number_of_rounds=1)
    plaintext = 0x6574694C
    ciphertext = primitive.evaluate(plaintext, 0x1918111009080100)

    result = primitive.analysis.recover_input(
        "key",
        known_inputs={"plaintext": plaintext},
        output=ciphertext,
        solver=MiniZincSolver(solver=_test_solver(), timeout_seconds=30),
    )

    assert result.is_satisfiable
    assert primitive.evaluate(plaintext, result.value("key")) == ciphertext


def test_minizinc_reproduces_legacy_full_speck_missing_bits_result():
    primitive = Speck(number_of_rounds=22)
    problem = AnalysisProblem(
        primitive,
        (
            FixedValue(primitive.graph.input("plaintext"), 0x6574694C),
            FixedValue(primitive.graph.input("key"), 0x1918111009080100),
        ),
        {"ciphertext": primitive.graph.output},
    )

    result = primitive.analysis.solve(
        problem,
        MiniZincSolver(solver=_test_solver(), timeout_seconds=60),
    )

    assert result.is_satisfiable
    assert result.value("ciphertext") == 0xA86842F2
    assert primitive.evaluate(0x6574694C, 0x1918111009080100) == result.value("ciphertext")


def test_minizinc_proves_present_two_round_differential_optimum():
    primitive = Present(number_of_rounds=2)
    solver = MiniZincSolver(solver=_test_solver(), timeout_seconds=60)
    options = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}
    below = WordXorDifferentialCPModel(primitive, maximum_weight=3, **options)
    optimum = WordXorDifferentialCPModel(primitive, maximum_weight=4, **options)

    assert solver.solve(below.cp_model()).status is CPStatus.UNSATISFIABLE
    solved = solver.solve(optimum.cp_model())
    characteristic = optimum.decode_characteristic(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert characteristic.total_weight == 4
    assert optimum.check_characteristic(characteristic)


def test_minizinc_proves_present_three_round_linear_optimum_with_signs():
    # Gecode needs the redundant lookup tables to prove the bound in seconds.
    primitive = Present(number_of_rounds=3)
    solver = MiniZincSolver(solver=_test_solver(), timeout_seconds=60)
    options = {"nonzero_input": "plaintext", "fixed_inputs": {"key": 0}}
    below = WordXorLinearCPModel(primitive, maximum_weight=3, **options)
    optimum = WordXorLinearCPModel(primitive, maximum_weight=4, **options)

    assert solver.solve(below.cp_model()).status is CPStatus.UNSATISFIABLE
    query = optimum.cp_model()
    assert query.provenance.count("redundant_lookup_table") == 48
    solved = solver.solve(query)
    trail = optimum.decode_characteristic(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert trail.total_weight == 4
    assert trail.sign in (-1, 1)
    assert optimum.check_characteristic(trail)


def test_minizinc_reproduces_legacy_speck_truncated_round_fixture():
    model = WordDeterministicTruncatedCPModel(
        Speck(number_of_rounds=1),
        fixed_input_patterns={"plaintext": "00000000011111001110000000000000", "key": "0" * 64},
    )

    solved = MiniZincSolver(solver=_test_solver()).solve(model.cp_model())
    characteristic = model.decode_characteristic(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert str(characteristic.output_pattern) == "????100000000000????100000000011"
    assert model.check_characteristic(characteristic)


def test_minizinc_proves_impossible_and_possible_present_sbox_pairs():
    primitive = Present(number_of_rounds=1)
    problem = PropagationProblem(
        primitive,
        XOR_DIFFERENTIAL,
        provenance=("exhaustive PRESENT S-box DDT",),
    )
    impossible = SBoxDifferenceCPModel(problem, "sbox_1_0", 1, 1)
    possible = SBoxDifferenceCPModel(problem, "sbox_1_0", 1, 3)
    solver = MiniZincSolver(solver=_test_solver())

    assert solver.solve(impossible.cp_model()).status is CPStatus.UNSATISFIABLE
    solved = solver.solve(possible.cp_model())
    transition = problem.provider_for(possible.component).transition((1,), 3)

    assert solved.status is CPStatus.SATISFIED
    assert transition.is_possible
    assert transition.weight == 2


def test_minizinc_preserves_exact_present_boomerang_connectivity_entries():
    primitive = Present(number_of_rounds=1)
    component = next(item for item in primitive.graph.components if item.component_id == "sbox_1_0")
    solver = MiniZincSolver(solver=_test_solver())

    impossible = SBoxBoomerangCPModel(component, 1, 1)
    possible = SBoxBoomerangCPModel(component, 1, 2)

    assert solver.solve(impossible.cp_model()).status is CPStatus.UNSATISFIABLE
    solved = solver.solve(possible.cp_model())
    entry = possible.decode(solved.assignment)
    assert solved.status is CPStatus.SATISFIED
    assert entry.count == 4
    assert entry.weight == 2


def test_minizinc_solves_and_decodes_present_sbox_boomerang_composition():
    options = {
        "maximum_weight": 8,
        "nonzero_input": "plaintext",
        "fixed_input_differences": {"key": 0},
    }
    upper = WordXorDifferentialCPModel(Present(number_of_rounds=2), **options)
    lower = WordXorDifferentialCPModel(Present(number_of_rounds=2), **options)
    component = next(
        item for item in upper.primitive.graph.components if item.component_id == "sbox_1_0"
    )
    model = SBoxBoomerangTrailCPModel(upper, lower, SBoxBoomerangCPModel(component), unit=0)
    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.switch.is_possible
    assert trail.total_weight >= trail.search_weight


@pytest.mark.emulation_sensitive
def test_minizinc_proves_legacy_speck_five_round_differential_optimum():
    primitive = Speck(number_of_rounds=5)
    solver = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=30)
    below = SpeckXorDifferentialCPModel(
        PropagationProblem(
            primitive,
            XOR_DIFFERENTIAL,
            maximum_weight=8,
            provenance=("legacy Speck32/64-5 lower bound",),
        )
    )
    optimum = SpeckXorDifferentialCPModel(
        PropagationProblem(
            primitive,
            XOR_DIFFERENTIAL,
            maximum_weight=9,
            provenance=("legacy Speck32/64-5 optimum",),
        )
    )

    assert solver.solve(below.cp_model()).status is CPStatus.UNSATISFIABLE
    solved = solver.solve(optimum.cp_model())
    trail = optimum.decode_trail(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert trail.total_weight == 9
    assert len(trail.steps) == 5


@pytest.mark.parametrize(
    "input_difference,output_difference,weight",
    [
        (0x00400000, 0x8000840A, 3),
        (0x02110A04, 0x80008000, 6),
    ],
)
def test_minizinc_preserves_legacy_fixed_speck_three_round_differential(
    input_difference,
    output_difference,
    weight,
):
    """sat_model_test.py dictionary-based differential fixture, zero key difference."""
    primitive = Speck(number_of_rounds=3)
    model = SpeckXorDifferentialCPModel(
        PropagationProblem(
            primitive,
            XOR_DIFFERENTIAL,
            maximum_weight=weight,
            provenance=("legacy sat_model_test.py fixed Speck-3 witness",),
        ),
        input_difference=input_difference,
        output_difference=output_difference,
    )
    solved = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=10).solve(
        model.cp_model()
    )
    assert solved.status is CPStatus.SATISFIED
    trail = model.decode_trail(solved.assignment)
    assert trail.input_pattern.value == input_difference
    assert trail.output_pattern.value == output_difference
    assert trail.total_weight == weight


def test_minizinc_preserves_differential_boundary_comparison_sat_unsat():
    """sat_model_test.py::test_fix_variables_value_constraints differential cases."""
    primitive = Speck(number_of_rounds=3)
    problem = PropagationProblem(primitive, XOR_DIFFERENTIAL, maximum_weight=45)
    solver = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=10)
    for relation in ("equal", "not_equal"):
        model = SpeckXorDifferentialCPModel(problem, boundary_relation=relation)
        result = solver.solve(model.cp_model())
        assert result.status is CPStatus.SATISFIED
        trail = model.decode_trail(result.assignment)
        assert (trail.input_pattern.value == trail.output_pattern.value) == (relation == "equal")
    contradictory = SpeckXorDifferentialCPModel(
        problem,
        input_difference=1,
        output_difference=1,
        boundary_relation="not_equal",
    )
    assert solver.solve(contradictory.cp_model()).status is CPStatus.UNSATISFIABLE


def test_minizinc_preserves_legacy_mixed_exact_truncated_speck_feasibility():
    """sat_model_test.py::test_build_generic_sat_model_from_dictionary.

    Typed phase composition supersedes per-component method-name strings:
    first two data rounds exact, last data round deterministic truncated.
    """
    from claasp.analysis import SpeckHybridXorDifferentialProblem

    problem = SpeckHybridXorDifferentialProblem(
        Speck(number_of_rounds=3),
        exact_rounds=2,
        input_difference=0x00400000,
    )
    result = problem.solve(
        MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=10)
    )
    assert result is not None
    assert problem.check(result)
    assert result.exact_prefix.input_pattern.value == 0x00400000
    assert len(result.truncated_boundaries) == 2


@pytest.mark.emulation_sensitive
def test_minizinc_preserves_legacy_speck_five_round_bounded_trail_count():
    primitive = Speck(number_of_rounds=5)
    solver = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=120)
    representation = SpeckXorDifferentialCPModel(
        PropagationProblem(
            primitive,
            XOR_DIFFERENTIAL,
            maximum_weight=10,
            provenance=("legacy SMT Speck32/64-5 bounded enumeration",),
        )
    )

    result = solver.solve_all(representation.cp_model()).require_complete()
    trails = tuple(representation.decode_trail(solution) for solution in result.solutions)

    assert result.status is CPStatus.SATISFIED
    assert len(trails) == 28
    assert {trail.total_weight for trail in trails} == {9.0, 10.0}
    assert len({(trail.input_pattern.value, trail.output_pattern.value) for trail in trails}) == 28


@pytest.mark.parametrize(
    "left,right,output,carry,expected_cost",
    (
        (
            "00000000000000000000000000000000",
            "00000000?1000000?????10000001110",
            "000??????1000????????10000000010",
            "000??????0000????????00000001100",
            309,
        ),
        (
            "0000000100000000",
            "1000000000000010",
            "?111111100000010",
            None,
            700,
        ),
    ),
)
def test_minizinc_preserves_legacy_probabilistic_truncated_modadd_costs(
    left, right, output, carry, expected_cost
):
    model = ProbabilisticTruncatedModularAddCPModel(
        TruncatedXorDifference.parse(left),
        TruncatedXorDifference.parse(right),
        TruncatedXorDifference.parse(output),
        None if carry is None else TruncatedXorDifference.parse(carry),
    )

    solved = MiniZincSolver(solver=_test_solver()).solve(model.cp_model())
    transition = model.decode_transition(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert transition.scaled_weight == expected_cost
    assert check_probabilistic_truncated_modular_add(transition)


@pytest.mark.parametrize(
    "rounds,input_pattern,output_pattern,expected_weight",
    (
        (
            2,
            "00000000011111001110000000000000",
            "???????????????1???????????????1",
            1.0,
        ),
        (
            3,
            "00000000011000000000000000000000",
            "???????????????0???????????????1",
            0.0,
        ),
    ),
)
def test_minizinc_preserves_legacy_speck_probabilistic_truncated_trails(
    rounds, input_pattern, output_pattern, expected_weight
):
    primitive = Speck(number_of_rounds=rounds)
    model = WordProbabilisticTruncatedCPModel(
        PropagationProblem(
            primitive,
            PROBABILISTIC_TRUNCATED_XOR,
            provenance=("legacy probabilistic truncated Speck fixture",),
        ),
        TruncatedXorDifference.parse(input_pattern),
        TruncatedXorDifference.parse(output_pattern),
    )

    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=60).solve(model.cp_model())
    trail = model.decode_trail(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert str(trail.output_pattern) == output_pattern
    assert trail.weight == expected_weight
    assert len(trail.transitions) == rounds


def test_minizinc_decodes_a_generic_probabilistic_truncated_word_graph():
    from claasp.components import Constant, Rotate, Xor
    from claasp.unit_types import Word

    words = UnitArrayType(Word(4), (2,))
    primitive = Primitive("rotated_words", {"x": words, "k": words})
    builder, graph = primitive._builder, primitive.graph
    builder.add_round()
    rotated = builder.add_component(Rotate(graph.input("x"), 1, "right"))
    constant = builder.add_component(Constant(words, [3, 5]))
    added = builder.add_component(ModularAdd((graph.input("x"), graph.input("k"))))
    builder.set_output(builder.add_component(Xor(added, rotated, constant)))
    model = WordProbabilisticTruncatedCPModel(
        PropagationProblem(primitive, PROBABILISTIC_TRUNCATED_XOR),
        TruncatedXorDifference.parse("00100000"),
        TruncatedXorDifference.parse("00110000"),
    )

    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    trail = model.decode_trail(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    # adding a zero difference keeps each word, so the output is x XOR (x >>> 1)
    assert [str(transition.output) for transition in trail.transitions] == ["0010", "0000"]
    assert str(trail.output_pattern) == "00110000"
    tampered = dict(solved.assignment, scaled_weight=solved.assignment["scaled_weight"] + 1)
    with pytest.raises(ValueError, match="scaled weight"):
        model.decode_trail(tampered)
    xor = next(name for name in solved.assignment if name.startswith("v_xor_"))
    with pytest.raises(ValueError, match="invalid probabilistic truncated component"):
        model.decode_trail(dict(solved.assignment, **{xor: (solved.assignment[xor] + 1) % 3}))


def test_minizinc_projects_native_wordwise_states_to_typed_values():
    words = (
        WordwiseXorDifference(8, WordwiseDifferenceKind.ZERO),
        WordwiseXorDifference.known(8, 0x53),
        WordwiseXorDifference(8, WordwiseDifferenceKind.NONZERO),
        WordwiseXorDifference(8, WordwiseDifferenceKind.UNKNOWN),
    )
    model = WordwiseDifferenceCPModel(words)

    solved = MiniZincSolver(solver=_test_solver()).solve(model.cp_model())

    assert solved.status is CPStatus.SATISFIED
    assert model.decode(solved.assignment) == words


def test_minizinc_projects_wordwise_aes_single_byte_diffusion_fixture():
    words = propagate_single_active_aes_byte(AES(number_of_rounds=1), 0)
    model = WordwiseDifferenceCPModel(words)

    solved = MiniZincSolver(solver=_test_solver()).solve(model.cp_model())
    decoded = model.decode(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert tuple(word.kind for word in decoded[:4]) == (WordwiseDifferenceKind.NONZERO,) * 4
    assert all(word.kind is WordwiseDifferenceKind.ZERO for word in decoded[4:])


def test_minizinc_solves_complete_four_state_wordwise_graph():
    zero = WordwiseXorDifference(4, WordwiseDifferenceKind.ZERO)
    model = WordwiseDeterministicTruncatedCPModel(
        ToyAES(number_of_rounds=1, word_size=4, state_size=2),
        fixed_input_differences={
            "plaintext": (WordwiseXorDifference.known(4, 1), zero, zero, zero)
        },
        zero_difference_inputs=("key",),
    )

    solved = MiniZincSolver(solver=_test_solver(), timeout_seconds=30).solve(model.cp_model())
    trail = model.decode_characteristic(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert tuple(item.kind for item in trail.output_differences) == (
        WordwiseDifferenceKind.NONZERO,
        WordwiseDifferenceKind.ZERO,
        WordwiseDifferenceKind.ZERO,
        WordwiseDifferenceKind.ZERO,
    )
    assert model.check_characteristic(trail)


def test_minizinc_proves_and_decodes_an_impossible_middle_boundary():
    model = ImpossibleBoundaryCPModel(
        ImpossiblePropagationBoundary(
            TruncatedXorDifference.parse("01??0"),
            TruncatedXorDifference.parse("00?11"),
        )
    )

    solved = MiniZincSolver(solver=_test_solver()).solve(model.cp_model())
    boundary = model.decode_boundary(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert boundary.contradictory_positions == (1, 4)


def test_minizinc_rejects_a_compatible_middle_boundary():
    model = ImpossibleBoundaryCPModel(
        ImpossiblePropagationBoundary(
            TruncatedXorDifference.parse("01??0"),
            TruncatedXorDifference.parse("?1?00"),
        )
    )

    solved = MiniZincSolver(solver=_test_solver()).solve(model.cp_model())

    assert solved.status is CPStatus.UNSATISFIABLE


def test_minizinc_solves_generic_word_impossible_split():
    model = WordImpossibleCPModel(
        Speck(number_of_rounds=3),
        middle_round=1,
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    solved = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=30).solve(
        model.cp_model()
    )
    assert solved.status is CPStatus.SATISFIED
    assert model.decode_trail(solved.assignment).boundary.is_impossible


def test_minizinc_solves_complete_wordwise_impossible_graphs():
    model = WordwiseImpossibleCPModel(
        ToyAES(number_of_rounds=2, word_size=4, state_size=2),
        middle_round=1,
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    solved = MiniZincSolver(solver=_test_solver(require_chuffed=True), timeout_seconds=30).solve(
        model.cp_model()
    )
    trail = model.decode_trail(solved.assignment)

    assert solved.status is CPStatus.SATISFIED
    assert len(trail.middle.contradictory_positions) == 1
    position = trail.middle.contradictory_positions[0]
    assert (
        trail.middle.forward_states[position],
        trail.middle.backward_states[position],
    ) in model._sat_model._INCOMPATIBLE


def test_public_api_finds_generic_impossible_split_with_cp_backend():
    result = Speck(number_of_rounds=3).analysis.find_impossible_xor_differential(
        1,
        backend="cp",
        solver=MiniZincSolver(solver=_test_solver(), timeout_seconds=60),
    )

    assert result.independently_valid
    assert result.characteristic.is_impossible
    assert result.provenance[0].endswith("backend 'cp'")


def test_public_api_preserves_probabilistic_truncated_speck_fixture():
    primitive = Speck(number_of_rounds=2)
    result = primitive.analysis.find_lowest_weight_probabilistic_truncated_xor_differential_trail(
        "00000000011111001110000000000000",
        "???????????????1???????????????1",
        solver=MiniZincSolver(solver=_test_solver(), timeout_seconds=60),
    )

    assert result.independently_valid
    assert result.characteristic.weight == 1.0


def test_public_api_preserves_exact_sbox_boomerang_search():
    primitive = Present(number_of_rounds=1)
    result = primitive.analysis.find_sbox_boomerang_transition(
        "sbox_1_0",
        input_difference=1,
        output_difference=2,
        solver=MiniZincSolver(solver=_test_solver()),
    )

    assert result.independently_valid
    assert result.characteristic.count == 4


def test_public_api_maximizes_extended_sbox_switch_tables():
    from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics

    primitive = Present(number_of_rounds=1)
    for table in ("ubct", "lbct", "ebct"):
        result = primitive.analysis.find_sbox_boomerang_transition(
            "sbox_1_0",
            table=table,
            input_difference=1,
            output_difference=2,
            solver=MiniZincSolver(solver=_test_solver()),
        )
        entry = result.characteristic
        assert entry.table.value == table
        assert entry.count == max(
            count
            for key, count in SBoxBoomerangSemantics(PRESENT_SBOX).switch_counts(table).items()
            if key[0] == 1 and key[-1] == 2
        )


def test_minizinc_optimizes_nonintegral_heys_correlations_exactly():
    from fractions import Fraction
    from math import prod

    from claasp.primitives.toy_primitives.heys import HEYS_SBOX

    result = BitVectorSBox(lookup_table=HEYS_SBOX).analysis.find_optimal_trail(
        kind="xor_linear",
        backend="cp",
        solver=MiniZincSolver(timeout_seconds=20),
    )
    correlation = prod(
        abs(Fraction(s.transition.numerator, s.transition.denominator)) for s in result.trail.steps
    )
    assert correlation == Fraction(3, 4)
    assert result.is_optimal


def test_minizinc_direct_linear_wrapper_enforces_output_mask():
    from claasp.primitives import BitVectorSBox

    p = BitVectorSBox(2, (0, 1, 2, 3))
    driver = MiniZincSolver(solver=_test_solver(), timeout_seconds=10)
    for mask, possible in ((0b01, True), (0b10, False)):
        model = WordXorLinearCPModel(
            p, maximum_weight=0, fixed_input_masks={"input": 0b01}, output_mask=mask
        )
        solved = driver.solve(model.cp_model())
        assert (solved.status is CPStatus.SATISFIED) == possible
        if possible:
            trail = model.decode_characteristic(solved.assignment)
            assert trail.output_mask == mask and model.check_characteristic(trail)
        else:
            assert solved.status is CPStatus.UNSATISFIABLE


def test_minizinc_tdlt_search_decodes_a_checked_optimum():
    from fractions import Fraction

    result = ToySpeck(4).analysis.find_optimal_xor_differential_linear_trail(
        prefix_rounds=1, output_mask=0x11, formulation="truncated_differential_linear_table"
    )
    assert result.require_complete().weight == Fraction(2)
    (middle,) = result.trail.middle
    assert middle.component_id == "modular_add_1_1"
    assert middle.is_possible


def test_minizinc_tdlt_search_tries_every_prefix():
    result = ToySpeck(3).analysis.find_optimal_xor_differential_linear_trail(
        formulation="truncated_differential_linear_table"
    )
    assert result.require_complete().attempted_prefix_rounds == (1, 2)
    assert result.weight == 0
