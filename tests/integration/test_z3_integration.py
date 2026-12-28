import shutil

import pytest

from claasp.analysis import AnalysisProblem, FixedValue, TrailKind
from claasp.drivers.solvers import SatStatus, Z3Solver
from claasp.primitives import BitVectorSBox, Present, Speck, ToySpeck
from claasp.primitives.block_ciphers.present import PRESENT_SBOX
from claasp.representations.constraints.smt import (
    ModularAddDeterministicTruncatedSMTModel,
    ModularAddXorLinearSMTModel,
    SBoxTransitionSMTModel,
    WordDeterministicTruncatedSMTModel,
    WordXorDifferentialSMTModel,
    WordXorLinearSMTModel,
)

pytestmark = pytest.mark.external


def test_z3_preserves_deterministic_truncated_modular_add_relation():
    solver = Z3Solver(timeout_seconds=10)
    accepted_model = ModularAddDeterministicTruncatedSMTModel(4)
    accepted = solver.solve(
        accepted_model.smt_formula(left_pattern="0001", right_pattern="0001", output_pattern="???0")
    )
    assert accepted.status is SatStatus.SATISFIABLE
    assert tuple(map(str, accepted_model.decode_transition(accepted.assignment))) == (
        "0001",
        "0001",
        "???0",
    )

    rejected_model = ModularAddDeterministicTruncatedSMTModel(4)
    rejected = solver.solve(
        rejected_model.smt_formula(left_pattern="0001", right_pattern="0001", output_pattern="0000")
    )
    assert rejected.status is SatStatus.UNSATISFIABLE


def test_z3_preserves_deterministic_truncated_toy_speck_trail():
    options = {
        "fixed_input_patterns": {"plaintext": "00000001", "key": "0" * 16},
        "output_pattern": "???0????",
    }
    model = WordDeterministicTruncatedSMTModel(ToySpeck(2), **options)
    solved = Z3Solver(timeout_seconds=10).solve(model.smt_formula())
    assert solved.status is SatStatus.SATISFIABLE
    trail = model.decode_characteristic(solved.assignment)
    assert str(trail.output_pattern) == "???0????"
    assert model.check_characteristic(trail)

    rejected = WordDeterministicTruncatedSMTModel(
        ToySpeck(2),
        fixed_input_patterns=options["fixed_input_patterns"],
        output_pattern="00000000",
    )
    assert (
        Z3Solver(timeout_seconds=10).solve(rejected.smt_formula()).status is SatStatus.UNSATISFIABLE
    )


def test_z3_solves_and_independently_checks_word_differential_and_linear_trails():
    solver = Z3Solver(timeout_seconds=10)
    differential = WordXorDifferentialSMTModel(
        ToySpeck(2), fixed_weight=1, fixed_input_differences={"key": 0}
    )
    differential_result = solver.solve(differential.smt_formula())
    assert differential_result.status is SatStatus.SATISFIABLE
    differential_trail = differential.decode_characteristic(differential_result.assignment)
    assert differential_trail.total_weight == 1
    assert differential.check_characteristic(differential_trail)

    linear = WordXorLinearSMTModel(
        ToySpeck(2), maximum_weight=2, nonzero_input="plaintext", fixed_inputs={"key": 0}
    )
    linear_result = solver.solve(linear.smt_formula())
    assert linear_result.status is SatStatus.SATISFIABLE
    linear_trail = linear.decode_characteristic(linear_result.assignment)
    assert linear_trail.total_weight <= 2
    assert linear.check_characteristic(linear_trail)


@pytest.mark.parametrize("start_cnf", (False, True))
def test_z3_incremental_queries_reject_mutation_and_close_process(start_cnf):
    from claasp.representations.constraints.smt import SMTFormula

    formula = SMTFormula(("state",), ((1,),), ("fixed",))
    initial = formula.to_cnf() if start_cnf else formula
    with Z3Solver(timeout_seconds=10).incremental(initial) as session:
        assert session.solve(initial).status is SatStatus.SATISFIABLE
        contradictory = SMTFormula(("state",), ((1,), (-1,)), ("fixed", "contradictory"))
        current = contradictory if start_cnf else contradictory.to_cnf()
        assert session.solve(current).status is SatStatus.UNSATISFIABLE
        with pytest.raises(ValueError, match="append assertions"):
            session.solve(formula)
    assert session.process.poll() is not None


def test_z3_recovers_and_independently_verifies_reduced_speck_key():
    assert shutil.which("z3") is not None, "the external test job must install Z3"
    primitive = Speck(number_of_rounds=1)
    plaintext = 0x6574694C
    ciphertext = primitive.evaluate(plaintext, 0x1918111009080100)

    result = primitive.analysis.recover_input(
        "key",
        known_inputs={"plaintext": plaintext},
        output=ciphertext,
        solver=Z3Solver(timeout_seconds=30),
    )

    assert result.status is SatStatus.SATISFIABLE
    assert primitive.evaluate(plaintext, result.value("key")) == ciphertext


def test_z3_reproduces_legacy_full_speck_missing_bits_result():
    primitive = Speck(number_of_rounds=22)
    problem = AnalysisProblem(
        primitive,
        (
            FixedValue(primitive.graph.input("plaintext"), 0x6574694C),
            FixedValue(primitive.graph.input("key"), 0x1918111009080100),
        ),
        {"ciphertext": primitive.graph.output},
    )

    result = primitive.analysis.solve(problem, Z3Solver(timeout_seconds=30))

    assert result.is_satisfiable
    assert result.value("ciphertext") == 0xA86842F2
    assert primitive.evaluate(0x6574694C, 0x1918111009080100) == result.value("ciphertext")


def test_z3_proves_present_sbox_transition_feasibility_and_impossibility():
    model = SBoxTransitionSMTModel(PRESENT_SBOX, TrailKind.XOR_DIFFERENTIAL)
    solver = Z3Solver(timeout_seconds=10)

    possible = solver.solve(model.smt_formula(input_pattern=1, output_pattern=3))
    impossible = solver.solve(model.smt_formula(input_pattern=1, output_pattern=1))

    assert possible.status is SatStatus.SATISFIABLE
    assert model.decode_transition(possible.assignment).weight == 2.0
    assert impossible.status is SatStatus.UNSATISFIABLE


def test_z3_proves_and_extracts_present_two_round_optimum():
    primitive = Present(number_of_rounds=2)
    solver = Z3Solver(timeout_seconds=30)

    def bounded(weight):
        return WordXorDifferentialSMTModel(
            primitive,
            maximum_weight=weight,
            nonzero_input="plaintext",
            fixed_input_differences={"key": 0},
        )

    assert solver.solve(bounded(3).smt_formula()).status is SatStatus.UNSATISFIABLE
    optimum = bounded(4)
    solved = solver.solve(optimum.smt_formula())
    trail = optimum.decode_characteristic(solved.assignment)

    assert solved.status is SatStatus.SATISFIABLE
    assert trail.total_weight == 4.0
    assert optimum.check_characteristic(trail)


def test_z3_proves_and_extracts_present_three_round_linear_optimum():
    """Round keys are constants, so only the data path carries masks, as in v4."""
    primitive = Present(number_of_rounds=3)
    solver = Z3Solver(timeout_seconds=30)

    def bounded(weight):
        return WordXorLinearSMTModel(
            primitive,
            maximum_weight=weight,
            nonzero_input="plaintext",
            fixed_inputs={"key": 0},
        )

    assert solver.solve(bounded(3).smt_formula()).status is SatStatus.UNSATISFIABLE
    optimum = bounded(4)
    solved = solver.solve(optimum.smt_formula())
    trail = optimum.decode_characteristic(solved.assignment)

    assert solved.status is SatStatus.SATISFIABLE
    assert trail.total_weight == 4.0
    assert optimum.check_characteristic(trail)


def test_z3_restores_speck_linear_modular_add_reference_transitions():
    solver = Z3Solver(timeout_seconds=10)
    model = ModularAddXorLinearSMTModel(16)
    reference = (
        (0x6081, 0x40C1, 0x4081),
        (0x0001, 0x0001, 0x0001),
        (0x0000, 0x0000, 0x0000),
        (0x0800, 0x0800, 0x0C00),
    )
    transitions = []
    for left, right, output in reference:
        solved = solver.solve(
            model.smt_formula(left_mask=left, right_mask=right, output_mask=output)
        )
        assert solved.status is SatStatus.SATISFIABLE
        transitions.append(model.decode_transition(solved.assignment))

    assert [transition.weight for transition in transitions] == [2.0, 0.0, 0.0, 1.0]
    assert [transition.sign for transition in transitions] == [1, 1, 1, -1]
    assert sum(transition.weight for transition in transitions) == 3.0


def test_z3_public_trail_search_accepts_a_bit_graph():
    result = BitVectorSBox(2).analysis.find_optimal_trail(backend="smt")

    assert result.is_optimal
    assert result.trail.total_weight == result.lower_bound == 0
    assert "SMT" in result.metadata.technique


def test_z3_optimizes_nonintegral_heys_correlations_exactly():
    from fractions import Fraction
    from math import prod

    from claasp.primitives import Heys

    result = Heys(number_of_rounds=1).analysis.find_optimal_trail(
        kind="xor_linear",
        backend="smt",
        solver=Z3Solver(timeout_seconds=20),
    )
    correlation = prod(
        abs(Fraction(s.transition.numerator, s.transition.denominator)) for s in result.trail.steps
    )
    assert correlation == Fraction(3, 4)
    assert result.is_optimal


def test_fractional_weight_intervals_and_explicit_fixed_weight_tolerance():
    from claasp.primitives import BitVectorSBox, Heys
    from claasp.primitives.toy_primitives.heys import HEYS_SBOX
    from claasp.representations.constraints.smt import WordXorDifferentialSMTModel

    cipher = Heys(number_of_rounds=1)
    for options, count in [
        ({"maximum_weight": 1.41}, 0),
        ({"minimum_weight": 1.41, "maximum_weight": 1.42}, 1),
        ({"fixed_weight": 1.42}, 0),
        ({"fixed_weight": 1.42, "weight_tolerance": 0.01}, 1),
    ]:
        result = cipher.analysis.enumerate_xor_differential_trails(
            **options,
            fixed_input_differences={"plaintext": 0x2000, "key": 0},
            output_difference=0x5000,
            solver=Z3Solver(),
        ).require_complete()
        assert len(result.trails) == count
        for trail in result.trails:
            checker = WordXorDifferentialSMTModel(cipher, **options)
            checker.smt_formula()
            assert checker.check_characteristic(trail)

    primitive = BitVectorSBox(4, HEYS_SBOX)
    # abs(Walsh)/16 = 3/4 has weight 0.415037..., not exactly 0.42.
    result = primitive.analysis.enumerate_xor_linear_trails(
        minimum_weight=0.41,
        maximum_weight=0.42,
        fixed_input_masks={"input": 1},
        solver=Z3Solver(),
    ).require_complete()
    assert result.trails
    assert all(0.41 <= trail.total_weight <= 0.42 for trail in result.trails)
    exact = primitive.analysis.enumerate_xor_linear_trails(
        fixed_weight=0.42,
        fixed_input_masks={"input": 1},
        solver=Z3Solver(),
    ).require_complete()
    assert not exact.trails


def test_fractional_query_api_doctests():
    """Run optional-solver API examples with their real driver in CI."""
    import doctest
    import importlib

    from claasp.analysis import Analysis

    runner = doctest.DocTestRunner()
    for method in (
        Analysis.enumerate_xor_differential_trails,
        Analysis.enumerate_xor_linear_trails,
    ):
        module = importlib.import_module(method.__module__)
        docstring = method.__doc__
        assert docstring is not None
        test = doctest.DocTestParser().get_doctest(
            docstring, vars(module).copy(), method.__qualname__, module.__file__, 0
        )
        assert test.examples
        for example in test.examples:
            example.options[doctest.SKIP] = False
        runner.run(test)
    assert runner.summarize().failed == 0


def test_z3_direct_linear_smt_formula_enforces_output_mask():
    p = BitVectorSBox(2, (0, 1, 2, 3))
    for mask, possible in ((0b01, True), (0b10, False)):
        model = WordXorLinearSMTModel(
            p, maximum_weight=0, fixed_input_masks={"input": 0b01}, output_mask=mask
        )
        solved = Z3Solver(timeout_seconds=10).solve(model.smt_formula())
        assert (solved.status is SatStatus.SATISFIABLE) == possible
        if possible:
            trail = model.decode_characteristic(solved.assignment)
            assert trail.output_mask == mask and model.check_characteristic(trail)


def test_component_override_changes_the_generic_present_optimum():
    from dataclasses import replace

    from claasp.components import BitVectorSBox
    from claasp.semantics import XOR_DIFFERENTIAL
    from claasp.semantics.cryptanalysis import (
        ComponentSemanticsBinding,
        default_component_semantics,
    )

    base = default_component_semantics()

    class Heavier:
        """Halve the probability of every nonzero S-box transition."""

        def __init__(self, provider):
            self.provider = provider

        def transition(self, input_patterns, output_pattern):
            transition = self.provider.transition(input_patterns, output_pattern)
            if transition.is_possible and input_patterns[0]:
                return replace(transition, denominator=2 * transition.denominator)
            return transition

    registry = base.register(
        ComponentSemanticsBinding(
            XOR_DIFFERENTIAL,
            BitVectorSBox,
            lambda component: Heavier(base.provider(component, XOR_DIFFERENTIAL)),
        )
    )
    primitive = Present(number_of_rounds=2)
    options = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}
    below = WordXorDifferentialSMTModel(primitive, maximum_weight=5, registry=registry, **options)
    optimum = WordXorDifferentialSMTModel(primitive, maximum_weight=6, registry=registry, **options)

    # Two active S-boxes each cost one more than in the reviewed optimum of 4.
    assert Z3Solver(timeout_seconds=60).solve(below.smt_formula()).status.value == "unsatisfiable"
    solved = Z3Solver(timeout_seconds=60).solve(optimum.smt_formula())
    characteristic = optimum.decode_characteristic(solved.assignment)
    assert characteristic.total_weight == 6
    assert optimum.check_characteristic(characteristic)
