"""Quasidifferential backend selection, trail bases and key dependence, without a solver."""

from dataclasses import replace
from fractions import Fraction
from io import StringIO

import pytest

from claasp import InputVisibility, Primitive, PrimitiveInput, UnitArrayType
from claasp.analysis import TrailSearchBackend
from claasp.analysis.quasidifferential import (
    FixedKeyProbabilityDistribution,
    KeyIndependentDifferentialSearch,
    QuasidifferentialAnalysis,
    QuasidifferentialTrail,
    QuasidifferentialTrailBasis,
    _dyadic_weight,
    _gf2_rank,
    _key_mask_basis,
    _selected_solver,
    combine_deterministic_trail_bases,
)
from claasp.components import BitwiseAnd, Xor
from claasp.drivers.solvers import KissatSolver, SatResult, SatStatus, Z3Solver
from claasp.graph import as_selection
from claasp.primitives import Speck
from claasp.unit_types import Word


class _Infeasible:
    """Answer every query UNSAT and remember the formulas it received."""

    def __init__(self):
        self.formulas = []

    def solve(self, formula):
        self.formulas.append(formula)
        return SatResult(SatStatus.UNSATISFIABLE, None, 0, "", "")


class _Dpll:
    """Small DPLL oracle with unit propagation for tiny CNF formulas."""

    def solve(self, formula):
        values = self._search([tuple(clause) for clause in formula.clauses], {})
        if values is None:
            return SatResult(SatStatus.UNSATISFIABLE, None, 0, "", "")
        assignment = {
            name: int(values.get(index, False)) for index, name in enumerate(formula.variables, 1)
        }
        return SatResult(SatStatus.SATISFIABLE, assignment, 0, "", "")

    def _search(self, clauses, values):
        while True:
            simplified = []
            unit = None
            for clause in clauses:
                if any(values.get(abs(lit)) == (lit > 0) for lit in clause):
                    continue
                remaining = [lit for lit in clause if abs(lit) not in values]
                if not remaining:
                    return None
                if len(remaining) == 1 and unit is None:
                    unit = remaining[0]
                simplified.append(remaining)
            if unit is None:
                break
            values = {**values, abs(unit): unit > 0}
            clauses = simplified
        if not simplified:
            return values
        literal = simplified[0][0]
        for value in (literal > 0, literal < 0):
            found = self._search(simplified, {**values, abs(literal): value})
            if found is not None:
                return found
        return None


def _keyed(component, width=1):
    """Return plaintext <component> key on one word of ``width`` bits."""
    word = UnitArrayType(Word(width), (1,))
    primitive = Primitive(
        "keyed",
        {
            "plaintext": PrimitiveInput(word, role="plaintext"),
            "key": PrimitiveInput(word, role="key", visibility=InputVisibility.SECRET),
        },
    )
    primitive._builder.add_round()
    operands = tuple(as_selection(primitive.graph.input(name)) for name in ("plaintext", "key"))
    primitive._builder.set_output(primitive._builder.add_component(component(operands)))
    return primitive


class _NoWitness:
    def solve(self, formula):
        return SatResult(SatStatus.SATISFIABLE, None, 0, "", "")


@pytest.mark.parametrize(
    ("backend", "expected"),
    [
        ("sat", KissatSolver),
        (TrailSearchBackend.SAT, KissatSolver),
        ("smt", Z3Solver),
        ("auto", Z3Solver),
        (TrailSearchBackend.AUTO, Z3Solver),
    ],
)
def test_backend_selects_the_default_solver(backend, expected):
    assert type(_selected_solver(backend, None)) is expected


def test_explicit_solver_overrides_the_backend_default():
    solver = _Infeasible()
    assert _selected_solver("sat", solver) is solver


@pytest.mark.parametrize("backend", ["milp", "cp", "dependency_free", "kissat", None])
def test_unsupported_backend_is_rejected(backend):
    with pytest.raises(ValueError, match="unsupported quasidifferential backend"):
        _selected_solver(backend, None)


def test_solver_without_solve_method_is_rejected():
    solver = object()
    with pytest.raises(TypeError, match="solve"):
        _selected_solver("sat", solver)


def test_backend_is_validated_before_the_model_is_built():
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    with pytest.raises(ValueError, match="unsupported quasidifferential backend"):
        analysis.estimate_fixed_key_probability(1, 1, 0, backend="milp")


def test_facade_entry_points_forward_backend_and_solver():
    analysis = Speck(number_of_rounds=1).analysis
    solver = _Infeasible()
    assert analysis.find_one_xor_quasidifferential_trail(backend="sat", solver=solver) is None
    enumeration = analysis.enumerate_xor_quasidifferential_trails(
        backend="smt", solver=solver, maximum_trails=3
    )
    assert enumeration.complete
    assert enumeration.trails == ()
    with pytest.raises(ValueError, match="no quasidifferential trail"):
        analysis.find_lowest_weight_xor_quasidifferential_trail(backend="sat", solver=solver)
    assert len(solver.formulas) == 3


def test_satisfiable_answer_without_witness_is_rejected():
    analysis = Speck(number_of_rounds=1).analysis
    solver = _NoWitness()
    with pytest.raises(RuntimeError, match="invalid quasidifferential witness"):
        analysis.enumerate_xor_quasidifferential_trails(backend="sat", solver=solver)


# Deterministic trail bases and key dependence, checked without a solver.


def _trail(key_mask, coefficient, name="key"):
    return QuasidifferentialTrail("toy", {}, {name: key_mask}, 0, 0, (), coefficient)


_PLACEHOLDER = _trail(0, Fraction(1, 2))


def test_gf2_rank_detects_inconsistent_equations():
    assert _gf2_rank([(0b011, 1), (0b110, 0), (0b101, 1)]) == (2, True)
    assert _gf2_rank([(0b011, 1), (0b110, 0), (0b101, 0)]) == (2, False)
    assert _gf2_rank([(0, 1)]) == (0, False)


def test_key_mask_basis_gives_coordinates_in_echelon_basis():
    basis, coordinates = _key_mask_basis([0, 0b110, 0b011, 0b101])
    assert basis == [0b110, 0b11]
    assert coordinates[0b101] == (1, 1)
    assert coordinates[0] == (0, 0)


def test_dyadic_weight_rejects_other_coefficients():
    assert _dyadic_weight(Fraction(-1, 8)) == 3
    with pytest.raises(ValueError, match="power of two"):
        _dyadic_weight(Fraction(3, 8))


def test_combined_bases_reproduce_example_2_of_beyne_neyt_sajjad():
    # K1 = k0 + k1, K2 = k2 + k3, K3 = k4: 2^-7 when K1 + K2 = 1, and 2^-9
    # when K1 = 0, K2 = 1, K3 = 0.
    first = QuasidifferentialTrailBasis(8, _PLACEHOLDER, (_PLACEHOLDER,), ((0b01111, 1),), 1, True)
    second = QuasidifferentialTrailBasis(
        12, _PLACEHOLDER, (_PLACEHOLDER,) * 3, ((0b00011, 0), (0b01100, 1), (0b10000, 0)), 3, True
    )
    distribution = combine_deterministic_trail_bases([first, second])
    assert distribution == {
        Fraction(0): Fraction(1, 2),
        Fraction(1, 128): Fraction(3, 8),
        Fraction(1, 128) + Fraction(1, 512): Fraction(1, 8),
    }
    result = FixedKeyProbabilityDistribution((first, second), distribution, True)
    assert result.average_probability == Fraction(1, 2**8) + Fraction(1, 2**12)


def test_unsolvable_basis_gives_probability_zero_to_every_key():
    basis = QuasidifferentialTrailBasis(4, _PLACEHOLDER, (_PLACEHOLDER,), ((0, 1),), 0, False)
    assert basis.weak_key_fraction == 0
    assert basis.probability_in_class == 0
    assert combine_deterministic_trail_bases([basis]) == {Fraction(0): Fraction(1)}


def test_key_dependence_of_trails_sums_each_key_class_exactly():
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    trails = (_trail(0, Fraction(1, 128)), _trail(0b11, Fraction(-1, 128)))
    result = analysis.key_dependence_of_trails(trails)
    assert result.key_mask_rank == 1
    assert result.distribution == {Fraction(0): Fraction(1, 2), Fraction(1, 64): Fraction(1, 2)}
    assert result.key_dependent
    assert not result.key_independent
    assert not result.impossible
    assert not analysis.key_dependence_of_trails(trails[:1]).key_dependent
    cancelling = (_trail(0b1, Fraction(1, 4)), _trail(0b1, Fraction(-1, 4)))
    assert analysis.key_dependence_of_trails(cancelling).impossible


def test_key_dependence_above_rank_bound_decides_nothing():
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    trails = tuple(_trail(1 << bit, Fraction(1, 16)) for bit in range(3))
    result = analysis.key_dependence_of_trails(trails, maximum_key_mask_rank=2)
    assert result.distribution is None
    assert result.key_independent is None
    assert "rank 3" in result.diagnostic


def test_result_tables_print_their_fields():
    output = StringIO()
    trails = (_trail(0b1, Fraction(1, 4)),)
    dependence = QuasidifferentialAnalysis(Speck(number_of_rounds=1)).key_dependence_of_trails(
        trails
    )
    KeyIndependentDifferentialSearch(
        replace(dependence, input_difference=1, output_difference=2), ()
    ).to_terminal(file=output)
    QuasidifferentialTrailBasis(2, _PLACEHOLDER, (), (), 0, True).to_terminal(file=output)
    assert "0x1 -> 0x2" in output.getvalue()
    assert "dimension" in output.getvalue()


def test_infeasible_queries_give_empty_bases_and_impossible_differentials():
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    solver = _Infeasible()
    basis = analysis.find_deterministic_trail_basis(3, solver=solver)
    assert basis.characteristic is None
    assert basis.probability_in_class == 0
    distribution = analysis.estimate_fixed_key_probability_distribution(
        1, 1, maximum_weight=4, solver=solver
    )
    assert distribution.bases == ()
    assert distribution.distribution == {Fraction(0): Fraction(1)}
    checked = analysis.check_differential_key_dependence(1, 1, solver=solver)
    assert checked.complete
    assert checked.impossible
    assert checked.input_difference == 1
    limited = analysis.check_differential_key_dependence(1, 1, maximum_weight=3, solver=solver)
    assert limited.distribution is None
    assert limited.key_independent is None
    search = analysis.find_key_independent_differential(candidates=[(1, 1)], solver=solver)
    assert search.found is None
    assert search.impossible_differentials == search.checked
    assert analysis.find_key_independent_differential(solver=solver).checked == ()


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda a: a.find_deterministic_trail_basis(2.5), "nonnegative integer"),
        (
            lambda a: a.estimate_fixed_key_probability_distribution(
                1, 1, maximum_weight=3, maximum_characteristics=0
            ),
            "maximum_characteristics",
        ),
        (lambda a: a.find_key_independent_differential(maximum_candidates=0), "maximum_candidates"),
        (lambda a: a.find_key_independent_differential(input_name="key"), "public input"),
    ],
)
def test_invalid_options_are_rejected(call, message):
    analysis = QuasidifferentialAnalysis(Speck(number_of_rounds=1))
    with pytest.raises(ValueError, match=message):
        call(analysis)


def test_keyed_and_basis_distribution_and_dependence_agree_with_counting():
    # y = x & k: the difference 1 -> 1 holds for every x when k = 1, never when k = 0.
    analysis = QuasidifferentialAnalysis(_keyed(BitwiseAnd))
    expected = {Fraction(0): Fraction(1, 2), Fraction(1): Fraction(1, 2)}
    basis = analysis.find_deterministic_trail_basis(
        1, solver=_Dpll(), fixed_differences={"plaintext": 1}, output_difference=1
    )
    assert (basis.dimension, basis.key_equations) == (1, ((1, 1),))
    assert basis.probability_in_class == 1
    assert basis.weak_key_fraction == Fraction(1, 2)
    distribution = analysis.estimate_fixed_key_probability_distribution(
        1, 1, maximum_weight=1, solver=_Dpll()
    )
    assert distribution.distribution == expected
    assert distribution.complete
    truncated = analysis.estimate_fixed_key_probability_distribution(
        1, 1, maximum_weight=1, maximum_characteristics=1, solver=_Dpll()
    )
    assert len(truncated.bases) == 1
    checked = analysis.check_differential_key_dependence(1, 1, solver=_Dpll())
    assert checked.complete
    assert checked.key_dependent
    assert checked.distribution == expected


def test_key_independent_search_stops_at_first_independent_differential():
    dependent = QuasidifferentialAnalysis(_keyed(BitwiseAnd, width=2))
    search = dependent.find_key_independent_differential(maximum_candidates=3, solver=_Dpll())
    assert search.found is None
    assert len(search.checked) == 3
    independent = QuasidifferentialAnalysis(_keyed(Xor, width=2))
    search = independent.find_key_independent_differential(
        candidates=[(1, 1), (2, 2)], solver=_Dpll()
    )
    assert (search.found.input_difference, search.found.output_difference) == (1, 1)
    assert search.found.distribution == {Fraction(1): Fraction(1)}
    assert len(search.checked) == 1
