import shutil

import pytest

from claasp.analysis import ImpossibleSearchResult, XorDifferentialLinearSearchResult
from claasp.primitives import ToySpeck


def test_composed_status_never_conflates_unknown_with_exhaustion():
    from enum import Enum

    class Status(Enum):
        UNKNOWN = "unknown"

    class UnknownSolver:
        def solve(self, formula):
            from types import SimpleNamespace

            return SimpleNamespace(status=Status.UNKNOWN, assignment=None, runtime_seconds=0)

    primitive = ToySpeck(3)
    result = primitive.analysis.search_impossible_differentials(solver=UnknownSolver())
    assert not result.complete and not result.found
    with pytest.raises(RuntimeError):
        result.require_complete()
    result = primitive.analysis.find_optimal_xor_differential_linear_trail(solver=UnknownSolver())
    assert not result.complete and not result.found
    with pytest.raises(RuntimeError):
        result.require_complete()


def test_search_validation_precedes_execution():
    primitive = ToySpeck(3)
    for options in (
        {"middle_round": 0},
        {"split_order": (1, 1)},
        {"limit": 0},
        {"representation": "invented"},
    ):
        with pytest.raises(ValueError):
            primitive.analysis.search_impossible_differentials(**options)
    with pytest.raises(ValueError):
        primitive.analysis.find_optimal_xor_differential_linear_trail(prefix_rounds=3)
    assert ImpossibleSearchResult((), (), True, "exhausted UNSAT").require_complete().complete
    assert XorDifferentialLinearSearchResult(None, None, None, (), True).require_complete().complete


def test_aes_defaults_to_explicitly_reported_wordwise_model():
    import shutil

    if not shutil.which("kissat"):
        pytest.skip("requires Kissat")
    from claasp.primitives import AES

    result = AES(number_of_rounds=2).analysis.search_impossible_differentials()
    assert result.found and not result.complete
    candidate = result.candidates[0]
    assert candidate.representation == "wordwise"
    assert candidate.trail.middle.contradictory_positions
    assert candidate.middle_round == 2  # After the first published encryption round.
    # Independent concrete checks of an abstract impossible external pattern.
    from claasp.semantics.cryptanalysis import WordwiseDifferenceKind as Kind

    forward = dict(candidate.trail.forward.input_differences)["plaintext"]
    backward = dict(candidate.trail.backward.input_differences)["output"]
    delta = sum(
        ((item.value or 0) if item.kind in (Kind.ZERO, Kind.KNOWN) else 1) << (8 * (15 - i))
        for i, item in enumerate(forward)
    )
    primitive = AES(number_of_rounds=2)
    for x in range(16):
        first = primitive.evaluate(plaintext=x, key=0x12345678)
        second = primitive.evaluate(plaintext=x ^ delta, key=0x12345678)
        assert isinstance(first, int) and isinstance(second, int)
        value = first ^ second
        words = tuple((value >> (8 * (15 - i))) & 255 for i in range(16))

        def matches(word, abstract):
            return (
                word == abstract.value
                if abstract.kind in (Kind.ZERO, Kind.KNOWN)
                else word != 0
                if abstract.kind is Kind.NONZERO
                else True
            )

        assert not all(matches(word, abstract) for word, abstract in zip(words, backward))


def test_full_aes_returns_model_exhaustion_not_a_domain_error():
    import shutil

    if not shutil.which("kissat"):
        pytest.skip("requires Kissat")
    from claasp.primitives import AES

    result = AES().analysis.search_impossible_differentials()
    assert not result.found and result.complete
    assert result.representation == "wordwise"
    assert result.termination == "exhausted UNSAT"
    assert result.attempted_rounds == tuple(range(2, 11))
    from io import StringIO

    output = StringIO()
    result.to_terminal(file=output)
    assert "Truncated model: wordwise" in output.getvalue()
    assert "only to the selected truncated model" in output.getvalue()


def test_explicit_bitwise_search_supports_small_binary_field_graphs():
    import shutil

    if not shutil.which("kissat"):
        pytest.skip("requires Kissat")
    from claasp.primitives import ToyAES

    result = ToyAES(
        number_of_rounds=2, word_size=4, state_size=2
    ).analysis.search_impossible_differentials(representation="bitwise")
    assert result.representation == "bitwise"
    assert result.complete or result.found


@pytest.mark.parametrize(
    "name", ("Speck", "Simon", "ChaChaPermutation", "SalsaPermutation", "ChaChaBlockFunction")
)
@pytest.mark.skipif(shutil.which("kissat") is None, reason="requires Kissat")
def test_extended_wordwise_search_returns_checked_candidates(name):
    from claasp import primitives

    p = getattr(primitives, name)(number_of_rounds=2)
    active = (
        "plaintext" if "plaintext" in p.graph.input_arrays else next(iter(p.graph.input_arrays))
    )
    result = p.analysis.search_impossible_differentials(
        active_input=active, representation="wordwise"
    )
    assert result.found and not result.complete
    candidate = result.candidates[0]
    assert candidate.representation == "wordwise"
    assert candidate.trail.middle.contradictory_positions


@pytest.mark.skipif(shutil.which("kissat") is None, reason="requires Kissat")
def test_wordwise_arx_candidate_cannot_match_any_small_concrete_pair():
    from itertools import product

    from claasp.semantics.cryptanalysis import WordwiseDifferenceKind as Kind

    p = ToySpeck(2)
    candidate = p.analysis.search_impossible_differentials(representation="wordwise").candidates[0]
    inputs = dict(candidate.trail.forward.input_differences)["plaintext"]
    outputs = dict(candidate.trail.backward.input_differences)["output"]

    def allowed(difference):
        if difference.kind in (Kind.ZERO, Kind.KNOWN):
            return (difference.value,)
        return range(int(difference.kind is Kind.NONZERO), 1 << difference.width)

    width = inputs[0].width
    for words in product(*(allowed(item) for item in inputs)):
        delta = sum(value << (width * (len(words) - 1 - i)) for i, value in enumerate(words))
        for value in range(1 << (width * len(words))):
            first = p.evaluate(plaintext=value, key=0)
            second = p.evaluate(plaintext=value ^ delta, key=0)
            assert isinstance(first, int) and isinstance(second, int)
            actual = first ^ second
            actual_words = tuple(
                (actual >> (width * (len(words) - 1 - i))) & ((1 << width) - 1)
                for i in range(len(words))
            )
            assert not all(word in allowed(item) for word, item in zip(actual_words, outputs))


TDLT = "truncated_differential_linear_table"


class _FixedCPSolver:
    """Return one prepared MiniZinc outcome for every TDLT query."""

    def __init__(self, status, values=None, stdout="==========\n", error=None):
        self.status, self.values, self.stdout, self.error = status, values, stdout, error
        self.queries = 0

    def solve(self, model):
        from claasp.drivers.solvers import CPResult

        self.queries += 1
        if self.error is not None:
            raise self.error
        return CPResult(self.status, self.values, 0.01, "fixed", self.stdout, "")


def _toy_speck_assignment():
    import json
    from pathlib import Path

    fixture = Path("tests/fixtures/analysis/truncated_differential_linear_toy_speck.json")
    return json.loads(fixture.read_text())["assignment"]


def test_tdlt_formulation_returns_the_checked_minimum(tmp_path):
    from fractions import Fraction

    from claasp.analysis import TruncatedXorDifferentialLinearSearchResult
    from claasp.drivers.solvers import CPStatus

    log = tmp_path / "tdlt.jsonl"
    solver = _FixedCPSolver(CPStatus.SATISFIED, _toy_speck_assignment())
    result = ToySpeck(4).analysis.find_optimal_xor_differential_linear_trail(
        prefix_rounds=1, output_mask=0x11, formulation=TDLT, solver=solver, log_file=log
    )
    assert isinstance(result, TruncatedXorDifferentialLinearSearchResult)
    assert result.require_complete().found
    assert (result.prefix_rounds, result.weight, result.attempted_prefix_rounds) == (
        1,
        Fraction(2),
        (1,),
    )
    assert '"objective": "minimum_scaled_weight"' in log.read_text()


@pytest.mark.parametrize(
    "options",
    (
        {"status": "unknown"},
        {"status": "satisfied", "stdout": ""},
        {"status": "satisfied", "error": "timeout"},
    ),
)
def test_tdlt_formulation_reports_unfinished_optimization(options):
    from subprocess import TimeoutExpired

    from claasp.drivers.solvers import CPStatus

    status = CPStatus(options["status"])
    values = _toy_speck_assignment() if status is CPStatus.SATISFIED else None
    error = TimeoutExpired("minizinc", 1) if options.get("error") else None
    solver = _FixedCPSolver(status, values, options.get("stdout", "==========\n"), error)
    result = ToySpeck(4).analysis.find_optimal_xor_differential_linear_trail(
        prefix_rounds=1, output_mask=0x11, formulation=TDLT, solver=solver
    )
    assert not result.complete
    with pytest.raises(RuntimeError, match="incomplete"):
        result.require_complete()


def test_tdlt_formulation_exhausts_every_prefix_when_all_are_infeasible():
    from io import StringIO

    from claasp.drivers.solvers import CPStatus

    solver = _FixedCPSolver(CPStatus.UNSATISFIABLE)
    result = ToySpeck(4).analysis.find_optimal_xor_differential_linear_trail(
        formulation=TDLT, solver=solver
    )
    assert (result.found, result.complete, result.attempted_prefix_rounds) == (
        False,
        True,
        (1, 2, 3),
    )
    stream = StringIO()
    result.to_terminal(file=stream)
    assert "weight: None" in stream.getvalue()


def test_tdlt_formulation_validates_before_solving():
    primitive = ToySpeck(3)
    for options in (
        {"formulation": "invented"},
        {"formulation": TDLT, "middle_rounds": 1},
        {"formulation": TDLT, "prefix_rounds": 3},
        {"formulation": TDLT, "prefix_rounds": True},
        {"formulation": TDLT, "strategy": "from_above"},
        {"formulation": TDLT, "solver": _FixedCPSolver(None), "timeout_seconds": 1},
    ):
        with pytest.raises(ValueError):
            primitive.analysis.find_optimal_xor_differential_linear_trail(**options)


def test_tdlt_prefix_scan_skips_rounds_without_a_middle_addition():
    from claasp.analysis.composed_search import _tdlt_models

    class NoMiddle:
        def __init__(self, primitive, *, prefix_rounds, input_difference, output_mask):
            raise ValueError("the selected round has no plaintext-dependent modular addition")

    with pytest.raises(ValueError, match="no round"):
        _tdlt_models(ToySpeck(3), None, None, None, NoMiddle)


def test_differential_linear_strategy_and_cut_off_options():
    from subprocess import TimeoutExpired

    class TimeoutSolver:
        def solve(self, formula):
            raise TimeoutExpired("kissat", 2)

    primitive = ToySpeck(3)
    analysis = primitive.analysis
    solver = TimeoutSolver()
    with pytest.raises(NotImplementedError, match="integral weights"):
        primitive.analysis.find_optimal_xor_differential_linear_trail(strategy="from_below")
    with pytest.raises(ValueError, match="unsupported trail-search strategy"):
        primitive.analysis.find_optimal_xor_differential_linear_trail(strategy="sideways")
    with pytest.raises(ValueError, match="supplied solver"):
        analysis.find_optimal_xor_differential_linear_trail(solver=solver, timeout_seconds=1)
    for strategy in ("binary", "from_above"):
        result = primitive.analysis.find_optimal_xor_differential_linear_trail(
            solver=TimeoutSolver(), strategy=strategy, prefix_rounds=1, middle_rounds=1
        )
        assert not result.complete
        assert not result.found


def test_score_maximization_orders_agree_and_stop_at_a_cut_off():
    from claasp.analysis.composed_search import _ascend_score, _bisect_score
    from claasp.representations.constraints.sat._optimization import INCONCLUSIVE

    def oracle(scores, cut_off_at=None):
        calls = []

        def solve(threshold):
            calls.append(threshold)
            if len(calls) == cut_off_at:
                return INCONCLUSIVE
            fitting = [score for score in scores if score >= threshold]
            return (min(fitting), f"s{min(fitting)}") if fitting else None

        return solve, calls

    for maximize in (_bisect_score, _ascend_score):
        assert maximize(oracle({2, 5, 7})[0], 8) == (7, "s7", True)
        assert maximize(oracle(())[0], 8) == (0, None, True)
    ascend, calls = oracle({2, 5, 7})
    _ascend_score(ascend, 8)
    assert calls == [1, 3, 6, 8]
    assert _ascend_score(oracle({2, 5, 7}, cut_off_at=2)[0], 8) == (2, "s2", False)
    assert _ascend_score(oracle({2}, cut_off_at=1)[0], 8) == (0, None, False)
    assert _bisect_score(oracle({2, 5, 7}, cut_off_at=2)[0], 8) == (5, "s5", False)
    with pytest.raises(RuntimeError, match="disagrees"):
        _bisect_score(lambda threshold: (9, None), 8)
