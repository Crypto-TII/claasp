"""Endpoint certificates and bounded searches for both zero phenomena."""

from contextlib import contextmanager
from io import StringIO

import pytest

from claasp.drivers.solvers import KissatSolver, SolverInconclusiveError, Z3Solver
from claasp.primitives import Identity, ToySpeck


def test_identity_endpoint_certificates_match_complete_truth_table():
    primitive = Identity(2)
    for source in range(4):
        for target in range(4):
            differential = primitive.analysis.verify_impossible_differential(source, target)
            linear = primitive.analysis.verify_zero_correlation_linear_hull(source, target)
            assert differential.verified == (source != target)
            assert linear.verified == (source != target)
            assert (differential.counterexample is None) == differential.verified
            assert (linear.counterexample is None) == linear.verified


def test_bounded_discovery_distinguishes_limit_from_complete_exhaustion():
    primitive = Identity(2)
    for method in (
        primitive.analysis.find_impossible_differentials,
        primitive.analysis.find_zero_correlation_linear_hulls,
    ):
        bounded = method(limit=1)
        assert len(bounded.proofs) == 1
        assert not bounded.complete
        assert bounded.proofs[0].input_pattern != 0
        assert bounded.proofs[0].output_pattern != 0
        with pytest.raises(RuntimeError, match="incomplete"):
            bounded.require_complete()
        complete = method().require_complete()
        assert {(proof.input_pattern, proof.output_pattern) for proof in complete.proofs} == {
            (source, target) for source in range(1, 4) for target in range(1, 4) if source != target
        }
        assert complete.examined_pairs == 9
        output = StringIO()
        complete.to_terminal(file=output)
        assert "verified pairs" in output.getvalue()


def test_minimum_endpoint_weight_and_candidate_guards():
    primitive = Identity(3)
    pair = primitive.analysis.find_zero_correlation_linear_hull(minimize_weight=True)
    assert pair is not None
    assert pair.verified
    assert pair.input_pattern.bit_count() + pair.output_pattern.bit_count() == 2
    assert (
        primitive.analysis.find_impossible_differential(
            input_candidates=(1,), output_candidates=(1,)
        )
        is None
    )
    with pytest.raises(ValueError, match="maximum_pairs"):
        primitive.analysis.find_impossible_differentials(maximum_pairs=2)
    with pytest.raises(ValueError, match="fit"):
        primitive.analysis.verify_impossible_differential(8, 1)


def test_large_endpoint_domains_are_bounded_before_enumeration():
    analysis = Identity(128).analysis
    with pytest.raises(ValueError, match="maximum_pairs"):
        analysis.find_impossible_differentials()
    empty = analysis.find_impossible_differentials(input_candidates=())
    assert empty.complete
    assert empty.examined_pairs == 0


def test_toy_speck_exact_proof_and_round_by_round_contradiction():
    primitive = ToySpeck(2)
    proof = primitive.analysis.verify_impossible_differential(1, 2)
    assert proof.verified
    trail = primitive.analysis.find_impossible_differential_trail(input_diff=1, output_diff=2)
    assert trail is not None
    assert trail.boundary.is_impossible
    assert trail.forward_rounds
    assert trail.backward_rounds
    assert primitive.analysis.find_differential_contradiction_point(1, 2) == (
        trail.middle_round,
        trail.boundary.contradictory_positions,
    )
    result = primitive.analysis.find_impossible_differential_trails(limit=1)
    assert result.found
    assert not result.complete
    assert result.candidates[0].trail.boundary.is_impossible


def test_zero_hull_sat_witness_does_not_claim_nonzero_hull():
    primitive = ToySpeck(2)
    proof = primitive.analysis.verify_zero_correlation_linear_hull(1, 8)
    assert not proof.verified
    assert proof.counterexample is not None
    assert primitive.analysis.verify_zero_correlation_linear_hull(1, 2).verified


def test_linear_middle_frontiers_are_complete_and_disjoint():
    primitive = ToySpeck(2)
    trace = primitive.analysis.find_zero_correlation_linear_trail(1, 2)
    assert trace is not None
    assert trace.is_contradictory
    assert trace.middle_round == 1
    assert set(trace.forward_masks).isdisjoint(trace.backward_masks)
    assert primitive.analysis.find_linear_contradiction_point(1, 2) == 1
    assert primitive.analysis.find_zero_correlation_linear_trail(1, 8) is None
    with pytest.raises(ValueError, match="maximum_middle_masks"):
        primitive.analysis.find_zero_correlation_linear_trail(1, 2, maximum_middle_masks=16)


def test_cluster_optimization_checks_every_concrete_expansion():
    primitive = Identity(2)
    for method in (
        primitive.analysis.find_impossible_differential_clusters,
        primitive.analysis.find_zero_correlation_linear_clusters,
    ):
        result = method(limit=10)
        assert result.complete
        assert result.maximum_unknown_count == 1
        assert result.clusters
        for cluster in result.clusters:
            assert cluster.unknown_count == 1
            source = cluster.input_pattern
            target = cluster.output_pattern
            for input_mask in range(1, 4):
                for output_mask in range(1, 4):
                    if all(
                        a == "?" or int(a) == int(b) for a, b in zip(source, f"{input_mask:02b}")
                    ) and all(
                        a == "?" or int(a) == int(b) for a, b in zip(target, f"{output_mask:02b}")
                    ):
                        assert input_mask != output_mask
        assert not method(limit=1).complete


def test_multidimensional_basis_rechecks_the_entire_linear_span():
    primitive = Identity(2)
    basis = primitive.analysis.find_multidimensional_zero_correlation_basis(
        ((1, 2), (2, 1), (3, 1))
    )
    assert basis.generators == ((1, 2), (3, 1))
    assert basis.span == ((1, 2), (2, 3), (3, 1))
    assert all(
        primitive.analysis.verify_zero_correlation_linear_hull(*pair).verified
        for pair in basis.span
    )


def test_truncated_zero_hulls_prove_all_wildcard_expansions():
    result = Identity(2).analysis.find_truncated_zero_correlation_linear_hulls()
    assert result.complete
    assert result.patterns
    assert all(item.unknown_count > 0 for item in result.patterns)
    assert {("01", "1?"), ("10", "?1")} <= {
        (item.input_pattern, item.output_pattern) for item in result.patterns
    }


def test_linear_trace_enumeration_is_bounded_and_checked():
    result = ToySpeck(2).analysis.find_zero_correlation_linear_trails(
        input_candidates=(1,), output_candidates=(2,), limit=1
    )
    assert result.complete
    assert len(result.traces) == 1
    assert result.traces[0].is_contradictory


def test_saved_result_reports_preserve_the_endpoint_and_trace_evidence():
    pyplot = pytest.importorskip("matplotlib.pyplot")
    identity = Identity(2).analysis
    speck = ToySpeck(2).analysis
    results = (
        (identity.verify_impossible_differential(1, 2), "verified", "endpoint_proof"),
        (identity.find_impossible_differentials(limit=1), "verified pairs", "endpoint_search"),
        (
            identity.find_impossible_differential_clusters(),
            "maximum unknown bits",
            "truncated_cluster",
        ),
        (
            identity.find_truncated_zero_correlation_linear_hulls(),
            "truncated zero hulls",
            "truncated_cluster",
        ),
        (speck.find_zero_correlation_linear_trail(1, 2), "forward masks", "linear_contradiction"),
        (
            speck.find_zero_correlation_linear_trails(
                input_candidates=(1,), output_candidates=(2,)
            ),
            "linear traces",
            "linear_contradiction",
        ),
        (
            identity.find_multidimensional_zero_correlation_basis(((1, 2), (3, 1))),
            "dimension",
            "zero_correlation_basis",
        ),
    )
    for result, fragment, kind in results:
        assert result is not None
        stream = StringIO()
        result.to_terminal(file=stream)
        assert fragment in stream.getvalue()
        artifact = result.to_plot(show=False)
        try:
            assert artifact.kind == kind
        finally:
            pyplot.close(artifact.figure)


def _found_pairs(result):
    return {(proof.input_pattern, proof.output_pattern) for proof in result.proofs}


def test_sweep_counts_trails_heavier_than_the_input_width():
    # On four ToySpeck rounds, 1 -> 16 (differential) and 64 -> 8 (linear) have
    # trails, but none of weight at most 8, the plaintext width.
    analysis = ToySpeck(4).analysis
    differentials = analysis.find_impossible_differentials(
        input_candidates=(1,), output_candidates=(1, 16), solver=Z3Solver()
    )
    hulls = analysis.find_zero_correlation_linear_hulls(
        input_candidates=(64,), output_candidates=(1, 8), solver=Z3Solver()
    )
    assert _found_pairs(differentials) == {(1, 1)}
    assert _found_pairs(hulls) == {(64, 1)}
    assert not analysis.verify_impossible_differential(1, 16).verified


@pytest.mark.parametrize(
    "method", ("find_impossible_differentials", "find_zero_correlation_linear_hulls")
)
def test_incremental_and_per_pair_sweeps_agree(method):
    search = getattr(ToySpeck(3).analysis, method)
    domain = {"input_candidates": (1, 128), "output_candidates": (1, 2, 4, 8, 16, 32)}
    incremental = search(solver=Z3Solver(), **domain).require_complete()
    per_pair = search(**domain).require_complete()
    assert incremental.examined_pairs == per_pair.examined_pairs == 12
    assert _found_pairs(incremental) == _found_pairs(per_pair)
    assert all(proof.verified and proof.rounds == 3 for proof in incremental.proofs)


def test_incremental_sweep_keeps_limits_and_structural_contradictions():
    analysis = Identity(2).analysis
    complete = analysis.find_impossible_differentials(solver=Z3Solver())
    assert _found_pairs(complete) == {(a, b) for a in range(1, 4) for b in range(1, 4) if a != b}
    bounded = analysis.find_zero_correlation_linear_hulls(solver=Z3Solver(), limit=1)
    assert len(bounded.proofs) == 1
    assert not bounded.complete


class _Session:
    def __init__(self, status):
        self.status = status

    def check_sat_assuming(self, assumptions):
        return self.status


class _IncrementalDriver:
    def __init__(self, session):
        self.session = session

    @contextmanager
    def incremental(self, formula):
        yield self.session


def test_incremental_sweep_requires_a_completed_status_and_falls_back_without_assumptions():
    analysis = ToySpeck(1).analysis
    undecided = _IncrementalDriver(_Session(None))
    with pytest.raises(SolverInconclusiveError, match="completed SAT or UNSAT"):
        analysis.find_impossible_differentials(
            input_candidates=(1,), output_candidates=(1,), solver=undecided
        )

    class _PerPairDriver(_IncrementalDriver):
        def solve(self, formula):
            return KissatSolver().solve(formula)

    fallback = analysis.find_impossible_differentials(
        input_candidates=(1,), output_candidates=(1, 16), solver=_PerPairDriver(object())
    )
    expected = analysis.find_impossible_differentials(
        input_candidates=(1,), output_candidates=(1, 16)
    )
    assert _found_pairs(fallback) == _found_pairs(expected)


def test_an_undecided_solver_never_proves_an_impossible_differential():
    from claasp.drivers.solvers import SatResult, SatStatus

    class Undecided:
        def solve(self, formula):
            return SatResult(SatStatus.UNKNOWN, None, 0.0, "s UNKNOWN", "")

    analysis = Identity(2).analysis
    solver = Undecided()
    with pytest.raises(SolverInconclusiveError, match="completed SAT or UNSAT"):
        analysis.verify_impossible_differential(1, 2, solver=solver)
