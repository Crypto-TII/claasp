import pytest

from claasp.primitives import AES, Present, Simon, Speck


def test_public_deterministic_truncated_speck_propagates_every_round():
    primitive = Speck(number_of_rounds=3)

    result = primitive.analysis.propagate_truncated_xor_difference(
        "00000000011000000000000000000000"
    )

    assert result.primitive == "speck"
    assert result.independently_valid
    assert len(result.boundaries) == 4
    assert str(result.boundaries[-1]) == "???????????????0????????????????"


def test_public_deterministic_truncated_simon_propagates_every_round():
    result = Simon(number_of_rounds=3).analysis.propagate_truncated_xor_difference(
        "00000000000000000000000000000001"
    )

    assert len(result.boundaries) == 4
    assert all(len(boundary.bits) == 32 for boundary in result.boundaries)


def test_public_deterministic_truncated_propagation_covers_spn_graphs():
    result = Present(number_of_rounds=2).analysis.propagate_truncated_xor_difference("0" * 63 + "1")

    assert result.primitive == "present"
    assert [str(boundary).count("?") for boundary in result.boundaries] == [0, 3, 15]


def test_public_advanced_search_error_names_actual_primitive_and_capability():
    primitive = AES(number_of_rounds=1)

    with pytest.raises(
        NotImplementedError,
        match="aes.*deterministic_truncated_xor.*three-valued.*LinearMap",
    ):
        primitive.analysis.propagate_truncated_xor_difference("0" * 128)


class _FixedSolver:
    def __init__(self, result):
        self.result = result

    def solve(self, formulation):
        return self.result


def _unsolved(backend):
    from claasp.drivers.solvers import (
        CPResult,
        CPStatus,
        MILPResult,
        MILPStatus,
        SatResult,
        SatStatus,
    )

    return {
        "sat": SatResult(SatStatus.UNSATISFIABLE, None, 0.0, "", ""),
        "milp": MILPResult(MILPStatus.INFEASIBLE, None, None, 0.0, "", ""),
        "cp": CPResult(CPStatus.UNSATISFIABLE, None, 0.0, "fixed", "", ""),
    }[backend]


def test_impossible_search_validates_backend_inputs_and_solver():
    analysis = Speck(number_of_rounds=2).analysis
    not_a_solver = object()
    with pytest.raises(ValueError, match="backend 'smt'; choose one of 'sat', 'milp', 'cp'"):
        analysis.find_impossible_xor_differential(1, backend="smt")
    with pytest.raises(ValueError, match="active_input"):
        analysis.find_impossible_xor_differential(1, active_input="nonce")
    with pytest.raises(TypeError, match="solve"):
        analysis.find_impossible_xor_differential(1, solver=not_a_solver)


@pytest.mark.parametrize("backend", ["sat", "milp", "cp"])
def test_impossible_search_reports_proved_absence_for_every_backend(backend):
    analysis = Speck(number_of_rounds=2).analysis
    solver = _FixedSolver(_unsolved(backend))
    with pytest.raises(RuntimeError, match=f"{backend.upper()} search returned"):
        analysis.find_impossible_xor_differential(
            1, input_pattern="0" * 31 + "1", backend=backend, solver=solver
        )


def test_impossible_search_rechecks_the_decoded_boundary(monkeypatch):
    from types import SimpleNamespace

    from claasp.drivers.solvers import SatResult, SatStatus
    from claasp.representations.constraints.sat import WordImpossibleSATModel
    from claasp.semantics.cryptanalysis import (
        ImpossiblePropagationBoundary,
        TruncatedXorDifference,
    )

    def boundary(backward):
        return ImpossiblePropagationBoundary(
            TruncatedXorDifference.parse("01?"), TruncatedXorDifference.parse(backward)
        )

    analysis = Speck(number_of_rounds=2).analysis
    solver = _FixedSolver(SatResult(SatStatus.SATISFIABLE, {}, 0.5, "", ""))
    decoded = {"boundary": boundary("00?")}
    monkeypatch.setattr(
        WordImpossibleSATModel,
        "decode_trail",
        lambda self, assignment: SimpleNamespace(boundary=decoded["boundary"]),
    )
    result = analysis.find_impossible_xor_differential(1, solver=solver)
    assert result.characteristic.contradictory_positions == (1,)
    assert (result.runtime_seconds, result.solver) == (0.5, "_FixedSolver")
    assert result.provenance == (
        "generic bitwise impossible-differential model, backend 'sat'",
        "2 rounds, split after round 1",
    )
    decoded["boundary"] = boundary("01?")
    with pytest.raises(ValueError, match="not independently contradictory"):
        analysis.find_impossible_xor_differential(1, solver=solver)


class _UnsatisfiedSolver:
    def solve(self, model):
        from claasp.drivers.solvers import CPResult, CPStatus

        return CPResult(CPStatus.UNSATISFIABLE, None, 0.0, "fixed", "", "")


def test_sbox_boomerang_transition_reports_unsupported_and_unsolved_queries():
    from claasp.analysis.advanced_trails import find_sbox_boomerang_transition
    from claasp.primitives import ToySPN1

    primitive = ToySPN1(number_of_rounds=1)
    with pytest.raises(NotImplementedError, match="bijective bit-vector S-box"):
        find_sbox_boomerang_transition(primitive, "round_0_key_add")
    solver = _UnsatisfiedSolver()
    with pytest.raises(RuntimeError, match="returned unsatisfiable"):
        find_sbox_boomerang_transition(primitive, "round_0_sbox_0", table="ebct", solver=solver)


def test_probabilistic_truncated_cp_search_reports_and_decodes(monkeypatch):
    from claasp.drivers.solvers import CPResult, CPStatus
    from claasp.primitives import ToySpeck
    from claasp.representations.constraints.cp import WordProbabilisticTruncatedCPModel
    from claasp.semantics.cryptanalysis import (
        ProbabilisticTruncatedTrail,
        TruncatedXorDifference,
    )

    analysis = ToySpeck(number_of_rounds=1).analysis
    patterns = ("0" * 8, "?" * 8)
    zero = TruncatedXorDifference.parse("0" * 8)
    trail = ProbabilisticTruncatedTrail(zero, zero, ())
    monkeypatch.setattr(
        WordProbabilisticTruncatedCPModel, "decode_trail", lambda self, assignment: trail
    )
    solver = _FixedSolver(
        CPResult(CPStatus.SATISFIED, {"scaled_weight": 0}, 0.25, "gecode", "", "")
    )
    result = analysis.find_lowest_weight_probabilistic_truncated_xor_differential_trail(
        *patterns, solver=solver
    )
    assert (result.characteristic, result.runtime_seconds) == (trail, 0.25)
    unsolved = _FixedSolver(CPResult(CPStatus.UNSATISFIABLE, None, 0.25, "gecode", "", ""))
    with pytest.raises(RuntimeError, match="returned unsatisfiable"):
        analysis.find_lowest_weight_probabilistic_truncated_xor_differential_trail(
            *patterns, solver=unsolved
        )
    with pytest.raises(NotImplementedError, match="probabilistic_truncated_xor"):
        AES(
            number_of_rounds=1
        ).analysis.find_lowest_weight_probabilistic_truncated_xor_differential_trail(
            "0" * 128, "?" * 128, solver=solver
        )
