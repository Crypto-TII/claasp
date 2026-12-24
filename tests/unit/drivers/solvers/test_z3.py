"""Drivers fail before execution when a representation would lose constraints."""

import pytest

from claasp.drivers.solvers import (
    GLPKSolver,
    HighsSolver,
    KissatSolver,
    MinisatSolver,
    MiniZincSolver,
    Z3Solver,
)
from claasp.representations.constraints.sat import NativeXorCNFFormula


@pytest.mark.parametrize(
    "driver",
    (KissatSolver(), MinisatSolver(), Z3Solver(), GLPKSolver(), HighsSolver(), MiniZincSolver()),
)
def test_plain_solver_paths_reject_native_parity_before_executable_lookup(driver, monkeypatch):
    import shutil

    def forbidden(*args, **kwargs):
        raise AssertionError("a lossy representation must fail before execution")

    monkeypatch.setattr(shutil, "which", forbidden)
    native = NativeXorCNFFormula(("x",), ((-1,),), ("zero",), (), ((1,),), ("one",))
    with pytest.raises(TypeError, match="native XOR"):
        driver.solve(native)


def test_z3_incremental_rejects_native_parity_before_starting_a_process():
    native = NativeXorCNFFormula(("x",), (), (), (), ((1,),), ("one",))
    with pytest.raises(TypeError, match="native XOR"):
        with Z3Solver(executable="definitely-no-z3").incremental(native):
            raise AssertionError("session must not start")


def test_z3_session_checks_assumptions_for_one_query_only(monkeypatch):
    from claasp.drivers.solvers import SatStatus
    from claasp.representations.constraints.sat import CNFFormula

    # x == y
    formula = CNFFormula(("x", "y"), ((1, -2), (-1, 2)), ("equal", "equal"))
    with Z3Solver(timeout_seconds=10).incremental(formula) as session:
        assert session.check_sat_assuming({"x": 1, "y": 0}) is SatStatus.UNSATISFIABLE
        assert session.check_sat_assuming({"x": True, "y": True}) is SatStatus.SATISFIABLE
        assert session.solve(formula).status is SatStatus.SATISFIABLE
        with pytest.raises(ValueError, match="unknown variable"):
            session.check_sat_assuming({"z": 1})
        with pytest.raises(ValueError, match="Boolean"):
            session.check_sat_assuming({"x": 2})
        monkeypatch.setattr(session, "_exchange", lambda text, start: "unknown\n")
        with pytest.raises(RuntimeError, match="unrecognized Z3 status"):
            session.check_sat_assuming({"x": 1})
