"""Optional external constraint-solver drivers."""

from claasp.drivers.solvers.base import SatResult, SatStatus
from claasp.drivers.solvers.cryptominisat import CryptoMiniSatSolver
from claasp.drivers.solvers.dimacs import (
    CadicalSolver,
    GlucoseSolver,
    GlucoseSyrupSolver,
    ParKissatSolver,
    YicesSatSolver,
)
from claasp.drivers.solvers.errors import (
    SolverCrashedError,
    SolverError,
    SolverInconclusiveError,
)
from claasp.drivers.solvers.kissat import KissatSolver
from claasp.drivers.solvers.maxsat import MaxSATResult, MaxSATSolver, MaxSATStatus
from claasp.drivers.solvers.milp_results import MILPResult, MILPStatus
from claasp.drivers.solvers.minisat import MinisatSolver
from claasp.drivers.solvers.minizinc import (
    CPEnumerationResult,
    CPResult,
    CPStatus,
    MiniZincSolver,
)
from claasp.drivers.solvers.progress import MILPProgressLog, MILPProgressSnapshot
from claasp.drivers.solvers.smt import MathSatSolver, YicesSolver

__all__ = [
    "MILPProgressLog",
    "MILPProgressSnapshot",
    "CPEnumerationResult",
    "CPResult",
    "CPStatus",
    "CryptoMiniSatSolver",
    "CadicalSolver",
    "CbcSolver",
    "GlucoseSolver",
    "GlucoseSyrupSolver",
    "GLPKSolver",
    "HighsSolver",
    "GurobiSolver",
    "GurobiSolutionPoolResult",
    "KissatSolver",
    "MaxSATResult",
    "MaxSATSolver",
    "MaxSATStatus",
    "MILPResult",
    "MILPStatus",
    "MathSatSolver",
    "MiniZincSolver",
    "MinisatSolver",
    "ParKissatSolver",
    "SatResult",
    "SatStatus",
    "ScipSolver",
    "SolverCrashedError",
    "SolverError",
    "SolverInconclusiveError",
    "SoplexSolver",
    "Z3Solver",
    "YicesSatSolver",
    "YicesSolver",
]


def __getattr__(name: str):
    """Load representation-specific drivers without creating import cycles."""

    if name in ("CbcSolver", "ScipSolver", "SoplexSolver"):
        from claasp.drivers.solvers.milp import CbcSolver, ScipSolver, SoplexSolver

        return {"CbcSolver": CbcSolver, "ScipSolver": ScipSolver, "SoplexSolver": SoplexSolver}[
            name
        ]
    if name == "Z3Solver":
        from claasp.drivers.solvers.z3 import Z3Solver

        return Z3Solver
    if name == "HighsSolver":
        from claasp.drivers.solvers.highs import HighsSolver

        return HighsSolver
    if name == "GLPKSolver":
        from claasp.drivers.solvers.glpk import GLPKSolver

        return GLPKSolver
    if name in ("GurobiSolutionPoolResult", "GurobiSolver"):
        from claasp.drivers.solvers.gurobi import GurobiSolutionPoolResult, GurobiSolver

        return {"GurobiSolutionPoolResult": GurobiSolutionPoolResult, "GurobiSolver": GurobiSolver}[
            name
        ]
    raise AttributeError(name)
