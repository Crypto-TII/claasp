"""Command-line MiniSat driver."""

import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from claasp._catalogue_metadata import _entry
from claasp.drivers.solvers.base import SatResult, SatStatus
from claasp.drivers.solvers.errors import SolverCrashedError
from claasp.representations.constraints.sat.cnf import CNFFormula
from claasp.representations.constraints.sat.exporters import DimacsExporter
from claasp.representations.constraints.sat.model import _require_plain_cnf

_SOLVER = "MiniSat"
# MiniSat exits with 0 when it stops before deciding and writes INDETERMINATE.
_EXIT_STATUSES = {0: SatStatus.UNKNOWN, 10: SatStatus.SATISFIABLE, 20: SatStatus.UNSATISFIABLE}


class MinisatSolver:
    """Execute MiniSat without adding a Python package dependency.

    ``executable`` may be a command on ``PATH`` or an explicit filesystem
    path. Each solve uses an isolated temporary directory.
    """

    def __init__(self, executable: str = "minisat", timeout_seconds: float | None = None) -> None:
        if not isinstance(executable, str) or not executable:
            raise ValueError("executable must be a non-empty string")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.executable = executable
        self.timeout_seconds = timeout_seconds

    def solve(
        self,
        formula: CNFFormula,
        assumptions: Mapping[str, int | bool] | None = None,
    ) -> SatResult:
        """Solve ``formula`` with optional named unit assumptions.

        Returns ``SATISFIABLE`` with a checked assignment, ``UNSATISFIABLE``,
        or ``UNKNOWN`` when MiniSat stops before deciding (``INDETERMINATE``).
        ``timeout_seconds`` is a wall-clock limit: when it expires the
        process is stopped and ``subprocess.TimeoutExpired`` is raised.

        Raises
        ------
        SolverCrashedError
            MiniSat crashed, was killed, or wrote no readable answer.
        """

        _require_plain_cnf(formula)
        executable = self._resolve_executable()
        assumption_clauses = self._assumption_clauses(formula, assumptions or {})
        augmented = CNFFormula(
            formula.variables,
            formula.clauses + assumption_clauses,
            formula.provenance + ("assumption",) * len(assumption_clauses),
        )
        with TemporaryDirectory(prefix="claasp-minisat-") as directory:
            input_path = Path(directory) / "problem.cnf"
            result_path = Path(directory) / "result.txt"
            input_path.write_text(
                DimacsExporter().export(augmented, include_variable_map=False), encoding="ascii"
            )
            start = monotonic()
            completed = subprocess.run(
                [executable, "-verb=0", str(input_path), str(result_path)],
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            elapsed = monotonic() - start
            expected_status = _EXIT_STATUSES.get(completed.returncode)
            if expected_status is None:
                raise SolverCrashedError.from_process(_SOLVER, "failed", completed)
            if not result_path.exists():
                raise SolverCrashedError.from_process(
                    _SOLVER, "did not create its result file", completed
                )
            try:
                status, assignment = self._parse_result(
                    result_path.read_text(encoding="ascii"), augmented.variables
                )
            except SolverCrashedError as error:
                raise SolverCrashedError.from_process(_SOLVER, error.reason, completed) from error
            if status is not expected_status:
                raise SolverCrashedError.from_process(
                    _SOLVER, "exit code and result status disagree", completed
                )
            if status is SatStatus.SATISFIABLE and not augmented.is_satisfied(assignment):
                raise RuntimeError(
                    "MiniSat returned an assignment that does not satisfy the formula"
                )
            return SatResult(status, assignment, elapsed, completed.stdout, completed.stderr)

    def _resolve_executable(self) -> str:
        resolved = shutil.which(self.executable)
        if resolved is None:
            raise FileNotFoundError(f"MiniSat executable {self.executable!r} was not found")
        return resolved

    @staticmethod
    def _assumption_clauses(
        formula: CNFFormula, assumptions: Mapping[str, int | bool]
    ) -> tuple[tuple[int, ...], ...]:
        indices = {name: index for index, name in enumerate(formula.variables, 1)}
        clauses = []
        for name, value in assumptions.items():
            if name not in indices:
                raise ValueError(f"assumption refers to unknown variable {name!r}")
            if not isinstance(value, (int, bool)) or value not in (0, 1, False, True):
                raise ValueError(f"assumption for {name!r} must be Boolean")
            clauses.append(((indices[name] if value else -indices[name]),))
        return tuple(clauses)

    @staticmethod
    def _parse_result(
        text: str, variables: tuple[str, ...]
    ) -> tuple[SatStatus, dict[str, int] | None]:
        tokens = text.split()
        if not tokens:
            raise SolverCrashedError(_SOLVER, "wrote an empty result")
        if tokens[0] == "UNSAT":
            return SatStatus.UNSATISFIABLE, None
        if tokens[0] == "INDETERMINATE":
            return SatStatus.UNKNOWN, None
        if tokens[0] != "SAT":
            raise SolverCrashedError(_SOLVER, f"wrote an unrecognized status {tokens[0]!r}")
        literals = [int(token) for token in tokens[1:] if token != "0"]
        if any(abs(literal) > len(variables) for literal in literals):
            raise SolverCrashedError(_SOLVER, "wrote an assignment to an unknown variable")
        assignment_by_index = {abs(literal): int(literal > 0) for literal in literals}
        expected = set(range(1, len(variables) + 1))
        if set(assignment_by_index) != expected:
            raise SolverCrashedError(_SOLVER, "wrote an incomplete assignment")
        return SatStatus.SATISFIABLE, {
            name: assignment_by_index[index] for index, name in enumerate(variables, 1)
        }


__catalogue__ = (
    _entry(
        "driver",
        MinisatSolver,
        name="minisat",
        kind="solver",
        availability="executable",
        target_parameter="executable",
    ),
)
