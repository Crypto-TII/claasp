"""Command-line Kissat driver."""

import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from claasp._catalogue_metadata import _entry
from claasp.drivers.solvers.base import SatResult, SatStatus
from claasp.drivers.solvers.errors import SolverCrashedError
from claasp.representations.constraints.sat.cnf import CNFFormula
from claasp.representations.constraints.sat.exporters import DimacsExporter
from claasp.representations.constraints.sat.model import _require_plain_cnf

_SOLVER = "Kissat"
_EXIT_STATUSES = {0: SatStatus.UNKNOWN, 10: SatStatus.SATISFIABLE, 20: SatStatus.UNSATISFIABLE}
_STATUS_LINES = {
    "s SATISFIABLE": SatStatus.SATISFIABLE,
    "s UNSATISFIABLE": SatStatus.UNSATISFIABLE,
    "s UNKNOWN": SatStatus.UNKNOWN,
}


class KissatSolver:
    """Execute the Kissat SAT solver on an immutable CNF formula.

    ``executable`` may be a command on ``PATH`` or an explicit filesystem
    path. Each solve uses an isolated temporary directory.

    EXAMPLES::

        >>> KissatSolver().executable
        'kissat'
    """

    def __init__(self, executable: str = "kissat", timeout_seconds: float | None = None) -> None:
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
        or ``UNKNOWN`` when Kissat stops before deciding. ``timeout_seconds``
        is a wall-clock limit: when it expires the process is stopped and
        ``subprocess.TimeoutExpired`` is raised.

        Raises ``SolverCrashedError`` when Kissat crashed, was killed,
        or printed no readable answer.
        """

        _require_plain_cnf(formula)
        assumption_clauses = self._assumption_clauses(formula, assumptions or {})
        augmented = CNFFormula(
            formula.variables,
            formula.clauses + assumption_clauses,
            formula.provenance + ("assumption",) * len(assumption_clauses),
        )
        with TemporaryDirectory(prefix="claasp-kissat-") as directory:
            input_path = Path(directory) / "problem.cnf"
            input_path.write_text(
                DimacsExporter().export(augmented, include_variable_map=False), encoding="ascii"
            )
            command = self.command(input_path, options=("-s",))
            command[0] = self._resolve_executable()
            start = monotonic()
            completed = subprocess.run(
                command,
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            elapsed = monotonic() - start
            status, literals = self.parse_dimacs_result(
                completed.stdout, returncode=completed.returncode, stderr=completed.stderr
            )
            assignment = self._named_assignment(literals, augmented.variables)
            if assignment is not None and not augmented.is_satisfied(assignment):
                raise RuntimeError(
                    "Kissat returned an assignment that does not satisfy the formula"
                )
            return SatResult(
                status,
                assignment,
                elapsed,
                completed.stdout,
                completed.stderr,
                self._parse_peak_memory(completed.stdout),
            )

    def command(
        self, input_path: str | Path, *, seed: int | None = None, options: Sequence[str] = ()
    ) -> list[str]:
        """Build the command for a DIMACS path without accessing the file or binary.

        Use ``options`` for individual Kissat flags, for example
        ``("--sat",)``. The caller controls process execution and time limits.

        EXAMPLES::

            >>> KissatSolver("bin/kissat").command("problem.cnf", seed=33, options=("--sat",))
            ['bin/kissat', '--seed=33', '--sat', 'problem.cnf']
        """
        if seed is not None and (type(seed) is not int or seed < 0):
            raise ValueError("Kissat seed must be a nonnegative integer")
        if isinstance(options, str):
            raise TypeError("options must be a sequence of argument tokens")
        seed_options = [] if seed is None else [f"--seed={seed}"]
        return [self.executable, *seed_options, *options, str(input_path)]

    @staticmethod
    def parse_dimacs_result(
        stdout: str, *, returncode: int, stderr: str = ""
    ) -> tuple[SatStatus, tuple[int, ...] | None]:
        """Decode an externally executed command's status and signed DIMACS literals.

        A satisfiable result returns literals in the reported order. Callers
        that execute staged files can check the literals against those files.
        ``s UNKNOWN`` with exit code 0, which Kissat prints when it stops at
        a limit, returns ``SatStatus.UNKNOWN`` and no literals.

        Raises ``SolverCrashedError`` when the exit code is not 0, 10 or
        20, no status line was printed, or the status disagrees with the
        exit code.

        EXAMPLES::

            >>> from claasp.drivers.solvers import KissatSolver
            >>> status, literals = KissatSolver.parse_dimacs_result(
            ...     "s SATISFIABLE\\nv 1 -2 0\\n", returncode=10
            ... )
            >>> (status.value, literals)
            ('satisfiable', (1, -2))
            >>> KissatSolver.parse_dimacs_result("s UNKNOWN\\n", returncode=0)[0].value
            'unknown'
        """

        def crash(reason: str) -> SolverCrashedError:
            return SolverCrashedError(
                _SOLVER, reason, returncode=returncode, stdout=stdout, stderr=stderr
            )

        expected = _EXIT_STATUSES.get(returncode)
        if expected is None:
            raise crash("failed")
        status, literals = KissatSolver._parse_dimacs_output(stdout)
        if status is None:
            raise crash("printed no recognizable status line")
        if status is not expected:
            raise crash("exit code and result status disagree")
        return status, literals

    def version(self) -> str:
        """Return the installed Kissat version."""

        completed = subprocess.run(
            [self._resolve_executable(), "--version"],
            text=True,
            capture_output=True,
            timeout=self.timeout_seconds,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            raise RuntimeError("Kissat did not report its version")
        return completed.stdout.strip().splitlines()[0]

    def _resolve_executable(self) -> str:
        resolved = shutil.which(self.executable)
        if resolved is None:
            raise FileNotFoundError(f"Kissat executable {self.executable!r} was not found")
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
    def _parse_dimacs_output(text: str) -> tuple[SatStatus | None, tuple[int, ...] | None]:
        lines = tuple(line.strip() for line in text.splitlines() if line.strip())
        statuses = tuple(line for line in lines if line.startswith("s "))
        if len(statuses) != 1 or statuses[0] not in _STATUS_LINES:
            return None, None
        status = _STATUS_LINES[statuses[0]]
        if status is not SatStatus.SATISFIABLE:
            return status, None
        literals = tuple(
            int(token)
            for line in lines
            if line.startswith("v ")
            for token in line[2:].split()
            if token != "0"
        )
        return SatStatus.SATISFIABLE, literals

    @staticmethod
    def _named_assignment(
        literals: tuple[int, ...] | None, variables: tuple[str, ...]
    ) -> dict[str, int] | None:
        if literals is None:
            return None
        if any(abs(literal) > len(variables) for literal in literals):
            raise SolverCrashedError(_SOLVER, "printed an assignment to an unknown variable")
        assignment_by_index = {abs(literal): int(literal > 0) for literal in literals}
        expected = set(range(1, len(variables) + 1))
        if set(assignment_by_index) != expected:
            raise SolverCrashedError(_SOLVER, "printed an incomplete assignment")
        return {name: assignment_by_index[index] for index, name in enumerate(variables, 1)}

    @staticmethod
    def _parse_peak_memory(text: str, platform: str = sys.platform) -> int | None:
        prefix = "c maximum-resident-set-size:"
        lines = tuple(line.strip() for line in text.splitlines() if line.startswith(prefix))
        if len(lines) != 1:
            return None
        tokens = lines[0].removeprefix(prefix).split()
        if len(tokens) < 2 or tokens[1] != "bytes" or not tokens[0].isdigit():
            return None
        reported = int(tokens[0])
        # Kissat normalizes Linux's KiB-valued ru_maxrss to bytes. Darwin
        # already reports bytes, but Kissat applies the same multiplication.
        return reported // 1024 if platform == "darwin" else reported


__catalogue__ = (
    _entry(
        "driver",
        KissatSolver,
        name="kissat",
        kind="solver",
        availability="executable",
        target_parameter="executable",
    ),
)
