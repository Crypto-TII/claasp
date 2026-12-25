"""Command-line driver for weighted MaxSAT solvers."""

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from time import monotonic

from claasp._catalogue_metadata import _entry
from claasp.drivers.solvers.errors import SolverCrashedError
from claasp.representations.constraints.sat.weighted_dimacs import (
    weighted_dimacs_cost,
    weighted_dimacs_variable_count,
)

_SOLVER = "MaxSAT solver"


class MaxSATStatus(str, Enum):
    """The solver's reported outcome for a weighted MaxSAT problem.

    EXAMPLES::

        >>> MaxSATStatus.OPTIMAL.value
        'optimal'
    """

    OPTIMAL = "optimal"
    INFEASIBLE = "infeasible"
    FEASIBLE = "feasible"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class MaxSATResult:
    """Reported status, soft cost, and signed DIMACS witness, if available.

    EXAMPLES::

        >>> result = MaxSATResult(MaxSATStatus.INFEASIBLE, None, None, 0.0, "", "")
        >>> result.assignment is None
        True
    """

    status: MaxSATStatus
    objective_value: int | None
    assignment: tuple[int, ...] | None
    runtime_seconds: float
    stdout: str
    stderr: str


class MaxSATSolver:
    """Run a solver with a WCNF path and MaxSAT Competition-style output.

    Supply the binary and its arguments explicitly. The same protocol
    works for Open-WBO, WMaxCDCL, UWrMaxSAT, and CASHWMaxSAT.

    EXAMPLES::

        >>> MaxSATSolver("open-wbo", options=("-verbosity=0",)).options
        ('-verbosity=0',)
    """

    def __init__(
        self,
        executable: str,
        *,
        options: Sequence[str] = (),
        timeout_seconds: float | None = None,
    ) -> None:
        if not isinstance(executable, str) or not executable:
            raise ValueError("executable must be a non-empty string")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if isinstance(options, str):
            raise TypeError("options must be a sequence of argument tokens")
        self.executable = executable
        self.options = tuple(options)
        self.timeout_seconds = timeout_seconds

    def command(self, source: str | Path) -> list[str]:
        """Build the command for a WCNF path without accessing the file or binary.

        EXAMPLES::

            >>> MaxSATSolver("bin/open-wbo", options=("-verbosity=0",)).command("model.wcnf")
            ['bin/open-wbo', '-verbosity=0', 'model.wcnf']
        """
        return [self.executable, *self.options, str(source)]

    def solve(self, source: str | Path) -> MaxSATResult:
        """Run a top-weight WCNF file and check any witness against it.

        EXAMPLES::

            >>> from tempfile import TemporaryDirectory
            >>> from unittest.mock import patch
            >>> with TemporaryDirectory() as directory:
            ...     source = Path(directory) / "control.wcnf"
            ...     _ = source.write_text("p wcnf 1 2 3\\n3 1 0\\n2 -1 0\\n")
            ...     solver = MaxSATSolver("open-wbo")
            ...     response = subprocess.CompletedProcess(
            ...         [], 30, "o 2\\ns OPTIMUM FOUND\\nv 1\\n", ""
            ...     )
            ...     with patch("shutil.which", return_value="/bin/open-wbo"), patch(
            ...         "subprocess.run", return_value=response
            ...     ):
            ...         solver.solve(source).objective_value
            2
        """
        model = Path(source)
        command = self.command(model)
        executable = shutil.which(command[0])
        if executable is None:
            raise FileNotFoundError(f"MaxSAT executable {command[0]!r} was not found")
        command[0] = executable
        variables = weighted_dimacs_variable_count(model)
        started = monotonic()
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=self.timeout_seconds, check=False
        )
        elapsed = monotonic() - started
        result = self.parse_dimacs_result(
            completed.stdout,
            variables=variables,
            returncode=completed.returncode,
            runtime_seconds=elapsed,
            stderr=completed.stderr,
        )
        if result.assignment is not None:
            actual = weighted_dimacs_cost(model, result.assignment)
            if actual != result.objective_value:
                raise ValueError("MaxSAT witness cost differs from the reported objective")
        return result

    @staticmethod
    def parse_dimacs_result(
        stdout: str,
        *,
        variables: int,
        returncode: int | None,
        runtime_seconds: float = 0.0,
        stderr: str = "",
    ) -> MaxSATResult:
        """Parse a finished invocation or the log captured before interruption.

        Pass ``returncode=None`` when an external supervisor interrupts
        the call. A reported incumbent can then be returned as feasible,
        while the caller records the reason the run stopped. An unexpected
        exit code, or one that disagrees with the reported status, raises
        ``SolverCrashedError``.

        EXAMPLES::

            >>> result = MaxSATSolver.parse_dimacs_result(
            ...     "o 2\\ns OPTIMUM FOUND\\nv 101\\n", variables=3, returncode=30
            ... )
            >>> (result.objective_value, result.assignment)
            (2, (1, -2, 3))
        """
        if type(variables) is not int or variables < 0:
            raise ValueError("variables must be a nonnegative integer")
        status, objective, values = _read_output(stdout)
        _check_exit_status(returncode, status, stdout, stderr)
        assignment = _decode_assignment(values, variables, status)
        if status is MaxSATStatus.OPTIMAL and (
            objective is None or assignment is None or (variables > 0 and not assignment)
        ):
            raise ValueError("MaxSAT optimum lacks an objective or a witness")
        if returncode is None:
            status = (
                MaxSATStatus.FEASIBLE
                if objective is not None and assignment is not None
                else MaxSATStatus.UNKNOWN
            )
        return MaxSATResult(status, objective, assignment, runtime_seconds, stdout, stderr)


def _read_output(stdout: str) -> tuple[MaxSATStatus, int | None, list[str]]:
    statuses = {
        "OPTIMUM FOUND": MaxSATStatus.OPTIMAL,
        "SATISFIABLE": MaxSATStatus.FEASIBLE,
        "UNSATISFIABLE": MaxSATStatus.INFEASIBLE,
    }
    status = MaxSATStatus.UNKNOWN
    objective = None
    values: list[str] = []
    for line in stdout.splitlines():
        marker, _, contents = line.partition(" ")
        if marker == "s":
            status = statuses.get(contents.strip(), MaxSATStatus.UNKNOWN)
        elif marker == "o":
            objective = int(contents)
        elif marker == "v":
            values.extend(contents.split())
    if objective is not None and objective < 0:
        raise ValueError("MaxSAT objective must be nonnegative")
    return status, objective, values


def _check_exit_status(
    returncode: int | None, status: MaxSATStatus, stdout: str, stderr: str
) -> None:
    if returncode in (None, 0):
        return
    expected = {
        10: MaxSATStatus.FEASIBLE,
        20: MaxSATStatus.INFEASIBLE,
        30: MaxSATStatus.OPTIMAL,
    }.get(returncode)
    if expected is None:
        raise SolverCrashedError(
            _SOLVER, "failed", returncode=returncode, stdout=stdout, stderr=stderr
        )
    if status is not expected:
        raise SolverCrashedError(
            _SOLVER,
            "exit code and reported status disagree",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )


def _decode_assignment(
    values: list[str], variables: int, status: MaxSATStatus
) -> tuple[int, ...] | None:
    if not values:
        if variables == 0 and status in (MaxSATStatus.OPTIMAL, MaxSATStatus.FEASIBLE):
            return ()
        return None
    if len(values) == 1 and len(values[0]) == variables and set(values[0]) <= {"0", "1"}:
        return tuple(index if bit == "1" else -index for index, bit in enumerate(values[0], 1))
    assignment = tuple(int(literal) for literal in values if literal != "0")
    indices = {abs(literal) for literal in assignment}
    if len(indices) != len(assignment) or any(not 1 <= index <= variables for index in indices):
        raise ValueError("MaxSAT result contains unknown or duplicate witness variables")
    return assignment


__catalogue__ = tuple(
    _entry(
        "driver", MaxSATSolver, name=name, kind="solver", availability="executable", target=target
    )
    for name, target in (
        ("open_wbo", "open-wbo"),
        ("wmaxcdcl", "wmaxcdcl"),
        ("uwrmaxsat", "uwrmaxsat"),
        ("cashwmaxsat", "cashwmaxsat"),
    )
)
