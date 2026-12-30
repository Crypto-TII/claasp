"""Command-line MiniZinc driver with no Python package dependency."""

import json
import os
import re
import shutil
import signal
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import overload

from claasp._catalogue_metadata import _entry
from claasp.drivers.solvers.base import SatResult, SatStatus
from claasp.drivers.solvers.errors import SolverCrashedError
from claasp.representations.constraints._execution import _checked_assignment
from claasp.representations.constraints.cp import MiniZincModel
from claasp.representations.constraints.sat import CNFFormula

_SOLVER = "MiniZinc"


class CPStatus(str, Enum):
    """Portable MiniZinc solve outcomes.

    EXAMPLES::

        >>> tuple(member.value for member in CPStatus)
        ('satisfied', 'unsatisfiable', 'unknown')
    """

    SATISFIED = "satisfied"
    UNSATISFIABLE = "unsatisfiable"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class CPResult:
    """MiniZinc status, projected named values, and process diagnostics.

    ``values`` is the last solution MiniZinc printed. ``complete`` is true
    only when MiniZinc finished its search: it printed ``==========`` after
    the last solution, or proved that there is none. For an optimization
    model, a ``SATISFIED`` result that is not complete is the best solution
    found so far, not a proved optimum; ``is_optimal`` tells the two apart.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (CPResult.__dataclass_params__.frozen, tuple(field.name for field in fields(CPResult)))
        (True, ('status', 'values', 'runtime_seconds', 'solver', 'stdout', 'stderr', 'complete'))
        >>> from claasp.drivers.solvers import CPResult, CPStatus
        >>> best_so_far = CPResult(CPStatus.SATISFIED, {"weight": 5}, 1.0, "gecode", "", "")
        >>> best_so_far.is_optimal
        False
    """

    status: CPStatus
    values: Mapping[str, object] | None
    runtime_seconds: float
    solver: str
    stdout: str
    stderr: str
    complete: bool = False

    @property
    def is_satisfied(self) -> bool:
        """Whether MiniZinc produced a solution."""

        return self.status is CPStatus.SATISFIED

    @property
    def is_optimal(self) -> bool:
        """Whether the solution is a proved optimum of an optimization model.

        It is true only for a ``SATISFIED`` result of a completed search. A
        search stopped before completion keeps its best solution with
        ``is_optimal`` false.

        EXAMPLES::

            >>> from claasp.drivers.solvers import CPResult, CPStatus
            >>> CPResult(CPStatus.SATISFIED, {"weight": 3}, 0.1, "gecode", "", "", True).is_optimal
            True
        """

        return self.status is CPStatus.SATISFIED and self.complete

    @property
    def is_satisfiable(self) -> bool:
        """SAT-compatible spelling used by the common analysis facade."""

        return self.is_satisfied

    @property
    def assignment(self) -> Mapping[str, int] | None:
        """Expose Boolean solution values through the common solver contract."""

        if self.values is None:
            return None
        return {
            name: int(value) if isinstance(value, bool) else value
            for name, value in self.values.items()
        }


@dataclass(frozen=True, slots=True)
class CPEnumerationResult:
    """A sequence of MiniZinc solutions with explicit exhaustion status.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (CPEnumerationResult.__dataclass_params__.frozen, tuple(field.name for field in fields(CPEnumerationResult)))
        (True, ('status', 'solutions', 'complete', 'termination', 'runtime_seconds', 'solver', 'stdout', 'stderr'))
    """

    status: CPStatus
    solutions: tuple[Mapping[str, object], ...]
    complete: bool
    termination: str
    runtime_seconds: float
    solver: str
    stdout: str
    stderr: str

    def require_complete(self) -> "CPEnumerationResult":
        """Return the result only when the solver exhausted the search."""

        if not self.complete:
            raise RuntimeError("MiniZinc solution enumeration is incomplete")
        return self


class MiniZincSolver:
    """Execute a ``MiniZincModel`` through the external MiniZinc CLI."""

    def __init__(
        self,
        solver: str = "gecode",
        executable: str = "minizinc",
        timeout_seconds: float | None = None,
    ) -> None:
        if not solver or not isinstance(solver, str):
            raise ValueError("solver must be a non-empty string")
        if not executable or not isinstance(executable, str):
            raise ValueError("executable must be a non-empty string")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.solver = solver
        self.executable = executable
        self.timeout_seconds = timeout_seconds

    @overload
    def solve(self, model: MiniZincModel) -> CPResult: ...

    @overload
    def solve(self, model: CNFFormula) -> SatResult: ...

    def solve(self, model: MiniZincModel | CNFFormula) -> CPResult | SatResult:
        """Run a native CP model or return a checked SAT result for CNF.

        Native MiniZinc models retain ``CPResult`` and ``CPStatus``. Portable
        Boolean queries use ``SatResult`` and ``SatStatus`` consistently with
        the SAT, SMT and MILP solver adapters. Unknown outcomes never establish
        Boolean infeasibility: they give ``SatStatus.UNKNOWN``.

        ``CPStatus.UNKNOWN`` means that MiniZinc stopped before deciding. A
        MiniZinc error, a nonzero exit code, or output without a status or a
        solution raises ``SolverCrashedError``. ``timeout_seconds`` is a
        wall-clock limit: MiniZinc is stopped and
        ``subprocess.TimeoutExpired`` is raised with the partial output.
        """

        if isinstance(model, CNFFormula):
            from claasp.representations.constraints.cp import BooleanMiniZincLowerer

            solved = self.solve(BooleanMiniZincLowerer().lower(model))
            if solved.status is CPStatus.UNKNOWN:
                # Infeasibility is not proved: report the undecided answer.
                return SatResult(
                    SatStatus.UNKNOWN, None, solved.runtime_seconds, solved.stdout, solved.stderr
                )
            boolean_status = (
                SatStatus.SATISFIABLE
                if solved.status is CPStatus.SATISFIED
                else SatStatus.UNSATISFIABLE
            )
            assignment = (
                _checked_assignment(model, solved)
                if boolean_status is SatStatus.SATISFIABLE
                else None
            )
            return SatResult(
                boolean_status, assignment, solved.runtime_seconds, solved.stdout, solved.stderr
            )
        if not isinstance(model, MiniZincModel):
            raise TypeError("model must be a MiniZincModel or CNFFormula")
        executable = shutil.which(self.executable)
        if executable is None:
            raise FileNotFoundError(f"MiniZinc executable {self.executable!r} was not found")
        with TemporaryDirectory(prefix="claasp-minizinc-") as directory:
            path = Path(directory) / "problem.mzn"
            path.write_text(model.source(), encoding="utf-8")
            start = monotonic()
            completed = _run_process(
                [executable, "--solver", self.solver, "--output-mode", "json", str(path)],
                timeout=self.timeout_seconds,
            )
            elapsed = monotonic() - start
        status, solutions, complete, _ = self._checked_output(completed)
        values = solutions[-1] if solutions else None
        if values is not None and model.name_mapping:
            logical_names = dict(model.name_mapping)
            values = {logical_names.get(name, name): value for name, value in values.items()}
        return CPResult(
            status, values, elapsed, self.solver, completed.stdout, completed.stderr, complete
        )

    def solve_all(self, model: MiniZincModel | CNFFormula) -> CPEnumerationResult:
        """Enumerate every solution and retain explicit exhaustion status."""

        if isinstance(model, CNFFormula):
            from claasp.representations.constraints.cp import BooleanMiniZincLowerer

            model = BooleanMiniZincLowerer().lower(model)
        if not isinstance(model, MiniZincModel):
            raise TypeError("model must be a MiniZincModel or CNFFormula")
        executable = shutil.which(self.executable)
        if executable is None:
            raise FileNotFoundError(f"MiniZinc executable {self.executable!r} was not found")
        with TemporaryDirectory(prefix="claasp-minizinc-") as directory:
            path = Path(directory) / "problem.mzn"
            path.write_text(model.source(), encoding="utf-8")
            start = monotonic()
            completed = _run_process(
                [
                    executable,
                    "--solver",
                    self.solver,
                    "--output-mode",
                    "json",
                    "--all-solutions",
                    str(path),
                ],
                timeout=self.timeout_seconds,
            )
            elapsed = monotonic() - start
        status, solutions, complete, termination = self._checked_output(completed)
        if model.name_mapping:
            logical_names = dict(model.name_mapping)
            solutions = tuple(
                {logical_names.get(name, name): value for name, value in solution.items()}
                for solution in solutions
            )
        return CPEnumerationResult(
            status,
            solutions,
            complete,
            termination,
            elapsed,
            self.solver,
            completed.stdout,
            completed.stderr,
        )

    def _checked_output(self, completed):
        name = f"MiniZinc ({self.solver})"
        if completed.returncode != 0:
            raise SolverCrashedError.from_process(name, "failed", completed)
        try:
            return _parse_all_output(completed.stdout)
        except SolverCrashedError as error:
            raise SolverCrashedError.from_process(name, error.reason, completed) from error


def _descendants(pid):
    """Return the live descendants of ``pid``, read from ``ps``; empty if unavailable."""

    try:
        listing = subprocess.run(
            ["ps", "-A", "-o", "pid=", "-o", "ppid="],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ()
    children: dict[int, list[int]] = {}
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 2 and all(field.isdigit() for field in fields):
            children.setdefault(int(fields[1]), []).append(int(fields[0]))
    found: list[int] = []
    pending = [pid]
    while pending:
        for child in children.get(pending.pop(), ()):
            found.append(child)
            pending.append(child)
    return tuple(found)


def _stop_process_tree(process):
    """Kill the solver, its process group and every descendant group.

    MiniZinc starts each backend (for example ``fzn-gecode``) in a process
    group of its own, so killing MiniZinc's group alone would orphan the
    backend, which then keeps a core busy indefinitely.
    """

    if os.name != "posix":
        process.kill()
        return
    targets = (process.pid, *_descendants(process.pid))
    for pid in targets:
        for kill in (os.killpg, os.kill):
            try:
                kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass


def _run_process(command, *, timeout):
    """Stop the solver and all its descendants, and retain partial output on timeout."""
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        _stop_process_tree(process)
        stdout, stderr = process.communicate()
        raise subprocess.TimeoutExpired(command, timeout, output=stdout, stderr=stderr) from error
    except BaseException:
        _stop_process_tree(process)
        process.communicate()
        raise
    assert process.returncode is not None
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _parse_output(output: str) -> tuple[CPStatus, Mapping[str, object] | None]:
    status, solutions, _, _ = _parse_all_output(output)
    # Optimization emits improving solutions. Keep the last incumbent,
    # including a valid candidate when the terminal status is UNKNOWN.
    return status, solutions[-1] if solutions else None


def _parse_all_output(
    output: str,
) -> tuple[CPStatus, tuple[Mapping[str, object], ...], bool, str]:
    """Parse MiniZinc's JSON all-solutions stream and proof marker."""

    # Solver diagnostics/statistics are full-line MiniZinc comments, including
    # Gecode's "% Top level failure!" and "% [<UNKNOWN>]". They are not JSON
    # candidates or termination statuses. Preserve percent signs inside JSON.
    markers = {
        "==========",
        "=====UNSATISFIABLE=====",
        "=====UNSATorUNBOUNDED=====",
        "=====UNKNOWN=====",
        "=====ERROR=====",
    }
    lines = [line for line in output.splitlines() if not line.lstrip().startswith("%")]
    statuses = {line.strip() for line in lines if line.strip() in markers}
    if "=====ERROR=====" in statuses:
        raise SolverCrashedError(_SOLVER, "reported an error")
    # MIP solvers print UNSATorUNBOUNDED; CLAASP models have bounded objectives.
    unsatisfiable = bool(statuses & {"=====UNSATISFIABLE=====", "=====UNSATorUNBOUNDED====="})
    complete = "==========" in statuses or unsatisfiable
    unknown = "=====UNKNOWN=====" in statuses
    payload = "\n".join(line for line in lines if line.strip() not in markers)
    solutions = []
    for block in re.split(r"(?m)^[ \t]*----------[ \t]*$", payload):
        block = block.strip()
        if not block:
            continue
        try:
            solution = json.loads(block)
        except json.JSONDecodeError as error:
            raise SolverCrashedError(_SOLVER, "printed an invalid JSON solution stream") from error
        if not isinstance(solution, dict):
            raise SolverCrashedError(_SOLVER, "printed a JSON solution that is not an object")
        solutions.append(solution)
    if unknown:
        return CPStatus.UNKNOWN, tuple(solutions), False, "unknown"
    if solutions:
        return (
            CPStatus.SATISFIED,
            tuple(solutions),
            complete,
            ("exhausted" if complete else "missing_terminal_marker"),
        )
    if unsatisfiable:
        return CPStatus.UNSATISFIABLE, (), True, "exhausted_unsat"
    raise SolverCrashedError(_SOLVER, "printed no status or solution")


__catalogue__ = (
    _entry(
        "driver",
        MiniZincSolver,
        name="minizinc",
        kind="solver",
        availability="executable",
        target_parameter="executable",
    ),
    _entry(
        "driver",
        MiniZincSolver,
        name="minizinc_chuffed",
        kind="solver",
        availability="minizinc_solver",
        target="chuffed",
    ),
    _entry(
        "driver",
        MiniZincSolver,
        name="minizinc_choco",
        kind="solver",
        availability="minizinc_solver",
        target="choco",
    ),
)
