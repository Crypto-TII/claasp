"""Command-line Z3 driver for Boolean SMT formulas."""

import re
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic

from claasp._catalogue_metadata import _entry
from claasp.drivers.solvers.base import SatResult, SatStatus
from claasp.drivers.solvers.errors import SolverCrashedError
from claasp.representations.constraints.sat import CNFFormula
from claasp.representations.constraints.smt.exporter import SMTLibExporter
from claasp.representations.constraints.smt.formula import SMTFormula

_SOLVER = "Z3"


class Z3Solver:
    """Execute the open-source ``z3`` command without a Python dependency."""

    def __init__(self, executable: str = "z3", timeout_seconds: float | None = None) -> None:
        if not isinstance(executable, str) or not executable:
            raise ValueError("executable must be a non-empty string")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.executable = executable
        self.timeout_seconds = timeout_seconds

    def version(self) -> str:
        """Read executable provenance without requiring a Python Z3 package."""
        executable = shutil.which(self.executable)
        if executable is None:
            raise FileNotFoundError(f"Z3 executable {self.executable!r} was not found")
        completed = subprocess.run(
            [executable, "--version"],
            text=True,
            capture_output=True,
            timeout=self.timeout_seconds or 10,
            check=True,
        )
        return completed.stdout.strip()

    @contextmanager
    def incremental(self, formula: SMTFormula | CNFFormula):
        """Reuse one isolated Z3 process for append-only Boolean formulas.

        Initial and appended queries accept ordinary CNF or Boolean SMT,
        matching ``solve``. Per-query timeouts and complete named assignments
        use the same contract. The session's ``check_sat_assuming(assumptions)``
        decides the initial formula under named Boolean values that hold for
        that query only, without restating clauses, and returns a ``SatStatus``
        without an assignment. The process is always terminated on context exit.
        """
        formula = _as_smt(formula)
        executable = shutil.which(self.executable)
        if executable is None:
            raise FileNotFoundError(f"Z3 executable {self.executable!r} was not found")
        session = _IncrementalZ3(executable, formula, self.timeout_seconds)
        try:
            yield session
        finally:
            session.close()

    def solve(self, formula: SMTFormula | CNFFormula) -> SatResult:
        """Solve an SMT formula, accepting CNF at the shared facade boundary.

        Returns ``SATISFIABLE`` with a complete assignment, ``UNSATISFIABLE``,
        or ``UNKNOWN`` when Z3 answers ``unknown`` or ``timeout``.
        ``timeout_seconds`` is a wall-clock limit that raises
        ``subprocess.TimeoutExpired``. A crash or an unreadable answer raises
        ``SolverCrashedError``.
        """

        formula = _as_smt(formula)
        executable = shutil.which(self.executable)
        if executable is None:
            raise FileNotFoundError(f"Z3 executable {self.executable!r} was not found")
        with TemporaryDirectory(prefix="claasp-z3-") as directory:
            path = Path(directory) / "problem.smt2"
            path.write_text(SMTLibExporter().export(formula), encoding="ascii")
            start = monotonic()
            completed = subprocess.run(
                [executable, "-smt2", str(path)],
                text=True,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            elapsed = monotonic() - start
        # Z3 reports an error for the trailing get-value command after UNSAT or
        # UNKNOWN; the preceding status is nevertheless a valid answer.
        first = completed.stdout.split("\n", 1)[0].strip()
        if completed.returncode != 0 and first not in _WITHOUT_MODEL:
            raise SolverCrashedError.from_process(_SOLVER, "failed", completed)
        try:
            status, assignment = self._parse_output(completed.stdout, formula.variables)
        except SolverCrashedError as error:
            raise SolverCrashedError.from_process(_SOLVER, error.reason, completed) from error
        return SatResult(status, assignment, elapsed, completed.stdout, completed.stderr)

    @staticmethod
    def _parse_output(text: str, variables: tuple[str, ...]):
        lines = text.splitlines()
        if not lines:
            raise SolverCrashedError(_SOLVER, "printed no answer")
        first = lines[0].strip()
        if first in _WITHOUT_MODEL:
            return _WITHOUT_MODEL[first], None
        if first != "sat":
            raise SolverCrashedError(_SOLVER, f"answered {first!r} instead of a SAT status")
        pairs = dict(re.findall(r"\(([A-Za-z0-9_]+)\s+(true|false)\)", "\n".join(lines[1:])))
        if set(pairs) != set(variables):
            raise SolverCrashedError(_SOLVER, "printed an incomplete assignment")
        return SatStatus.SATISFIABLE, {name: int(pairs[name] == "true") for name in variables}


# Z3 answers "unknown" when it stops before deciding and "timeout" at its own time limit.
_WITHOUT_MODEL = {
    "unsat": SatStatus.UNSATISFIABLE,
    "unknown": SatStatus.UNKNOWN,
    "timeout": SatStatus.UNKNOWN,
}


def _as_smt(formula: SMTFormula | CNFFormula) -> SMTFormula:
    if isinstance(formula, CNFFormula):
        return SMTFormula.from_cnf(formula)
    if not isinstance(formula, SMTFormula):
        raise TypeError("formula must be an SMTFormula or CNFFormula")
    return formula


class _IncrementalZ3:
    """Private process lifetime; the public representation remains immutable."""

    def __init__(self, executable, formula, timeout_seconds):
        self.formula = formula
        self.timeout_seconds = timeout_seconds
        self.prepared = False
        self.lines: Queue[str | None] = Queue()
        self.errors: list[str] = []
        self.process = subprocess.Popen(
            [executable, "-in", "-smt2"],
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=1,
        )
        stdin, stdout, stderr = self.process.stdin, self.process.stdout, self.process.stderr
        if stdin is None or stdout is None or stderr is None:
            self.process.kill()
            raise RuntimeError("Z3 incremental process has no pipes")
        self.stdin, self.stdout, self.stderr = stdin, stdout, stderr
        self.reader = Thread(target=self._read_output, daemon=True)
        self.error_reader = Thread(target=self._read_errors, daemon=True)
        self.reader.start()
        self.error_reader.start()

    def _read_output(self):
        for line in self.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _read_errors(self):
        for line in self.stderr:
            self.errors.append(line)

    def solve(self, formula):
        formula = _as_smt(formula)
        previous = self.formula
        if (
            formula.variables != previous.variables
            or formula.assertions[: len(previous.assertions)] != previous.assertions
        ):
            raise ValueError(
                "incremental formulas must append assertions without changing declarations"
            )
        start = monotonic()
        text = self._prepare()
        delta = SMTFormula(
            formula.variables,
            formula.assertions[len(previous.assertions) :],
            formula.provenance[len(previous.assertions) :],
        )
        text += "\n".join(
            line
            for line in SMTLibExporter().export(delta).splitlines()
            if line.startswith("(assert ")
        )
        text += f"\n(check-sat)\n(get-value ({' '.join(formula.variables)}))\n"
        raw = self._exchange(text, start)
        status, assignment = Z3Solver._parse_output(raw, formula.variables)
        self.formula = formula
        return SatResult(status, assignment, monotonic() - start, raw, "".join(self.errors))

    def check_sat_assuming(self, assumptions):
        """Decide the current formula with named values held for this query only.

        Returns ``SATISFIABLE``, ``UNSATISFIABLE``, or ``UNKNOWN`` when Z3
        answers ``unknown`` or ``timeout``. An unreadable answer raises
        ``SolverCrashedError``.
        """
        known = set(self.formula.variables)
        literals = []
        for name, value in assumptions.items():
            if name not in known:
                raise ValueError(f"assumption refers to unknown variable {name!r}")
            if not isinstance(value, (int, bool)) or value not in (0, 1):
                raise ValueError(f"assumption for {name!r} must be Boolean")
            literals.append(name if value else f"(not {name})")
        start = monotonic()
        text = self._prepare()
        text += f"(check-sat-assuming ({' '.join(literals)}))\n"
        status = self._exchange(text, start).strip()
        if status in _WITHOUT_MODEL:
            return _WITHOUT_MODEL[status]
        if status == "sat":
            return SatStatus.SATISFIABLE
        raise SolverCrashedError(_SOLVER, f"answered {status!r} instead of a SAT status")

    def _prepare(self):
        if self.prepared:
            return ""
        self.prepared = True
        return (
            SMTLibExporter().export(self.formula, include_values=False).rsplit("(check-sat)", 1)[0]
        )

    def _exchange(self, text, start):
        self.stdin.write(text + '(echo "__claasp_end__")\n')
        self.stdin.flush()
        output: list[str] = []
        while True:
            timeout = (
                None
                if self.timeout_seconds is None
                else max(0, self.timeout_seconds - (monotonic() - start))
            )
            try:
                line = self.lines.get(timeout=timeout)
            except Empty as error:
                raise subprocess.TimeoutExpired(self.process.args, self.timeout_seconds) from error
            if line is None:
                raise SolverCrashedError(
                    _SOLVER,
                    "incremental process ended without a complete result",
                    returncode=self.process.poll(),
                    stdout="".join(output),
                    stderr="".join(self.errors),
                )
            if line.strip().strip('"') == "__claasp_end__":
                break
            output.append(line)
        return "".join(output)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.reader.join(timeout=1)
        self.error_reader.join(timeout=1)
        for stream in (self.stdin, self.stdout, self.stderr):
            stream.close()


__catalogue__ = (
    _entry(
        "driver",
        Z3Solver,
        name="z3",
        kind="solver",
        availability="executable",
        target_parameter="executable",
    ),
)
