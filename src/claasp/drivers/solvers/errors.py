"""Errors raised when a constraint solver gives no usable answer.

Every solver driver reports one of three outcomes. A decided answer is a
status such as ``SATISFIABLE``, ``UNSATISFIABLE``, ``OPTIMAL`` or
``INFEASIBLE``. A solver that stops before deciding, for example at its own
time or conflict limit, answers ``UNKNOWN``: the result is returned with that
status and is never read as a proof. A solver that crashes, is killed, or
prints nothing that can be read gives no answer at all, and the driver raises
``SolverCrashedError``.

Searches that need a decided answer, such as an exact trail optimization or
an impossibility proof, raise ``SolverInconclusiveError`` when a solver
answers ``UNKNOWN``. Both errors derive from ``SolverError``, a
``RuntimeError``, so callers that already catch ``RuntimeError`` keep working.
"""

import signal
import subprocess

_OUTPUT_CHARACTERS = 500

__all__ = ["SolverCrashedError", "SolverError", "SolverInconclusiveError"]


class SolverError(RuntimeError):
    """A solver gave no answer that the caller can use.

    Catch this class to handle both a crash (``SolverCrashedError``) and an
    undecided answer where a decided one is required
    (``SolverInconclusiveError``).

    EXAMPLES::

        >>> from claasp.drivers.solvers import SolverCrashedError, SolverError
        >>> issubclass(SolverCrashedError, SolverError), issubclass(SolverError, RuntimeError)
        (True, True)
    """


class SolverInconclusiveError(SolverError):
    """A solver answered ``UNKNOWN`` where an exact answer is required.

    Exact searches raise it instead of reading an undecided answer as
    "no solution": a lowest-weight search would otherwise skip a weight, an
    enumeration would stop early, and an impossibility proof would be
    claimed without proof.

    EXAMPLES::

        >>> from claasp.drivers.solvers import SolverInconclusiveError
        >>> error = SolverInconclusiveError("SAT solver did not complete exact trail optimization")
        >>> isinstance(error, RuntimeError), str(error)
        (True, 'SAT solver did not complete exact trail optimization')
    """


class SolverCrashedError(SolverError):
    """An external solver ended without an answer.

    The solver crashed, was killed by a signal, exited with an unexpected code,
    or printed no answer that can be read. The first line of the message names
    the solver and the reason; the end of the captured standard output and
    standard error follow.

    Parameters
    ----------
    solver:
        Human-readable solver name, for example ``"Kissat"``.
    reason:
        What went wrong, completing the sentence ``"<solver> <reason>"``.
    returncode:
        The process exit code, negative when a signal killed it, or ``None``
        when the solver did not run as a process.
    stdout, stderr:
        Captured solver output; only the last 500 characters are quoted in
        the message, while the attributes retain the full text.

    EXAMPLES::

        >>> from claasp.drivers.solvers import SolverCrashedError
        >>> error = SolverCrashedError("Kissat", "printed no status line", returncode=-9)
        >>> str(error).splitlines()[0]
        'Kissat printed no status line (killed by SIGKILL)'
        >>> (error.solver, error.returncode, isinstance(error, RuntimeError))
        ('Kissat', -9, True)
    """

    def __init__(
        self,
        solver: str,
        reason: str,
        *,
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.solver = solver
        self.reason = reason
        self.returncode = returncode
        self.stdout = stdout or ""
        self.stderr = stderr or ""
        super().__init__(
            f"{solver} {reason}{_ending(returncode)}\n"
            f"end of stdout: {self.stdout[-_OUTPUT_CHARACTERS:]}\n"
            f"end of stderr: {self.stderr[-_OUTPUT_CHARACTERS:]}"
        )

    def __reduce__(self):
        return (
            _rebuild_crash,
            (self.solver, self.reason, self.returncode, self.stdout, self.stderr),
        )

    @classmethod
    def from_process(
        cls, solver: str, reason: str, process: subprocess.CompletedProcess
    ) -> "SolverCrashedError":
        """Return the error for a finished solver process.

        ``process`` supplies the exit code and the captured text output.

        EXAMPLES::

            >>> import subprocess
            >>> from claasp.drivers.solvers import SolverCrashedError
            >>> completed = subprocess.CompletedProcess(["z3"], 139, "", "segfault")
            >>> error = SolverCrashedError.from_process("Z3", "printed no answer", completed)
            >>> str(error).splitlines()[0], error.stderr
            ('Z3 printed no answer (exit code 139)', 'segfault')
        """

        return cls(
            solver,
            reason,
            returncode=process.returncode,
            stdout=process.stdout or "",
            stderr=process.stderr or "",
        )


def _rebuild_crash(solver, reason, returncode, stdout, stderr):
    return SolverCrashedError(solver, reason, returncode=returncode, stdout=stdout, stderr=stderr)


def _ending(returncode: int | None) -> str:
    if returncode is None:
        return ""
    if returncode < 0:
        # A negative exit code is the number of the signal that killed the process.
        try:
            return f" (killed by {signal.Signals(-returncode).name})"
        except ValueError:
            return f" (killed by signal {-returncode})"
    return f" (exit code {returncode})"
