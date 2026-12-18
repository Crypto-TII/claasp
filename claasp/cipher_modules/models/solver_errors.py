"""Errors raised when an external solver gives no usable answer.

An external solver is run as a subprocess, and its answer is read from what it prints. When it crashes, is killed,
reaches a limit or answers "unknown", what it prints has no satisfiable or unsatisfiable answer: reading it anyway
used to raise an unrelated error (e.g. an ``IndexError``) or, worse, to report a wrong answer (e.g. "unknown" read
as unsatisfiable).
"""

import signal

_OUTPUT_CHARACTERS = 500


class SolverCrashedError(RuntimeError):
    """
    An external solver ended without a satisfiable or unsatisfiable answer.

    It is a ``RuntimeError``, the error raised before by the runners of ParKissat and Mallob in this case. The first
    line of its message says which solver failed and why; the end of what the solver printed follows.
    """

    @classmethod
    def from_process(cls, solver_name, reason, solver_process):
        """
        Return the error for ``solver_name``, which ended for ``reason`` (e.g. "printed no status line").

        INPUT:

        - ``solver_name`` -- **string**; the name of the solver, e.g. ``KISSAT_EXT``
        - ``reason`` -- **string**; what went wrong, completing the sentence "<solver_name> <reason>"
        - ``solver_process`` -- **subprocess.CompletedProcess**; the finished solver process, with its exit code and
          the outputs captured as text
        """
        return_code = solver_process.returncode
        if return_code is not None and return_code < 0:
            # a negative exit code is the number of the signal that killed the process (e.g. -9 for SIGKILL)
            try:
                ending = f"killed by {signal.Signals(-return_code).name}"
            except ValueError:
                ending = f"killed by signal {-return_code}"
        else:
            ending = f"exit code {return_code}"
        stdout = solver_process.stdout or ""
        stderr = solver_process.stderr or ""
        return cls(
            f"{solver_name} {reason} ({ending})\n"
            f"end of stdout: {stdout[-_OUTPUT_CHARACTERS:]}\n"
            f"end of stderr: {stderr[-_OUTPUT_CHARACTERS:]}"
        )
