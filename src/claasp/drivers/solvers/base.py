"""Backend-neutral constraint-solver result types."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum


class SatStatus(str, Enum):
    """Portable outcome of a SAT solver invocation.

    ``UNKNOWN`` means that the solver stopped before deciding, for example at
    its own time or conflict limit. It carries no assignment and is never a
    proof of unsatisfiability; exact searches raise
    ``SolverInconclusiveError`` when they receive it. The spelling matches
    ``MILPStatus.UNKNOWN``, ``CPStatus.UNKNOWN`` and ``MaxSATStatus.UNKNOWN``.

    EXAMPLES::

        >>> tuple(member.value for member in SatStatus)
        ('satisfiable', 'unsatisfiable', 'unknown')
    """

    SATISFIABLE = "satisfiable"
    UNSATISFIABLE = "unsatisfiable"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class SatResult:
    """A SAT status and, when satisfiable, its named assignment.

    ``assignment`` is ``None`` for ``UNSATISFIABLE`` and ``UNKNOWN``.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (SatResult.__dataclass_params__.frozen, tuple(field.name for field in fields(SatResult)))
        (True, ('status', 'assignment', 'runtime_seconds', 'stdout', 'stderr', 'peak_memory_bytes'))
    """

    status: SatStatus
    assignment: Mapping[str, int] | None
    runtime_seconds: float
    stdout: str
    stderr: str
    peak_memory_bytes: int | None = None

    @property
    def is_satisfiable(self) -> bool:
        """Whether the solver returned a satisfying assignment."""

        return self.status is SatStatus.SATISFIABLE
