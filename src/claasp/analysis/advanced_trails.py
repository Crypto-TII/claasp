"""Public workflows for migrated truncated, impossible, and boomerang models."""

from dataclasses import dataclass
from typing import Any

from claasp._result_presentation import PlotMixin as _PlotMixin
from claasp._result_presentation import TerminalMixin as _TerminalMixin
from claasp.drivers.solvers import CPStatus, MiniZincSolver
from claasp.semantics import PROBABILISTIC_TRUNCATED_XOR
from claasp.semantics.cryptanalysis import (
    BoomerangConnectivity,
    ImpossiblePropagationBoundary,
    ProbabilisticTruncatedTrail,
    PropagationProblem,
    TruncatedXorDifference,
)


@dataclass(frozen=True, slots=True)
class TruncatedPropagationResult(_TerminalMixin, _PlotMixin):
    """Independently checked deterministic-truncated round boundaries.

    EXAMPLES::

        >>> callable(TruncatedPropagationResult)
        True

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    Bit states 0, 1 and ? are categorical differences, not weights.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse('01?')
        >>> result = TruncatedPropagationResult((p,), 'example')
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    Bit states 0, 1 and ? are categorical differences, not weights.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
        >>> p = TruncatedXorDifference.parse('01?')
        >>> result = TruncatedPropagationResult((p,), 'example')
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    boundaries: tuple[TruncatedXorDifference, ...]
    primitive: str
    backend: str = "dependency_free"
    independently_valid: bool = True


@dataclass(frozen=True, slots=True)
class CPCharacteristicResult(_TerminalMixin, _PlotMixin):
    """A decoded and independently validated CP characteristic.

    EXAMPLES::

        >>> callable(CPCharacteristicResult)
        True

    Terminal reporting
    ~~~~~~~~~~~~~~~~~~

    The view follows the decoded characteristic, including contradiction positions.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import ImpossiblePropagationBoundary, TruncatedXorDifference
        >>> b = ImpossiblePropagationBoundary(TruncatedXorDifference.parse('01?'), TruncatedXorDifference.parse('00?'))
        >>> result = CPCharacteristicResult(b, 0.0, 'example', ())
        >>> from io import StringIO
        >>> output = StringIO()
        >>> result.to_terminal(file=output)
        >>> bool(output.getvalue().strip())
        True

    Plotting
    ~~~~~~~~

    The view follows the decoded characteristic, including contradiction positions.

    EXAMPLES::

        >>> from claasp.semantics.cryptanalysis import ImpossiblePropagationBoundary, TruncatedXorDifference
        >>> b = ImpossiblePropagationBoundary(TruncatedXorDifference.parse('01?'), TruncatedXorDifference.parse('00?'))
        >>> result = CPCharacteristicResult(b, 0.0, 'example', ())
        >>> artifact = result.plot(show=False)
        >>> artifact.kind
        'search_evidence'
        >>> import matplotlib.pyplot as plt
        >>> plt.close(artifact.figure)
    """

    characteristic: object
    runtime_seconds: float
    solver: str
    provenance: tuple[str, ...]
    independently_valid: bool = True


def propagate_truncated_xor_difference(primitive, input_pattern):
    """Propagate a three-valued XOR difference over every round of a graph.

    The pattern is applied to the first public input; every other input and
    every constant has zero difference. Each boundary is the active state
    after one more round, and the last one is the primitive output.

    EXAMPLES::

        >>> from claasp.primitives import Simon
        >>> result = propagate_truncated_xor_difference(Simon(number_of_rounds=1), "0" * 31 + "1")
        >>> len(result.boundaries)
        2
    """

    from claasp.semantics.cryptanalysis.truncated_graph import propagate_truncated_rounds

    try:
        boundaries = propagate_truncated_rounds(primitive, _pattern(input_pattern))
    except NotImplementedError as error:
        raise NotImplementedError(
            f"primitive {primitive.family_name!r}, analysis 'deterministic_truncated_xor', "
            f"backend 'dependency_free': {error}"
        ) from error
    return TruncatedPropagationResult(boundaries, primitive.family_name)


def find_lowest_weight_probabilistic_truncated_xor_differential_trail(
    primitive, input_pattern, output_pattern, *, active_input=None, solver=None
):
    """Optimize the counter-based probabilistic truncated model over a Word graph.

    The graph may contain wiring, constants, XOR and modular additions; the
    difference enters through ``active_input`` (the first public input by
    default) and every other input keeps a zero difference.

    EXAMPLES::

        >>> callable(find_lowest_weight_probabilistic_truncated_xor_differential_trail)
        True
    """

    from claasp.representations.constraints.cp import WordProbabilisticTruncatedCPModel

    problem = PropagationProblem(
        primitive,
        PROBABILISTIC_TRUNCATED_XOR,
        provenance=("public probabilistic-truncated XOR search",),
    )
    try:
        model = WordProbabilisticTruncatedCPModel(
            problem, _pattern(input_pattern), _pattern(output_pattern), active_input=active_input
        )
        cp_model = model.cp_model()
    except NotImplementedError as error:
        raise NotImplementedError(
            f"primitive {primitive.family_name!r}, analysis "
            "'probabilistic_truncated_xor', backend 'cp': " + str(error)
        ) from error
    solved = _solver(solver).solve(cp_model)
    if solved.status is not CPStatus.SATISFIED or solved.assignment is None:
        raise RuntimeError(f"probabilistic-truncated CP search returned {solved.status.value}")
    trail = model.decode_trail(solved.assignment)
    if not isinstance(trail, ProbabilisticTruncatedTrail):
        raise TypeError("CP model decoded an unexpected characteristic type")
    return CPCharacteristicResult(trail, solved.runtime_seconds, solved.solver, cp_model.provenance)


_IMPOSSIBLE_BACKENDS = ("sat", "milp", "cp")


def find_impossible_xor_differential(
    primitive,
    middle_round,
    *,
    input_pattern=None,
    output_pattern=None,
    active_input="plaintext",
    zero_difference_inputs=None,
    backend="sat",
    solver=None,
):
    """Find a deterministic-truncated contradiction at a fixed round split.

    The bitwise model propagates truncated differences forward from
    ``active_input`` up to ``middle_round`` and backward from the output, and
    asks for a bit that is known with opposite values on the two sides. Every
    other input keeps a zero difference unless ``zero_difference_inputs`` names
    them. ``input_pattern`` and ``output_pattern`` optionally fix the external
    truncated differences; otherwise both are free and nonzero.

    ``backend`` selects ``'sat'`` (default, Kissat), ``'milp'`` (GLPK) or
    ``'cp'`` (MiniZinc). All three solve the same generic formulation; an
    explicit ``solver`` replaces the backend's default solver. SAT is by far
    the fastest: it settles the 11-round Simon32/64 fixture below in under a
    second, where GLPK and Gecode do not finish within minutes. The decoded
    boundary is rechecked before it is returned, and a proved absence of a
    contradiction raises ``RuntimeError``. Requires the chosen solver; the
    integration job executes the example.

    EXAMPLES::

        >>> from claasp.primitives import Simon
        >>> result = find_impossible_xor_differential(  # doctest: +SKIP
        ...     Simon(number_of_rounds=11), 6,
        ...     input_pattern="0" * 31 + "1",
        ...     output_pattern="000000?0?00000000000000000000000",
        ... )
        >>> result.characteristic.contradictory_positions  # doctest: +SKIP
        (23,)
        >>> find_impossible_xor_differential(Simon(number_of_rounds=2), 1, backend="smt")
        Traceback (most recent call last):
        ...
        ValueError: unsupported impossible-differential backend 'smt'; choose one of 'sat', 'milp', 'cp'
    """

    from claasp.analysis._impossible_capabilities import _require_impossible_capability

    if backend not in _IMPOSSIBLE_BACKENDS:
        supported = ", ".join(repr(item) for item in _IMPOSSIBLE_BACKENDS)
        raise ValueError(
            f"unsupported impossible-differential backend {backend!r}; choose one of {supported}"
        )
    if active_input not in primitive.graph.input_arrays:
        raise ValueError("active_input must name a primitive input")
    _require_impossible_capability(primitive, "bitwise")
    options = {
        "active_input": active_input,
        "zero_difference_inputs": (
            tuple(name for name in primitive.graph.input_arrays if name != active_input)
            if zero_difference_inputs is None
            else tuple(zero_difference_inputs)
        ),
        "input_pattern": None if input_pattern is None else _pattern(input_pattern),
        "output_pattern": None if output_pattern is None else _pattern(output_pattern),
    }
    model, formulation, default_solver, found = _impossible_query(
        primitive, middle_round, backend, options
    )
    selected = default_solver() if solver is None else solver
    if not hasattr(selected, "solve"):
        raise TypeError("solver must provide solve(model)")
    solved = selected.solve(formulation)
    if solved.status not in found or solved.assignment is None:
        raise RuntimeError(
            f"impossible-differential {backend.upper()} search returned {solved.status.value}"
        )
    boundary = model.decode_trail(solved.assignment).boundary
    if not isinstance(boundary, ImpossiblePropagationBoundary) or not boundary.is_impossible:
        raise ValueError("decoded middle boundary is not independently contradictory")
    return CPCharacteristicResult(
        boundary,
        solved.runtime_seconds,
        getattr(solved, "solver", type(selected).__name__),
        (
            f"generic bitwise impossible-differential model, backend {backend!r}",
            f"{len(primitive.graph.rounds)} rounds, split after round {middle_round}",
        ),
    )


def _impossible_query(primitive, middle_round, backend, options):
    """Return the generic model, its formulation, default solver and success statuses."""

    from claasp.drivers.solvers import GLPKSolver, KissatSolver, MILPStatus, SatStatus

    # The three generic models share the constructor and decode_trail().
    model: Any
    if backend == "sat":
        from claasp.representations.constraints.sat import WordImpossibleSATModel

        model = WordImpossibleSATModel(primitive, middle_round, **options)
        return model, model.cnf_formula(), KissatSolver, (SatStatus.SATISFIABLE,)
    if backend == "milp":
        from claasp.representations.constraints.milp import WordImpossibleMILPModel

        model = WordImpossibleMILPModel(primitive, middle_round, **options)
        return model, model.milp_model(), GLPKSolver, (MILPStatus.OPTIMAL, MILPStatus.FEASIBLE)
    from claasp.representations.constraints.cp import WordImpossibleCPModel

    model = WordImpossibleCPModel(primitive, middle_round, **options)
    return model, model.cp_model(), MiniZincSolver, (CPStatus.SATISFIED,)


def find_sbox_boomerang_transition(
    primitive,
    component,
    *,
    table="bct",
    input_difference=None,
    output_difference=None,
    upper_output_difference=None,
    lower_input_difference=None,
    solver=None,
):
    """Maximize or check an exact BCT, UBCT, LBCT or EBCT entry for a graph S-box.

    Parameters
        ``component`` is a ``BitVectorSBox`` of ``primitive`` or its ID.
        ``table`` selects the local switch table. The differences optionally
        fix the upper input, lower output, upper output (UBCT/EBCT) and lower
        input (LBCT/EBCT); unfixed differences are chosen to maximize the
        quartet count.

    Returns
        A ``CPCharacteristicResult`` whose characteristic is the independently
        recomputed ``BoomerangConnectivity`` entry.

    Raises
        ``NotImplementedError`` for a component that is not a bijective
        bit-vector S-box, ``ValueError`` for invalid differences, and
        ``RuntimeError`` when the solver finds no entry.

    Optional dependencies
        The default solver runs the ``minizinc`` executable.

    EXAMPLES::

        >>> from claasp.primitives import Present
        >>> class TableSolver:
        ...     def solve(self, model):
        ...         from claasp.drivers.solvers import CPResult, CPStatus
        ...         values = {"input_difference": 1, "upper_output_difference": 7,
        ...             "output_difference": 2, "quartet_count": 4}
        ...         return CPResult(CPStatus.SATISFIED, values, 0.0, "table", "", "")
        >>> result = find_sbox_boomerang_transition(Present(number_of_rounds=1), "sbox_1_0",
        ...     table="ubct", input_difference=1, output_difference=2, solver=TableSolver())
        >>> (result.characteristic.table.value, result.characteristic.count)
        ('ubct', 4)
    """

    from claasp.components import BitVectorSBox
    from claasp.representations.constraints.cp import SBoxBoomerangCPModel

    selected = _component(primitive, component)
    if not isinstance(selected, BitVectorSBox):
        raise NotImplementedError(
            f"primitive {primitive.family_name!r}, analysis 'sbox_boomerang', backend 'cp': "
            f"component {selected.component_id!r} ({type(selected).__name__}) is not a "
            "bijective bit-vector S-box"
        )
    model = SBoxBoomerangCPModel(
        selected,
        input_difference,
        output_difference,
        table=table,
        upper_output_difference=upper_output_difference,
        lower_input_difference=lower_input_difference,
    )
    cp_model = model.cp_model()
    solved = _solver(solver).solve(cp_model)
    if solved.status is not CPStatus.SATISFIED or solved.assignment is None:
        raise RuntimeError(f"S-box boomerang CP search returned {solved.status.value}")
    entry = model.decode(solved.assignment)
    if not isinstance(entry, BoomerangConnectivity) or not entry.is_possible:
        raise ValueError("decoded boomerang table entry failed independent validation")
    return CPCharacteristicResult(entry, solved.runtime_seconds, solved.solver, cp_model.provenance)


def _pattern(value):
    if isinstance(value, TruncatedXorDifference):
        return value
    if isinstance(value, str):
        return TruncatedXorDifference.parse(value)
    raise TypeError("truncated patterns must be strings or TruncatedXorDifference values")


def _solver(solver):
    selected = MiniZincSolver() if solver is None else solver
    if not hasattr(selected, "solve"):
        raise TypeError("solver must provide solve(model)")
    return selected


def _component(primitive, component):
    if not isinstance(component, str):
        if any(item is component for item in primitive.graph.components):
            return component
        raise ValueError("component does not belong to this primitive")
    try:
        return next(item for item in primitive.graph.components if item.component_id == component)
    except StopIteration as error:
        raise KeyError(f"primitive component {component!r} does not exist") from error
