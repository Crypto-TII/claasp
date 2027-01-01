"""Simple user-facing analysis facade."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256

from claasp._catalogue_metadata import _entry
from claasp.analysis.boolean import lower_boolean_problem
from claasp.analysis.constraints import FixedValue
from claasp.analysis.problem import AnalysisProblem
from claasp.drivers.solvers import KissatSolver, SatStatus, SolverInconclusiveError
from claasp.graph import Primitive, Selection
from claasp.provenance import DriverIdentity, DriverKind, ResultProvenance
from claasp.representations.constraints.sat.cnf import CNFFormula
from claasp.representations.constraints.sat.encoding import (
    decode_unit,
    resolved_selection_variable_names,
)
from claasp.semantics.cryptanalysis import TrailKind, TrailSearchResult


def _selected_option(options, value, label):
    """Return the member of the enum ``options`` named by ``value``, or explain the choices."""
    try:
        return options(value)
    except (TypeError, ValueError) as error:
        supported = ", ".join(item.value for item in options)
        raise ValueError(f"unsupported {label} {value!r}; choose one of {supported}") from error


class TrailSearchBackend(str, Enum):
    """High-level trail-search implementation selected by advanced callers.

    ``AUTO`` preserves the established per-primitive defaults. ``SAT`` selects
    the supported solver-backed optimizer, while ``DEPENDENCY_FREE`` selects
    only reviewed in-process paths, including the exact two-round Speck
    Matsui branch-and-bound search.

    EXAMPLES::

        >>> TrailSearchBackend.SAT.value
        'sat'
    """

    AUTO = "auto"
    SAT = "sat"
    SMT = "smt"
    MILP = "milp"
    CP = "cp"
    DEPENDENCY_FREE = "dependency_free"


class TrailSearchStrategy(str, Enum):
    """Order in which an exact optimizer queries trail-weight bounds.

    Every strategy returns the same optimum when it runs to completion; they
    differ in what an interrupted search has established.

    ``BINARY`` finds one trail and bisects between the proved lower bound and
    the lightest trail found. ``FROM_BELOW`` queries weight bounds ``0, 1,
    2, ...``: every UNSAT answer raises the proved lower bound, and the first
    trail is optimal. ``FROM_ABOVE`` finds one trail and then asks for a
    strictly lighter one until the solver proves none exists: every answer
    lowers the upper bound, so a search stopped by ``timeout_seconds`` still
    returns the lightest trail found.

    EXAMPLES::

        >>> [strategy.value for strategy in TrailSearchStrategy]
        ['binary', 'from_below', 'from_above']
        >>> TrailSearchStrategy("from_above") is TrailSearchStrategy.FROM_ABOVE
        True
    """

    BINARY = "binary"
    FROM_BELOW = "from_below"
    FROM_ABOVE = "from_above"


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Projected user values and reproducibility data from an analysis.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (AnalysisResult.__dataclass_params__.frozen, tuple(field.name for field in fields(AnalysisResult)))
        (True, ('status', 'values', 'runtime_seconds', 'backend', 'statistics', 'reproducibility', 'solver_result', 'provenance'))
    """

    status: SatStatus
    values: Mapping[str, int | tuple[int, ...]]
    runtime_seconds: float
    backend: str
    statistics: Mapping[str, int]
    reproducibility: Mapping[str, str]
    solver_result: object
    provenance: ResultProvenance

    @property
    def is_satisfiable(self) -> bool:
        """Return the is satisfiable for this public typed contract."""

        return self.status is SatStatus.SATISFIABLE

    def value(self, name: str) -> int | tuple[int, ...]:
        """Return one projected logical value by its user-facing name."""

        try:
            return self.values[name]
        except KeyError as error:
            raise KeyError(f"analysis projection {name!r} does not exist") from error


class Analysis:
    """Create and solve analyses for one primitive graph.

    EXAMPLES::

        >>> from claasp.primitives import Present
        >>> analysis = Analysis(Present(number_of_rounds=2))
        >>> analysis.primitive.family_name
        'present'
    """

    def __init__(self, primitive: Primitive) -> None:
        self.primitive = primitive

    def circle_linear_trail_model(self, *, bibrace, input_name="plaintext", fixed_inputs=None):
        """Derive a compatible circle subgroup search model from this graph.

        The shared graph propagation runner derives affine state/key maps and
        substitution boundaries. Unsupported structures raise explicitly; no
        primitive-name dispatch or parallel primitive specification is used.

        EXAMPLES::

            >>> from claasp.primitives import Craft
            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
            >>> model = Craft(number_of_rounds=8).analysis.circle_linear_trail_model(
            ...     bibrace=BinaryBibrace(4, ((8, 0, 8, 5),), (5,)), fixed_inputs={"tweak": 0})
            >>> model.trail(0x01190000).cost
            8
        """
        from claasp.analysis._circle_graph import circle_linear_trail_model_from_graph

        return circle_linear_trail_model_from_graph(
            self.primitive, bibrace, input_name=input_name, fixed_inputs=fixed_inputs
        )

    def find_lowest_weight_circle_linear_trail(
        self,
        *,
        bibrace=None,
        input_name="plaintext",
        fixed_inputs=None,
        maximum_factor_states=1 << 16,
        backend="perfect_subgroup_spn",
        solver=None,
        input_mask=None,
        input_basis=None,
        output_basis=None,
        maximum_candidates=1 << 16,
        output_mask=None,
        decomposition="components",
        component_bases=None,
        operand_bases=None,
        maximum_component_inputs=1 << 12,
        maximum_component_entries=1 << 20,
    ):
        """Find a circle-linear characteristic in the selected search scope.

        The operation is fixed for the search. The returned result retains
        the representative trail, key class, search scope and optimum count.
        Unsupported graphs or operations are rejected by the model; this
        query does not claim unrestricted circle-linear optimality.

        ``backend='sat'`` (or ``'smt'``, ``'milp'``, ``'cp'``) constrains each
        complete native component's circle correlation and every structural
        map. All auxiliary inputs must be explicitly fixed. Affine maps use
        quadratic Gauss elimination; other supported functions use bounded
        complete local tables. Weight is minus log2 of the absolute component
        correlation product. Shared graph, solver and presentation machinery
        is reused. ``decomposition='expanded'`` explicitly selects the older
        gate decomposition, whose individual trail optimum can differ.

        EXAMPLES::

            >>> from claasp.primitives import Craft
            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
            >>> result = Craft(number_of_rounds=8).analysis.find_lowest_weight_circle_linear_trail(
            ...     bibrace=BinaryBibrace(4, ((8, 0, 8, 5),), (5,)),
            ...     fixed_inputs={"tweak": 0})
            >>> result.cost, result.complete
            (8, True)
        """
        if backend not in ("perfect_subgroup_spn", "perfect_subgroup_sat"):
            from claasp.analysis.circle_trail_search import find_circle_characteristic

            return find_circle_characteristic(
                self.primitive,
                TrailKind.XOR_LINEAR,
                bibrace=bibrace,
                input_basis=input_basis,
                output_basis=output_basis,
                input_name=input_name,
                fixed_inputs=fixed_inputs,
                input_pattern=input_mask,
                output_pattern=output_mask,
                backend=backend,
                solver=solver,
                decomposition=decomposition,
                component_bases=component_bases,
                operand_bases=operand_bases,
                maximum_component_inputs=maximum_component_inputs,
                maximum_component_entries=maximum_component_entries,
            )
        if (
            (solver is not None and backend != "perfect_subgroup_sat")
            or input_mask is not None
            or input_basis is not None
            or output_basis is not None
            or output_mask is not None
            or component_bases is not None
            or operand_bases is not None
            or decomposition != "components"
            or maximum_component_inputs != 1 << 12
            or maximum_component_entries != 1 << 20
        ):
            raise ValueError("solver, masks and component options require a general solver backend")
        return self.circle_linear_trail_model(
            bibrace=bibrace,
            input_name=input_name,
            fixed_inputs=fixed_inputs,
        ).search(
            maximum_factor_states=maximum_factor_states,
            backend="sat" if backend == "perfect_subgroup_sat" else "enumeration",
            solver=solver,
            maximum_candidates=maximum_candidates,
        )

    def find_lowest_weight_circle_differential_trail(
        self,
        *,
        input_difference=None,
        output_difference=None,
        bibrace=None,
        input_basis=None,
        output_basis=None,
        input_name="plaintext",
        fixed_inputs=None,
        boundaries=None,
        boundary_bases=None,
        maximum_inputs=1 << 16,
        backend="concrete",
        solver=None,
        decomposition="components",
        component_bases=None,
        operand_bases=None,
        maximum_component_inputs=1 << 12,
        maximum_component_entries=1 << 20,
    ):
        """Find a concrete circle trail or a solver-backed characteristic.

        For a fixed nonzero input difference and fixed other inputs, maximising
        actual trail probability minimises minus log2(probability). Published
        round outputs or supplied boundaries define the observations. Returns
        None for an impossible constrained endpoint. The exact input-domain
        budget is enforced before execution; this is not a solver query or a
        search over all input differences. Omitting operations selects XOR.

        Select ``backend='sat'`` (or ``'smt'``, ``'milp'``, ``'cp'``) for direct
        native-component circle constraints without plaintext enumeration.
        Omitting ``input_difference`` then searches all nonzero differences.
        Other inputs must be fixed explicitly. Quadratic coordinate maps use
        derivative-rank constraints; other supported functions use bounded
        complete local tables. The result optimizes a component probability
        product; evaluate the actual endpoint probability separately.
        ``decomposition='expanded'`` explicitly selects the older gate model.

        EXAMPLES::

            >>> from claasp.primitives import BitVectorSBox
            >>> result = BitVectorSBox(2, (0, 1, 3, 2)).analysis.find_lowest_weight_circle_differential_trail(
            ...     input_name="input", input_difference=1)
            >>> result.differences, result.probability
            ((1, 1), Fraction(1, 1))
        """
        if backend != "concrete":
            from claasp.analysis.circle_trail_search import find_circle_characteristic

            if boundaries is not None or boundary_bases is not None:
                raise ValueError("concrete boundary constraints require backend='concrete'")
            return find_circle_characteristic(
                self.primitive,
                TrailKind.XOR_DIFFERENTIAL,
                bibrace=bibrace,
                input_basis=input_basis,
                output_basis=output_basis,
                input_name=input_name,
                fixed_inputs=fixed_inputs,
                input_pattern=input_difference,
                output_pattern=output_difference,
                backend=backend,
                solver=solver,
                decomposition=decomposition,
                component_bases=component_bases,
                operand_bases=operand_bases,
                maximum_component_inputs=maximum_component_inputs,
                maximum_component_entries=maximum_component_entries,
            )
        if input_difference is None:
            raise ValueError("concrete search requires input_difference")
        if solver is not None:
            raise ValueError("solver requires a general solver backend")
        if (
            decomposition != "components"
            or component_bases is not None
            or operand_bases is not None
            or maximum_component_inputs != 1 << 12
            or maximum_component_entries != 1 << 20
        ):
            raise ValueError("component decomposition options require a general solver backend")
        return self.circle_differential(
            bibrace=bibrace,
            input_basis=input_basis,
            output_basis=output_basis,
            input_name=input_name,
        ).best_trail(
            input_difference,
            output_difference,
            fixed_inputs=fixed_inputs,
            boundaries=boundaries,
            boundary_bases=boundary_bases,
            maximum_inputs=maximum_inputs,
        )

    def circle_linear(self, **configuration):
        """Measure binary circle-linear endpoint correlations with explicit bases.

        EXAMPLES::

            >>> from claasp.primitives import Craft
            >>> from claasp.semantics.cryptanalysis.bibrace import BinaryBibrace
            >>> operation = BinaryBibrace(4, ((8, 0, 8, 5),), (5,))
            >>> a = Craft(number_of_rounds=8).analysis.circle_linear(bibrace=operation)
            >>> a.input_basis.width
            64
        """
        from claasp.analysis.circle_linear import CircleLinearAnalysis

        return CircleLinearAnalysis(self.primitive, **configuration)

    def circle_differential(self, **configuration):
        """Measure circle differences and search bounded concrete trails.

        Uses the same binary-circle boundary validation and concrete graph
        evaluator as circle-linear endpoint analysis. Keys and tweaks are
        fixed explicitly; exact searches enumerate the complete input domain.

        EXAMPLES::

            >>> from claasp.primitives import BitVectorSBox
            >>> a = BitVectorSBox(2, (0, 1, 3, 2)).analysis.circle_differential(input_name='input')
            >>> a.probability(1, 1).probability
            Fraction(1, 1)
        """
        from claasp.analysis.circle_differential import CircleDifferentialAnalysis

        return CircleDifferentialAnalysis(self.primitive, **configuration)

    def quasidifferential(self):
        """Inspect signed trails and recover exact fixed-key probabilities.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> analysis = Speck(number_of_rounds=1).analysis.quasidifferential()
            >>> analysis.model().cnf_formula().variable_count > 0
            True
        """
        from claasp.analysis.quasidifferential import QuasidifferentialAnalysis

        return QuasidifferentialAnalysis(self.primitive)

    def find_one_xor_quasidifferential_trail(
        self,
        *,
        backend: TrailSearchBackend | str = TrailSearchBackend.AUTO,
        solver: object | None = None,
        **constraints,
    ):
        """Find one checked signed trail without optimizing its coefficient.

        Returns ``None`` only after a proved infeasible query. ``backend='sat'``
        solves the CNF model with Kissat; ``'smt'`` and ``'auto'`` use Z3. An
        explicit ``solver`` overrides the backend default. Other keyword options
        are those of
        ``QuasidifferentialSATModel`` (``claasp.representations.constraints.sat.quasidifferential``).
        The examples require the ``kissat`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> trail = Speck(number_of_rounds=1).analysis.find_one_xor_quasidifferential_trail(
            ...     backend='sat')
            >>> trail.coefficient != 0
            True
            >>> Speck(number_of_rounds=1).analysis.find_one_xor_quasidifferential_trail(backend='cp')
            Traceback (most recent call last):
            ...
            ValueError: unsupported quasidifferential backend 'cp'; choose one of 'auto', 'sat', 'smt'
        """
        return self.quasidifferential().find_one_trail(
            backend=backend, solver=solver, **constraints
        )

    def find_lowest_weight_xor_quasidifferential_trail(
        self,
        *,
        backend: TrailSearchBackend | str = TrailSearchBackend.AUTO,
        solver: object | None = None,
        **constraints,
    ):
        """Find a signed trail with maximum absolute coefficient.

        Solver witnesses and the exact product of local coefficients are checked;
        a negative coefficient is retained, rather than interpreted as a probability.
        ``backend='sat'`` solves the CNF model with Kissat; ``'smt'`` and
        ``'auto'`` use Z3. An explicit ``solver`` overrides the backend default.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> trail = Speck(number_of_rounds=2).analysis.find_lowest_weight_xor_quasidifferential_trail(
            ...     backend='sat')
            >>> (trail.is_optimal, trail.weight)
            (True, 1.0)
            >>> Speck(number_of_rounds=2).analysis.find_lowest_weight_xor_quasidifferential_trail(
            ...     backend='milp')
            Traceback (most recent call last):
            ...
            ValueError: unsupported quasidifferential backend 'milp'; choose one of 'auto', 'sat', 'smt'
        """
        return self.quasidifferential().find_lowest_weight_trail(
            backend=backend, solver=solver, **constraints
        )

    def enumerate_xor_quasidifferential_trails(
        self,
        *,
        maximum_trails: int = 10000,
        backend: TrailSearchBackend | str = TrailSearchBackend.AUTO,
        solver: object | None = None,
        **constraints,
    ):
        """Enumerate distinct signed trails, with an explicit completeness verdict.

        Trails differing only in a mask, including the mask of one read of a
        forked wire, are distinct. A result cut short by ``maximum_trails`` or
        by an incomplete solver answer has ``complete=False``. ``backend`` and
        ``solver`` are as in :meth:`find_one_xor_quasidifferential_trail`.

        EXAMPLES::

            >>> from claasp.primitives import Simon
            >>> result = Simon(number_of_rounds=1).analysis.enumerate_xor_quasidifferential_trails(
            ...     backend='sat', fixed_differences={'plaintext': 0x08A80000},
            ...     output_difference=0x23A008A8, nonzero_input=False)
            >>> (result.complete, len(result.trails))
            (True, 4)
            >>> Simon(number_of_rounds=1).analysis.enumerate_xor_quasidifferential_trails(maximum_trails=0)
            Traceback (most recent call last):
            ...
            ValueError: maximum_trails must be positive
        """
        return self.quasidifferential().enumerate_trails(
            maximum_trails=maximum_trails, backend=backend, solver=solver, **constraints
        )

    def find_deterministic_xor_quasidifferential_trail_basis(
        self,
        weight: int,
        *,
        backend: TrailSearchBackend | str = TrailSearchBackend.AUTO,
        solver: object | None = None,
        **constraints,
    ):
        """Find a basis of the deterministic signed trails of one characteristic.

        The deterministic trails of a characteristic of weight ``weight`` form
        a vector space; the basis and its key equations give the weak-key class
        of the characteristic and its probability there. Lookup components
        must be modelled as S-boxes: bit-level decompositions of an S-box
        split its deterministic trails into cancelling pairs of higher weight.
        See ``QuasidifferentialAnalysis.find_deterministic_trail_basis``.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1
            >>> basis = ToySPN1(number_of_rounds=2).analysis.find_deterministic_xor_quasidifferential_trail_basis(
            ...     8, backend='sat', fixed_differences={'plaintext': 0x09, 'round_0_rotation': 0x3d},
            ...     output_difference=0x29)
            >>> (basis.dimension, basis.weak_key_fraction, basis.probability_in_class)
            (3, Fraction(1, 8), Fraction(1, 32))
        """
        return self.quasidifferential().find_deterministic_trail_basis(
            weight, backend=backend, solver=solver, **constraints
        )

    def find_key_independent_xor_differential(
        self,
        *,
        backend: TrailSearchBackend | str = TrailSearchBackend.AUTO,
        solver: object | None = None,
        **options,
    ):
        """Search for an XOR differential whose probability is the same for every key.

        Candidates are checked in order of increasing characteristic weight,
        or as given in ``candidates``, by summing their signed trails per key
        class; the search stops at the first key-independent differential of
        nonzero probability. See
        ``QuasidifferentialAnalysis.find_key_independent_differential`` for the
        options and the meaning of a negative result.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1
            >>> search = ToySPN1(number_of_rounds=2).analysis.find_key_independent_xor_differential(
            ...     backend='sat', maximum_candidates=1)
            >>> (hex(search.found.input_difference), hex(search.found.output_difference))
            ('0x1', '0x10')
            >>> search.found.distribution
            {Fraction(1, 16): Fraction(1, 1)}
        """
        return self.quasidifferential().find_key_independent_differential(
            backend=backend, solver=solver, **options
        )

    def solve(self, problem: AnalysisProblem, solver: object | None = None) -> AnalysisResult:
        """Solve a backend-neutral problem through a SAT adapter."""

        if problem.primitive is not self.primitive:
            raise ValueError("analysis problem belongs to a different primitive")
        formula = lower_boolean_problem(problem)
        selected_solver = KissatSolver() if solver is None else solver
        if not hasattr(selected_solver, "solve"):
            raise TypeError("solver must provide a solve(formula) method")
        solved = selected_solver.solve(formula)
        return self._result(problem, formula, selected_solver, solved)

    def enumerate_solutions(
        self,
        problem: AnalysisProblem,
        *,
        limit: int,
        solver: object | None = None,
    ) -> tuple[AnalysisResult, ...]:
        """Return up to ``limit`` distinct projected solutions.

        Each subsequent solve receives a blocking clause over the requested
        graph-level projections. At least one projection is therefore required.
        """

        if problem.primitive is not self.primitive:
            raise ValueError("analysis problem belongs to a different primitive")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("solution limit must be a positive integer")
        if not problem.projections:
            raise ValueError("solution enumeration requires at least one projection")
        formula = lower_boolean_problem(problem)
        selected_solver = KissatSolver() if solver is None else solver
        if not hasattr(selected_solver, "solve"):
            raise TypeError("solver must provide a solve(formula) method")
        results: list[AnalysisResult] = []
        projected_names = tuple(
            name
            for selection in problem.projections.values()
            for group in resolved_selection_variable_names(self.primitive, selection)
            for name in group
        )
        while len(results) < limit:
            solved = selected_solver.solve(formula)
            result = self._result(problem, formula, selected_solver, solved)
            if not result.is_satisfiable:
                break
            results.append(result)
            indices = {name: index for index, name in enumerate(formula.variables, 1)}
            blocking = tuple(
                -indices[name] if solved.assignment[name] else indices[name]
                for name in projected_names
            )
            formula = CNFFormula(
                formula.variables,
                formula.clauses + (blocking,),
                formula.provenance + ("solution_block",),
            )
        return tuple(results)

    def _result(self, problem, formula, selected_solver, solved):
        projected = {}
        if solved.is_satisfiable:
            if solved.assignment is None or not formula.is_satisfied(solved.assignment):
                raise ValueError("solver returned an invalid functional witness")
            for name, selection in problem.projections.items():
                units = self._project(selection, solved.assignment)
                projected[name] = self.primitive._encode_boundary(units, selection.array_type)
        if getattr(solved.status, "value", None) == "unknown":
            raise SolverInconclusiveError(
                "solver returned unknown; no analysis result can be projected"
            )
        status = SatStatus.SATISFIABLE if solved.is_satisfiable else SatStatus.UNSATISFIABLE
        return AnalysisResult(
            status,
            projected,
            solved.runtime_seconds,
            type(selected_solver).__name__,
            {"variables": formula.variable_count, "clauses": formula.clause_count},
            {
                "primitive": self.primitive.family_name,
                "realization": self.primitive.realization.name,
                "backend": type(selected_solver).__name__,
                "executable": str(getattr(selected_solver, "executable", "embedded")),
                "formula_sha256": sha256(
                    repr((formula.variables, formula.clauses)).encode()
                ).hexdigest(),
            },
            solved,
            ResultProvenance.for_primitive(
                self.primitive,
                DriverIdentity(type(selected_solver).__name__, DriverKind.SOLVER),
            ),
        )

    def recover_input(
        self,
        input_name: str,
        *,
        known_inputs: Mapping[str, object],
        output: object,
        solver: object | None = None,
    ) -> AnalysisResult:
        """Recover one unknown input from known inputs and primitive output."""

        if input_name not in self.primitive.graph.input_arrays:
            raise ValueError(f"unknown primitive input {input_name!r}")
        if input_name in known_inputs:
            raise ValueError("the recovered input must not also be fixed")
        expected_known = set(self.primitive.graph.input_arrays) - {input_name}
        if set(known_inputs) != expected_known:
            raise ValueError(f"known_inputs must contain exactly {sorted(expected_known)!r}")
        if self.primitive.graph.output is None:
            raise ValueError("primitive has no declared output")
        constraints = [
            FixedValue(self.primitive.graph.input(name), value)
            for name, value in known_inputs.items()
        ]
        constraints.append(FixedValue(self.primitive.graph.output, output))
        problem = AnalysisProblem(
            self.primitive,
            constraints,
            {input_name: self.primitive.graph.input(input_name)},
        )
        result = self.solve(problem, solver)
        if result.is_satisfiable:
            recovered = {**known_inputs, input_name: result.value(input_name)}
            expected = self.primitive._encode_boundary(
                self.primitive._decode_boundary(output, self.primitive.graph.output.array_type),
                self.primitive.graph.output.array_type,
            )
            if self.primitive.evaluate(recovered) != expected:
                raise ValueError("recovered input fails independent primitive evaluation")
        return result

    def find_minimax_xor_differential_trail(self, **options):
        """Minimize max(key-schedule weight, data-path weight), as in legacy ARX.

        This objective differs from minimizing the sum of trail weights.
        The default solver requires the ``z3`` executable.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> result = ToySpeck(2).analysis.find_minimax_xor_differential_trail()
            >>> result.is_optimal
            True
        """
        from claasp.analysis.minimax_differential import MinimaxDifferentialAnalysis

        return MinimaxDifferentialAnalysis(self.primitive).find_lowest_weight_trail(**options)

    def spn_structure(self):
        """Return full substitution layers and structurally composed binary maps.

        EXAMPLES::

            >>> from claasp.primitives import Present
            >>> structure = Present(number_of_rounds=2).analysis.spn_structure()
            >>> len(structure.substitution_layers), len(structure.linear_layers)
            (2, 2)
        """
        from claasp.analysis.spn_structure import SpnStructure

        return SpnStructure(self.primitive)

    def find_lowest_weight_xor_differential_trail(
        self,
        *,
        solver=None,
        constraints=None,
        matsui_bounds=None,
        log_file=None,
        nonzero_input=None,
        fixed_input_differences=None,
        strategy: TrailSearchStrategy | str = TrailSearchStrategy.BINARY,
        minimum_weight=None,
        maximum_weight=None,
        target_weight=None,
        timeout_seconds=None,
    ) -> TrailSearchResult:
        """Find an exact minimum-weight XOR-differential characteristic.

        ``matsui_bounds``, ``log_file``, ``strategy``, ``minimum_weight``,
        ``maximum_weight``, ``target_weight`` and ``timeout_seconds`` have
        the same meaning as in :meth:`find_optimal_trail`. The following
        example requires Kissat.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> result = ToySpeck(3).analysis.find_lowest_weight_xor_differential_trail(
            ...     strategy="from_above", timeout_seconds=60)
            >>> result.trail.total_weight, result.is_optimal
            (1.0, True)
        """

        return self.find_optimal_trail(
            solver=solver,
            constraints=constraints,
            matsui_bounds=matsui_bounds,
            log_file=log_file,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            strategy=strategy,
            minimum_weight=minimum_weight,
            maximum_weight=maximum_weight,
            target_weight=target_weight,
            timeout_seconds=timeout_seconds,
        )

    # The public v5 facade keeps flat keyword options, so only S107 is waived
    # here, on the line where SonarCloud reports the parameter list.
    def find_optimal_trail(
        self,  # NOSONAR(S107)
        kind: TrailKind | str = TrailKind.XOR_DIFFERENTIAL,
        *,
        backend: TrailSearchBackend | str = TrailSearchBackend.AUTO,
        solver: object | None = None,
        constraints=None,
        matsui_bounds=None,
        log_file=None,
        nonzero_input=None,
        fixed_input_differences=None,
        fixed_input_masks=None,
        fixed_inputs=None,
        strategy: TrailSearchStrategy | str = TrailSearchStrategy.BINARY,
        minimum_weight=None,
        maximum_weight=None,
        target_weight=None,
        timeout_seconds=None,
    ) -> TrailSearchResult:
        """Find a proved optimum using graph capabilities.

        ``matsui_bounds=[B1, ..., B(r-1)]`` supplies certified lower bounds
        for every consecutive window of each length, under the same key
        setting. These are mathematical assumptions supplied by the caller;
        zero bounds are always safe. Integral SAT weights are required.
        ``log_file`` appends JSON lines with each queried objective, solver
        status, runtime, any proved strict lower bound and the weight of
        each trail found, then one ``"event": "conclusion"`` line saying why
        the search ended. Fractional-weight searches log exact probability
        numerators instead of rounded weights.

        Parameters:

        strategy
            A :class:`TrailSearchStrategy` or its value: the order of the
            weight-bound queries. The default ``"binary"`` bisects;
            ``"from_below"`` raises a proved lower bound until the first
            trail; ``"from_above"`` keeps asking for a strictly lighter trail.
        minimum_weight
            A caller-certified lower bound on the optimum, like
            ``matsui_bounds``: no lighter weight is queried.
        maximum_weight
            An upper bound for the first query. ``RuntimeError`` is raised
            when no trail of at most this weight exists.
        target_weight
            Stop as soon as a trail of weight at most ``target_weight`` is
            found; the result is then optimal only if its lower bound is met.
        timeout_seconds
            Cut-off of each solver query of the default solver. The first
            query that a cut-off stops ends the search: the lightest trail
            found is returned with ``lower_bound`` set to the proved lower
            bound, so ``is_optimal`` is ``False`` unless they meet. With a
            supplied ``solver``, set the cut-off on the solver itself, for
            example ``KissatSolver(timeout_seconds=600)``: its time-outs have
            the same effect.

        Raises:

        ValueError
            An unknown strategy, a negative or non-integral weight limit,
            ``minimum_weight > maximum_weight``, a non-positive
            ``timeout_seconds``, or ``timeout_seconds`` with a supplied solver.
        TimeoutError
            The cut-off stopped a query before any trail was found.
        NotImplementedError
            A strategy, weight bound or ``timeout_seconds`` was requested for
            fractional transition weights or the dependency-free backend.

        A trail-search result has ``lower_bound == trail.total_weight``
        exactly when it is proved optimal, whatever the strategy.

        EXAMPLES::

            >>> from tempfile import TemporaryDirectory
            >>> from pathlib import Path
            >>> import json
            >>> from claasp.primitives import ToySpeck
            >>> with TemporaryDirectory() as directory:
            ...     path = Path(directory) / 'search.jsonl'
            ...     result = ToySpeck(2).analysis.find_optimal_trail(
            ...         backend='sat', matsui_bounds=[0], log_file=path)
            ...     attempts = [json.loads(line) for line in path.read_text().splitlines()]
            >>> result.is_optimal and bool(attempts)
            True
        """

        selected_kind = _selected_option(TrailKind, kind, "trail kind")
        selected_backend = _selected_option(TrailSearchBackend, backend, "trail-search backend")
        selected_strategy = _selected_option(TrailSearchStrategy, strategy, "trail-search strategy")

        from claasp.analysis.constraints import _trail_constraints

        constraints = _trail_constraints(constraints, self.primitive)
        customized = selected_strategy is not TrailSearchStrategy.BINARY or any(
            item is not None
            for item in (minimum_weight, maximum_weight, target_weight, timeout_seconds)
        )
        if selected_backend is TrailSearchBackend.DEPENDENCY_FREE:
            return self._dependency_free_optimum(
                selected_kind,
                solver=solver,
                constraints=constraints,
                customized=customized,
                solver_options=(matsui_bounds, log_file),
            )
        automatic = self._automatic_trail_search(selected_kind)
        if (
            selected_backend is TrailSearchBackend.AUTO
            and solver is None
            and automatic is not None
            and not constraints._items
            and matsui_bounds is None
            and log_file is None
            and not customized
        ):
            return automatic()
        from claasp.analysis.trail_search import _WeightSearch, optimize_word_characteristic

        search = _WeightSearch.validated(
            selected_strategy.value, minimum_weight, maximum_weight, target_weight, timeout_seconds
        )
        return optimize_word_characteristic(
            self.primitive,
            selected_kind,
            backend=selected_backend.value,
            solver=solver,
            constraints=constraints,
            matsui_bounds=matsui_bounds,
            log_file=log_file,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            fixed_input_masks=fixed_input_masks,
            fixed_inputs=fixed_inputs,
            search=search,
        )

    def _dependency_free_optimum(self, kind, *, solver, constraints, customized, solver_options):
        """Run the specialized exact search after rejecting solver-only options."""
        if customized:
            raise NotImplementedError(
                "search strategies, weight bounds and timeout_seconds require a solver backend"
            )
        if any(option is not None for option in solver_options):
            raise NotImplementedError("Matsui SAT bounds and search logs require a solver backend")
        specialized = self._dependency_free_trail_search(kind)
        if constraints._items:
            raise NotImplementedError("constraints require a solver-backed trail backend")
        if solver is not None:
            raise TypeError("dependency-free trail search cannot consume a custom solver")
        if specialized is None:
            raise NotImplementedError(
                f"primitive {self.primitive.family_name!r}, analysis {kind.value!r}, "
                "backend 'dependency_free': no specialized exact implementation exists"
            )
        return specialized()

    def _automatic_trail_search(self, kind):
        if kind is TrailKind.XOR_DIFFERENTIAL:
            from claasp.analysis.arx import find_arx_xor_differential, supports_arx_search

            if supports_arx_search(self.primitive):
                return lambda: find_arx_xor_differential(self.primitive)
        return None

    def _dependency_free_trail_search(self, kind):
        rounds = len(self.primitive.graph.rounds)
        from claasp.analysis.spn import (
            find_spn_xor_differential,
            find_spn_xor_linear,
            spn_search_size,
        )

        spn = spn_search_size(self.primitive)
        # The branch-and-bound proves optimality by exhaustion, so it is
        # chosen automatically only for the shapes and depths it finishes
        # fast; a wider S-box or a deeper graph needs an explicit call.
        if spn is not None and spn[1] <= 4 and spn[2] <= 3:
            if kind is TrailKind.XOR_DIFFERENTIAL:
                return lambda: find_spn_xor_differential(self.primitive)
            if kind is TrailKind.XOR_LINEAR:
                return lambda: find_spn_xor_linear(self.primitive)
        if kind is TrailKind.XOR_DIFFERENTIAL:
            from claasp.analysis.arx import _find_arx_xor_differential_matsui, arx_search_size

            size = arx_search_size(self.primitive)
            # Matsui search proves optimality by exhaustion, so it is chosen
            # automatically only for state widths and depths it finishes fast.
            if size is not None and size[0] <= 16 and size[1] <= 3:
                return lambda: _find_arx_xor_differential_matsui(self.primitive)
        if kind is TrailKind.XOR_LINEAR:
            from claasp.analysis.arx import arx_search_size, find_arx_xor_linear

            size = arx_search_size(self.primitive)
            # Masks give every round two free words instead of one, so the
            # linear search is chosen automatically for fewer rounds.
            if size is not None and size[0] <= 16 and size[1] <= 4:
                return lambda: find_arx_xor_linear(self.primitive)
        return None

    def avalanche(
        self,
        input_name: str | None = None,
        number_of_samples: int = 1000,
        *,
        seed: int = 0,
        fixed_inputs=None,
        metric: str = "probability",
        threshold: float | None = None,
        confidence: float = 0.95,
        engine: str = "numpy",
    ):
        """Measure avalanche probabilities at published round outputs."""

        from claasp.analysis.avalanche import avalanche_probabilities

        return avalanche_probabilities(
            self.primitive,
            input_name,
            number_of_samples,
            seed=seed,
            fixed_inputs=fixed_inputs,
            metric=metric,
            threshold=threshold,
            confidence=confidence,
            engine=engine,
        )

    def run_statistical_tests(
        self,
        driver,
        kind,
        input_name,
        *,
        number_of_samples,
        blocks_per_sample=None,
        ratio=1.0,
        seed=0,
        fixed_inputs=None,
        round_start=1,
        round_end=None,
        driver_options=None,
    ):
        """Run a NIST/Dieharder-style dataset campaign over round boundaries."""

        from claasp.analysis.statistical import run_statistical_campaign

        return run_statistical_campaign(
            self.primitive,
            driver,
            kind,
            input_name,
            number_of_samples=number_of_samples,
            blocks_per_sample=blocks_per_sample,
            ratio=ratio,
            seed=seed,
            fixed_inputs=fixed_inputs,
            round_start=round_start,
            round_end=round_end,
            driver_options=driver_options,
        )

    def neural_blackbox(self, input_name=None, **options):
        """Train a real-versus-random-output MLP with fixed other inputs.

        Use rounds="all" for a round comparison; samples, epochs and seed set its budget.
        The result keeps independent two-sided tests separate from validation histories.

        EXAMPLES::

            >>> callable(Analysis.neural_blackbox)
            True
        """
        from claasp.analysis.neural_distinguisher import _train_neural

        return _train_neural(self.primitive, "black_box", input_name, **options)

    def neural_differential(self, input_name=None, input_difference=0, **options):
        """Train a related-input-pair distinguisher with explicit XOR differences.

        Unspecified input differences are zero. ``fixed_inputs`` optionally
        fixes inputs in both classes. Independent tests use test_samples and confidence.

        EXAMPLES::

            >>> callable(Analysis.neural_differential)
            True
        """
        from claasp.analysis.neural_distinguisher import _train_neural

        return _train_neural(
            self.primitive, "xor_differential", input_name, input_difference, **options
        )

    def autond(self, **options):
        """Search input differences and train a bounded AutoND-style workflow.

        Defaults use one-bit candidate seeds, a small evolutionary search and
        an MLP. Use rounds="all" to measure beyond the early-stopping recommendation.

        EXAMPLES::

            >>> callable(Analysis.autond)
            True
        """
        from claasp.analysis.neural_distinguisher import _autond

        return _autond(self.primitive, **options)

    def find_good_neural_input_difference(self, **options):
        """Run the deterministic AutoND-style evolutionary difference search."""

        from claasp.analysis.neural_workflows import find_good_input_difference

        return find_good_input_difference(self.primitive, **options)

    def train_staged_neural_distinguisher(
        self,
        driver,
        input_differences,
        *,
        starting_round,
        samples,
        experiment,
        maximum_round=None,
        significance_samples=None,
        stop_on_threshold=True,
    ):
        """Train successive reduced-round neural distinguishers."""

        from claasp.analysis.neural_workflows import train_staged_neural_distinguisher

        return train_staged_neural_distinguisher(
            self.primitive,
            driver,
            input_differences,
            starting_round=starting_round,
            samples=samples,
            experiment=experiment,
            maximum_round=maximum_round,
            significance_samples=significance_samples,
            stop_on_threshold=stop_on_threshold,
        )

    def run_autond(self, driver, experiment, **options):
        """Optimize an input difference and run staged neural training."""

        from claasp.analysis.neural_workflows import run_autond

        return run_autond(self.primitive, driver, experiment, **options)

    def find_lowest_number_of_active_sboxes(
        self,
        *,
        solver=None,
        active_input=None,
        zero_difference_inputs=None,
        word_size=None,
        branch_driver=None,
    ):
        """Minimize the wordwise active-S-box relaxation, yielding a lower bound.

        The bound is proved only when ``result.complete`` is true. This is
        not an exact differential trail count. The default solver requires
        the ``glpsol`` executable (GLPK); a different MILP driver may be supplied.

        EXAMPLES::

            >>> from claasp.primitives import Ublock
            >>> result = Ublock(number_of_rounds=1).analysis.find_lowest_number_of_active_sboxes()
            >>> result.complete, result.lower_bound
            (True, 1)
        """
        from claasp.analysis.wordwise_activity import WordwiseActivityAnalysis

        return WordwiseActivityAnalysis(self.primitive).find_lowest_number_of_active_sboxes(
            solver=solver,
            active_input=active_input,
            zero_difference_inputs=zero_difference_inputs,
            word_size=word_size,
            branch_driver=branch_driver,
        )

    def division_property(self, *, structure=None, bijective_function=False):
        """Inspect an SPN or Feistel structure and search Todo division-property paths.

        EXAMPLES::

            >>> from claasp.primitives import Present
            >>> search = Present(number_of_rounds=2).analysis.division_property()
            >>> search.find_number_of_balanced_rounds(search.todo_input(28))
            4
        """
        from claasp.analysis.division_property import DivisionPropertyPathSearch

        return DivisionPropertyPathSearch(self.primitive, structure, bijective_function)

    def two_subset_division_property(self, *, key_schedule="original", exact_linear_layers=False):
        """Create a portable key-invariant two-subset division-property analysis.

        ``exact_linear_layers=True`` applies the exact Zhang-Rijmen rule to
        the linear layers of an SPN through lazy cuts.

        EXAMPLES::

            >>> from claasp.primitives import Present
            >>> analysis = Present(number_of_rounds=1).analysis.two_subset_division_property()
            >>> len(analysis.primitive.graph.input_arrays)
            2
            >>> Present(number_of_rounds=1).analysis.two_subset_division_property(
            ...     exact_linear_layers=True
            ... ).exact_linear_layers
            True
        """
        from claasp.analysis.two_subset import TwoSubsetDivisionProperty

        return TwoSubsetDivisionProperty(
            self.primitive, key_schedule=key_schedule, exact_linear_layers=exact_linear_layers
        )

    def continuous_diffusion(
        self,
        input_name: str | None = None,
        number_of_samples: int = 16,
        *,
        lambda_value: float = 0.001,
        seed: int = 0,
        precision: int = 80,
        sampling: str = "boolean_neighborhood",
        carry_order: str = "lsb_first",
    ):
        """Measure round-by-round continuous avalanche factors with local precision."""
        from claasp.analysis.continuous_diffusion import continuous_diffusion

        return continuous_diffusion(
            self.primitive,
            input_name,
            number_of_samples,
            lambda_value=lambda_value,
            seed=seed,
            precision=precision,
            sampling=sampling,
            carry_order=carry_order,
        )

    def rotational_diffusion(
        self,
        input_name: str | None = None,
        number_of_samples: int = 1024,
        *,
        word_size: int | None = None,
        rotations: tuple[int, ...] | None = None,
        output_word_size: int | None = None,
        seed: int = 0,
        top: int = 10,
        validation_samples: int = 1024,
        significance_level: float = 0.01,
        engine: str = "numpy",
    ):
        """Measure word-wise rotational output biases at published round outputs.

        See :func:`claasp.analysis.rotational_diffusion`
        for the statistics and the per-round distinguisher decision.

        EXAMPLES::

            >>> from claasp.primitives import Keccak
            >>> result = Keccak(number_of_rounds=2).analysis.rotational_diffusion(
            ...     number_of_samples=32, rotations=(63,), top=1, validation_samples=32
            ... )
            >>> [item.distinguisher_found for item in result.rounds]
            [True, True]
        """
        from claasp.analysis.rotational_diffusion import rotational_diffusion

        return rotational_diffusion(
            self.primitive,
            input_name,
            number_of_samples,
            word_size=word_size,
            rotations=rotations,
            output_word_size=output_word_size,
            seed=seed,
            top=top,
            validation_samples=validation_samples,
            significance_level=significance_level,
            engine=engine,
        )

    def verify_round_constant_invariant_resistance(
        self,
        *,
        max_codimension: int = 24,
        max_samples_factor: int = 40,
        exhaustive_limit: int = 2**24,
        seed: int = 0,
    ):
        """Check whether the round constants exclude invariants kept by every round.

        See :func:`claasp.analysis.verify_round_constant_invariant_resistance`.

        EXAMPLES::

            >>> from claasp.primitives import Skinny
            >>> Skinny().analysis.verify_round_constant_invariant_resistance().is_proven
            True
        """
        from claasp.analysis.invariants import verify_round_constant_invariant_resistance

        return verify_round_constant_invariant_resistance(
            self.primitive,
            max_codimension=max_codimension,
            max_samples_factor=max_samples_factor,
            exhaustive_limit=exhaustive_limit,
            seed=seed,
        )

    def find_highest_correlation_continuous_differential(
        self,
        input_difference=1,
        *,
        input_name=None,
        fixed_inputs=None,
        output_mask=None,
        solver=None,
    ):
        """Maximize the continuous ARX differential-correlation heuristic.

        This is a heuristic correlation, not an exact XOR-differential
        probability. Fixed inputs need no solver; free input patterns require
        MiniZinc with a nonlinear solver such as Gecode.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> result = Speck(number_of_rounds=1).analysis.find_highest_correlation_continuous_differential(1)
            >>> result.claim_kind
            'heuristic'
        """
        from claasp.analysis.continuous_differential import ContinuousDifferentialAnalysis

        return ContinuousDifferentialAnalysis(self.primitive).find_best_correlation(
            input_difference,
            input_name=input_name,
            fixed_inputs=fixed_inputs,
            output_mask=output_mask,
            solver=solver,
        )

    def find_one_continuous_differential(
        self,
        input_difference=1,
        *,
        input_name=None,
        fixed_inputs=None,
        output_mask=None,
        solver=None,
    ):
        """Find one continuous ARX differential-correlation witness.

        This is a heuristic correlation, not an exact XOR-differential
        probability. Fixed inputs need no solver; free input patterns require
        MiniZinc with a nonlinear solver such as Gecode.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> result = Speck(number_of_rounds=1).analysis.find_one_continuous_differential(1)
            >>> result.claim_kind
            'heuristic'
        """
        from claasp.analysis.continuous_differential import ContinuousDifferentialAnalysis

        return ContinuousDifferentialAnalysis(self.primitive).find_one_correlation(
            input_difference,
            input_name=input_name,
            fixed_inputs=fixed_inputs,
            output_mask=output_mask,
            solver=solver,
        )

    def continuous_differential_evaluate(self, inputs, *, tolerance=1e-4):
        """Evaluate the legacy ARX differential-correlation heuristic.

        This differs from the generalized primitive used in continuous diffusion.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> result = Speck(number_of_rounds=1).analysis.continuous_differential_evaluate(
            ...     {"plaintext": (-1.,)*32, "key": (-1.,)*64}
            ... )
            >>> result.claim_kind
            'heuristic'
        """
        from claasp.representations.execution.continuous import (
            ContinuousXorDifferentialExecutionDriver,
        )

        return ContinuousXorDifferentialExecutionDriver().evaluate(
            self.primitive, inputs, tolerance=tolerance
        )

    def continuous_evaluate(self, inputs, *, tolerance=1e-4, carry_order="lsb_first"):
        """Propagate continuous-diffusion correlations through the typed graph."""

        from claasp.representations.execution.continuous import ContinuousExecutionDriver

        return ContinuousExecutionDriver(carry_order=carry_order).evaluate(
            self.primitive, inputs, tolerance=tolerance
        )

    def propagate_truncated_xor_difference(self, input_pattern):
        """Propagate a sound three-valued XOR difference over all rounds."""

        from claasp.analysis.advanced_trails import propagate_truncated_xor_difference

        return propagate_truncated_xor_difference(self.primitive, input_pattern)

    def find_lowest_weight_probabilistic_truncated_xor_differential_trail(
        self, input_pattern, output_pattern, *, active_input=None, solver=None
    ):
        """Optimize a counter-based probabilistic truncated characteristic of a Word graph."""

        from claasp.analysis.advanced_trails import (
            find_lowest_weight_probabilistic_truncated_xor_differential_trail,
        )

        return find_lowest_weight_probabilistic_truncated_xor_differential_trail(
            self.primitive,
            input_pattern,
            output_pattern,
            active_input=active_input,
            solver=solver,
        )

    def search_impossible_differentials(
        self,
        *,
        middle_round=None,
        split_order=None,
        input_pattern=None,
        output_pattern=None,
        active_input="plaintext",
        zero_difference_inputs=None,
        representation="auto",
        solver=None,
        limit=1,
    ):
        """Search or enumerate checked impossible-model external pattern pairs.

        Auto representation uses wordwise propagation on finite-field byte
        graphs such as AES, and bitwise propagation on Bit/Word graphs such as
        Speck. Set representation explicitly to select a model. Candidates
        record the selected representation. AES split 2 is after encryption round 1.

        Requires Kissat; the integration job executes the examples below.
        A candidate limit is not an exhaustion proof: complete remains False.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> result = ToySpeck(3).analysis.search_impossible_differentials(limit=1)  # doctest: +SKIP
            >>> result.found, result.complete  # doctest: +SKIP
            (True, False)
            >>> result.candidates[0].trail.boundary.is_impossible  # doctest: +SKIP
            True
        """
        from claasp.analysis.composed_search import search_impossible_differentials

        return search_impossible_differentials(
            self.primitive,
            middle_round=middle_round,
            split_order=split_order,
            input_pattern=input_pattern,
            output_pattern=output_pattern,
            active_input=active_input,
            zero_difference_inputs=zero_difference_inputs,
            representation=representation,
            solver=solver,
            limit=limit,
        )

    def verify_impossible_differential(
        self, input_diff, output_diff, rounds=None, *, active_input=None, solver=None
    ):
        """Prove a fixed endpoint pair impossible by exact-support UNSAT.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> Identity(2).analysis.verify_impossible_differential(1, 2).verified
            True
        """
        from claasp.analysis.impossible_zero import verify_impossible_differential

        return verify_impossible_differential(
            self.primitive,
            input_diff,
            output_diff,
            rounds,
            active_input=active_input,
            solver=solver,
        )

    def verify_zero_correlation_linear_hull(
        self, input_mask, output_mask, rounds=None, *, active_input=None, solver=None
    ):
        """Certify zero correlation when every nonzero linear trail is excluded.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> Identity(2).analysis.verify_zero_correlation_linear_hull(1, 2).verified
            True
        """
        from claasp.analysis.impossible_zero import verify_zero_correlation_linear_hull

        return verify_zero_correlation_linear_hull(
            self.primitive,
            input_mask,
            output_mask,
            rounds,
            active_input=active_input,
            solver=solver,
        )

    def find_impossible_differentials(self, **options):
        """Enumerate proven concrete endpoint pairs over a bounded domain.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> result = Identity(2).analysis.find_impossible_differentials(limit=1)
            >>> result.proofs[0].verified, result.complete
            (True, False)
        """
        from claasp.analysis.impossible_zero import find_impossible_differentials

        return find_impossible_differentials(self.primitive, **options)

    def find_zero_correlation_linear_hulls(self, **options):
        """Enumerate zero-correlation hulls certified by absent trail support.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> result = Identity(2).analysis.find_zero_correlation_linear_hulls(limit=1)
            >>> result.proofs[0].verified, result.complete
            (True, False)
        """
        from claasp.analysis.impossible_zero import find_zero_correlation_linear_hulls

        return find_zero_correlation_linear_hulls(self.primitive, **options)

    def find_impossible_differential(self, **options):
        """Find one proven impossible endpoint pair, with optional weight order.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> Identity(2).analysis.find_impossible_differential().verified
            True
        """
        from claasp.analysis.impossible_zero import find_impossible_differential

        return find_impossible_differential(self.primitive, **options)

    def find_zero_correlation_linear_hull(self, **options):
        """Find one certified zero-correlation input/output mask pair.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> Identity(2).analysis.find_zero_correlation_linear_hull().verified
            True
        """
        from claasp.analysis.impossible_zero import find_zero_correlation_linear_hull

        return find_zero_correlation_linear_hull(self.primitive, **options)

    def find_longest_impossible_differential(self, **options):
        """Find the highest tested prefix with a proven impossible pair."""
        from claasp.analysis.impossible_zero import find_longest_impossible_differential

        return find_longest_impossible_differential(self.primitive, **options)

    def find_longest_zero_correlation_linear_hull(self, **options):
        """Find the highest tested prefix with a certified zero hull."""
        from claasp.analysis.impossible_zero import find_longest_zero_correlation_linear_hull

        return find_longest_zero_correlation_linear_hull(self.primitive, **options)

    def find_truncated_impossible_differentials(self, **options):
        """Find truncated impossible pairs with retained contradiction traces."""
        from claasp.analysis.impossible_zero import find_truncated_impossible_differentials

        return find_truncated_impossible_differentials(self.primitive, **options)

    def find_impossible_differential_trail(self, **options):
        """Find one round-by-round deterministic contradiction trace."""
        from claasp.analysis.impossible_zero import find_impossible_differential_trail

        return find_impossible_differential_trail(self.primitive, **options)

    def find_impossible_differential_trails(self, **options):
        """Enumerate round-by-round deterministic contradiction traces."""
        from claasp.analysis.impossible_zero import find_impossible_differential_trails

        return find_impossible_differential_trails(self.primitive, **options)

    def find_differential_contradiction_point(
        self,
        input_diff,
        output_diff,
        rounds=None,
        *,
        middle_round=None,
        active_input=None,
        solver=None,
    ):
        """Locate a certified contradictory middle state, if found."""
        from claasp.analysis.impossible_zero import find_differential_contradiction_point

        return find_differential_contradiction_point(
            self.primitive,
            input_diff,
            output_diff,
            rounds,
            middle_round=middle_round,
            active_input=active_input,
            solver=solver,
        )

    def find_zero_correlation_linear_trail(
        self,
        input_mask,
        output_mask,
        rounds=None,
        *,
        active_input=None,
        solver=None,
        maximum_middle_masks=256,
    ):
        """Find complete disjoint linear-mask frontiers at a round boundary."""
        from claasp.analysis.impossible_zero import find_zero_correlation_linear_trail

        return find_zero_correlation_linear_trail(
            self.primitive,
            input_mask,
            output_mask,
            rounds,
            active_input=active_input,
            solver=solver,
            maximum_middle_masks=maximum_middle_masks,
        )

    def find_linear_contradiction_point(
        self,
        input_mask,
        output_mask,
        rounds=None,
        *,
        active_input=None,
        solver=None,
        maximum_middle_masks=256,
    ):
        """Locate a cut with disjoint complete forward/backward mask sets."""
        from claasp.analysis.impossible_zero import find_linear_contradiction_point

        return find_linear_contradiction_point(
            self.primitive,
            input_mask,
            output_mask,
            rounds,
            active_input=active_input,
            solver=solver,
            maximum_middle_masks=maximum_middle_masks,
        )

    def find_impossible_differential_clusters(self, **options):
        """Find exactly verified truncated clusters with maximal don't-cares."""
        from claasp.analysis.impossible_zero import find_impossible_differential_clusters

        return find_impossible_differential_clusters(self.primitive, **options)

    def find_zero_correlation_linear_clusters(self, **options):
        """Find exactly verified zero-correlation clusters with maximal don't-cares."""
        from claasp.analysis.impossible_zero import find_zero_correlation_linear_clusters

        return find_zero_correlation_linear_clusters(self.primitive, **options)

    def find_multidimensional_zero_correlation_basis(self, candidates, **options):
        """Build generators after certifying every nonzero XOR combination.

        EXAMPLES::

            >>> from claasp.primitives import Identity
            >>> Identity(2).analysis.find_multidimensional_zero_correlation_basis(
            ...     ((1, 2), (2, 1))).dimension
            1
        """
        from claasp.analysis.impossible_zero import find_multidimensional_zero_correlation_basis

        return find_multidimensional_zero_correlation_basis(self.primitive, candidates, **options)

    def find_truncated_zero_correlation_linear_hulls(self, **options):
        """Find wildcard mask pairs whose every concrete expansion is zero."""
        from claasp.analysis.impossible_zero import find_truncated_zero_correlation_linear_hulls

        return find_truncated_zero_correlation_linear_hulls(self.primitive, **options)

    def find_zero_correlation_linear_trails(self, **options):
        """Enumerate complete-frontier linear contradiction traces."""
        from claasp.analysis.impossible_zero import find_zero_correlation_linear_trails

        return find_zero_correlation_linear_trails(self.primitive, **options)

    def find_optimal_xor_differential_linear_trail(
        self,
        *,
        prefix_rounds=None,
        middle_rounds=None,
        input_difference=None,
        output_mask=None,
        solver=None,
        log_file=None,
        formulation="deterministic_truncated",
        strategy: TrailSearchStrategy | str = TrailSearchStrategy.BINARY,
        timeout_seconds=None,
    ):
        """Optimize the declared differential/truncated/linear characteristic model.

        ``strategy`` and ``timeout_seconds`` follow :meth:`find_optimal_trail`,
        except that ``"from_below"`` is rejected (scores are not integral
        weights) and a cut-off returns the best characteristic found with
        ``complete=False``.

        Requires Kissat; the integration job executes the examples below.
        The rational score P_D * C_L**2 is relative to the declared model,
        not an empirical whole-primitive correlation.

        ``formulation="truncated_differential_linear_table"`` selects the
        TDLT model (IACR ePrint 2026/3319): a probabilistic-truncated prefix of
        ``prefix_rounds`` rounds, the first modular-addition layer of the next
        round as middle, and an XOR-linear suffix. It requires MiniZinc
        (default ``MiniZincSolver()``), rejects ``middle_rounds`` and
        ``strategy`` (MiniZinc minimizes directly), passes ``timeout_seconds``
        to the default MiniZinc solver, and returns a
        ``TruncatedXorDifferentialLinearSearchResult`` whose weight is
        ``differential + 2 * linear`` in bits.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> result = ToySpeck(3).analysis.find_optimal_xor_differential_linear_trail().require_complete()  # doctest: +SKIP
            >>> result.partition, result.score  # doctest: +SKIP
            ((1, 1, 1), Fraction(1, 1))
        """
        from claasp.analysis.composed_search import find_optimal_xor_differential_linear_trail

        return find_optimal_xor_differential_linear_trail(
            self.primitive,
            prefix_rounds=prefix_rounds,
            middle_rounds=middle_rounds,
            input_difference=input_difference,
            output_mask=output_mask,
            solver=solver,
            log_file=log_file,
            formulation=formulation,
            strategy=strategy,
            timeout_seconds=timeout_seconds,
        )

    def find_impossible_xor_differential(
        self,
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

        ``backend`` selects ``'sat'`` (default), ``'milp'`` or ``'cp'``; see
        ``claasp.analysis.advanced_trails.find_impossible_xor_differential``.
        """

        from claasp.analysis.advanced_trails import find_impossible_xor_differential

        return find_impossible_xor_differential(
            self.primitive,
            middle_round,
            input_pattern=input_pattern,
            output_pattern=output_pattern,
            active_input=active_input,
            zero_difference_inputs=zero_difference_inputs,
            backend=backend,
            solver=solver,
        )

    def find_one_boomerang_trail(
        self,
        *,
        switch_round=None,
        components=None,
        upper_window=None,
        lower_window=None,
        input_difference=None,
        output_difference=None,
        maximum_weight=None,
        solver=None,
    ):
        """Find one checked trail joined by a one-layer boomerang switch.

        A switch layer of modular additions uses the supported large-switch
        subset of ARX boomerangs. A full-state layer of bijective S-boxes uses
        exact local BCT entries; its trail also reports ``switch_weight`` and
        ``total_weight = 2 * outer_weight + switch_weight``. The searched
        weight is the sum of upper and lower trail weights, excluding the
        middle switch; optimality is restricted to this model. The default
        solver requires the ``z3`` executable.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1, ToySpeck
            >>> result = ToySpeck(3).analysis.find_one_boomerang_trail(switch_round=1)
            >>> result.trail is not None
            True
            >>> spn = ToySPN1(number_of_rounds=2).analysis.find_one_boomerang_trail(switch_round=1)
            >>> all(entry.is_possible for _, entry in spn.trail.switches)
            True
        """
        from claasp.analysis.boomerang_search import BoomerangAnalysis

        return BoomerangAnalysis(
            self.primitive,
            switch_round=switch_round,
            components=components,
            upper_window=upper_window,
            lower_window=lower_window,
        ).find_one_trail(
            input_difference=input_difference,
            output_difference=output_difference,
            maximum_weight=maximum_weight,
            solver=solver,
        )

    def find_lowest_weight_boomerang_trail(
        self,
        *,
        switch_round=None,
        components=None,
        upper_window=None,
        lower_window=None,
        input_difference=None,
        output_difference=None,
        maximum_weight=None,
        solver=None,
    ):
        """Minimize the outer trail weight around a one-layer boomerang switch.

        Modular-addition switch layers use the supported large-switch subset
        of ARX boomerangs; full-state S-box layers use exact local BCT
        entries. Weight is the sum of upper and lower trail weights,
        excluding the middle switch; optimality is restricted to this model.
        The default solver requires the ``z3`` executable.

        EXAMPLES::

            >>> from claasp.primitives import ToySPN1, ToySpeck
            >>> result = ToySpeck(3).analysis.find_lowest_weight_boomerang_trail(switch_round=1)
            >>> result.trail is not None
            True
            >>> spn = ToySPN1(number_of_rounds=2).analysis.find_lowest_weight_boomerang_trail(
            ...     switch_round=1)
            >>> (spn.is_optimal, spn.trail.outer_weight, spn.trail.total_weight)
            (True, 2.0, 4.0)
        """
        from claasp.analysis.boomerang_search import BoomerangAnalysis

        return BoomerangAnalysis(
            self.primitive,
            switch_round=switch_round,
            components=components,
            upper_window=upper_window,
            lower_window=lower_window,
        ).find_lowest_weight_trail(
            input_difference=input_difference,
            output_difference=output_difference,
            maximum_weight=maximum_weight,
            solver=solver,
        )

    def find_sbox_boomerang_transition(
        self,
        component,
        *,
        table="bct",
        input_difference=None,
        output_difference=None,
        upper_output_difference=None,
        lower_input_difference=None,
        solver=None,
    ):
        """Optimize or check an exact S-box BCT, UBCT, LBCT or EBCT entry.

        ``table`` selects the local switch table; the extended tables also
        retain the upper output and/or lower input difference of the middle
        S-box. The default solver requires the ``minizinc`` executable. See
        :func:`claasp.analysis.find_sbox_boomerang_transition`.

        EXAMPLES::

            >>> from claasp.primitives import Present
            >>> from claasp.drivers.solvers import CPResult, CPStatus
            >>> class TableSolver:
            ...     def solve(self, model):
            ...         values = {"input_difference": 1, "output_difference": 2, "quartet_count": 4}
            ...         return CPResult(CPStatus.SATISFIED, values, 0.0, "table", "", "")
            >>> result = Present(number_of_rounds=1).analysis.find_sbox_boomerang_transition(
            ...     "sbox_1_0", input_difference=1, output_difference=2, solver=TableSolver())
            >>> result.characteristic.weight
            2.0
        """

        from claasp.analysis.advanced_trails import find_sbox_boomerang_transition

        return find_sbox_boomerang_transition(
            self.primitive,
            component,
            table=table,
            input_difference=input_difference,
            output_difference=output_difference,
            upper_output_difference=upper_output_difference,
            lower_input_difference=lower_input_difference,
            solver=solver,
        )

    def component(self, kind: str, *, index: int | None = None, bit_size: int | None = None):
        """Select one semantic group by operation name without computing properties.

        Names include ``sbox``, ``permutation`` and ``linear_map``. Ambiguous
        matches require an output ``bit_size`` or a zero-based group ``index``.
        Repeated equivalent occurrences form one group, not an ambiguity.

        EXAMPLES::

            >>> from claasp.primitives import Present
            >>> primitive = Present(number_of_rounds=2)
            >>> primitive.analysis.component("sbox").count
            34
            >>> primitive.analysis.component("permutation", bit_size=64).count
            2
        """
        from claasp.analysis.component_inspection import _select_component

        return _select_component(self.primitive, kind, index=index, bit_size=bit_size)

    def anf(
        self,
        *,
        output_bit=None,
        component=None,
        fixed_inputs=None,
        maximum_terms=100_000,
        maximum_operations=1_000_000,
    ):
        """Return exact output/intermediate ANFs with explicit expansion limits.

        EXAMPLES::

            >>> from claasp.primitives import Simon
            >>> Simon(number_of_rounds=1).analysis.anf(output_bit=0).degrees
            (2,)
        """
        from claasp.analysis.monomial_workflows import analyze_anf

        return analyze_anf(
            self.primitive,
            output_bit=output_bit,
            component=component,
            fixed_inputs=fixed_inputs,
            maximum_terms=maximum_terms,
            maximum_operations=maximum_operations,
        )

    def algebraic_degree(
        self,
        *,
        output_bit=0,
        variable_input="plaintext",
        solver=None,
        exact=False,
        maximum_paths=10_000,
        variable_positions=None,
    ):
        """Find a division-property upper bound or a parity-proved exact degree.

        Requires GLPK. The integration job executes the solver examples below.
        Default bounds do not account for cancellation; exact mode must finish
        path enumeration before its degree can be used as an exact result.

        EXAMPLES::

            >>> from claasp.primitives import Simon
            >>> primitive = Simon(number_of_rounds=1)
            >>> bound = primitive.analysis.algebraic_degree(output_bit=0)  # doctest: +SKIP
            >>> bound.upper_bound, bound.exact_degree  # doctest: +SKIP
            (2, None)
            >>> exact = primitive.analysis.algebraic_degree(output_bit=0, exact=True).require_complete()  # doctest: +SKIP
            >>> exact.exact_degree  # doctest: +SKIP
            2
        """
        from claasp.analysis.monomial_workflows import find_algebraic_degree

        return find_algebraic_degree(
            self.primitive,
            output_bit=output_bit,
            variable_input=variable_input,
            solver=solver,
            exact=exact,
            maximum_paths=maximum_paths,
            variable_positions=variable_positions,
        )

    def superpoly(
        self,
        cube_positions,
        *,
        cube_input="plaintext",
        output_bit=0,
        solver=None,
        maximum_paths=10_000,
        zero_outside_cube=False,
    ):
        """Recover a cube superpoly by complete solver-path parity.

        Requires GLPK. The integration job executes the solver examples below.
        Other variables stay symbolic unless zero_outside_cube is requested.

        EXAMPLES::

            >>> from claasp.primitives import Simon
            >>> from claasp.representations.constraints.polynomial import BooleanPolynomial
            >>> primitive = Simon(number_of_rounds=1)
            >>> result = primitive.analysis.superpoly((1,), output_bit=0).require_complete()  # doctest: +SKIP
            >>> result.polynomial == BooleanPolynomial.variable("p8")  # doctest: +SKIP
            True
            >>> zeroed = primitive.analysis.superpoly((1,), zero_outside_cube=True).require_complete()  # doctest: +SKIP
            >>> zeroed.polynomial.degree  # doctest: +SKIP
            -1
        """
        from claasp.analysis.monomial_workflows import recover_superpoly

        return recover_superpoly(
            self.primitive,
            cube_positions,
            cube_input=cube_input,
            output_bit=output_bit,
            solver=solver,
            maximum_paths=maximum_paths,
            zero_outside_cube=zero_outside_cube,
        )

    def polynomial_system(self):
        """Build local Boolean equations for round statistics and algebra runs.

        EXAMPLES::

            >>> from claasp.primitives import Speck
            >>> result = Speck(number_of_rounds=1).analysis.polynomial_system()
            >>> result.statistics()
            ((1, 144, 96, 285, 2),)
            >>> graph = result.connection_graph(round_number=1)
            >>> len(graph.equations) == len(result.system.equations)
            True
        """
        from claasp.analysis.boolean_system import BooleanSystemAnalysis
        from claasp.representations.constraints.polynomial import BooleanEquationSystem

        return BooleanSystemAnalysis(BooleanEquationSystem.from_primitive(self.primitive))

    def component_analysis(self):
        """Discover semantic component groups and analyze their default properties.

        Equivalent occurrences are analyzed once. Unsupported operations remain
        in the inventory without fabricated property values. Core analyzers
        retain their exact-enumeration budgets and evidence qualifications.
        Default lookup requests are limited to tables of at most 256 entries;
        modular-addition ANFs are requested only for widths up to eight bits.

        EXAMPLES::

            >>> from claasp.primitives import Present
            >>> result = Present(number_of_rounds=2).analysis.component_analysis()
            >>> result.primitive_family
            'present'
        """
        from claasp.analysis.component_properties import _component_analysis

        return _component_analysis(self.primitive)

    def component_groups(self, domain):
        """Return immutable semantic groups, never structural bindings.

        EXAMPLES::

            >>> from claasp.analysis import PropertyDomain
            >>> from claasp.primitives import Present
            >>> groups = Present(number_of_rounds=1).analysis.component_groups(PropertyDomain.LOOKUP_TABLE)
            >>> max(group.count for group in groups)
            17
        """

        from claasp.analysis.component_properties import semantic_component_groups

        return semantic_component_groups(self.primitive, domain)

    def component_property(self, component, property_, domain, *, options=(), driver=None):
        """Return one typed, evidence-qualified semantic component property.

        ``component`` may be a component object or a graph id used only to
        locate it. The returned semantic identity never depends on that id.

        EXAMPLES::

            >>> from claasp.analysis import ComponentProperty, PropertyDomain
            >>> from claasp.components import BitVectorSBox
            >>> from claasp.primitives import Present
            >>> primitive = Present(number_of_rounds=1)
            >>> sbox = next(item for item in primitive.graph.components if isinstance(item, BitVectorSBox))
            >>> result = primitive.analysis.component_property(
            ...     sbox, ComponentProperty.DIFFERENTIAL_UNIFORMITY,
            ...     PropertyDomain.LOOKUP_TABLE)
            >>> result.value, result.claim.value
            (4, 'exact')
        """

        from claasp.analysis.component_properties import (
            PropertyRequest,
            analyze_component_property,
        )

        selected = self._component(component)
        request = PropertyRequest(property_, domain, tuple(options))
        locations = tuple(
            occurrence.graph_location
            for group in self.component_groups(request.domain)
            for occurrence in group.occurrences
            if occurrence.component is selected and occurrence.graph_location is not None
        )
        if driver is not None:
            from dataclasses import replace

            if not hasattr(driver, "analyze"):
                raise TypeError(
                    "component-property driver must provide analyze(component, request)"
                )
            result = driver.analyze(selected, request)
            if result.request != request:
                raise TypeError(
                    "component-property driver returned a result for a different request"
                )
            return replace(
                result,
                provenance=replace(
                    result.provenance,
                    primitive=self.primitive.family_name,
                    realization=self.primitive.realization.name,
                    graph_locations=locations,
                ),
            )
        return analyze_component_property(
            selected,
            request,
            graph_locations=locations,
            primitive=self.primitive.family_name,
            realization=self.primitive.realization.name,
        )

    def component_properties(self, component, requests, *, driver=None):
        """Return typed results for an explicit sequence of property requests."""

        selected = self._component(component)
        return tuple(
            self.component_property(
                selected,
                request.property,
                request.domain,
                options=request.options,
                driver=driver,
            )
            for request in tuple(requests)
        )

    def _component(self, component):
        from claasp.graph import Component

        if isinstance(component, Component):
            if not any(item is component for item in self.primitive.graph.components):
                raise ValueError("component does not belong to this primitive graph")
            return component
        if isinstance(component, str):
            matches = tuple(
                item for item in self.primitive.graph.components if item.component_id == component
            )
            if len(matches) != 1:
                raise KeyError(f"primitive component {component!r} does not exist")
            return matches[0]
        raise TypeError("component must be a graph Component or component id")

    def is_xor_differential_transition_possible(
        self, component_id: str, input_difference: int, output_difference: int
    ) -> bool:
        """Check an S-box transition directly from the typed graph."""

        from claasp.components import BitVectorSBox
        from claasp.semantics.cryptanalysis import SBoxTransitionSemantics

        component = next(
            (item for item in self.primitive.graph.components if item.component_id == component_id),
            None,
        )
        if not isinstance(component, BitVectorSBox):
            raise NotImplementedError(
                "transition feasibility currently supports bit-vector S-boxes"
            )
        return (
            SBoxTransitionSemantics(component.table, output_width=component.output_bit_size)
            .xor_differential(input_difference, output_difference)
            .is_possible
        )

    def find_one_xor_differential_trail(
        self,
        maximum_weight=None,
        *,
        minimum_weight=None,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
    ):
        """Find one checked characteristic without minimizing its weight.

        Return None only after proved UNSAT. Solver errors and interruptions
        propagate; they never mean that no characteristic exists.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> trail = ToySpeck(2).analysis.find_one_xor_differential_trail(1)
            >>> trail is not None
            True
            >>> from io import StringIO
            >>> output = StringIO()
            >>> trail.to_terminal(file=output)
            >>> "Characteristic summary" in output.getvalue()
            True
        """
        from claasp.analysis._trail_queries import first_characteristic

        model = self._xor_differential_query_model(
            maximum_weight,
            minimum_weight=minimum_weight,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            output_difference=output_difference,
        )
        return first_characteristic(model, solver)

    def find_one_xor_differential_trail_with_fixed_weight(
        self,
        fixed_weight,
        *,
        weight_tolerance=0,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
    ):
        """Find one characteristic at a physical weight, with optional tolerance.

        Non-integral weights use the same exact-probability interval checks
        as enumeration. None means proved UNSAT, not a solver interruption.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> trail = ToySpeck(2).analysis.find_one_xor_differential_trail_with_fixed_weight(1)
            >>> trail.total_weight
            1.0
        """
        from claasp.analysis._trail_queries import first_characteristic

        if fixed_weight is None:
            raise ValueError("fixed_weight must specify a nonnegative physical weight")
        model = self._xor_differential_query_model(
            fixed_weight=fixed_weight,
            weight_tolerance=weight_tolerance,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            output_difference=output_difference,
        )
        return first_characteristic(model, solver)

    def find_all_xor_differential_trails_with_weight_at_most(
        self,
        maximum_weight,
        *,
        minimum_weight=None,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
        limit=1000,
    ):
        """Enumerate through an inclusive bound, retaining completion metadata.

        A finite limit can leave undiscovered trails. Call require_complete()
        before treating the returned trails as an exhaustive collection.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> trails = ToySpeck(2).analysis.find_all_xor_differential_trails_with_weight_at_most(1, limit=100)
            >>> from io import StringIO
            >>> output = StringIO()
            >>> trails.to_terminal(file=output)
            >>> "Enumeration summary" in output.getvalue()
            True
        """
        if maximum_weight is None:
            raise ValueError("maximum_weight must specify an inclusive upper weight")
        return self.enumerate_xor_differential_trails(
            maximum_weight,
            minimum_weight=minimum_weight,
            solver=solver,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            output_difference=output_difference,
            limit=limit,
        )

    def find_one_xor_linear_trail(
        self,
        maximum_weight=None,
        *,
        minimum_weight=None,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
    ):
        """Find one checked characteristic without minimizing its weight.

        Return None only after proved UNSAT. Solver errors and interruptions
        propagate; they never mean that no characteristic exists.

        ``output_mask`` fixes the packed MSB-first mask at the complete graph
        output; None leaves it unrestricted and zero explicitly fixes every bit.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> trail = ToySpeck(2).analysis.find_one_xor_linear_trail(1)
            >>> trail is not None
            True
            >>> from io import StringIO
            >>> output = StringIO()
            >>> trail.to_terminal(file=output)
            >>> "Characteristic summary" in output.getvalue()
            True
        """
        from claasp.analysis._trail_queries import first_characteristic

        model = self._xor_linear_query_model(
            maximum_weight,
            minimum_weight=minimum_weight,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_masks=fixed_input_masks,
            output_mask=output_mask,
            fixed_inputs=fixed_inputs,
        )
        return first_characteristic(model, solver)

    def find_one_xor_linear_trail_with_fixed_weight(
        self,
        fixed_weight,
        *,
        weight_tolerance=0,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
    ):
        """Find one characteristic at a physical weight, with optional tolerance.

        Non-integral weights use the same exact-probability interval checks
        as enumeration. None means proved UNSAT, not a solver interruption.

        ``output_mask`` fixes the packed MSB-first mask at the complete graph
        output; None leaves it unrestricted and zero explicitly fixes every bit.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> trail = ToySpeck(2).analysis.find_one_xor_linear_trail_with_fixed_weight(1)
            >>> trail.total_weight
            1.0
        """
        from claasp.analysis._trail_queries import first_characteristic

        if fixed_weight is None:
            raise ValueError("fixed_weight must specify a nonnegative physical weight")
        model = self._xor_linear_query_model(
            fixed_weight=fixed_weight,
            weight_tolerance=weight_tolerance,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_masks=fixed_input_masks,
            output_mask=output_mask,
            fixed_inputs=fixed_inputs,
        )
        return first_characteristic(model, solver)

    def find_all_xor_linear_trails_with_weight_at_most(
        self,
        maximum_weight,
        *,
        minimum_weight=None,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
        limit=1000,
    ):
        """Enumerate through an inclusive bound, retaining completion metadata.

        A finite limit can leave undiscovered trails. Call require_complete()
        before treating the returned trails as an exhaustive collection.

        ``output_mask`` fixes the packed MSB-first mask at the complete graph
        output; None leaves it unrestricted and zero explicitly fixes every bit.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import ToySpeck
            >>> trails = ToySpeck(2).analysis.find_all_xor_linear_trails_with_weight_at_most(1, limit=100)
            >>> from io import StringIO
            >>> output = StringIO()
            >>> trails.to_terminal(file=output)
            >>> "Enumeration summary" in output.getvalue()
            True
        """
        if maximum_weight is None:
            raise ValueError("maximum_weight must specify an inclusive upper weight")
        return self.enumerate_xor_linear_trails(
            maximum_weight,
            minimum_weight=minimum_weight,
            solver=solver,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_masks=fixed_input_masks,
            output_mask=output_mask,
            fixed_inputs=fixed_inputs,
            limit=limit,
        )

    def enumerate_xor_differential_trails(
        self,
        maximum_weight=None,
        *,
        fixed_weight=None,
        minimum_weight=None,
        weight_tolerance=0,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
        limit=1000,
    ):
        """Enumerate component-product characteristics with checked differences.

        The default is single-key (key difference zero). Select a nonzero
        key input to include related-key propagation instead.

        Bounds are inclusive physical weights, not rounded component scores.
        This one-round Heys characteristic has probability 3/8. Exact decimal
        equality at 1.42 would exclude it; the interval below includes it.
        Requires Z3; these examples run in the Z3 integration job.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import Heys
            >>> result = Heys(number_of_rounds=1).analysis.enumerate_xor_differential_trails(
            ...     minimum_weight=1.41, maximum_weight=1.42,
            ...     fixed_input_differences={"plaintext": 0x2000, "key": 0},
            ...     output_difference=0x5000,
            ... )
            >>> result.require_complete().cluster_probability()
            Fraction(3, 8)
        """
        from claasp.drivers.solvers import Z3Solver

        model = self._xor_differential_query_model(
            maximum_weight,
            fixed_weight=fixed_weight,
            minimum_weight=minimum_weight,
            weight_tolerance=weight_tolerance,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_differences=fixed_input_differences,
            output_difference=output_difference,
        )
        return model.enumerate_trails(Z3Solver() if solver is None else solver, limit=limit)

    def _xor_differential_query_model(
        self,
        maximum_weight=None,
        *,
        fixed_weight=None,
        minimum_weight=None,
        weight_tolerance=0,
        constraints=None,
        nonzero_input=None,
        fixed_input_differences=None,
        output_difference=None,
    ):
        from claasp.analysis.constraints import _trail_constraints
        from claasp.analysis.trail_search import resolve_input_policy
        from claasp.representations.constraints.smt import WordXorDifferentialSMTModel

        constraints = _trail_constraints(constraints, self.primitive)
        constrained_inputs = constraints._targets()
        if fixed_input_differences is None:
            fixed_input_differences = (
                {"key": 0}
                if "key" in self.primitive.graph.input_arrays
                and nonzero_input != "key"
                and "key" not in constrained_inputs
                else {}
            )
        policy = resolve_input_policy(
            self.primitive,
            nonzero_input,
            fixed_input_differences,
        )
        for name in constrained_inputs:
            if name not in fixed_input_differences:
                policy.fixed_patterns.pop(name, None)
        model = WordXorDifferentialSMTModel(
            self.primitive,
            maximum_weight=maximum_weight,
            fixed_weight=fixed_weight,
            minimum_weight=minimum_weight,
            weight_tolerance=weight_tolerance,
            constraints=constraints,
            nonzero_input=policy.nonzero_input,
            fixed_input_differences=policy.fixed_patterns,
            output_difference=output_difference,
        )
        return model

    def enumerate_xor_linear_trails(
        self,
        maximum_weight=None,
        *,
        minimum_weight=None,
        fixed_weight=None,
        weight_tolerance=0,
        solver=None,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
        limit=1000,
    ):
        """Enumerate checked Word-graph characteristics, not whole-primitive hulls.

        By default, a keyed graph fixes key value zero (single-key analysis).
        Requesting ``nonzero_input="key"`` instead includes key-schedule masks.
        Solver execution is optional and separate from graph realization.

        A finite limit can return a useful witness without exhausting the
        interval. Check complete before claiming that every trail was found.
        Requires Z3; these examples run in the Z3 integration job.

        ``output_mask`` fixes the packed MSB-first mask at the complete graph
        output; None leaves it unrestricted and zero explicitly fixes every bit.

        Queries use portable Boolean CNF. Supplied SAT drivers such as
        ``KissatSolver`` and ``MinisatSolver`` receive CNF, as do portable
        SMT/MILP/CP adapters. The default solver remains Z3.
        The examples require the ``z3`` executable on PATH.

        EXAMPLES::

            >>> from claasp.primitives import Heys
            >>> result = Heys(number_of_rounds=1).analysis.enumerate_xor_linear_trails(
            ...     minimum_weight=0.41, maximum_weight=0.42, limit=1,
            ... )
            >>> len(result.trails), result.complete
            (1, False)
            >>> round(result.trails[0].total_weight, 6)
            0.415037
        """
        from claasp.drivers.solvers import Z3Solver

        model = self._xor_linear_query_model(
            maximum_weight,
            fixed_weight=fixed_weight,
            minimum_weight=minimum_weight,
            weight_tolerance=weight_tolerance,
            constraints=constraints,
            nonzero_input=nonzero_input,
            fixed_input_masks=fixed_input_masks,
            output_mask=output_mask,
            fixed_inputs=fixed_inputs,
        )
        return model.enumerate_trails(Z3Solver() if solver is None else solver, limit=limit)

    def _xor_linear_query_model(
        self,
        maximum_weight=None,
        *,
        fixed_weight=None,
        minimum_weight=None,
        weight_tolerance=0,
        constraints=None,
        nonzero_input=None,
        fixed_input_masks=None,
        output_mask=None,
        fixed_inputs=None,
    ):
        from claasp.analysis.constraints import _trail_constraints
        from claasp.analysis.trail_search import resolve_input_policy
        from claasp.representations.constraints.smt import WordXorLinearSMTModel

        constraints = _trail_constraints(constraints, self.primitive)
        constrained_inputs = constraints._targets()
        policy = resolve_input_policy(
            self.primitive,
            nonzero_input,
            fixed_input_masks,
            add_key_tweak_defaults=False,
        )
        if fixed_inputs is None and fixed_input_masks is None:
            fixed_inputs = (
                {"key": 0}
                if "key" in self.primitive.graph.input_arrays
                and nonzero_input != "key"
                and "key" not in constrained_inputs
                else {}
            )
        model = WordXorLinearSMTModel(
            self.primitive,
            maximum_weight=maximum_weight,
            minimum_weight=minimum_weight,
            fixed_weight=fixed_weight,
            weight_tolerance=weight_tolerance,
            constraints=constraints,
            nonzero_input=policy.nonzero_input,
            fixed_input_masks=policy.fixed_patterns,
            output_mask=output_mask,
            fixed_inputs=fixed_inputs,
        )
        return model

    def find_lowest_weight_xor_linear_trail(
        self,
        *,
        solver=None,
        constraints=None,
        matsui_bounds=None,
        log_file=None,
        nonzero_input=None,
        fixed_input_masks=None,
        fixed_inputs=None,
        strategy: TrailSearchStrategy | str = TrailSearchStrategy.BINARY,
        minimum_weight=None,
        maximum_weight=None,
        target_weight=None,
        timeout_seconds=None,
    ) -> TrailSearchResult:
        """Find an exact minimum-weight XOR-linear characteristic.

        ``constraints`` combines solver-independent restrictions on any named
        input mask, component output mask, or the external output mask. Use
        ``fixed_inputs`` separately when concrete key values should be fixed.
        ``matsui_bounds``, ``log_file``, ``strategy``, ``minimum_weight``,
        ``maximum_weight``, ``target_weight`` and ``timeout_seconds`` follow
        :meth:`find_optimal_trail`. The following example requires Kissat.

        EXAMPLES::

            >>> from claasp.analysis import Constraints
            >>> from claasp.primitives import ToySpeck
            >>> c = Constraints().nonzero('key').nonzero('plaintext')
            >>> result = ToySpeck(1).analysis.find_lowest_weight_xor_linear_trail(constraints=c)
            >>> masks = dict(result.input_patterns)
            >>> masks['key'].value != 0 and masks['plaintext'].value != 0
            True
        """

        return self.find_optimal_trail(
            TrailKind.XOR_LINEAR,
            solver=solver,
            constraints=constraints,
            matsui_bounds=matsui_bounds,
            log_file=log_file,
            nonzero_input=nonzero_input,
            fixed_input_masks=fixed_input_masks,
            fixed_inputs=fixed_inputs,
            strategy=strategy,
            minimum_weight=minimum_weight,
            maximum_weight=maximum_weight,
            target_weight=target_weight,
            timeout_seconds=timeout_seconds,
        )

    def _project(self, selection: Selection, assignment: Mapping[str, int]) -> tuple[int, ...]:
        return tuple(
            decode_unit(names, assignment)
            for names in resolved_selection_variable_names(self.primitive, selection)
        )


_BOOLEAN_SOLVER_DRIVERS = (
    "cadical",
    "coin_bc",
    "cryptominisat",
    "glucose",
    "glucose_syrup",
    "glpk",
    "highs",
    "kissat",
    "mathsat",
    "minisat",
    "minizinc",
    "minizinc_choco",
    "minizinc_chuffed",
    "parkissat",
    "scip",
    "yices",
    "yices_sat",
    "z3",
)
_SMT_SOLVER_DRIVERS = ("mathsat", "yices", "z3")


__catalogue__ = (
    *(
        _entry(
            "analysis",
            getattr(Analysis, name),
            name=name,
            kind="impossible_differential",
            evidence="qualified",
            representations=("word_differential_sat",),
            drivers=_BOOLEAN_SOLVER_DRIVERS,
            required_components=(),
            primitives=(),
            restriction="finite endpoint domains and exact support or deterministic truncated SAT certificates; see method documentation",
        )
        for name in (
            "verify_impossible_differential",
            "find_impossible_differential",
            "find_impossible_differentials",
            "find_longest_impossible_differential",
            "find_truncated_impossible_differentials",
            "find_impossible_differential_trail",
            "find_impossible_differential_trails",
            "find_differential_contradiction_point",
            "find_impossible_differential_clusters",
        )
    ),
    *(
        _entry(
            "analysis",
            getattr(Analysis, name),
            name=name,
            kind="zero_correlation_linear",
            evidence="qualified",
            representations=("word_linear_sat",),
            drivers=_BOOLEAN_SOLVER_DRIVERS,
            required_components=(),
            primitives=(),
            restriction="finite mask domains; UNSAT of nonzero linear support is sufficient for zero hull correlation",
        )
        for name in (
            "verify_zero_correlation_linear_hull",
            "find_zero_correlation_linear_hull",
            "find_zero_correlation_linear_hulls",
            "find_longest_zero_correlation_linear_hull",
            "find_zero_correlation_linear_trail",
            "find_zero_correlation_linear_trails",
            "find_linear_contradiction_point",
            "find_zero_correlation_linear_clusters",
            "find_truncated_zero_correlation_linear_hulls",
            "find_multidimensional_zero_correlation_basis",
        )
    ),
    _entry(
        "analysis",
        Analysis.circle_linear,
        name="circle_linear",
        kind="circle_linear",
        evidence="qualified",
        representations=("concrete_execution",),
        drivers=("python_scalar",),
        required_components=(),
        primitives=(),
        restriction="binary character bases; exact bounded endpoints or seeded estimates; subgroup search has explicit applicability",
    ),
    _entry(
        "analysis",
        Analysis.component_property,
        name="component_property",
        kind="component_property",
        evidence="qualified",
        representations=("component_properties",),
        drivers=("component_bounded", "component_minizinc"),
        required_components=(),
        primitives=(),
        restriction="applicability and evidence strength are reported per semantic component and unit_type",
    ),
    _entry(
        "analysis",
        Analysis.avalanche,
        name="avalanche",
        kind="statistical",
        evidence="empirical",
        representations=("concrete_execution",),
        drivers=("python_scalar",),
        required_components=(),
        primitives=(),
        restriction=None,
    ),
    _entry(
        "analysis",
        Analysis.rotational_diffusion,
        name="rotational_diffusion",
        kind="statistical",
        evidence="empirical",
        representations=("concrete_execution",),
        drivers=("python_scalar",),
        required_components=(),
        primitives=(),
        restriction="rotates the words of one input; other inputs are shared inside each pair",
    ),
    _entry(
        "analysis",
        Analysis.enumerate_solutions,
        name="enumerate_solutions",
        kind="constraint",
        evidence="exact",
        representations=("boolean_cnf",),
        drivers=_BOOLEAN_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction=None,
    ),
    _entry(
        "analysis",
        Analysis.enumerate_xor_differential_trails,
        name="enumerate_xor_differential_trails",
        kind="xor_differential",
        evidence="exact_characteristic",
        representations=("word_differential_smt",),
        drivers=_SMT_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction=None,
    ),
    _entry(
        "analysis",
        Analysis.enumerate_xor_linear_trails,
        name="enumerate_xor_linear_trails",
        kind="xor_linear",
        evidence="exact_characteristic",
        representations=("word_linear_smt",),
        drivers=_SMT_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction=None,
    ),
    _entry(
        "analysis",
        Analysis.find_optimal_trail,
        name="find_optimal_trail",
        kind="xor_differential_or_linear",
        evidence="exact",
        representations=("word_differential_sat", "word_linear_sat"),
        drivers=_BOOLEAN_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction="capability-based graph support; specialized dependency-free PRESENT/Speck slices",
    ),
    _entry(
        "analysis",
        Analysis.find_lowest_weight_xor_differential_trail,
        name="find_lowest_weight_xor_differential_trail",
        kind="xor_differential",
        evidence="exact",
        representations=("word_differential_sat",),
        drivers=_BOOLEAN_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction="capability-based graph support plus specialized PRESENT/Speck slices",
    ),
    _entry(
        "analysis",
        Analysis.find_lowest_weight_xor_linear_trail,
        name="find_lowest_weight_xor_linear_trail",
        kind="xor_linear",
        evidence="exact",
        representations=("word_linear_sat",),
        drivers=_BOOLEAN_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction="capability-based Word graph support plus specialized PRESENT/Speck slices",
    ),
    _entry(
        "analysis",
        Analysis.is_xor_differential_transition_possible,
        name="is_xor_differential_transition_possible",
        kind="component_transition",
        evidence="exact",
        representations=("sbox_transition_table",),
        drivers=(),
        required_components=("BitVectorSBox",),
        primitives=(),
        restriction=None,
    ),
    _entry(
        "analysis",
        Analysis.recover_input,
        name="recover_input",
        kind="constraint",
        evidence="exact",
        representations=("boolean_cnf",),
        drivers=_BOOLEAN_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction=None,
    ),
    _entry(
        "analysis",
        Analysis.solve,
        name="solve",
        kind="constraint",
        evidence="exact",
        representations=("boolean_cnf",),
        drivers=_BOOLEAN_SOLVER_DRIVERS,
        required_components=(),
        primitives=(),
        restriction=None,
    ),
    _entry("analysis_api", Analysis),
)
