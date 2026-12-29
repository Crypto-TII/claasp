"""Whole-graph monomial-trail composition for supported primitive slices."""

from dataclasses import dataclass
from typing import cast

from claasp.graph import GraphPropagation
from claasp.representations.constraints.milp import (
    ConstraintSense,
    LinearConstraint,
    LinearExpression,
    MILPModel,
)
from claasp.semantics.cryptanalysis.monomial import BitMonomialRule, _size, _to_bits, _to_mask


@dataclass(frozen=True, slots=True)
class MonomialTrailStep:
    """One named component input/output exponent transition.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (MonomialTrailStep.__dataclass_params__.frozen, tuple(field.name for field in fields(MonomialTrailStep)))
        (True, ('component_id', 'input_mask', 'output_mask'))
    """

    component_id: str
    input_mask: int
    output_mask: int


@dataclass(frozen=True, slots=True)
class MonomialTrail:
    """A reachable monomial exponent pair and its component witness.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (MonomialTrail.__dataclass_params__.frozen, tuple(field.name for field in fields(MonomialTrail)))
        (True, ('input_mask', 'output_mask', 'width', 'steps', 'variable_group', 'provenance'))
    """

    input_mask: int
    output_mask: int
    width: int
    steps: tuple[MonomialTrailStep, ...]
    variable_group: str
    provenance: str


class MonomialTrailSemantics:
    """Check and construct monomial trails through any supported Boolean graph.

    Monomials are tracked in ``variable_input``; every other input only
    contributes its constant term, so XOR with a key selects the state term.
    Each component follows :class:`BitMonomialRule`, and a value read by several
    components carries the union of their exponents (Boolean COPY). This is
    monomial-trail reachability; parity-based cancellation is a separate
    analysis. A trail lists one step per component, in graph order, whose
    ``input_mask`` concatenates the component's operands.

    EXAMPLES::

        >>> from claasp.primitives import Present
        >>> semantics = MonomialTrailSemantics(Present(number_of_rounds=2))
        >>> trail = semantics.predecessor_trail(1)
        >>> semantics.check(trail), trail.output_mask
        (True, 1)
    """

    def __init__(self, primitive, variable_input: str = "plaintext") -> None:
        graph = primitive.graph
        if variable_input not in graph.input_arrays:
            raise ValueError(f"unknown variable input: {variable_input}")
        if graph.output is None:
            raise ValueError("primitive must have an output")
        plan = GraphPropagation(primitive)
        self.primitive = primitive
        self.variable_input = variable_input
        self.components = plan.components
        self.widths = {name: _size(array_type) for name, array_type in plan.sources}
        self.width = self.widths[variable_input]
        self.rules = {
            cast(str, c.component_id): BitMonomialRule.for_component(c) for c in self.components
        }
        self.reads = {
            cast(str, c.component_id): tuple(
                bit for item in c.inputs for bit in plan.bit_sources(item)
            )
            for c in self.components
        }
        self.output_reads = plan.bit_sources(graph.output)
        self.live = {
            name: (name == variable_input,) * width
            for name, width in self.widths.items()
            if name in graph.input_arrays
        }
        for component in self.components:
            identifier = cast(str, component.component_id)
            reads = tuple(self.live[name][bit] for name, bit in self.reads[identifier])
            self.live[identifier] = self.rules[identifier].live_outputs(
                reads, self.widths[identifier]
            )

    def predecessor_trail(self, output_mask: int) -> MonomialTrail:
        """Choose a canonical predecessor of an output monomial, component by component.

        Each component takes its least input exponent that only uses bits able to
        carry the tracked monomial. Raises ValueError when this greedy choice
        finds no trail.
        """

        width = len(self.output_reads)
        _check_mask(output_mask, width, "output_mask")
        demand = {name: [0] * size for name, size in self.widths.items()}
        for (name, bit), value in zip(self.output_reads, _to_bits(output_mask, width)):
            demand[name][bit] |= value
        steps = []
        for component in reversed(self.components):
            identifier = cast(str, component.component_id)
            reads = self.reads[identifier]
            output = tuple(demand[identifier])
            inputs = self.rules[identifier].predecessor(
                output, tuple(self.live[name][bit] for name, bit in reads)
            )
            if inputs is None:
                raise ValueError(f"no monomial trail reaches {identifier!r} greedily")
            for (name, bit), value in zip(reads, inputs):
                demand[name][bit] |= value
            steps.append(MonomialTrailStep(identifier, _to_mask(inputs), _to_mask(output)))
        others = (name for name in self.primitive.graph.input_arrays if name != self.variable_input)
        if any(any(demand[name]) for name in others):
            raise ValueError("the trail needs monomials of a non-variable input")
        return MonomialTrail(
            _to_mask(demand[self.variable_input]),
            output_mask,
            self.width,
            tuple(reversed(steps)),
            self.variable_input,
            "canonical exact 3SDP-woU predecessor through the typed graph",
        )

    def check(self, trail: MonomialTrail) -> bool:
        """Independently check every component transition and every fan-out."""

        if (
            not isinstance(trail, MonomialTrail)
            or trail.variable_group != self.variable_input
            or len(trail.steps) != len(self.components)
        ):
            return False
        try:
            exponents = self._step_exponents(trail)
        except ValueError:
            return False
        if exponents is None:
            return False
        values, used = exponents
        output = _to_bits(trail.output_mask, len(self.output_reads))
        for (name, bit), value in zip(self.output_reads, output):
            used[name][bit] |= value
        return all(tuple(used[name]) == values[name] for name in self.widths)

    def _step_exponents(self, trail):
        """Return each value's exponent and the exponents its readers take, or None.

        None means a step names the wrong component or breaks its local rule.
        """

        _check_mask(trail.input_mask, self.width, "input_mask")
        _check_mask(trail.output_mask, len(self.output_reads), "output_mask")
        values = {name: (0,) * self.widths[name] for name in self.primitive.graph.input_arrays}
        values[self.variable_input] = _to_bits(trail.input_mask, self.width)
        used = {name: [0] * size for name, size in self.widths.items()}
        for component, step in zip(self.components, trail.steps):
            identifier = cast(str, component.component_id)
            reads = self.reads[identifier]
            _check_mask(step.input_mask, len(reads), f"{identifier} input")
            _check_mask(step.output_mask, self.widths[identifier], f"{identifier} output")
            inputs = _to_bits(step.input_mask, len(reads))
            values[identifier] = _to_bits(step.output_mask, self.widths[identifier])
            if step.component_id != identifier or not self.rules[identifier].allows(
                inputs, values[identifier]
            ):
                return None
            for (name, bit), value in zip(reads, inputs):
                used[name][bit] |= value
        return values, used


def _check_mask(mask, width, name) -> None:
    if not isinstance(mask, int) or isinstance(mask, bool) or not 0 <= mask < 1 << width:
        raise ValueError(f"{name} must fit its {width}-bit exponent vector")


@dataclass(frozen=True, slots=True)
class MonomialParityResult:
    """Parity of completely enumerated optimal monomial paths.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (MonomialParityResult.__dataclass_params__.frozen, tuple(field.name for field in fields(MonomialParityResult)))
        (True, ('degree', 'odd_input_monomials', 'enumerated_paths', 'complete', 'termination'))
    """

    degree: int | None
    odd_input_monomials: tuple[int, ...]
    enumerated_paths: int
    complete: bool
    termination: str

    def require_complete(self) -> "MonomialParityResult":
        """Compute the require complete for this public typed contract."""

        if not self.complete:
            raise RuntimeError("monomial-path enumeration is incomplete")
        return self


@dataclass(frozen=True, slots=True)
class SolutionPoolMonomialParityResult:
    """Parity-cancelled input monomials projected from an optimal path pool.

    Variable names retain their full input identity, so bits from different
    inputs cannot cancel accidentally.

    EXAMPLES::

        >>> result = SolutionPoolMonomialParityResult(
        ...     (("key[0]", "plaintext[1]"),), 3, True, "exhaustive_pool"
        ... )
        >>> result.maximum_degree("key")
        1
    """

    odd_input_monomials: tuple[tuple[str, ...], ...]
    enumerated_paths: int
    complete: bool
    termination: str

    def require_complete(self) -> "SolutionPoolMonomialParityResult":
        """Reject a pool whose capacity or solver termination hid paths."""

        if not self.complete:
            raise RuntimeError("monomial solution-pool projection is incomplete")
        return self

    def maximum_degree(self, input_name: str) -> int:
        """Return the largest surviving degree in one named primitive input."""

        self.require_complete()
        prefix = f"{input_name}["
        return max(
            (
                sum(variable.startswith(prefix) for variable in monomial)
                for monomial in self.odd_input_monomials
            ),
            default=0,
        )


def project_optimal_pool_monomial_parity(compilation, pool):
    """Project a validated optimal solution pool and cancel equal paths mod two.

    This is the dependency-free counterpart of the legacy Sage Boolean-ring
    conversion. It operates in time linear in the returned assignments and
    symbolic input width. A truncated Gurobi pool remains visibly incomplete;
    callers must not interpret its provisional parity as an ANF.

    EXAMPLES::

        >>> from claasp.drivers.solvers import GurobiSolutionPoolResult, MILPStatus
        >>> from claasp.primitives import Simon
        >>> from claasp.representations.constraints.milp import BooleanMonomialGraphMILPModel
        >>> graph = BooleanMonomialGraphMILPModel(Simon(number_of_rounds=1), 0, "plaintext")
        >>> assignment = {variable.name: 0.0 for variable in graph.milp_model().variables}
        >>> assignment[graph._wire("plaintext", 0)] = 1.0
        >>> pool = GurobiSolutionPoolResult(MILPStatus.OPTIMAL, (assignment,), 1.0, 0.0, True)
        >>> project_optimal_pool_monomial_parity(graph, pool).odd_input_monomials
        (('plaintext[0]',),)
    """

    from claasp.drivers.solvers import GurobiSolutionPoolResult, MILPStatus

    if not isinstance(pool, GurobiSolutionPoolResult):
        raise TypeError("pool must be a GurobiSolutionPoolResult")
    if pool.status is not MILPStatus.OPTIMAL:
        return SolutionPoolMonomialParityResult((), len(pool.assignments), False, pool.status.value)
    input_variables: list[tuple[str, str]] = []
    for input_name, unit_array in compilation.primitive.graph.input_arrays.items():
        width = compilation._width(unit_array.array_type)
        input_variables.extend(
            (compilation._wire(input_name, bit), f"{input_name}[{bit}]") for bit in range(width)
        )
    parity: dict[tuple[str, ...], bool] = {}
    for assignment in pool.assignments:
        missing = tuple(name for name, _ in input_variables if name not in assignment)
        if missing:
            raise ValueError(f"solution-pool assignment omits input variable {missing[0]!r}")
        monomial = tuple(
            public_name
            for solver_name, public_name in input_variables
            if round(assignment[solver_name]) == 1
        )
        parity[monomial] = not parity.get(monomial, False)
    return SolutionPoolMonomialParityResult(
        tuple(sorted(monomial for monomial, odd in parity.items() if odd)),
        len(pool.assignments),
        pool.is_exhaustive,
        "exhaustive_pool" if pool.is_exhaustive else "pool_capacity",
    )


def enumerate_optimal_monomial_parity(compilation, solver, max_paths=10000):
    """Enumerate optimal paths until UNSAT and aggregate input masks mod two.

    ``compilation`` is a ``BooleanMonomialGraphMILPModel``. Re-solving with
    portable no-good constraints is slower than a native solution pool but
    makes completeness independent of proprietary solver behavior.


    EXAMPLES::

        >>> try:
        ...     enumerate_optimal_monomial_parity()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    from claasp.drivers.solvers import MILPStatus

    if not isinstance(max_paths, int) or isinstance(max_paths, bool) or max_paths <= 0:
        raise ValueError("max_paths must be a positive integer")
    base = compilation.milp_model()
    optimum = solver.solve(base)
    if optimum.status is not MILPStatus.OPTIMAL:
        return MonomialParityResult(None, (), 0, False, optimum.status.value)
    degree = int(round(optimum.objective_value))
    fixed_objective = LinearConstraint(
        base.objective, ConstraintSense.EQUAL, degree, "fix_optimal_degree"
    )
    constraints = list(base.constraints) + [fixed_objective]
    parity = {}
    paths = 0
    binary_names = tuple(variable.name for variable in base.variables)
    while paths < max_paths:
        query = MILPModel(base.variables, tuple(constraints), base.objective, base.objective_sense)
        result = solver.solve(query)
        if result.status is MILPStatus.INFEASIBLE:
            return MonomialParityResult(
                degree,
                tuple(sorted(mask for mask, odd in parity.items() if odd)),
                paths,
                True,
                "exhausted_unsat",
            )
        if result.status is not MILPStatus.OPTIMAL or result.assignment is None:
            return MonomialParityResult(
                degree,
                tuple(sorted(mask for mask, odd in parity.items() if odd)),
                paths,
                False,
                result.status.value,
            )
        assignment = result.assignment
        mask = 0
        width = compilation._width(
            compilation.primitive.graph.input_arrays[compilation.variable_input].array_type
        )
        for bit in range(width):
            mask = (mask << 1) | int(
                round(assignment[compilation._wire(compilation.variable_input, bit)])
            )
        parity[mask] = not parity.get(mask, False)
        paths += 1
        ones = {name for name in binary_names if round(assignment[name]) == 1}
        terms = {name: (-1 if name in ones else 1) for name in binary_names}
        constraints.append(
            LinearConstraint(
                LinearExpression.from_terms(terms),
                ConstraintSense.GREATER_EQUAL,
                1 - len(ones),
                f"exclude_path_{paths}",
            )
        )
    return MonomialParityResult(
        degree,
        tuple(sorted(mask for mask, odd in parity.items() if odd)),
        paths,
        False,
        "path_limit",
    )
