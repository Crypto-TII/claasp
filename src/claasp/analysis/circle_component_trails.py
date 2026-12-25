"""Solver search with complete native-component circle transition relations."""

from dataclasses import dataclass, replace
from time import perf_counter

from claasp.analysis.trail_search import _constraint_models, _solver_for_backend, _status
from claasp.drivers.solvers import SatStatus, SolverInconclusiveError
from claasp.representations.constraints import ConstraintModelApplication
from claasp.representations.constraints.sat._boolean import _BooleanBuilder
from claasp.representations.constraints.sat._optimization import maximize_integer
from claasp.representations.constraints.sat.circle import (
    CircleDifferentialSATModel,
    CircleLinearSATModel,
)
from claasp.representations.constraints.sat.trails import _at_most
from claasp.representations.constraints.smt._probability_encoding import _comparison_clauses
from claasp.semantics.cryptanalysis import (
    Trail,
    TrailComponentTransition,
    TrailKind,
    TrailSearchMetadata,
    TrailSearchResult,
    TrailStep,
    Transition,
    XorDifference,
    XorMask,
)
from claasp.semantics.cryptanalysis.bibrace import CircleBasis


@dataclass(frozen=True)
class CircleComponentTrailSearchResult:
    """A proved characteristic optimum at original component boundaries.

    ``model`` retains each component and operand basis and the exact structural
    relations. ``search_result`` reuses the ordinary trail evidence and display
    schema; its integer differences are original packed circle elements.
    Internal SAT labels remain coordinate labels. Endpoint evaluation uses the
    original primitive and the retained fixed auxiliary inputs.

    EXAMPLES::

        >>> from claasp.primitives import BitVectorSBox
        >>> result = BitVectorSBox(2, (0, 1, 3, 2)).analysis.find_lowest_weight_circle_differential_trail(
        ...     input_name='input', backend='sat', input_difference=1)
        >>> result.weight, result.input_pattern, result.is_optimal
        (0.0, 1, True)
    """

    model: CircleLinearSATModel | CircleDifferentialSATModel
    search_result: TrailSearchResult

    @property
    def input_pattern(self):
        """Return the original circle difference or input character mask."""
        return self.search_result.trail.input_pattern.value

    @property
    def output_pattern(self):
        """Return the original circle difference or output character mask."""
        return self.search_result.trail.output_pattern.value

    @property
    def weight(self):
        """Return minus log2 of the complete-component coefficient product."""
        return self.search_result.trail.total_weight

    @property
    def is_optimal(self):
        """Whether the solver proved optimality within the declared direct model."""
        return self.search_result.is_optimal

    @property
    def scope(self):
        """Describe the original component and explicit structural-map boundaries."""
        return (
            "fixed-input circle characteristic over complete native components and structural maps"
        )

    def to_terminal(self, *, details=False, value_format="hex", file=None):
        """Print the direct model scope and the shared trail evidence."""
        from claasp.presentation._terminal import to_terminal
        from claasp.presentation.adapters import trail_section

        label = (
            "Circle-differential trail"
            if self.model.kind is TrailKind.XOR_DIFFERENTIAL
            else "Circle-linear trail"
        )
        section = trail_section(
            self.search_result,
            details=details,
            value_format=value_format,
            kind_label=label,
            component_boundaries=True,
        )
        section = replace(section, paragraphs=(*section.paragraphs, self.scope))
        to_terminal(section, file=file)

    def plot(self, *, show=True, save_to=None):
        """Plot relative and cumulative weights at the retained component boundaries."""
        from claasp.drivers.renderers.presentation import _trail_weight_figure

        relative = (0.0, *(step.transition.weight for step in self.search_result.trail.steps))
        cumulative = []
        value = 0.0
        for weight in relative:
            value += weight
            cumulative.append(value)
        return _trail_weight_figure(
            tuple(range(len(relative))),
            relative,
            tuple(cumulative),
            xlabel="Component / structural map",
            title="Direct circle characteristic weight",
            artifact_kind="trail_weights",
            show=show,
            save_to=save_to,
        )

    def evaluate_endpoint(self, *, maximum_inputs=1 << 16, samples=None, seed=0):
        """Evaluate the selected endpoint event on the original primitive."""
        graph = self.model.graph
        analysis = (
            graph.primitive.analysis.circle_differential
            if graph.kind is TrailKind.XOR_DIFFERENTIAL
            else graph.primitive.analysis.circle_linear
        )(
            input_name=graph.input_name,
            input_basis=graph.context.input_basis,
            output_basis=graph.context.output_basis,
        )
        if samples is not None:
            method = (
                analysis.estimate_probability
                if graph.kind is TrailKind.XOR_DIFFERENTIAL
                else analysis.estimate_correlation
            )
            return method(
                self.input_pattern,
                self.output_pattern,
                fixed_inputs=graph.fixed_inputs,
                samples=samples,
                seed=seed,
            )
        method = (
            analysis.probability
            if graph.kind is TrailKind.XOR_DIFFERENTIAL
            else analysis.correlation
        )
        return method(
            self.input_pattern,
            self.output_pattern,
            fixed_inputs=graph.fixed_inputs,
            maximum_inputs=maximum_inputs,
        )


def find_direct_circle_characteristic(
    primitive, kind, *, backend="sat", solver=None, **configuration
):
    """Optimize exact whole-component circle transitions using shared Boolean tools."""
    if backend not in ("sat", "smt", "milp", "cp", "auto"):
        raise ValueError("choose sat, smt, milp, cp or auto for direct circle search")
    model_type = (
        CircleDifferentialSATModel if kind is TrailKind.XOR_DIFFERENTIAL else CircleLinearSATModel
    )
    started = perf_counter()
    model = model_type(primitive, **configuration)
    graph = model.graph
    driver = _solver_for_backend(backend) if solver is None else solver
    if not callable(getattr(driver, "solve", None)):
        raise TypeError("solver must provide solve(formula)")
    formula = model.cnf_formula()
    maximum = graph.denominator if graph.objective_bits else len(graph.weights) + 1

    def solve(minimum):
        if graph.objective_bits:
            extra: list[tuple[int, ...]] = []
            for clause in _comparison_clauses(graph.objective_bits, minimum):
                extra.extend((clause,) if clause else ((1,), (-1,)))
            bounded = replace(
                formula,
                clauses=formula.clauses + tuple(extra),
                provenance=formula.provenance + ("circle_probability_bound",) * len(extra),
            )
        else:
            builder = _BooleanBuilder(formula.variables, formula.clauses, formula.provenance)
            _at_most(
                graph.weights,
                maximum - minimum,
                builder.allocate,
                builder.indices,
                builder.add,
                "circle_weight_bound",
            )
            bounded = builder.formula()
        result = driver.solve(bounded)
        status = _status(result)
        if status is SatStatus.UNSATISFIABLE:
            return None
        if status is not SatStatus.SATISFIABLE or result.assignment is None:
            raise SolverInconclusiveError(
                "solver did not complete direct circle characteristic optimization"
            )
        if not bounded.is_satisfied(result.assignment):
            raise RuntimeError("solver returned an invalid circle characteristic witness")
        witness = model.decode_characteristic(result.assignment)
        if not model.check_characteristic(witness):
            raise RuntimeError("circle characteristic failed complete-component validation")
        if graph.objective_bits:
            score = witness.probability * graph.denominator
            if score.denominator != 1:
                raise RuntimeError("circle probability objective is not an exact integer")
            return score.numerator, witness
        return maximum - sum(int(result.assignment[name]) for name in graph.weights), witness

    _, witness = maximize_integer(solve, maximum)
    pattern = XorDifference if kind is TrailKind.XOR_DIFFERENTIAL else XorMask
    before, after = graph.context.input_basis, graph.context.output_basis

    def original(value, basis):
        return basis.theta(value) if kind is TrailKind.XOR_DIFFERENTIAL else value

    steps, components = [], []
    by_owner = {factor.owner: factor for factor in graph.factors}
    for step in witness.steps:
        factor = by_owner[step.component_id]
        if factor.wiring:
            input_basis, output_basis = factor.relation.input_basis, factor.relation.output_basis
        else:
            input_basis = CircleBasis(
                tuple(
                    cell
                    for operand in graph.operands[step.component_id]
                    if operand.known is None
                    for cell in operand.basis.cells
                )
            )
            output_basis = graph.sources[step.component_id].basis
        transition = step.transition
        a = pattern(original(transition.input_pattern.value, input_basis), input_basis.width)
        b = pattern(original(transition.output_pattern.value, output_basis), output_basis.width)
        local = Transition(
            kind, a, b, transition.numerator, transition.denominator, transition.sign
        )
        steps.append(TrailStep(step.component_id, local))
        components.append(
            TrailComponentTransition(
                factor.round_number,
                step.component_id,
                "structural map"
                if factor.wiring
                else type(
                    next(c for c in graph.plan.components if c.component_id == step.component_id)
                ).__name__,
                a,
                b,
                local,
            )
        )
    trail = Trail(
        kind,
        pattern(original(witness.input_pattern, before), before.width),
        pattern(original(witness.output_pattern, after), after.width),
        tuple(steps),
    )
    metadata = TrailSearchMetadata(
        "direct circle complete-component optimization; strict improvement proved UNSAT or weight zero reached",
        type(driver).__name__,
        None,
        perf_counter() - started,
    )
    provenance = (ConstraintModelApplication(model.model_provenance, tuple(by_owner)),)
    search = TrailSearchResult(
        trail,
        trail.total_weight,
        metadata,
        tuple(components),
        _constraint_models(
            provenance, backend, kind, semantics=model.model_provenance.analysis_kind
        ),
    )
    return CircleComponentTrailSearchResult(model, search)


__all__ = ["CircleComponentTrailSearchResult"]
