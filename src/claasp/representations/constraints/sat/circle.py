"""Direct circle characteristic models over original component boundaries."""

from fractions import Fraction

from claasp.representations.constraints import ConstraintBackend, _direct_model
from claasp.representations.constraints.sat._circle_graph import _DirectCircleGraph
from claasp.semantics.cryptanalysis._circle_algebra import integer
from claasp.semantics.cryptanalysis.trails import TrailKind


class _CircleSATModel:
    __public_api_methods__ = (
        "input_basis",
        "output_basis",
        "component_bases",
        "operand_bases",
        "fixed_inputs",
        "cnf_formula",
        "decode_characteristic",
        "check_characteristic",
    )
    kind: TrailKind

    def __init__(
        self,
        primitive,
        *,
        bibrace=None,
        input_basis=None,
        output_basis=None,
        input_name="plaintext",
        fixed_inputs=None,
        input_pattern=None,
        output_pattern=None,
        component_bases=None,
        operand_bases=None,
        maximum_inputs=1 << 12,
        maximum_entries=1 << 20,
    ):
        if input_pattern == 0:
            raise ValueError("a nonzero circle search input cannot be fixed to zero")
        self.primitive = primitive
        self.graph = _DirectCircleGraph(
            primitive,
            self.kind,
            bibrace=bibrace,
            input_basis=input_basis,
            output_basis=output_basis,
            input_name=input_name,
            fixed_inputs=fixed_inputs,
            component_bases=component_bases,
            operand_bases=operand_bases,
            maximum_inputs=maximum_inputs,
            maximum_entries=maximum_entries,
        )
        self.input_pattern, self.output_pattern = input_pattern, output_pattern
        for value, names, basis in (
            (input_pattern, self.graph.input_names, self.graph.context.input_basis),
            (output_pattern, self.graph.output_names, self.graph.context.output_basis),
        ):
            if value is None:
                continue
            integer(value, len(names), "fixed circle pattern")
            coordinate = basis.theta(value) if self.kind is TrailKind.XOR_DIFFERENTIAL else value
            for i, name in enumerate(names):
                variable = self.graph.builder.indices[name]
                self.graph.builder.require(
                    variable if coordinate >> (len(names) - 1 - i) & 1 else -variable,
                    "fixed_circle_pattern",
                )
        self.graph.builder.add(
            tuple(self.graph.builder.indices[name] for name in self.graph.input_names),
            "nonzero_circle_input",
        )
        self.formula = self.graph.builder.formula()

    @property
    def input_basis(self):
        """Circle basis used at the selected public input."""
        return self.graph.context.input_basis

    @property
    def output_basis(self):
        """Circle basis used at the complete primitive output."""
        return self.graph.context.output_basis

    @property
    def component_bases(self):
        """Retain the actual circle operation at every original component output."""
        bases = []
        for component in self.graph.plan.components:
            assert component.component_id is not None
            bases.append((component.component_id, self.graph.sources[component.component_id].basis))
        return tuple(bases)

    @property
    def operand_bases(self):
        """Retain the actual circle operation at each retained component operand."""
        return tuple(
            (component, i, operand.basis)
            for component, operands in self.graph.operands.items()
            for i, operand in enumerate(operands)
        )

    @property
    def fixed_inputs(self):
        """Retain concrete auxiliary values used to specialize the primitive."""
        return tuple(sorted(self.graph.fixed_inputs.items()))

    def cnf_formula(self):
        """Return direct component and structural-wiring transition constraints.

        EXAMPLES::

            >>> from claasp.primitives import BitVectorSBox
            >>> model = CircleDifferentialSATModel(BitVectorSBox(2, (0, 1, 3, 2)), input_name='input')
            >>> model.cnf_formula().clause_count > 0
            True
        """
        return self.formula

    def decode_characteristic(self, assignment):
        """Check the solver assignment and independently recompute every coefficient.

        Returned input/output patterns use coordinate labels internally. Each
        step belongs to an original component or an explicit structural map;
        independent parallel units are combined into their component coefficient.

        EXAMPLES::

            >>> callable(CircleLinearSATModel.decode_characteristic)
            True
        """
        if not self.formula.is_satisfied(assignment):
            raise ValueError("circle witness violates a search boundary constraint")
        witness = self.graph.decode(assignment)
        if self.graph.objective_bits:
            numerator = sum(
                (
                    int(bit)
                    if isinstance(bit, bool)
                    else int(bool(assignment[self.formula.variables[abs(bit) - 1]]) == (bit > 0))
                )
                << i
                for i, bit in enumerate(self.graph.objective_bits)
            )
            objective = Fraction(numerator, self.graph.denominator)
        else:
            objective = Fraction(1, 1 << sum(int(assignment[name]) for name in self.graph.weights))
        if objective != witness.probability:
            raise ValueError("encoded circle weight disagrees with complete component coefficients")
        return witness

    def check_characteristic(self, witness):
        """Recheck retained semantic assignments and exact component coefficients.

        EXAMPLES::

            >>> callable(CircleDifferentialSATModel.check_characteristic)
            True
        """
        try:
            return self.decode_characteristic(dict(witness.semantic_assignment)) == witness
        except (ValueError, KeyError, TypeError):
            return False


class CircleLinearSATModel(_CircleSATModel):
    """Search circle-linear masks using complete native component correlations.

    Affine maps use exact quadratic Gauss elimination. Other finite functions
    use complete local LATs, under explicit budgets. Graph order and selections
    use GraphPropagation; cell-splitting wiring gets its own exact relation.

    EXAMPLES::

        >>> from claasp.primitives import BitVectorSBox
        >>> model = CircleLinearSATModel(BitVectorSBox(2, (0, 1, 3, 2)), input_name='input')
        >>> model.cnf_formula().variable_count > 0
        True
    """

    kind = TrailKind.XOR_LINEAR
    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "CircleLinearSATModel",
        "circle_linear",
        "complete component circle-LATs and quadratic Gauss elimination",
        "Original component boundaries are retained. Structural maps and fanout use exact circle relations.",
    )


class CircleDifferentialSATModel(_CircleSATModel):
    """Search circle differences using complete native component probabilities.

    Quadratic coordinate maps use exact derivative-rank constraints. Other
    finite functions use complete local DDTs, under explicit budgets. Exceeding
    a capability or budget raises; there is no expanded-gate approximation.

    EXAMPLES::

        >>> from claasp.primitives import BitVectorSBox
        >>> model = CircleDifferentialSATModel(BitVectorSBox(2, (0, 1, 3, 2)), input_name='input')
        >>> model.cnf_formula().variable_count > 0
        True
    """

    kind = TrailKind.XOR_DIFFERENTIAL
    model_provenance = _direct_model(
        ConstraintBackend.SAT,
        "CircleDifferentialSATModel",
        "circle_differential",
        "complete component circle-DDTs and exact derivative ranks",
        "Original component boundaries are retained. Local probabilities are exact component coefficients.",
    )


__all__ = ["CircleLinearSATModel", "CircleDifferentialSATModel"]
