"""Weighted full-trail SMT representation lowering."""

from claasp.components import (
    BitVectorSBox,
    Permutation,
)
from claasp.graph import Primitive
from claasp.representations.constraints import (
    ConstraintBackend,
    ConstraintModelApplication,
    _direct_model,
)
from claasp.representations.constraints.smt.model import SMTFormula
from claasp.representations.constraints.smt.word_xor_differential import (
    WordXorDifferentialCharacteristic as WordXorDifferentialCharacteristic,
)
from claasp.representations.constraints.smt.word_xor_differential import (
    WordXorDifferentialEnumeration as WordXorDifferentialEnumeration,
)
from claasp.representations.constraints.smt.word_xor_differential import (
    WordXorDifferentialSMTModel as WordXorDifferentialSMTModel,
)
from claasp.representations.constraints.smt.word_xor_linear import (
    WordXorLinearCharacteristic as WordXorLinearCharacteristic,
)
from claasp.representations.constraints.smt.word_xor_linear import (
    WordXorLinearEnumeration as WordXorLinearEnumeration,
)
from claasp.representations.constraints.smt.word_xor_linear import (
    WordXorLinearSMTModel as WordXorLinearSMTModel,
)
from claasp.semantics.cryptanalysis import (
    SBoxTransitionSemantics,
    Trail,
    TrailKind,
)


def check_present_smt_trail(primitive: Primitive, trail: Trail) -> bool:
    """Check every transition, both layers' wiring, and boundary patterns."""

    if trail.kind is not TrailKind.XOR_DIFFERENTIAL or len(trail.steps) != 32:
        return False
    components = {component.component_id: component for component in primitive.graph.components}
    for step in trail.steps:
        component = components.get(step.component_id)
        if not isinstance(component, BitVectorSBox):
            return False
        if not SBoxTransitionSemantics(
            component.table, output_width=component.output_bit_size
        ).check(step.transition):
            return False
    first_output = _join_nibbles(step.transition.output_pattern.value for step in trail.steps[:16])
    expected_second = _permute(
        first_output, _component(primitive, "p_layer_1", Permutation).mapping
    )
    actual_second = _join_nibbles(step.transition.input_pattern.value for step in trail.steps[16:])
    if expected_second != actual_second:
        return False
    first_input = _join_nibbles(step.transition.input_pattern.value for step in trail.steps[:16])
    second_output = _join_nibbles(step.transition.output_pattern.value for step in trail.steps[16:])
    expected_output = _permute(
        second_output, _component(primitive, "p_layer_2", Permutation).mapping
    )
    return (
        first_input == trail.input_pattern.value and expected_output == trail.output_pattern.value
    )


def check_present_linear_smt_trail(primitive: Primitive, trail: Trail) -> bool:
    """Check 48 signed LAT entries and all three permutation boundaries."""

    if trail.kind is not TrailKind.XOR_LINEAR or len(trail.steps) != 48:
        return False
    components = {component.component_id: component for component in primitive.graph.components}
    for step in trail.steps:
        component = components.get(step.component_id)
        if not isinstance(component, BitVectorSBox):
            return False
        if not SBoxTransitionSemantics(
            component.table, output_width=component.output_bit_size
        ).check(step.transition):
            return False
    state = _join_nibbles(step.transition.input_pattern.value for step in trail.steps[:16])
    if state != trail.input_pattern.value:
        return False
    for round_index in range(3):
        layer = trail.steps[16 * round_index : 16 * (round_index + 1)]
        actual_input = _join_nibbles(step.transition.input_pattern.value for step in layer)
        if actual_input != state:
            return False
        output = _join_nibbles(step.transition.output_pattern.value for step in layer)
        state = _permute(
            output,
            _component(primitive, f"p_layer_{round_index + 1}", Permutation).mapping,
        )
    return state == trail.output_pattern.value


def _round_sboxes(primitive, round_number):
    prefix = f"sbox_{round_number}_"
    result = tuple(
        component
        for component in primitive.graph.components
        if isinstance(component, BitVectorSBox) and component.component_id.startswith(prefix)
    )
    if len(result) != 16:
        raise ValueError(f"PRESENT round {round_number} must contain 16 state S-boxes")
    return result


def _component(primitive, component_id, expected_type):
    component = next(
        (item for item in primitive.graph.components if item.component_id == component_id), None
    )
    if not isinstance(component, expected_type):
        raise ValueError(f"primitive is missing {component_id!r}")
    return component


def _bits(value, width):
    return tuple((value >> (width - 1 - bit)) & 1 for bit in range(width))


def _integer(bits):
    value = 0
    for bit in bits:
        value = (value << 1) | bit
    return value


def _join_nibbles(values):
    return _integer(tuple(bit for value in values for bit in _bits(value, 4)))


def _permute(value, mapping):
    bits = _bits(value, len(mapping))
    return _integer(tuple(bits[position] for position in mapping))


class WordDeterministicTruncatedSMTModel:
    """Assemble deterministic-truncated Word graphs as Boolean SMT.

    Graph wiring and paired-carry clauses reuse the independently checked SAT
    construction, then cross the explicit immutable SMT container boundary.
    Decoding replays the typed three-valued graph semantics.

    EXAMPLES::

        >>> from claasp.primitives import ToySpeck
        >>> model = WordDeterministicTruncatedSMTModel(
        ...     ToySpeck(2),
        ...     fixed_input_patterns={"key": "0" * 16},
        ...     nonzero_input="plaintext",
        ... )
        >>> formula = model.smt_formula()
        >>> (formula.assertion_count > 0, formula.constraint_models[0].model.backend.value)
        (True, 'smt')
    """

    model_provenance = _direct_model(
        ConstraintBackend.SMT,
        "WordDeterministicTruncatedSMTModel",
        "deterministic_truncated_xor",
        "Boolean SMT translation of deterministic-truncated Word graph clauses",
        "The graph and paired-carry clauses are translated without changing their semantics.",
    )

    def __init__(
        self,
        primitive,
        *,
        fixed_input_patterns=None,
        output_pattern=None,
        nonzero_input=None,
    ) -> None:
        from claasp.representations.constraints.sat.trails import (
            WordDeterministicTruncatedSATModel,
        )

        self._sat_model = WordDeterministicTruncatedSATModel(
            primitive,
            fixed_input_patterns=fixed_input_patterns,
            output_pattern=output_pattern,
            nonzero_input=nonzero_input,
        )
        self.primitive = primitive
        self._formula: SMTFormula | None = None

    def smt_formula(self) -> SMTFormula:
        """Return the complete deterministic-truncated graph formula."""

        cnf = self._sat_model.cnf_formula()
        self._formula = SMTFormula(
            cnf.variables,
            cnf.clauses,
            cnf.provenance,
            (ConstraintModelApplication(self.model_provenance),),
        )
        return self._formula

    def decode_characteristic(self, assignment):
        """Decode and independently validate a complete SMT assignment."""

        if self._formula is None:
            raise ValueError("build the SMT formula before decoding")
        return self._sat_model.decode_characteristic(assignment)

    def check_characteristic(self, trail) -> bool:
        """Recheck graph propagation and requested boundary restrictions."""

        if self._formula is None:
            raise ValueError("build the SMT formula before checking")
        return self._sat_model.check_characteristic(trail)
