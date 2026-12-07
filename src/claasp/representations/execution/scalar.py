"""Direct scalar representation and Python execution driver."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache

from claasp.annotations import ExecutionTrace, GraphAnnotation
from claasp.components.algebraic import Add, BinaryAffineMap, LinearMap, Multiply, Power
from claasp.components.feedback import FeedbackRegister, FeedbackTerm
from claasp.components.structural import Constant, Identity, Permutation
from claasp.components.substitution import BitVectorSBox, SBox
from claasp.components.word import (
    BitwiseAnd,
    BitwiseNot,
    BitwiseOr,
    IDEAMultiply,
    ModularAdd,
    ModularMultiply,
    ModularSubtract,
    Rotate,
    Shift,
    VariableRotate,
    VariableShift,
    Xor,
)
from claasp.graph.component import Component
from claasp.graph.primitive import Primitive
from claasp.graph.propagation import GraphPropagation
from claasp.provenance import DriverIdentity, DriverKind, ResultProvenance
from claasp.semantics import CONCRETE

RuntimeValue = tuple[int, ...]
Handler = Callable[[Component, tuple[RuntimeValue, ...]], RuntimeValue]


@lru_cache(maxsize=64)
def _binary_row_masks(matrix):
    return tuple(
        sum((coefficient & 1) << column for column, coefficient in enumerate(row)) for row in matrix
    )


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """Values produced for primitive inputs and component outputs.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (EvaluationResult.__dataclass_params__.frozen, tuple(field.name for field in fields(EvaluationResult)))
        (True, ('values', 'output', 'trace', 'provenance'))
    """

    values: Mapping[str, RuntimeValue]
    output: RuntimeValue | None
    trace: ExecutionTrace
    provenance: ResultProvenance

    def value_of(self, source_id: str) -> RuntimeValue:
        """Compute the value of for this public typed contract."""

        try:
            return self.values[source_id]
        except KeyError as error:
            raise KeyError(f"evaluation source {source_id!r} does not exist") from error

    @property
    def realization(self):
        """Realization metadata retained by the evaluated graph, when declared."""

        return self.provenance.realization

    @property
    def execution_engine(self) -> DriverIdentity:
        """Engine identity, kept distinct from the selected graph realization."""

        return self.provenance.driver


class ScalarExecutionDriver:
    """Correctness-first evaluator using ordinary Python scalar values.

    EXAMPLES::

        >>> from claasp.primitives import MiMC
        >>> primitive = MiMC(17, 3, (1, 2, 4))
        >>> ScalarEvaluator().evaluate(primitive, {"state": (5,)}).output
        (5,)
    """

    identity = DriverIdentity("python_scalar", DriverKind.EXECUTION_ENGINE)

    def __init__(self) -> None:
        self._handlers: dict[type[Component], Handler] = {
            Constant: self._evaluate_constant,
            Identity: self._evaluate_identity,
            Permutation: self._evaluate_permutation,
            Add: self._evaluate_add,
            Multiply: self._evaluate_multiply,
            Power: self._evaluate_power,
            LinearMap: self._evaluate_linear_map,
            BinaryAffineMap: self._evaluate_binary_affine_map,
            BitwiseAnd: self._evaluate_bitwise_and,
            BitwiseNot: self._evaluate_bitwise_not,
            BitwiseOr: self._evaluate_bitwise_or,
            IDEAMultiply: self._evaluate_idea_multiply,
            ModularAdd: self._evaluate_modular_add,
            ModularMultiply: self._evaluate_modular_multiply,
            ModularSubtract: self._evaluate_modular_subtract,
            Rotate: self._evaluate_rotate,
            Shift: self._evaluate_shift,
            VariableRotate: self._evaluate_variable_rotate,
            VariableShift: self._evaluate_variable_shift,
            Xor: self._evaluate_xor,
            SBox: self._evaluate_sbox,
            BitVectorSBox: self._evaluate_bit_vector_sbox,
            FeedbackRegister: self._evaluate_feedback_register,
        }

    def register(self, component_type: type[Component], handler: Handler) -> None:
        """Register or replace an exact component-type handler."""

        if not isinstance(component_type, type) or not issubclass(component_type, Component):
            raise TypeError("component_type must be a Component subclass")
        if not callable(handler):
            raise TypeError("handler must be callable")
        self._handlers[component_type] = handler

    def evaluate(
        self, primitive: Primitive, inputs: Mapping[str, Sequence[int]]
    ) -> EvaluationResult:
        """Compute the evaluate for this public typed contract."""

        if not isinstance(primitive, Primitive):
            raise TypeError("primitive must be a Primitive")

        def validate(name, value, array_type):
            self._validate_value(name, value, array_type.unit_count, array_type.unit_type)

        propagated = GraphPropagation(primitive).run(
            inputs,
            lambda c, operands: self.evaluate_component(c, operands, validate=False),
            validate=validate,
            materialize_bindings=True,
        )
        values, binding_cache, output = propagated.values, propagated.bindings, propagated.output
        annotation = GraphAnnotation.from_values(primitive, CONCRETE, values, output=output)
        return EvaluationResult(
            dict(values) | dict(binding_cache),
            output,
            ExecutionTrace(annotation),
            ResultProvenance.for_primitive(primitive, self.identity),
        )

    def evaluate_component(
        self, component: Component, operands: tuple[RuntimeValue, ...], *, validate=True
    ) -> RuntimeValue:
        """Evaluate one component using the registered scalar execution rules.

        Operand values use the component's declared logical units. This is the
        same dispatch used by graph evaluation, including registered handlers.

        EXAMPLES::

            >>> from claasp.components import Constant
            >>> from claasp.graph import UnitArrayType
            >>> from claasp.unit_types import Word
            >>> ScalarExecutionDriver().evaluate_component(Constant(UnitArrayType(Word(3), (1,)), (5,)), ())
            (5,)
        """
        if len(operands) != len(component.inputs):
            raise ValueError("operand count must match the component inputs")
        if validate:
            for index, (selection, value) in enumerate(zip(component.inputs, operands)):
                array = selection.array_type
                self._validate_value(str(index), value, array.unit_count, array.unit_type)
        try:
            handler = self._handlers[type(component)]
        except KeyError as error:
            raise NotImplementedError(
                f"ScalarEvaluator does not support {type(component).__name__}"
            ) from error
        result = tuple(handler(component, operands))
        if validate:
            self._validate_value(
                str(component.component_id),
                result,
                component.output_type.unit_count,
                component.output_type.unit_type,
            )
        return result

    @staticmethod
    def _validate_value(source_id: str, value: RuntimeValue, size: int, unit_type: object) -> None:
        if len(value) != size:
            raise ValueError(f"{source_id!r} requires {size} logical units, got {len(value)}")
        for scalar in value:
            unit_type.validate(scalar)

    @staticmethod
    def _evaluate_constant(component: Constant, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        return component.values

    @staticmethod
    def _evaluate_identity(component: Identity, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        return inputs[0]

    @staticmethod
    def _evaluate_permutation(
        component: Permutation, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        return tuple(inputs[0][position] for position in component.mapping)

    @staticmethod
    def _add_scalar(unit_type: object, left: int, right: int) -> int:
        from claasp.unit_types import BinaryExtensionField, Bit, PrimeField

        if isinstance(unit_type, (Bit, BinaryExtensionField)):
            return left ^ right
        if isinstance(unit_type, PrimeField):
            return (left + right) % unit_type.modulus
        raise NotImplementedError(f"addition is not implemented for {type(unit_type).__name__}")

    @staticmethod
    def _multiply_scalar(unit_type: object, left: int, right: int) -> int:
        from claasp.unit_types import BinaryExtensionField, Bit, PrimeField

        if isinstance(unit_type, Bit):
            return left & right
        if isinstance(unit_type, PrimeField):
            return (left * right) % unit_type.modulus
        if isinstance(unit_type, BinaryExtensionField):
            from claasp.utils import binary_field_multiply

            return binary_field_multiply(unit_type, left, right)
        raise NotImplementedError(
            f"multiplication is not implemented for {type(unit_type).__name__}"
        )

    @classmethod
    def _power_scalar(cls, unit_type: object, value: int, exponent: int) -> int:
        result = 1
        base = value
        remaining = exponent
        while remaining:
            if remaining & 1:
                result = cls._multiply_scalar(unit_type, result, base)
            base = cls._multiply_scalar(unit_type, base, base)
            remaining >>= 1
        return result

    @classmethod
    def _evaluate_add(cls, component: Add, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        unit_type = component.output_type.unit_type
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [
                cls._add_scalar(unit_type, left, right) for left, right in zip(output, operand)
            ]
        return tuple(output)

    @classmethod
    def _evaluate_multiply(
        cls, component: Multiply, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        unit_type = component.output_type.unit_type
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [
                cls._multiply_scalar(unit_type, left, right) for left, right in zip(output, operand)
            ]
        return tuple(output)

    @classmethod
    def _evaluate_power(cls, component: Power, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        unit_type = component.output_type.unit_type
        return tuple(cls._power_scalar(unit_type, value, component.exponent) for value in inputs[0])

    @classmethod
    def _evaluate_linear_map(
        cls, component: LinearMap, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        from claasp.unit_types import Bit

        unit_type = component.inputs[0].array_type.unit_type
        vector = inputs[0]
        if isinstance(unit_type, Bit):
            packed = sum((value & 1) << index for index, value in enumerate(vector))
            return tuple(
                (packed & mask).bit_count() & 1 for mask in _binary_row_masks(component.matrix)
            )
        output = []
        for row in component.matrix:
            products = [
                cls._multiply_scalar(unit_type, coefficient, value)
                for coefficient, value in zip(row, vector)
            ]
            accumulator = products[0]
            for product in products[1:]:
                accumulator = cls._add_scalar(unit_type, accumulator, product)
            output.append(accumulator)
        return tuple(output)

    @staticmethod
    def _evaluate_modular_add(
        component: ModularAdd, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        modulus = component.modulus
        if modulus is None:
            mask = (1 << component.output_type.unit_type.width) - 1
            return tuple(sum(values) & mask for values in zip(*inputs))
        return tuple(sum(values) % modulus for values in zip(*inputs))

    @staticmethod
    def _evaluate_modular_subtract(
        component: ModularSubtract, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        mask = (1 << component.output_type.unit_type.width) - 1
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [(left - right) & mask for left, right in zip(output, operand)]
        return tuple(output)

    @staticmethod
    def _evaluate_modular_multiply(
        component: ModularMultiply, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [(left * right) % component.modulus for left, right in zip(output, operand)]
        return tuple(output)

    @staticmethod
    def _evaluate_idea_multiply(
        component: IDEAMultiply, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        encoded_zero = 1 << component.output_type.unit_type.width
        modulus = encoded_zero + 1
        encoded_inputs = [
            [encoded_zero if value == 0 else value for value in operand] for operand in inputs
        ]
        for index in component.inverse_inputs:
            encoded_inputs[index] = [pow(value, -1, modulus) for value in encoded_inputs[index]]
        output = encoded_inputs[0]
        for operand in encoded_inputs[1:]:
            output = [(left * right) % modulus for left, right in zip(output, operand)]
        return tuple(0 if value == encoded_zero else value for value in output)

    @staticmethod
    def _evaluate_xor(component: Xor, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [left ^ right for left, right in zip(output, operand)]
        return tuple(output)

    @staticmethod
    def _evaluate_bitwise_and(
        component: BitwiseAnd, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [left & right for left, right in zip(output, operand)]
        return tuple(output)

    @staticmethod
    def _evaluate_bitwise_or(
        component: BitwiseOr, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        output = list(inputs[0])
        for operand in inputs[1:]:
            output = [left | right for left, right in zip(output, operand)]
        return tuple(output)

    @staticmethod
    def _evaluate_bitwise_not(
        component: BitwiseNot, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        mask = (1 << component.output_type.unit_type.width) - 1
        return tuple((~value) & mask for value in inputs[0])

    @staticmethod
    def _evaluate_rotate(component: Rotate, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        width = component.output_type.unit_type.width
        amount = component.amount
        mask = (1 << width) - 1
        if amount == 0:
            return inputs[0]
        if component.direction == "left":
            return tuple(
                ((value << amount) | (value >> (width - amount))) & mask for value in inputs[0]
            )
        return tuple(
            ((value >> amount) | (value << (width - amount))) & mask for value in inputs[0]
        )

    @staticmethod
    def _shift_values(
        values: RuntimeValue, width: int, amount: int, direction: str
    ) -> RuntimeValue:
        if amount >= width:
            return (0,) * len(values)
        mask = (1 << width) - 1
        if direction == "left":
            return tuple((value << amount) & mask for value in values)
        return tuple(value >> amount for value in values)

    @classmethod
    def _evaluate_shift(cls, component: Shift, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        return cls._shift_values(
            inputs[0], component.output_type.unit_type.width, component.amount, component.direction
        )

    @classmethod
    def _evaluate_variable_shift(
        cls, component: VariableShift, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        width = component.output_type.unit_type.width
        return cls._shift_values(inputs[0], width, inputs[1][0] % width, component.direction)

    @staticmethod
    def _evaluate_variable_rotate(
        component: VariableRotate, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        width = component.output_type.unit_type.width
        amount = inputs[1][0] % width
        if amount == 0:
            return inputs[0]
        mask = (1 << width) - 1
        if component.direction == "left":
            return tuple(
                ((value << amount) | (value >> (width - amount))) & mask for value in inputs[0]
            )
        return tuple(
            ((value >> amount) | (value << (width - amount))) & mask for value in inputs[0]
        )

    @classmethod
    def _evaluate_feedback_term(cls, unit_type, term: FeedbackTerm, state: RuntimeValue) -> int:
        value = term.coefficient
        for position in term.positions:
            value = cls._multiply_scalar(unit_type, value, state[position])
        return value

    @classmethod
    def _evaluate_feedback_polynomial(cls, unit_type, terms, state: RuntimeValue) -> int:
        value = 0
        for term in terms:
            value = cls._add_scalar(
                unit_type, value, cls._evaluate_feedback_term(unit_type, term, state)
            )
        return value

    @classmethod
    def _evaluate_feedback_register(
        cls, component: FeedbackRegister, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        unit_type = component.output_type.unit_type
        state = inputs[0]
        if component.direction == "inverse":
            return cls._evaluate_inverse_feedback_register(component, state)
        for _ in range(component.clocks):
            previous = state
            updated = list(previous)
            start = 0
            for register in component.registers:
                stop = start + register.length
                clock = (
                    1
                    if register.clock is None
                    else cls._evaluate_feedback_polynomial(unit_type, register.clock, previous)
                )
                if clock:
                    feedback = cls._evaluate_feedback_polynomial(
                        unit_type, register.feedback, previous
                    )
                    updated[start:stop] = previous[start + 1 : stop] + (feedback,)
                start = stop
            state = tuple(updated)
        return state

    @classmethod
    def _evaluate_inverse_feedback_register(cls, component, state):
        from claasp.unit_types import Bit
        from claasp.utils import binary_field_multiply

        unit_type = component.output_type.unit_type
        starts = []
        start = 0
        for register in component.registers:
            starts.append(start)
            start += register.length
        for _ in range(component.clocks):
            current = state
            previous = list(current)
            for start, register in zip(starts, component.registers):
                stop = start + register.length
                pivot_terms = tuple(
                    term for term in register.feedback if term.positions == (start,)
                )
                forbidden = set(starts)
                if (
                    register.clock is not None
                    or len(pivot_terms) != 1
                    or any(
                        forbidden.intersection(term.positions)
                        for term in register.feedback
                        if term is not pivot_terms[0]
                    )
                ):
                    raise ValueError("feedback transition has no explicit reversible pivot")
                known_previous = list(current)
                known_previous[start + 1 : stop] = current[start : stop - 1]
                known_previous[start] = 0
                remainder = cls._evaluate_feedback_polynomial(
                    unit_type,
                    tuple(term for term in register.feedback if term is not pivot_terms[0]),
                    tuple(known_previous),
                )
                target = current[stop - 1] ^ remainder
                coefficient = pivot_terms[0].coefficient
                if isinstance(unit_type, Bit):
                    recovered = target
                else:
                    inverse = pow(2, unit_type.degree) - 2
                    scale = 1
                    base = coefficient
                    while inverse:
                        if inverse & 1:
                            scale = binary_field_multiply(unit_type, scale, base)
                        base = binary_field_multiply(unit_type, base, base)
                        inverse >>= 1
                    recovered = binary_field_multiply(unit_type, target, scale)
                previous[start:stop] = [recovered, *current[start : stop - 1]]
            state = tuple(previous)
        return state

    @staticmethod
    def _evaluate_sbox(component: SBox, inputs: tuple[RuntimeValue, ...]) -> RuntimeValue:
        return tuple(component.table[value] for value in inputs[0])

    @staticmethod
    def _evaluate_binary_affine_map(
        component: BinaryAffineMap, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        width = component.output_type.unit_type.degree
        output = []
        for value in inputs[0]:
            transformed = component.offset
            for row, coefficients in enumerate(component.matrix):
                bit = 0
                for column, coefficient in enumerate(coefficients):
                    bit ^= coefficient & ((value >> (width - 1 - column)) & 1)
                transformed ^= bit << (width - 1 - row)
            output.append(transformed)
        return tuple(output)

    @staticmethod
    def _evaluate_bit_vector_sbox(
        component: BitVectorSBox, inputs: tuple[RuntimeValue, ...]
    ) -> RuntimeValue:
        value = 0
        for bit in inputs[0]:
            value = (value << 1) | bit
        substituted = component.table[value]
        width = component.output_type.unit_count
        return tuple((substituted >> position) & 1 for position in range(width - 1, -1, -1))


# Transitional spelling for code written during the early v5 milestones.
ScalarEvaluator = ScalarExecutionDriver
