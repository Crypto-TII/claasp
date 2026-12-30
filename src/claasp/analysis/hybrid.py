"""Explicit exact-prefix / sound-truncated-suffix differential composition."""

from dataclasses import dataclass

from claasp.drivers.solvers import CPStatus
from claasp.representations.constraints.cp import WordXorDifferentialCPModel
from claasp.representations.constraints.smt.word_xor_differential import (
    WordXorDifferentialCharacteristic,
)
from claasp.semantics.cryptanalysis import TruncatedBit, TruncatedXorDifference
from claasp.semantics.cryptanalysis.truncated_graph import (
    active_components,
    propagate_bits,
    round_cut,
)
from claasp.transformations.slicing import slice_primitive


@dataclass(frozen=True, slots=True)
class HybridXorDifferentialResult:
    """A feasible exact prefix followed by sound, non-weighted abstractions.

    Unknown suffix bits are not feasible exact witnesses and suffixes carry
    neither exact probabilities nor optimization claims.


    EXAMPLES::

        >>> from dataclasses import fields
        >>> (HybridXorDifferentialResult.__dataclass_params__.frozen, tuple(field.name for field in fields(HybridXorDifferentialResult)))
        (True, ('exact_prefix', 'truncated_boundaries', 'runtime_seconds'))
    """

    exact_prefix: WordXorDifferentialCharacteristic
    truncated_boundaries: tuple[TruncatedXorDifference, ...]
    runtime_seconds: float


class HybridXorDifferentialProblem:
    """Search an exact prefix, then propagate truncated differences to the end.

    The first ``exact_rounds`` rounds are sliced at their round output and
    searched with :class:`WordXorDifferentialCPModel`; ``input_difference`` is
    fixed on ``active_input`` (the first public input by default) and every
    other input has zero difference. The exact prefix output then seeds the
    dependency-free truncated propagation through the remaining rounds; the
    first boundary is that output and each later one the state after one more
    round, ending at the primitive output.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> problem = HybridXorDifferentialProblem(
        ...     Speck(number_of_rounds=3), exact_rounds=2, input_difference=0x00400000)
        >>> [str(boundary)[:8] for boundary in problem.propagate_suffix(0x80008000)]
        ['10000000', '???????1']
    """

    def __init__(
        self,
        primitive,
        *,
        exact_rounds,
        input_difference,
        maximum_prefix_weight=45,
        active_input=None,
    ):
        graph = primitive.graph
        if (
            not isinstance(exact_rounds, int)
            or isinstance(exact_rounds, bool)
            or not 1 <= exact_rounds < len(graph.rounds)
        ):
            raise ValueError("exact_rounds must leave a nonempty truncated suffix")
        if active_input is None:
            active_input = next(
                (name for name in graph.input_arrays if name not in graph.secret_inputs), None
            )
        if active_input not in graph.input_arrays:
            raise ValueError("active_input must name a primitive input")
        self.primitive = primitive
        self.exact_rounds = exact_rounds
        self.active_input = active_input
        self.input_difference = input_difference
        self.maximum_prefix_weight = maximum_prefix_weight
        published = dict(graph.round_output_boundaries)
        if exact_rounds - 1 not in published:
            raise ValueError(f"round {exact_rounds - 1} publishes no round output to cut at")
        self._state = published[exact_rounds - 1]
        prefix = slice_primitive(primitive, self._state).primitive
        self.prefix_model = WordXorDifferentialCPModel(
            prefix,
            maximum_weight=maximum_prefix_weight,
            fixed_input_differences={
                name: input_difference if name == active_input else 0
                for name in prefix.graph.input_arrays
            },
        )
        self.prefix_model.cp_model()

    def propagate_suffix(self, output_difference):
        """Return the truncated boundaries from an exact prefix output difference."""

        graph = self.primitive.graph
        refs = tuple(
            ref for selection in self._state for ref in graph.selection_bit_sources(selection)
        )
        if not isinstance(output_difference, int) or not 0 <= output_difference < 1 << len(refs):
            raise ValueError(f"prefix output difference must fit {len(refs)} bits")
        exact = TruncatedXorDifference.parse(f"{output_difference:0{len(refs)}b}")
        active = active_components(self.primitive, self.active_input)
        suffix = [
            component
            for rnd in graph.rounds[self.exact_rounds :]
            for component in rnd.components
            if component.component_id in active
        ]
        bits = propagate_bits(self.primitive, dict(zip(refs, exact.bits)), suffix)
        boundaries = [exact]
        for rounds_done in range(self.exact_rounds + 1, len(graph.rounds)):
            cut = round_cut(self.primitive, self.active_input, rounds_done)
            boundaries.append(TruncatedXorDifference(tuple(bits[ref] for ref in cut)))
        output = graph.selection_bit_sources(graph.output)
        boundaries.append(
            TruncatedXorDifference(tuple(bits.get(ref, TruncatedBit.ZERO) for ref in output))
        )
        return tuple(boundaries)

    def solve(self, solver):
        """Execute only the exact search; suffix propagation stays solver-independent."""
        solved = solver.solve(self.prefix_model.cp_model())
        if solved.status is CPStatus.UNSATISFIABLE:
            return None
        if solved.status is not CPStatus.SATISFIED:
            raise RuntimeError("exact hybrid prefix did not complete with a feasible result")
        prefix = self.prefix_model.decode_characteristic(solved.assignment)
        boundaries = self.propagate_suffix(prefix.output_difference)
        result = HybridXorDifferentialResult(prefix, boundaries, solved.runtime_seconds)
        if not self.check(result):
            raise ValueError("invalid exact/truncated composition")
        return result

    def check(self, result):
        """Independently recheck the exact prefix and every abstraction boundary."""
        prefix = result.exact_prefix
        if not isinstance(prefix, WordXorDifferentialCharacteristic):
            return False
        inputs = dict(prefix.input_differences)
        if (
            inputs.get(self.active_input) != self.input_difference
            or any(value for name, value in inputs.items() if name != self.active_input)
            or prefix.total_weight > self.maximum_prefix_weight
            or not self.prefix_model.check_characteristic(prefix)
        ):
            return False
        return result.truncated_boundaries == self.propagate_suffix(prefix.output_difference)
