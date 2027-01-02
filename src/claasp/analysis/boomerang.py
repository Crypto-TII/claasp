"""Reproducible empirical checks for boomerang distinguishers.

Empirical results deliberately have no SAT/UNSAT or optimality status. They
corroborate a fixed distinguisher; they do not prove its probability.

The experiment evaluates the primitive's own graph and the graph of its
inverse, sample-parallel, so it runs on any primitive CLAASP can invert
rather than on one cipher written out by hand.
"""

from dataclasses import dataclass
from random import Random


@dataclass(frozen=True, slots=True)
class BoomerangExperimentResult:
    """Portable metadata and outcome of a seeded boomerang experiment.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (BoomerangExperimentResult.__dataclass_params__.frozen, tuple(field.name for field in fields(BoomerangExperimentResult)))
        (True, ('input_difference', 'output_difference', 'rounds', 'samples', 'successes', 'seed', 'provenance'))
    """

    input_difference: int
    output_difference: int
    rounds: int
    samples: int
    successes: int
    seed: int
    provenance: str

    def __post_init__(self) -> None:
        if self.rounds <= 0 or self.samples <= 0:
            raise ValueError("rounds and samples must be positive")
        if not 0 <= self.successes <= self.samples:
            raise ValueError("successes must be between zero and samples")

    @property
    def rate(self) -> float:
        """Return the observed rate, without interpreting it as an exact probability."""

        return self.successes / self.samples


def state_input_name(primitive) -> str:
    """Return the name of the primitive's single non-key input array."""

    names = [name for name in primitive.graph.input_arrays if name != "key"]
    if len(names) != 1:
        raise ValueError("the experiment needs a graph with one state input beside the key")
    return names[0]


def packed_outputs(primitive, inputs) -> list[int]:
    """Return one packed output integer per sample, evaluated sample-parallel."""

    import numpy as np

    from claasp.representations.execution._numpy import _evaluate_samples

    output = primitive.graph.output
    if output is None:
        raise ValueError("the experiment needs a graph with a declared output")
    bits, _ = _evaluate_samples(primitive, inputs, [[output]])
    rows = np.asarray(bits[0])
    width = rows.shape[0]
    packed = np.zeros(rows.shape[1], dtype=np.uint64 if width <= 64 else object)
    one = np.uint64(1) if width <= 64 else 1
    for row in rows:
        packed = np.bitwise_or(np.left_shift(packed, one), row.astype(packed.dtype))
    return [int(value) for value in packed]


def boomerang_returns(primitive, inverse, states, parameters, alpha, beta):
    """Return each sample's two lower states after the forward/backward trip."""

    forward = state_input_name(primitive)
    backward = state_input_name(inverse)
    first = list(states)
    paired = [state ^ alpha for state in first]
    upper_first = packed_outputs(primitive, {forward: first, **parameters})
    upper_paired = packed_outputs(primitive, {forward: paired, **parameters})
    shifted_first = [value ^ beta for value in upper_first]
    shifted_paired = [value ^ beta for value in upper_paired]
    lower_first = packed_outputs(inverse, {backward: shifted_first, **parameters})
    lower_paired = packed_outputs(inverse, {backward: shifted_paired, **parameters})
    return first, paired, lower_first, lower_paired


def _draw(generator: Random, array) -> int:
    """Draw one packed random value, one unit at a time in declared order."""

    width = array.array_type.unit_type.encoded_bit_size
    value = 0
    for _ in range(array.array_type.unit_count):
        value = (value << width) | generator.getrandbits(width)
    return value


def run_boomerang_experiment(
    primitive,
    input_difference: int,
    output_difference: int,
    *,
    samples: int = 1 << 16,
    seed: int = 0xC1AA5,
) -> BoomerangExperimentResult:
    """Run a seeded single-key boomerang experiment on any invertible graph.

    A fresh random key and state are drawn for every sample, so the result
    describes that key-averaged experiment rather than one fixed key. The
    cipher is the primitive's own graph and the decryption is the graph of
    its inverse, both evaluated sample-parallel.

    EXAMPLES::

        >>> from claasp.primitives import Speck
        >>> result = run_boomerang_experiment(
        ...     Speck(number_of_rounds=8), 0x28000010, 0x8000840A, samples=256, seed=1
        ... )
        >>> (result.samples, result.seed, result.successes >= 0)
        (256, 1, True)
    """

    from claasp.transformations import invert_primitive

    state = state_input_name(primitive)
    width = primitive.graph.input_arrays[state].array_type.encoded_bit_size
    key_array = primitive.graph.input_arrays.get("key")
    if key_array is None:
        raise ValueError("the experiment needs a graph with a key input")
    limit = 1 << width
    for name, value in (
        ("input_difference", input_difference),
        ("output_difference", output_difference),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < limit:
            raise ValueError(f"{name} must be a {width}-bit integer")
    if not isinstance(samples, int) or isinstance(samples, bool) or samples <= 0:
        raise ValueError("samples must be a positive integer")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise TypeError("seed must be an integer")

    generator = Random(seed)
    keys = []
    states = []
    for _ in range(samples):
        keys.append(_draw(generator, key_array))
        states.append(_draw(generator, primitive.graph.input_arrays[state]))
    inverse = invert_primitive(primitive).primitive
    first, paired, lower_first, lower_paired = boomerang_returns(
        primitive, inverse, states, {"key": keys}, input_difference, output_difference
    )
    successes = sum(
        (low ^ other) == input_difference for low, other in zip(lower_first, lower_paired)
    )

    return BoomerangExperimentResult(
        input_difference,
        output_difference,
        len(primitive.graph.rounds),
        samples,
        successes,
        seed,
        f"seeded {primitive.family_name} boomerang endpoint experiment",
    )
