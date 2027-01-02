"""Independently checked fixtures for composed cryptanalysis."""

from dataclasses import dataclass
from random import Random

from claasp.semantics.cryptanalysis import (
    ModularAddTransitionSemantics,
    ModularAddXorLinearSemantics,
    ProbabilisticTruncatedModularAddTransition,
    ProbabilisticTruncatedTrail,
    Trail,
    TrailKind,
    TrailStep,
    TruncatedXorDifference,
    XorDifference,
    XorDifferentialLinearTrail,
    XorMask,
    check_probabilistic_truncated_modular_add,
)


@dataclass(frozen=True, slots=True)
class XorDifferentialLinearFixture:
    """A composed trail with its legacy search objective and provenance.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (XorDifferentialLinearFixture.__dataclass_params__.frozen, tuple(field.name for field in fields(XorDifferentialLinearFixture)))
        (True, ('trail', 'legacy_search_weight', 'provenance'))
    """

    trail: XorDifferentialLinearTrail
    legacy_search_weight: float
    provenance: str

    @property
    def exact_weight(self) -> float:
        """Return the composed correlation weight, including the exact connector term."""

        return self.trail.total_weight


@dataclass(frozen=True, slots=True)
class XorDifferentialLinearExperimentResult:
    """Seeded empirical correlation, deliberately carrying no proof status.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (XorDifferentialLinearExperimentResult.__dataclass_params__.frozen, tuple(field.name for field in fields(XorDifferentialLinearExperimentResult)))
        (True, ('input_difference', 'output_mask', 'rounds', 'samples', 'even_parities', 'seed', 'provenance', 'claim_kind'))
    """

    input_difference: int
    output_mask: int
    rounds: int
    samples: int
    even_parities: int
    seed: int
    provenance: str
    claim_kind: str = "empirical"

    def __post_init__(self) -> None:
        if self.rounds <= 0 or self.samples <= 0:
            raise ValueError("rounds and samples must be positive")
        if not 0 <= self.even_parities <= self.samples:
            raise ValueError("even parity count must lie within the sample count")
        if self.claim_kind != "empirical":
            raise ValueError("sampled correlations cannot claim proof status")

    @property
    def correlation(self) -> float:
        """Return the observed signed correlation."""

        return 2 * self.even_parities / self.samples - 1.0


def run_xor_differential_linear_experiment(
    primitive,
    input_difference: int,
    output_mask: int,
    *,
    samples: int,
    seed: int,
    fixed_parameters: dict | None = None,
) -> XorDifferentialLinearExperimentResult:
    """Evaluate a fixed differential-linear pair on any primitive, reproducibly.

    A random state is drawn for each sample and the primitive's own graph is
    evaluated sample-parallel on it and on its shifted partner; the parity of
    the output difference under ``output_mask`` is counted. The loop owns
    empirical evidence only; it neither proves feasibility nor validates a
    search objective.

    EXAMPLES::

        >>> from claasp.primitives import ChaChaPermutation
        >>> result = run_xor_differential_linear_experiment(
        ...     ChaChaPermutation(number_of_rounds=1), 1, 1, samples=64, seed=42
        ... )
        >>> (result.samples, result.claim_kind)
        (64, 'empirical')
    """

    from claasp.analysis.boomerang import packed_outputs

    parameters = dict(fixed_parameters or {})
    names = [name for name in primitive.graph.input_arrays if name not in parameters]
    if len(names) != 1:
        raise ValueError("the experiment needs exactly one unfixed input array")
    state = names[0]
    width = primitive.graph.input_arrays[state].array_type.encoded_bit_size
    output = primitive.graph.output
    if output is None:
        raise ValueError("the experiment needs a graph with a declared output")
    for name, value, limit in (
        ("input_difference", input_difference, 1 << width),
        ("output_mask", output_mask, 1 << output.array_type.encoded_bit_size),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < limit:
            raise ValueError(f"{name} must be a non-negative integer below {limit}")
    if not isinstance(samples, int) or isinstance(samples, bool) or samples <= 0:
        raise ValueError("samples must be a positive integer")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise TypeError("seed must be an integer")

    # One draw of the whole state per sample, as the legacy scalar loops did,
    # so their published parity counts stay reproducible here.
    generator = Random(seed)
    states = [generator.getrandbits(width) for _ in range(samples)]
    shifted = [value ^ input_difference for value in states]
    shared = {name: [value] * samples for name, value in parameters.items()}
    first = packed_outputs(primitive, {state: states, **shared})
    paired = packed_outputs(primitive, {state: shifted, **shared})
    even = sum(
        (((left ^ right) & output_mask).bit_count() & 1) == 0 for left, right in zip(first, paired)
    )
    return XorDifferentialLinearExperimentResult(
        input_difference,
        output_mask,
        len(primitive.graph.rounds),
        samples,
        even,
        seed,
        f"seeded {primitive.family_name} differential-linear endpoint experiment",
    )


def speck32_xor_differential_linear_legacy_fixture() -> XorDifferentialLinearFixture:
    """Restore the fixed six-round Speck32/64 CP differential-linear fixture.

    The legacy solver minimizes ``p + r + 2q`` and reports 14 for this
    witness. The returned trail separately retains ``p=1``, ``r=7``, and
    ``q=3``; :attr:`XorDifferentialLinearFixture.exact_weight` applies the exact
    connector expression instead of relabelling the search approximation.

    EXAMPLES::

        >>> from claasp.analysis import speck32_xor_differential_linear_legacy_fixture
        >>> fixture = speck32_xor_differential_linear_legacy_fixture()
        >>> (fixture.legacy_search_weight, round(fixture.exact_weight, 6))
        (14.0, 14.994353)
    """

    differential_semantics = ModularAddTransitionSemantics(16)
    differential_steps = (
        TrailStep(
            "round_0_modular_add", differential_semantics.xor_differential(0x2000, 0x2000, 0)
        ),
        TrailStep(
            "round_1_modular_add", differential_semantics.xor_differential(0, 0x8000, 0x8000)
        ),
    )
    differential = Trail(
        TrailKind.XOR_DIFFERENTIAL,
        XorDifference(0x00102000, 32),
        XorDifference(0x80008002, 32),
        differential_steps,
    )

    parse = TruncatedXorDifference.parse
    connector_transition = ProbabilisticTruncatedModularAddTransition(
        parse("0000000100000000"),
        parse("1000000000000010"),
        parse("?111111100000010"),
        parse("?111111000000000"),
        (0, 100, 100, 100, 100, 100, 100, 0, 0, 0, 0, 0, 0, 100, 0, 0),
    )
    connector = ProbabilisticTruncatedTrail(
        parse("10000000000000001000000000000010"),
        parse("?111111100000010?111111100001000"),
        (connector_transition,),
    )

    linear_semantics = ModularAddXorLinearSemantics(16)
    linear_inputs = (
        ("key_3_modular_add", 0x0080, 0x00C0, 0x0080),
        ("round_3_modular_add", 0x4081, 0x60C1, 0x4081),
        ("key_4_modular_add", 0x0001, 0x0001, 0x0001),
        ("round_4_modular_add", 0x0001, 0x0001, 0x0001),
        ("key_5_modular_add", 0, 0, 0),
        ("round_5_modular_add", 0, 0, 0),
    )
    linear = Trail(
        TrailKind.XOR_LINEAR,
        XorMask(0x00804001, 32),
        XorMask(0x00040004, 32),
        tuple(
            TrailStep(name, linear_semantics.xor_linear(left, right, output))
            for name, left, right, output in linear_inputs
        ),
    )
    return XorDifferentialLinearFixture(
        XorDifferentialLinearTrail(differential, connector, linear),
        14.0,
        "legacy CLAASP MznDifferentialLinearModel Speck32/64-6 fixed fixture",
    )


def check_speck32_xor_differential_linear_fixture(fixture: XorDifferentialLinearFixture) -> bool:
    """Recompute all probability-bearing transitions without solver output.

    EXAMPLES::

        >>> try:
        ...     check_speck32_xor_differential_linear_fixture()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    if not isinstance(fixture, XorDifferentialLinearFixture):
        return False
    trail = fixture.trail
    differential = ModularAddTransitionSemantics(16)
    linear = ModularAddXorLinearSemantics(16)
    return (
        all(differential.check(step.transition) for step in trail.differential.steps)
        and all(linear.check(step.transition) for step in trail.linear.steps)
        and all(
            check_probabilistic_truncated_modular_add(step) for step in trail.connector.transitions
        )
        and fixture.legacy_search_weight
        == trail.differential.total_weight + trail.connector.weight + 2 * trail.linear.total_weight
    )
