"""Empirical word-wise rotational diffusion at published round outputs.

Every word of one input is rotated left while the other inputs stay equal in
each pair. The partner output is rotated back word by word before the two
outputs are compared, so each measured probability is
``Pr[F(A)[j] != F(R_n(A))[R_n(j)]]``. A bias identifies a reproducible
related-input property; it does not explain it. Ported from develop PR #764
(``rotational_diffusion_tests.py``).
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass, replace
from math import erfc, sqrt
from random import Random
from typing import TYPE_CHECKING, TextIO

from claasp.analysis.datasets import packed_bit_width
from claasp.graph import Primitive
from claasp.unit_types import Word

if TYPE_CHECKING:
    from claasp.drivers.renderers.presentation import FigureArtifact

_BATCH_SIZE = 256
_NUMPY = "numpy"
_ENGINES = (_NUMPY, "scalar")
_WILSON_Z = 1.959963984540054


@dataclass(frozen=True, slots=True)
class RotationalBitStatistic:
    """Disagreement count of one aligned output-bit pair under a fair-coin null.

    ``hypotheses`` is the Bonferroni factor applied to ``corrected_p_value``.

    EXAMPLES::

        >>> statistic = RotationalBitStatistic(0, 16, 4)
        >>> statistic.bias, round(statistic.z_score, 3), statistic.corrected_p_value < 1e-3
        (-0.5, -4.0, True)
    """

    disagreement_count: int
    sample_count: int
    hypotheses: int

    def __post_init__(self) -> None:
        if self.sample_count < 1 or self.hypotheses < 1:
            raise ValueError("sample_count and hypotheses must be positive")
        if self.disagreement_count < 0 or self.disagreement_count > self.sample_count:
            raise ValueError("disagreement_count must be between zero and sample_count")

    @property
    def frequency(self) -> float:
        """Observed probability that the aligned bits differ."""
        return self.disagreement_count / self.sample_count

    @property
    def bias(self) -> float:
        """Signed deviation of :attr:`frequency` from one half."""
        return self.frequency - 0.5

    @property
    def z_score(self) -> float:
        """Normal-approximation score of the count under probability one half."""
        return (self.disagreement_count - self.sample_count / 2) / sqrt(self.sample_count / 4)

    @property
    def p_value(self) -> float:
        """Two-sided normal-approximation p-value of :attr:`z_score`."""
        return erfc(abs(self.z_score) / sqrt(2))

    @property
    def corrected_p_value(self) -> float:
        """Bonferroni-corrected :attr:`p_value`, capped at one."""
        return min(1.0, self.p_value * self.hypotheses)

    @property
    def confidence_interval(self) -> tuple[float, float]:
        """Wilson 95 % interval of the disagreement probability.

        EXAMPLES::

            >>> low, high = RotationalBitStatistic(8, 16, 1).confidence_interval
            >>> round(low, 3), round(high, 3)
            (0.28, 0.72)
        """
        n, p, z = self.sample_count, self.frequency, _WILSON_Z
        denominator = 1 + z * z / n
        center = (p + z * z / (2 * n)) / denominator
        half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
        return center - half, center + half


@dataclass(frozen=True, slots=True)
class RotationalCandidate:
    """One retained output bit of a round, with its rotation and statistics.

    Bits are numbered most significant first in the packed round output;
    ``output_bit`` of the base output is compared with ``partner_output_bit``
    of the rotated-input output. ``validation`` is measured on independent
    samples and is ``None`` when no validation samples were requested.

    EXAMPLES::

        >>> candidate = RotationalCandidate(
        ...     1, 1, 0, 1, RotationalBitStatistic(0, 64, 8), RotationalBitStatistic(0, 64, 2)
        ... )
        >>> candidate.qualifies(0.01)
        True
    """

    round_number: int
    rotation: int
    output_bit: int
    partner_output_bit: int
    discovery: RotationalBitStatistic
    validation: RotationalBitStatistic | None = None

    def qualifies(self, significance_level: float) -> bool:
        """Return whether both corrected p-values pass and validation keeps the direction.

        EXAMPLES::

            >>> RotationalCandidate(1, 1, 0, 1, RotationalBitStatistic(0, 64, 8)).qualifies(0.01)
            False
        """
        validation = self.validation
        if validation is None:
            return False
        direction = 1 if self.discovery.bias >= 0 else -1
        return (
            self.discovery.corrected_p_value < significance_level
            and validation.corrected_p_value < significance_level
            and validation.bias * direction > 0
        )


@dataclass(frozen=True, slots=True)
class RotationalRoundResult:
    """The most biased candidates of one round and its distinguisher decision.

    ``tested_pairs`` is the number of rotation/output-bit hypotheses of the
    round. ``distinguisher_found`` is ``None`` without validation samples.

    EXAMPLES::

        >>> RotationalRoundResult(1, 8, (), None).best is None
        True
    """

    round_number: int
    tested_pairs: int
    candidates: tuple[RotationalCandidate, ...]
    distinguisher_found: bool | None

    @property
    def best(self) -> RotationalCandidate | None:
        """Return the candidate with the largest discovery bias, if any."""
        return self.candidates[0] if self.candidates else None


@dataclass(frozen=True, slots=True)
class RotationalDiffusionResult:
    """Per-round rotational biases with sampling and decision settings.

    These are empirical, finite-sample results, deterministic for a seed.

    EXAMPLES::

        >>> statistic = RotationalBitStatistic(0, 64, 4)
        >>> candidate = RotationalCandidate(1, 1, 0, 1, statistic, RotationalBitStatistic(0, 64, 1))
        >>> result = RotationalDiffusionResult(
        ...     "toy", "state", 4, 4, (1,), 64, 64, 0, 0.01,
        ...     (RotationalRoundResult(1, 4, (candidate,), True),),
        ... )
        >>> result.first_round_without_distinguisher is None, result.max_absolute_biases
        (True, (0.5,))
    """

    primitive_family: str
    input_name: str
    word_size: int
    output_word_size: int
    rotations: tuple[int, ...]
    sample_count: int
    validation_sample_count: int
    seed: int
    significance_level: float
    rounds: tuple[RotationalRoundResult, ...]
    method: str = "numpy_paired_evaluation"
    claim_kind: str = "empirical"

    @property
    def round_numbers(self) -> tuple[int, ...]:
        """Return the measured round numbers in increasing order."""
        return tuple(item.round_number for item in self.rounds)

    @property
    def max_absolute_biases(self) -> tuple[float, ...]:
        """Return the largest absolute discovery bias of every round."""
        return tuple(
            abs(item.best.discovery.bias) if item.best is not None else 0.0 for item in self.rounds
        )

    @property
    def first_round_without_distinguisher(self) -> int | None:
        """Return the first round whose candidates do not qualify, if any.

        ``None`` means every round qualified, or no validation was run.
        """
        for item in self.rounds:
            if item.distinguisher_found is False:
                return item.round_number
        return None

    def to_terminal(self, *, details: bool = False, file: TextIO | None = None) -> None:
        """Print settings and the per-round summary; ``details`` adds candidates.

        EXAMPLES::

            >>> from io import StringIO
            >>> output = StringIO()
            >>> RotationalDiffusionResult(
            ...     "toy", "state", 4, 4, (1,), 8, 0, 0, 0.01, (RotationalRoundResult(1, 4, (), None),)
            ... ).to_terminal(file=output)
            >>> "Rotational diffusion" in output.getvalue()
            True
        """
        from claasp.presentation._rotational_invariants import _rotational_diffusion_section
        from claasp.presentation._terminal import to_terminal

        to_terminal(_rotational_diffusion_section(self, details=details), file=file)

    def plot(
        self, *, show: bool = True, save_to: str | pathlib.Path | None = None
    ) -> FigureArtifact:
        """Plot the largest absolute discovery bias of every round.

        Matplotlib is imported on demand (``presentation`` extra); the
        analysis is not repeated.

        EXAMPLES::

            >>> callable(RotationalDiffusionResult.plot)
            True
        """
        from claasp.drivers.renderers._rotational_diffusion import _plot

        return _plot(self, show=show, save_to=save_to)


def _rotate_words(value, width, word_size, amount):
    """Rotate every ``word_size``-bit word of a packed MSB-first value left by ``amount``."""
    mask = (1 << word_size) - 1
    result = 0
    for shift in range(width - word_size, -1, -word_size):
        word = (value >> shift) & mask
        result |= (((word << amount) | (word >> (word_size - amount))) & mask) << shift
    return result


def _round_outputs(primitive):
    """Published round outputs after setup rounds, ending with the primitive output."""
    final = primitive.details().number_of_rounds
    setup = max(0, len(primitive.graph.rounds) - final)
    outputs = [
        (number + 1 - setup, selections)
        for number, selections in primitive.graph.round_output_boundaries
        if number + 1 > setup
    ]
    final_output = primitive.graph.output
    assert final_output is not None
    if outputs and outputs[-1][0] == final:
        outputs.pop()
    outputs.append((max(final, 1), (final_output,)))
    return outputs


def _selection_width(selections):
    width = 0
    for selection in selections:
        unit_width = selection.array_type.unit_type.encoded_bit_size
        if unit_width is None:
            raise TypeError("rotational diffusion requires fixed-width binary round outputs")
        width += unit_width * selection.array_type.unit_count
    return width


class _Counter:
    """Accumulate aligned disagreement counts per rotation, round and output bit."""

    def __init__(self, primitive, outputs, input_name, word_size, output_word_size, engine):
        self.primitive = primitive
        self.selections = [selections for _, selections in outputs]
        self.widths = [_selection_width(selections) for selections in self.selections]
        self.input_name = input_name
        self.input_width = packed_bit_width(primitive, input_name)
        self.word_size = word_size
        self.output_word_size = output_word_size
        self.engine = engine
        self.hybrid = False

    def counts(self, samples, rotations):
        counts = {rotation: [[0] * width for width in self.widths] for rotation in rotations}
        for start in range(0, len(samples), _BATCH_SIZE):
            batch = samples[start : start + _BATCH_SIZE]
            if self.engine == _NUMPY:
                self._numpy_batch(batch, rotations, counts)
            else:
                self._scalar_batch(batch, rotations, counts)
        return counts

    def _partner(self, sample, rotation):
        partner = dict(sample)
        partner[self.input_name] = _rotate_words(
            sample[self.input_name], self.input_width, self.word_size, rotation
        )
        return partner

    def _numpy_batch(self, batch, rotations, counts):
        import numpy as np

        from claasp.representations.execution._numpy import _evaluate_samples

        names = self.primitive.graph.input_arrays

        def evaluate(samples):
            inputs = {name: [sample[name] for sample in samples] for name in names}
            bits, hybrid = _evaluate_samples(self.primitive, inputs, self.selections)
            self.hybrid = self.hybrid or hybrid
            return bits

        base = evaluate(batch)
        for rotation in rotations:
            partner = evaluate([self._partner(sample, rotation) for sample in batch])
            for index, (left, right) in enumerate(zip(base, partner, strict=True)):
                words = right.reshape((-1, self.output_word_size, right.shape[1]))
                aligned = np.roll(words, rotation, axis=1).reshape(right.shape)
                totals = np.count_nonzero(left ^ aligned, axis=1)
                row = counts[rotation][index]
                for bit, total in enumerate(totals.tolist()):
                    row[bit] += total

    def _packed(self, sample):
        execution = self.primitive.evaluate_with_trace(sample)
        packed = []
        for selections in self.selections:
            value = 0
            for selection in selections:
                unit_width = selection.array_type.unit_type.encoded_bit_size
                for unit in self.primitive.graph.resolve_selection(selection, execution.values):
                    value = (value << unit_width) | unit
            packed.append(value)
        return packed

    def _scalar_batch(self, batch, rotations, counts):
        for sample in batch:
            base = self._packed(sample)
            for rotation in rotations:
                partner = self._packed(self._partner(sample, rotation))
                for index, width in enumerate(self.widths):
                    aligned = _rotate_words(
                        partner[index],
                        width,
                        self.output_word_size,
                        self.output_word_size - rotation,
                    )
                    difference = base[index] ^ aligned
                    row = counts[rotation][index]
                    for bit in range(width):
                        row[bit] += (difference >> (width - 1 - bit)) & 1


def _check_integer(name, value, minimum):
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _resolve_word_size(primitive, input_name, word_size, width):
    if word_size is None:
        unit_type = primitive.graph.input_arrays[input_name].array_type.unit_type
        word_size = unit_type.width if isinstance(unit_type, Word) else None
        word_size = getattr(primitive, "word_bit_size", None) if word_size is None else word_size
        if word_size is None:
            raise ValueError("word_size is required when it cannot be inferred from the input")
    _check_integer("word_size", word_size, 2)
    if width % word_size:
        raise ValueError("word_size must divide the selected input bit size")
    return word_size


def _resolve_rotations(rotations, word_size):
    values = tuple(range(1, word_size)) if rotations is None else tuple(dict.fromkeys(rotations))
    if not values or any(
        not isinstance(value, int) or isinstance(value, bool) or value <= 0 or value >= word_size
        for value in values
    ):
        raise ValueError("rotations must be nonempty integers in 1..word_size-1")
    return values


def _check_settings(number_of_samples, validation_samples, top, seed, significance_level):
    _check_integer("number_of_samples", number_of_samples, 1)
    _check_integer("validation_samples", validation_samples, 0)
    _check_integer("top", top, 1)
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an integer")
    # SonarCloud reports this condition as always true (S2589), but the unit
    # tests reject True, False, NaN, infinity, 0, 1 and negative levels here.
    if not _is_open_unit_interval(significance_level):  # NOSONAR(S2589)
        raise ValueError("significance_level must be finite and strictly between zero and one")


def _is_open_unit_interval(value):
    """Return whether ``0 < value < 1``; false for NaN, both infinities, True and False."""
    return 0 < value < 1


def _draw(random, primitive, count):
    """``count`` independent uniform input assignments, as packed integers."""
    widths = {name: packed_bit_width(primitive, name) for name in primitive.graph.input_arrays}
    return [
        {name: random.getrandbits(width) for name, width in widths.items()} for _ in range(count)
    ]


def _validated(ranked, validation, sample_count):
    """Attach validation statistics, Bonferroni-corrected over every retained candidate."""
    hypotheses = sum(len(row) for row in ranked)
    return [
        [
            replace(
                candidate,
                validation=RotationalBitStatistic(
                    validation[candidate.rotation][index][candidate.output_bit],
                    sample_count,
                    hypotheses,
                ),
            )
            for candidate in row
        ]
        for index, row in enumerate(ranked)
    ]


def _ranked_candidates(round_number, counts, rotations, sample_count, hypotheses, top, word):
    """The ``top`` (rotation, bit) pairs farthest from one half, ties in rotation/bit order."""
    pairs = [
        (abs(2 * count - sample_count), -order, -bit, rotation, bit, count)
        for order, rotation in enumerate(rotations)
        for bit, count in enumerate(counts[rotation])
    ]
    pairs.sort(reverse=True)
    return [
        RotationalCandidate(
            round_number,
            rotation,
            bit,
            bit - bit % word + (bit % word - rotation) % word,
            RotationalBitStatistic(count, sample_count, hypotheses),
        )
        for *_, rotation, bit, count in pairs[:top]
    ]


def rotational_diffusion(
    primitive: Primitive,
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
    engine: str = _NUMPY,
) -> RotationalDiffusionResult:
    """Search every published round output for word-wise rotational biases.

    Parameters:
        primitive: the primitive to sample.
        input_name: the input whose words are rotated; defaults to the first.
            Other inputs are random but equal inside each pair.
        number_of_samples: discovery pairs.
        word_size: input word size in bits; defaults to the width of word
            units, then to the primitive's ``word_bit_size`` (as for Keccak).
        rotations: left-rotation offsets in ``1..word_size-1``; defaults to all.
        output_word_size: output alignment word size; defaults to
            ``word_size`` and must divide every round output width.
        seed: seed of the :class:`random.Random` input generator; validation
            samples follow the discovery samples in the same stream.
        top: candidates retained per round, ranked by absolute bias.
        validation_samples: independent pairs re-measuring the retained
            candidates; ``0`` skips validation and the decision.
        significance_level: corrected p-value threshold in ``(0, 1)``.
        engine: ``"numpy"`` (``analysis`` extra) or the dependency-free
            ``"scalar"`` reference evaluator.

    Returns:
        A :class:`RotationalDiffusionResult`. Discovery p-values are
        Bonferroni-corrected over the round's rotation/output-bit pairs and
        validation p-values over all retained candidates. A round has a
        distinguisher when one of its candidates passes both corrections and
        validation keeps the bias direction.

    Raises:
        ValueError: for an unknown engine, a missing or non-dividing word
            size, invalid rotations, counts or significance level.

    Applicability:
        Empirical evidence for the rotation of one input only; a missing bias
        is not a proof of rotational resistance.

    EXAMPLES::

        >>> from claasp.primitives import Keccak
        >>> result = rotational_diffusion(
        ...     Keccak(number_of_rounds=1, word_size=4), number_of_samples=32,
        ...     rotations=(1,), top=1, validation_samples=32, engine="scalar",
        ... )
        >>> result.rounds[0].distinguisher_found, result.rounds[0].tested_pairs
        (True, 100)
    """
    if engine not in _ENGINES:
        raise ValueError("engine must be numpy or scalar")
    _check_settings(number_of_samples, validation_samples, top, seed, significance_level)
    if input_name is None:
        input_name = next(iter(primitive.graph.input_arrays))
    width = packed_bit_width(primitive, input_name)
    word_size = _resolve_word_size(primitive, input_name, word_size, width)
    rotation_values = _resolve_rotations(rotations, word_size)
    output_word = word_size if output_word_size is None else output_word_size
    _check_integer("output_word_size", output_word, 2)
    outputs = _round_outputs(primitive)
    counter = _Counter(primitive, outputs, input_name, word_size, output_word, engine)
    if any(item % output_word for item in counter.widths):
        raise ValueError("output_word_size must divide every round output width")
    random = Random(seed)
    discovery = counter.counts(_draw(random, primitive, number_of_samples), rotation_values)
    tested = [len(rotation_values) * width for width in counter.widths]
    ranked = [
        _ranked_candidates(
            number,
            {rotation: discovery[rotation][index] for rotation in rotation_values},
            rotation_values,
            number_of_samples,
            tested[index],
            top,
            output_word,
        )
        for index, (number, _) in enumerate(outputs)
    ]
    decisions: list[bool | None] = [None] * len(ranked)
    if validation_samples:
        used = tuple(dict.fromkeys(candidate.rotation for row in ranked for candidate in row))
        validation = counter.counts(_draw(random, primitive, validation_samples), used)
        ranked = _validated(ranked, validation, validation_samples)
        decisions = [
            any(candidate.qualifies(significance_level) for candidate in row) for row in ranked
        ]
    rounds = tuple(
        RotationalRoundResult(number, tested[index], tuple(row), decisions[index])
        for index, ((number, _), row) in enumerate(zip(outputs, ranked, strict=True))
    )
    method = f"{engine}_paired_evaluation"
    if counter.hybrid:
        method = "numpy_hybrid_paired_evaluation"
    return RotationalDiffusionResult(
        primitive.family_name,
        input_name,
        word_size,
        output_word,
        rotation_values,
        number_of_samples,
        validation_samples,
        seed,
        significance_level,
        rounds,
        method=method,
    )
