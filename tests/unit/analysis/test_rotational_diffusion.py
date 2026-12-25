"""Word-wise rotational diffusion: alignment, statistics, decisions and validation."""

from io import StringIO
from typing import Any

import pytest

from claasp import PrimitiveBuilder, UnitArrayType
from claasp.analysis import (
    RotationalBitStatistic,
    RotationalCandidate,
    RotationalDiffusionResult,
    RotationalRoundResult,
    rotational_diffusion,
)
from claasp.analysis.rotational_diffusion import _rotate_words
from claasp.components import Constant, Rotate, Xor
from claasp.primitives import Keccak
from claasp.unit_types import Bit, Word


def _toy(*, keyed=False, constant=False, rounds=2):
    """Two 4-bit words; ``x0 <- rotl(x0, 1) ^ x1`` per round, optionally keyed or with a constant.

    The key is shared inside a pair, so a keyed round breaks the rotational relation of both words.
    """
    inputs = {"plaintext": UnitArrayType(Word(4), (2,))}
    if keyed:
        inputs["key"] = UnitArrayType(Word(4), (1,))
    builder = PrimitiveBuilder("rotational_toy", inputs)
    left: Any = builder.input("plaintext")[0]
    right: Any = builder.input("plaintext")[1]
    for _ in range(rounds):
        builder.add_round()
        left = builder.add_component(Xor((builder.add_component(Rotate(left, 1, "left")), right)))
        if keyed:
            left = builder.add_component(Xor((left, builder.input("key"))))
            right = builder.add_component(Xor((right, builder.input("key"))))
        if constant:
            word = UnitArrayType(Word(4), (1,))
            left = builder.add_component(Xor((left, builder.add_component(Constant(word, (1,))))))
        builder.set_round_output(left, right)
    return builder.build((left, right))


def test_rotation_equivariant_map_always_agrees_with_both_engines():
    results = [
        rotational_diffusion(
            _toy(), number_of_samples=16, validation_samples=16, top=2, engine=engine
        )
        for engine in ("numpy", "scalar")
    ]
    numpy_result, scalar_result = results
    assert numpy_result.rounds == scalar_result.rounds
    assert (numpy_result.method, scalar_result.method) == (
        "numpy_paired_evaluation",
        "scalar_paired_evaluation",
    )
    assert numpy_result.round_numbers == (1, 2)
    assert numpy_result.rotations == (1, 2, 3)
    assert numpy_result.word_size == 4
    for item in numpy_result.rounds:
        assert item.tested_pairs == 3 * 8
        assert item.distinguisher_found is True
        assert all(candidate.discovery.disagreement_count == 0 for candidate in item.candidates)
        assert [(c.rotation, c.output_bit) for c in item.candidates] == [(1, 0), (1, 1)]
    assert numpy_result.first_round_without_distinguisher is None
    assert numpy_result.max_absolute_biases == (0.5, 0.5)


def test_keyed_toy_loses_the_relation_and_reports_the_first_failing_round():
    result = rotational_diffusion(
        _toy(keyed=True, rounds=1), number_of_samples=64, rotations=(1,), validation_samples=64
    )
    assert result.rounds[0].distinguisher_found is False
    assert result.first_round_without_distinguisher == 1


def test_constant_gives_a_disagreement_bias_and_validation_keeps_its_direction():
    result = rotational_diffusion(
        _toy(constant=True, rounds=1), number_of_samples=32, rotations=(1,), top=1
    )
    (candidate,) = result.rounds[0].candidates
    assert candidate.discovery.bias == 0.5
    assert candidate.validation is not None
    assert candidate.validation.bias == 0.5
    assert candidate.qualifies(0.01)
    assert candidate.validation.hypotheses == 1


def test_results_are_deterministic_under_the_seed_and_validation_is_optional():
    primitive = Keccak(number_of_rounds=1, word_size=4)
    options: dict[str, Any] = {
        "number_of_samples": 16,
        "rotations": (1,),
        "top": 3,
        "validation_samples": 0,
    }
    first = rotational_diffusion(primitive, seed=5, **options)
    assert first == rotational_diffusion(primitive, seed=5, **options)
    assert first.word_size == 4  # inferred from Keccak's word_bit_size
    assert first.rounds[0].distinguisher_found is None
    assert all(candidate.validation is None for candidate in first.rounds[0].candidates)
    assert first.first_round_without_distinguisher is None
    assert not first.rounds[0].candidates[0].qualifies(0.01)


def test_partner_bits_follow_the_word_rotation():
    assert _rotate_words(0b0001_1000, 8, 4, 1) == 0b0010_0001
    assert _rotate_words(0b0001_1000, 8, 4, 3) == 0b1000_0100
    result = rotational_diffusion(_toy(rounds=1), number_of_samples=4, rotations=(3,), top=8)
    assert {(c.output_bit, c.partner_output_bit) for c in result.rounds[0].candidates} == {
        (bit, bit - bit % 4 + (bit % 4 - 3) % 4) for bit in range(8)
    }


def test_bit_statistics():
    statistic = RotationalBitStatistic(12, 16, 2)
    assert statistic.frequency == 0.75
    assert statistic.bias == 0.25
    assert statistic.z_score == 2.0
    assert statistic.corrected_p_value == pytest.approx(2 * statistic.p_value)
    low, high = statistic.confidence_interval
    assert low < 0.75 < high
    assert RotationalBitStatistic(8, 16, 10**9).corrected_p_value == 1.0
    with pytest.raises(ValueError, match="positive"):
        RotationalBitStatistic(0, 0, 1)
    with pytest.raises(ValueError, match="between zero"):
        RotationalBitStatistic(17, 16, 1)


def test_candidate_direction_must_be_preserved():
    discovery = RotationalBitStatistic(0, 64, 1)
    flipped = RotationalCandidate(1, 1, 0, 1, discovery, RotationalBitStatistic(64, 64, 1))
    assert not flipped.qualifies(0.01)
    assert RotationalRoundResult(1, 4, (flipped,), False).best is flipped


@pytest.mark.parametrize(
    "options,match",
    [
        ({"engine": "fast"}, "engine"),
        ({"word_size": 3}, "divide"),
        ({"word_size": 1}, "word_size"),
        ({"rotations": ()}, "rotations"),
        ({"rotations": (4,)}, "rotations"),
        ({"rotations": (True,)}, "rotations"),
        ({"output_word_size": 3}, "every round output"),
        ({"number_of_samples": 0}, "number_of_samples"),
        ({"validation_samples": -1}, "validation_samples"),
        ({"top": 0}, "top"),
        ({"seed": 1.5}, "seed"),
        ({"significance_level": 1.0}, "significance_level"),
        ({"significance_level": float("nan")}, "significance_level"),
        ({"significance_level": float("inf")}, "significance_level"),
        ({"significance_level": 0}, "significance_level"),
        ({"significance_level": -0.5}, "significance_level"),
        ({"significance_level": True}, "significance_level"),
        ({"significance_level": False}, "significance_level"),
    ],
)
def test_invalid_arguments_are_rejected(options, match):
    primitive = _toy(rounds=1)
    number_of_samples = options.pop("number_of_samples", 2)
    with pytest.raises(ValueError, match=match):
        rotational_diffusion(primitive, number_of_samples=number_of_samples, **options)


def test_bit_inputs_need_a_word_size():
    builder = PrimitiveBuilder("bits", {"plaintext": UnitArrayType(Bit(), (4,))})
    builder.add_round()
    primitive = builder.build(builder.input("plaintext"))
    with pytest.raises(ValueError, match="word_size is required"):
        rotational_diffusion(primitive)


def test_terminal_report_and_facade():
    result = _toy(rounds=1).analysis.rotational_diffusion(
        number_of_samples=8, rotations=(1,), top=1, validation_samples=8
    )
    assert isinstance(result, RotationalDiffusionResult)
    output = StringIO()
    result.to_terminal(details=True, file=output)
    text = output.getvalue()
    assert "Rotational diffusion" in text
    assert "Rotational candidates — round 1" in text
    empty = RotationalDiffusionResult(
        "toy", "state", 4, 4, (1,), 8, 0, 0, 0.01, (RotationalRoundResult(1, 4, (), None),)
    )
    output = StringIO()
    empty.to_terminal(details=True, file=output)
    assert empty.max_absolute_biases == (0.0,)
    assert "—" in output.getvalue()
