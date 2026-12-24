"""SAND against the designers' published vectors and reference code.

The full-round triples are from Appendix A of Chen et al., *SAND: an AND-RX
Feistel lightweight block cipher supporting S-box-based security evaluations*,
Designs, Codes and Cryptography 90 (2022), https://doi.org/10.1007/s10623-021-00970-9
(open version https://eprint.iacr.org/2021/1560). The scalar oracle below is an
independent transcription of the bitsliced reference code in Appendix B; the
graph instead wires nibble planes and the permutation table explicitly.
"""

import random

import pytest

from claasp import invert_primitive
from claasp.catalogue import catalogue
from claasp.primitives import Sand
from claasp.representations.execution import ScalarExecutionDriver, TransposedBatchExecutionDriver

FULL_ROUND_VECTORS = (
    (64, 0x0F1F2F3F4F5F6F7F, 0x0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFFF, 0x4DE90F3B2B5E706B),
    (
        128,
        0xFFEFDFCFBFAF9F8F7F6F5F4F3F2F1F0F,
        0x1F1E1D1C1B1A19181716151413121110,
        0xF1FBE865BECE10F82A34C6C99D6A7303,
    ),
)


def _round_keys(master, width, rounds):
    mask = (1 << width) - 1
    keys = [(master >> (index * width)) & mask for index in range(128 // width)]
    words = len(keys)
    for round_number in range(words, rounds):
        value = keys[-1]
        for _ in range(3):
            value = ((value >> 4) | (value << (width - 4))) & mask
            nibble = (value >> (width - 8)) & 15
            value ^= (((nibble << 1) | (nibble >> 3)) & 15) << (width - 4)
            value ^= ((nibble << 3) & 15) << (width - 8)
        keys.append(value ^ keys[round_number - words] ^ (round_number - words + 1))
    return keys[:rounds]


def _round_function(x, width):
    mask = (1 << width) - 1
    repeat = sum(1 << i for i in range(0, width, 4))
    a = x ^ ((x >> 3) & (x >> 2) & repeat)
    a ^= (a << 3) & (a << 2) & (repeat << 3)
    b = ((x << 4) | (x >> (width - 4))) & mask
    b ^= (b >> 1) & (b << 1) & (repeat << 2)
    b ^= (b << 1) & (b >> 1) & (repeat << 1)
    combined = a ^ b
    chunk = width // 8
    low = sum(((1 << chunk) - 1) << i for i in range(0, width, 2 * chunk))

    def rotate_left(value, amount):
        return ((value << amount) | (value >> (width - amount))) & mask

    return rotate_left(combined & low, width - chunk) | rotate_left(
        combined & (mask ^ low), 3 * chunk
    )


def _encrypt(plaintext, key, block, rounds):
    width = block // 2
    x, y = plaintext >> width, plaintext & ((1 << width) - 1)
    for round_key in _round_keys(key, width, rounds):
        x, y = y ^ _round_function(x, width) ^ round_key, x
    return (y << width) | x


@pytest.mark.parametrize(("block", "plaintext", "key", "ciphertext"), FULL_ROUND_VECTORS)
def test_published_full_round_vectors_and_inverse(block, plaintext, key, ciphertext):
    primitive = Sand(block_bit_size=block)
    assert _encrypt(plaintext, key, block, primitive.number_of_rounds) == ciphertext
    assert primitive.evaluate(plaintext, key) == ciphertext
    inverse = invert_primitive(primitive).primitive
    assert inverse.evaluate(ciphertext, key) == plaintext


@pytest.mark.parametrize("block", (64, 128))
@pytest.mark.parametrize("rounds", (1, 5))
def test_reduced_rounds_match_reference_code_in_scalar_and_batch(block, rounds):
    primitive = Sand(block_bit_size=block, number_of_rounds=rounds)
    rng = random.Random(20261224 + block + rounds)
    pairs = [(rng.getrandbits(block), rng.getrandbits(128)) for _ in range(3)]
    for plaintext, key in pairs:
        assert primitive.evaluate(plaintext, key) == _encrypt(plaintext, key, block, rounds)
    width = block // 2
    samples = {
        "plaintext": tuple((p >> width, p & ((1 << width) - 1)) for p, _ in pairs),
        "key": tuple(
            tuple((k >> (width * i)) & ((1 << width) - 1) for i in reversed(range(128 // width)))
            for _, k in pairs
        ),
    }
    batch = TransposedBatchExecutionDriver().evaluate(primitive, samples)
    scalar = ScalarExecutionDriver()
    assert batch.outputs == tuple(
        scalar.evaluate(primitive, {name: values[i] for name, values in samples.items()}).output
        for i in range(3)
    )


def test_rounds_publish_keys_states_and_catalogue_record():
    primitive = Sand(number_of_rounds=5)
    assert len(primitive.graph.rounds) == 5
    assert tuple(number for number, _ in primitive.graph.round_output_boundaries) == tuple(range(5))
    assert len(primitive.graph.round_keys) == 5
    record = catalogue.primitive("Sand")
    assert {item.values["block_bit_size"] for item in record.parameter_sets} == {64, 128}


@pytest.mark.parametrize(
    "parameters",
    (
        {"block_bit_size": 32},
        {"block_bit_size": 64.0},
        {"key_bit_size": 64},
        {"number_of_rounds": 0},
        {"number_of_rounds": True},
        {"number_of_rounds": 1.5},
        {"number_of_rounds": 49},
        {"block_bit_size": 128, "number_of_rounds": 55},
    ),
)
def test_rejects_unsupported_parameters(parameters):
    with pytest.raises(ValueError, match="SAND"):
        Sand(**parameters)
