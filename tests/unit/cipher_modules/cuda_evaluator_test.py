"""CUDA graph evaluator regression checks (run on a CUDA host)."""

import os

import numpy as np
import pytest

from claasp.cipher_modules.cuda_evaluator import generate_cuda_source
from claasp.ciphers.block_ciphers.cham_block_cipher import ChamBlockCipher
from claasp.ciphers.block_ciphers.saecham_block_cipher import SaechamBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.permutations.chacha_permutation import ChachaPermutation


CASES = [
    lambda: SpeckBlockCipher(number_of_rounds=2),
    lambda: SpeckBlockCipher(),
    lambda: SimonBlockCipher(number_of_rounds=2),
    lambda: SimonBlockCipher(),
    lambda: ChamBlockCipher(number_of_rounds=4),
    lambda: ChamBlockCipher(),
    lambda: SaechamBlockCipher(number_of_rounds=4),
    lambda: SaechamBlockCipher(),
    lambda: ChachaPermutation(number_of_rounds=2),
]


def _matrices(values, widths):
    return [
        np.stack(
            [
                np.frombuffer(row[j].to_bytes(width // 8, "big"), dtype=np.uint8)
                for row in values
            ],
            axis=1,
        )
        for j, width in enumerate(widths)
    ]


def _require_cuda():
    if not os.path.exists("/dev/nvidiactl") or not os.path.exists(
        "/usr/local/cuda/bin/nvcc"
    ):
        pytest.skip("CUDA device and nvcc required")


@pytest.mark.parametrize("make_cipher", CASES)
def test_source_generation(make_cipher):
    cipher = make_cipher()
    source = generate_cuda_source(cipher)
    assert "evaluate_kernel" in source
    assert "evaluate_batch" in source


@pytest.mark.parametrize("make_cipher", CASES)
def test_cuda_matches_existing_evaluators(make_cipher):
    _require_cuda()
    cipher = make_cipher()
    rng = np.random.default_rng(20261202)
    values = []
    for i in range(129):
        values.append(
            [
                0
                if i == 0
                else (1 << width) - 1
                if i == 1
                else int.from_bytes(rng.bytes(width // 8), "big")
                for width in cipher.inputs_bit_size
            ]
        )
    matrices = _matrices(values, cipher.inputs_bit_size)
    expected = cipher.evaluate_vectorized(matrices)[-1]
    evaluator = cipher.cuda_evaluator()
    actual = evaluator.evaluate(matrices)
    assert np.array_equal(actual, expected)
    assert cipher.cuda_evaluator() is evaluator
    assert evaluator.compile_seconds >= 0
    assert evaluator.last_evaluation_seconds >= 0
    for i in (0, 1, 2, 128):
        value = int.from_bytes(actual[i].tobytes(), "big")
        assert value == cipher.evaluate_using_c(values[i])
        try:
            scalar = cipher.evaluate(values[i])
        except TypeError as error:
            if "bitstring" not in str(error):
                raise
        else:
            assert value == scalar


def test_reused_buffers_across_batch_sizes():
    _require_cuda()
    cipher = SpeckBlockCipher(number_of_rounds=4)
    evaluator = cipher.cuda_evaluator()
    rng = np.random.default_rng(413)
    for count in (1, 257, 17, 1024, 0, 33):
        matrices = [
            rng.integers(0, 256, size=(width // 8, count), dtype=np.uint8)
            for width in cipher.inputs_bit_size
        ]
        actual = evaluator.evaluate(matrices)
        if count:
            expected = cipher.evaluate_vectorized(matrices)[-1]
            assert np.array_equal(actual, expected)
        else:
            assert actual.shape == (0, cipher.output_bit_size // 8)


@pytest.mark.parametrize(
    "make_cipher",
    [
        lambda: SpeckBlockCipher(number_of_rounds=4),
        lambda: SimonBlockCipher(number_of_rounds=4),
        lambda: ChamBlockCipher(number_of_rounds=4),
        lambda: SaechamBlockCipher(number_of_rounds=4),
    ],
)
def test_inverse_matches_claasp(make_cipher):
    _require_cuda()
    cipher = make_cipher()
    try:
        inverse = cipher.cipher_inverse()
    except (ValueError, NotImplementedError):
        pytest.skip("CLAASP has no valid inverse graph")
    rng = np.random.default_rng(21)
    inputs = [
        [
            int.from_bytes(rng.bytes(width // 8), "big")
            for width in cipher.inputs_bit_size
        ]
        for _ in range(33)
    ]
    ciphertexts = cipher.evaluate_vectorized(_matrices(inputs, cipher.inputs_bit_size))[
        -1
    ]
    inverse_inputs = []
    for row, output_bytes in zip(inputs, ciphertexts):
        output = int.from_bytes(output_bytes.tobytes(), "big")
        named = dict(zip(cipher.inputs, row))
        inverse_inputs.append([named.get(name, output) for name in inverse.inputs])
    matrices = _matrices(inverse_inputs, inverse.inputs_bit_size)
    actual = cipher.cuda_evaluator(inverse=True).evaluate(matrices)
    for row, output in zip(inputs, actual):
        assert (
            int.from_bytes(output.tobytes(), "big")
            == row[cipher.inputs.index("plaintext")]
        )


def test_official_vectors():
    _require_cuda()
    vectors = [
        (SpeckBlockCipher(), [0x6574694C, 0x1918111009080100], 0xA86842F2),
        (SimonBlockCipher(), [0x65656877, 0x1918111009080100], 0xC69BE9BB),
        (
            ChamBlockCipher(),
            [0x010003020504070609080B0A0D0C0F0E, 0x1100332255447766],
            0x65791204123FE5A9,
        ),
        (
            SaechamBlockCipher(),
            [0x010003020504070609080B0A0D0C0F0E, 0x1100332255447766],
            0xFE475393E6BA01F1,
        ),
        (
            ChachaPermutation(number_of_rounds=20, round_mode="single"),
            [
                int(
                    "617078653320646e79622d326b20657403020100070605040b0a09080f0e0d0c"
                    "13121110171615141b1a19181f1e1d1c00000001090000004a00000000000000",
                    16,
                )
            ],
            int(
                "837778abe238d763a67ae21e5950bb2fc4f2d0c7fc62bb2f8fa018fc3f5ec7"
                "b7335271c2f29489f3eabda8fc82e46ebdd19c12b4b04e16de9e83d0cb4e3c50a2",
                16,
            ),
        ),
    ]
    for cipher, row, expected in vectors:
        output = cipher.evaluate_using_cuda(_matrices([row], cipher.inputs_bit_size))
        assert int.from_bytes(output[0].tobytes(), "big") == expected


def test_cuda_quartet_count_and_witness():
    _require_cuda()
    from claasp.cipher_modules.models.cuda_boomerang_counter import CudaBoomerangCounter
    from claasp.cipher_modules.models.cuda_quartet_kernel import sample_row

    cipher = SpeckBlockCipher(number_of_rounds=2)
    counter = CudaBoomerangCounter(cipher)
    seed, trials, delta, nabla = 12, 257, 1, 1
    result = counter.count(delta, nabla, trials=trials, seed=seed)
    rows = [sample_row(seed, i, bytes(12), bytes(12)) for i in range(trials)]
    plaintexts = np.stack(
        [np.frombuffer(row[:4], dtype=np.uint8) for row in rows], axis=1
    )
    keys = np.stack([np.frombuffer(row[4:], dtype=np.uint8) for row in rows], axis=1)
    paired = plaintexts.copy()
    paired[-1] ^= 1
    c0 = np.asarray(cipher.evaluate_vectorized([plaintexts, keys])[-1], dtype=np.uint8)
    c1 = np.asarray(cipher.evaluate_vectorized([paired, keys])[-1], dtype=np.uint8)
    inverse = cipher.cipher_inverse()
    inv0, inv1 = c0.T.copy(), c1.T.copy()
    inv0[-1] ^= 1
    inv1[-1] ^= 1
    p2 = np.asarray(inverse.evaluate_vectorized([inv0, keys])[-1], dtype=np.uint8)
    p3 = np.asarray(inverse.evaluate_vectorized([inv1, keys])[-1], dtype=np.uint8)
    full = np.all(
        np.bitwise_xor(p2, p3) == np.array([0, 0, 0, 1], dtype=np.uint8), axis=1
    )
    nondegenerate = full & np.any(p3 != plaintexts.T, axis=1)
    assert result["full_hits"] == int(full.sum())
    assert result["nondegenerate_hits"] == int(nondegenerate.sum())
    assert result["witness"] is not None
