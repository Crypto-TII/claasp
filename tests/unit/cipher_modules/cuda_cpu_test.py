"""CPU-side checks for the optional CUDA interface and generated graphs."""

import ctypes
from pathlib import Path
import subprocess

import numpy as np
import pytest

import claasp.cipher_modules.cuda_evaluator as evaluator_module
import claasp.cipher_modules.models.cuda_boomerang_counter as counter_module
import claasp.cipher_modules.models.cuda_quartet_kernel as quartet_module
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher


class _Function:
    def __init__(self, callback):
        self.callback = callback

    def __call__(self, *args):
        return self.callback(*args)


def _compile_stub(command, **_kwargs):
    Path(command[-1]).write_bytes(b"mock CUDA library")
    return subprocess.CompletedProcess(command, 0, "", "")


def test_generated_quartet_source_and_reproducible_sampling():
    cipher = SpeckBlockCipher(number_of_rounds=2)
    source = quartet_module.generate_quartet_source(cipher, cipher.cipher_inverse())
    assert "forward_one" in source
    assert "backward_one" in source
    assert "count_kernel" in source
    assert "next_random" in source

    mask = bytes([0] * 4 + [1] * 8)
    values = bytes.fromhex("000000001918111009080100")
    first = quartet_module.sample_row(12, 0, mask, values)
    assert first == quartet_module.sample_row(12, 0, mask, values)
    assert first != quartet_module.sample_row(12, 1, mask, values)
    assert first[4:] == values[4:]


def test_evaluator_python_contract_without_cuda(monkeypatch, tmp_path):
    class Library:
        status = 0

        def __init__(self):
            self.evaluate_batch = _Function(lambda *_args: 0)
            self.evaluate_inputs = _Function(lambda *_args: 0)
            self.create_evaluator_context = _Function(lambda: 1)
            self.destroy_evaluator_context = _Function(lambda *_args: None)
            self.evaluate_inputs_reuse = _Function(self.evaluate)

        def evaluate(self, _context, _inputs, output, samples):
            ctypes.memset(output, 0, 4 * samples)
            return self.status

    library = Library()
    monkeypatch.setattr(evaluator_module, "cuda_architecture", lambda: "sm_75")
    monkeypatch.setattr(evaluator_module.subprocess, "run", _compile_stub)
    monkeypatch.setattr(evaluator_module.ctypes, "CDLL", lambda _path: library)
    cipher = SpeckBlockCipher(number_of_rounds=2)
    evaluator = cipher.cuda_evaluator(cache_dir=tmp_path)
    assert cipher.cuda_evaluator(cache_dir=tmp_path) is evaluator
    assert evaluator.compile_seconds >= 0
    assert evaluator.source_sha256

    plaintexts = np.arange(40, dtype=np.uint8).reshape(4, 10)[:, ::2]
    keys = np.zeros((8, 5), dtype=np.uint8)
    result = evaluator.evaluate([plaintexts, keys])
    assert result.shape == (5, 4)
    assert not result.any()
    assert evaluator.last_evaluation_seconds >= 0
    assert evaluator.evaluate([plaintexts[:, :0], keys[:, :0]]).shape == (0, 4)
    with pytest.raises(ValueError, match="one input matrix"):
        evaluator.evaluate([plaintexts])
    with pytest.raises(ValueError, match="shape"):
        evaluator.evaluate([plaintexts[0], keys])
    with pytest.raises(ValueError, match="batch sizes"):
        evaluator.evaluate([plaintexts, keys[:, :4]])
    library.status = 17
    with pytest.raises(RuntimeError, match="CUDA runtime error 17"):
        evaluator.evaluate([plaintexts, keys])
    inverse = cipher.cuda_evaluator(inverse=True, cache_dir=tmp_path)
    assert inverse is not evaluator


def test_quartet_packing_and_error_without_cuda(monkeypatch, tmp_path):
    class Library:
        status = 0

        def __init__(self):
            self.count_quartets = _Function(self.count)

        def count(
            self, _trials, _seed, _batch_size, mask, values, delta, nabla, counts
        ):
            assert bytes(delta.raw[:4]) == bytes.fromhex("00000001")
            assert bytes(nabla.raw[:4]) == bytes.fromhex("00000002")
            counts[0], counts[1], counts[2] = 3, 1, 7
            return self.status

    library = Library()
    monkeypatch.setattr(quartet_module, "cuda_architecture", lambda: "sm_75")
    monkeypatch.setattr(quartet_module.subprocess, "run", _compile_stub)
    monkeypatch.setattr(quartet_module.ctypes, "CDLL", lambda _path: library)
    cipher = SpeckBlockCipher(number_of_rounds=2)
    kernel = quartet_module.CudaQuartetKernel(
        cipher, cipher.cipher_inverse(), cache_dir=tmp_path
    )
    assert kernel.compile_seconds >= 0
    assert kernel.source_sha256
    counts, mask, values = kernel.count(1, 2, 17, 12, {"key": 0x1918111009080100}, 16)
    assert counts == (3, 1, 7)
    assert mask == bytes([0] * 4 + [1] * 8)
    assert values[4:] == bytes.fromhex("1918111009080100")
    assert kernel.last_count_seconds >= 0
    library.status = 3
    with pytest.raises(RuntimeError, match="CUDA quartet runtime error 3"):
        kernel.count(1, 2, 17, 12, {}, 16)


def test_counter_replays_positive_witness_without_cuda(monkeypatch):
    class Kernel:
        compile_seconds = 0.25
        source_sha256 = "mock-source"

        def __init__(self, _cipher, _inverse):
            pass

        def count(self, _delta, _nabla, _trials, _seed, _fixed, _batch_size):
            return (1, 1, 0), bytes(12), bytes(12)

    monkeypatch.setattr(quartet_module, "CudaQuartetKernel", Kernel)
    monkeypatch.setattr(counter_module, "_device_info", lambda: ("test GPU", "12.1"))
    counter = counter_module.CudaBoomerangCounter(
        SpeckBlockCipher(number_of_rounds=2), batch_size=32
    )
    result = counter.count(1, 1, 257, seed=12)
    assert result["full_hits"] == result["nondegenerate_hits"] == 1
    assert result["returning_hits"] == 0
    assert result["witness"]["index"] == 0
    assert result["witness"]["plaintexts"] == [
        "0x357eec9",
        "0x357eec8",
        "0xef4efed1",
        "0xef4efed0",
    ]
    assert result["compiler"]["gpu_model"] == "test GPU"
    with pytest.raises(ValueError, match="nonzero differences"):
        counter.count(0, 1, 1)
    with pytest.raises(ValueError, match="CUDA uint64 range"):
        counter.count(1, 1, 0)
    with pytest.raises(ValueError, match="Invalid fixed parameter"):
        counter.count(1, 1, 1, fixed_parameters={"plaintext": 0})
