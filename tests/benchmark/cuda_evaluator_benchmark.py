"""Benchmark CLAASP CUDA, vectorized, and C APIs on the same host.

Run under a Sage-enabled Python with an NVIDIA GPU and nvcc. The timed CUDA
call includes host array normalization, host/device copies, kernel, and
synchronization. Input generation and compilation are measured separately.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import statistics
import subprocess
import time
from types import ModuleType

import numpy as np
from claasp.cipher_modules import code_generator

from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.saecham_block_cipher import SaechamBlockCipher
from claasp.ciphers.block_ciphers.cham_block_cipher import ChamBlockCipher
from claasp.ciphers.permutations.chacha_permutation import ChachaPermutation


def _command(*args):
    try:
        return subprocess.run(
            args, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _inputs(cipher, n, seed):
    rng = np.random.default_rng(seed)
    return [
        rng.integers(0, 256, size=(bits // 8, n), dtype=np.uint8)
        for bits in cipher.inputs_bit_size
    ]


def benchmark(batch_sizes=(65536, 1048576), repeats=3):
    cases = [
        ("SPECK-32/64", SpeckBlockCipher()),
        ("SIMON-32/64", SimonBlockCipher()),
        ("SAECHAM-64/128", SaechamBlockCipher()),
        ("CHAM-64/128", ChamBlockCipher()),
        ("ChaCha permutation", ChachaPermutation(number_of_rounds=2)),
    ]
    report = {
        "gpu_model": _command(
            "nvidia-smi", "--query-gpu=name", "--format=csv,noheader"
        ),
        "cuda_version": _command("/usr/local/cuda/bin/nvcc", "--version"),
        "claasp_revision": os.environ.get("CLAASP_REVISION")
        or _command("git", "rev-parse", "HEAD"),
        "timing_scope": "API wall time; input generation excluded; CUDA includes host normalization and transfers",
        "cases": [],
    }
    for label, cipher in cases:
        evaluator = cipher.cuda_evaluator(
            cache_dir=os.environ.get("CLAASP_CUDA_BENCH_CACHE")
        )
        cpu_n = 4096 if label.startswith("ChaCha") else 16384
        cpu_input = _inputs(cipher, cpu_n, 123)
        cpu_times = []
        for _ in range(repeats):
            start = time.perf_counter()
            cipher.evaluate_vectorized(cpu_input)
            cpu_times.append(time.perf_counter() - start)
        compiled_numpy = ModuleType("compiled_claasp_vectorized")
        exec(
            code_generator.generate_byte_based_vectorized_python_code_string(cipher),
            compiled_numpy.__dict__,
        )
        cached_numpy_times = []
        for _ in range(repeats):
            start = time.perf_counter()
            compiled_numpy.evaluate(cpu_input, False)
            cached_numpy_times.append(time.perf_counter() - start)
        values = [int.from_bytes(a[:, 0].tobytes(), "big") for a in cpu_input]
        start = time.perf_counter()
        c_result = cipher.evaluate_using_c(values)
        c_seconds = time.perf_counter() - start
        expected = cipher.evaluate_vectorized([a[:, :1] for a in cpu_input])[-1][0]
        assert c_result == int.from_bytes(expected.tobytes(), "big")
        vectorized_rate = cpu_n / statistics.median(cpu_times)
        cached_numpy_rate = cpu_n / statistics.median(cached_numpy_times)
        case = {
            "name": label,
            "cipher_id": cipher.id,
            "compile_seconds": evaluator.compile_seconds,
            "cuda_source_sha256": evaluator.source_sha256,
            "vectorized_batch": cpu_n,
            "vectorized_seconds": cpu_times,
            "vectorized_trials_per_second": vectorized_rate,
            "cached_numpy_seconds": cached_numpy_times,
            "cached_numpy_trials_per_second": cached_numpy_rate,
            "c_single_seconds": c_seconds,
            "c_trials_per_second": 1 / c_seconds,
            "cuda_batches": [],
        }
        for n in batch_sizes:
            arrays = _inputs(cipher, n, 987)
            got = evaluator.evaluate(arrays)
            control = cipher.evaluate_vectorized([a[:, :16] for a in arrays])[-1]
            assert np.array_equal(got[:16], control)
            times = []
            previous_times = []
            for _ in range(repeats):
                start = time.perf_counter()
                evaluator.evaluate(arrays)
                times.append(time.perf_counter() - start)
                start = time.perf_counter()
                previous_output = np.empty((n, evaluator.output_width), dtype=np.uint8)
                pointers = (ctypes.c_void_p * len(arrays))(
                    *(a.ctypes.data for a in arrays)
                )
                status = evaluator._evaluate_inputs(
                    pointers, previous_output.ctypes.data, n
                )
                previous_times.append(time.perf_counter() - start)
                assert status == 0 and np.array_equal(previous_output[:16], control)
            rate = n / statistics.median(times)
            previous_rate = n / statistics.median(previous_times)
            case["cuda_batches"].append(
                {
                    "samples": n,
                    "seconds": times,
                    "trials_per_second": rate,
                    "previous_cuda_seconds": previous_times,
                    "previous_cuda_trials_per_second": previous_rate,
                    "improvement_over_previous_cuda": rate / previous_rate,
                    "speedup_vs_vectorized": rate / vectorized_rate,
                    "speedup_vs_cached_numpy": rate / cached_numpy_rate,
                    "speedup_vs_c_api": rate * c_seconds,
                }
            )
        report["cases"].append(case)
        print(json.dumps(case), flush=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    result = benchmark(repeats=args.repeats)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
