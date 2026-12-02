"""Measure sustained CUDA evaluation with and without reused device buffers.

Run on a CUDA host, for example:
python tests/benchmark/cuda_evaluator_long_run.py --output long_run.json

Each path evaluates ``trials`` samples of each primitive using repeated batches.
Input generation, compilation, and the correctness control are outside timing.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import time

import numpy as np

from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.saecham_block_cipher import SaechamBlockCipher
from claasp.ciphers.block_ciphers.cham_block_cipher import ChamBlockCipher
from claasp.ciphers.permutations.chacha_permutation import ChachaPermutation


CASES = [
    ("SPECK-32/64", SpeckBlockCipher),
    ("SIMON-32/64", SimonBlockCipher),
    ("SAECHAM-64/128", SaechamBlockCipher),
    ("CHAM-64/128", ChamBlockCipher),
    ("ChaCha permutation", lambda: ChachaPermutation(number_of_rounds=2)),
]


def _command(*args):
    try:
        return subprocess.run(
            args, check=True, capture_output=True, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def benchmark(trials=1 << 30, batch_size=1 << 20, segments=8):
    if (
        trials <= 0
        or batch_size <= 0
        or segments <= 0
        or trials % (batch_size * segments)
    ):
        raise ValueError("trials must be a positive multiple of batch_size * segments")
    calls_per_segment = trials // (batch_size * segments)
    report = {
        "gpu_model": _command(
            "nvidia-smi", "--query-gpu=name", "--format=csv,noheader"
        ),
        "cuda_version": _command("/usr/local/cuda/bin/nvcc", "--version"),
        "claasp_revision": os.environ.get("CLAASP_REVISION")
        or _command("git", "rev-parse", "HEAD"),
        "trials_per_mode": trials,
        "batch_size": batch_size,
        "segments": segments,
        "timing_scope": "API wall time; input generation, compilation and control excluded",
        "cases": [],
    }
    for label, factory in CASES:
        cipher = factory()
        rng = np.random.default_rng(42)
        arrays = [
            rng.integers(0, 256, size=(width // 8, batch_size), dtype=np.uint8)
            for width in cipher.inputs_bit_size
        ]
        evaluator = cipher.cuda_evaluator()
        actual = evaluator._evaluate_inputs_reuse
        output = evaluator.evaluate(arrays)
        control = cipher.evaluate_vectorized([a[:, :16] for a in arrays])[-1]
        assert np.array_equal(output[:16], control)
        elapsed = {"reuse": 0.0, "direct": 0.0}
        try:
            for segment in range(segments):
                order = ("reuse", "direct") if segment % 2 == 0 else ("direct", "reuse")
                for mode in order:
                    if mode == "direct":
                        evaluator._evaluate_inputs_reuse = (
                            lambda _context, pointers, out, n: (
                                evaluator._evaluate_inputs(pointers, out, n)
                            )
                        )
                    else:
                        evaluator._evaluate_inputs_reuse = actual
                    start = time.perf_counter()
                    for _ in range(calls_per_segment):
                        evaluator.evaluate(arrays)
                    elapsed[mode] += time.perf_counter() - start
        finally:
            evaluator._evaluate_inputs_reuse = actual
        row = {
            "name": label,
            "cipher_id": cipher.id,
            "cuda_source_sha256": evaluator.source_sha256,
            "compile_seconds": evaluator.compile_seconds,
            "seconds": elapsed,
            "trials_per_second": {
                mode: trials / value for mode, value in elapsed.items()
            },
            "speedup_reuse_vs_direct": elapsed["direct"] / elapsed["reuse"],
        }
        report["cases"].append(row)
        print(json.dumps(row), flush=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=1 << 30)
    parser.add_argument("--batch-size", type=int, default=1 << 20)
    parser.add_argument("--segments", type=int, default=8)
    args = parser.parse_args()
    result = benchmark(args.trials, args.batch_size, args.segments)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
