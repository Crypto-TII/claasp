"""Batched CUDA boomerang counting through a CLAASP cipher and inverse graph."""

import os
import subprocess
import time


def _device_info():
    try:
        rows = [
            line.split(", ")
            for line in subprocess.run(
                ["nvidia-smi", "--query-gpu=index,uuid,name", "--format=csv,noheader"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.splitlines()
        ]
        visible = os.environ.get("CUDA_VISIBLE_DEVICES", "").split(",")[0]
        selected = next(
            (row for row in rows if visible and visible in row[:2]), rows[0]
        )
        gpu = selected[2]
    except (OSError, IndexError, subprocess.CalledProcessError):
        gpu = "unknown"
    try:
        version = (
            subprocess.run(
                ["/usr/local/cuda/bin/nvcc", "--version"],
                capture_output=True,
                text=True,
                check=True,
            )
            .stdout.split("release ", 1)[1]
            .split(",", 1)[0]
        )
    except (OSError, IndexError, subprocess.CalledProcessError):
        version = "unknown"
    return gpu, version


class CudaBoomerangCounter:
    """Count boomerang quartets with one fused kernel per sample.

    Sampling uses SplitMix64 independently for each trial index. The first
    positive witness is independently replayed through CLAASP's C evaluator.
    """

    def __init__(self, cipher, *, batch_size=1 << 20):
        from claasp.cipher_modules.models.cuda_quartet_kernel import CudaQuartetKernel

        if batch_size < 1 or batch_size > 2**31 - 1:
            raise ValueError("batch_size must fit a positive CUDA int")
        self.cipher = cipher
        self.batch_size = batch_size
        self.inverse_graph = cipher.cipher_inverse()
        self.kernel = CudaQuartetKernel(cipher, self.inverse_graph)
        self.width = cipher.output_bit_size
        self.gpu_model, self.cuda_version = _device_info()
        self.metadata = {
            "backend": "cuda",
            "quartet_compile_seconds": self.kernel.compile_seconds,
            "gpu_model": self.gpu_model,
            "cuda_version": self.cuda_version,
            "batch_size": batch_size,
            "sampling_rng": "SplitMix64 per trial index",
            "cuda_source_sha256": self.kernel.source_sha256,
        }

    def _verify_witness(
        self, index, seed, fixed, fixed_mask, fixed_values, delta, nabla
    ):
        from claasp.cipher_modules.models.cuda_quartet_kernel import sample_row

        sample = sample_row(seed, index, fixed_mask, fixed_values)
        named = {}
        cursor = 0
        for name, width in zip(self.cipher.inputs, self.cipher.inputs_bit_size):
            size = width // 8
            named[name] = int.from_bytes(sample[cursor : cursor + size], "big")
            cursor += size
        p0 = named["plaintext"]
        p1 = p0 ^ delta

        def forward(plaintext):
            return self.cipher.evaluate_using_c(
                [
                    plaintext if name == "plaintext" else named[name]
                    for name in self.cipher.inputs
                ]
            )

        c0, c1 = forward(p0), forward(p1)
        c2, c3 = c0 ^ nabla, c1 ^ nabla
        inverse_inputs = {}
        for name in self.inverse_graph.inputs:
            if name in named:
                inverse_inputs[name] = named[name]
            else:
                inverse_inputs[name] = c2
        p2 = self.inverse_graph.evaluate_using_c(
            [inverse_inputs[name] for name in self.inverse_graph.inputs]
        )
        for name in self.inverse_graph.inputs:
            if name not in named:
                inverse_inputs[name] = c3
        p3 = self.inverse_graph.evaluate_using_c(
            [inverse_inputs[name] for name in self.inverse_graph.inputs]
        )
        if forward(p2) != c2 or forward(p3) != c3 or p2 ^ p3 != delta or p3 == p0:
            raise AssertionError(
                "CUDA quartet witness failed independent CLAASP evaluation"
            )
        return {
            "index": index,
            "plaintexts": list(map(hex, (p0, p1, p2, p3))),
            "ciphertexts": list(map(hex, (c0, c1, c2, c3))),
            "parameters": {
                name: hex(value) for name, value in named.items() if name != "plaintext"
            },
        }

    def count(self, delta, nabla, trials, seed=0, fixed_parameters=None):
        if not 0 < delta < 1 << self.width or not 0 < nabla < 1 << self.width:
            raise ValueError("Require nonzero differences within the block width")
        if not isinstance(trials, int) or not 0 < trials < 1 << 64:
            raise ValueError("Require trials in the CUDA uint64 range")
        if not isinstance(seed, int) or not 0 <= seed < 1 << 64:
            raise ValueError("Require seed in the CUDA uint64 range")
        fixed = {} if fixed_parameters is None else dict(fixed_parameters)
        widths = dict(zip(self.cipher.inputs, self.cipher.inputs_bit_size))
        for name, value in fixed.items():
            if (
                name == "plaintext"
                or name not in widths
                or not isinstance(value, int)
                or not 0 <= value < 1 << widths[name]
            ):
                raise ValueError(f"Invalid fixed parameter {name}")
        start = time.perf_counter()
        (full, nd, index), mask, values = self.kernel.count(
            delta, nabla, trials, seed, fixed, self.batch_size
        )
        sampling_seconds = time.perf_counter() - start
        witness = (
            self._verify_witness(index, seed, fixed, mask, values, delta, nabla)
            if nd
            else None
        )
        return {
            "cipher": self.cipher.id,
            "trials": trials,
            "seed": seed,
            "exhaustive": False,
            "fixed_parameters": {name: hex(value) for name, value in fixed.items()},
            "full_hits": full,
            "nondegenerate_hits": nd,
            "returning_hits": full - nd,
            "witness": witness,
            "sampling_seconds": sampling_seconds,
            "compiler": self.metadata,
        }
