"""Batched NumPy reference counter for external boomerang quartets."""

import time

import numpy as np


class NumpyBoomerangCounter:
    """Measure the same full and nondegenerate events as the CUDA counter.

    NumPy's PCG64 stream is reproducible for a fixed seed and batch size. It
    differs from the CUDA counter's SplitMix64 stream, so sampled hit counts
    need not agree even though the tested quartet event is identical.
    """

    def __init__(self, cipher, *, batch_size=1 << 14):
        if not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("batch_size must be positive")
        if cipher.inputs.count("plaintext") != 1 or any(
            width % 8 for width in cipher.inputs_bit_size + [cipher.output_bit_size]
        ):
            raise ValueError("NumPy boomerang counting requires byte-aligned plaintext and inputs")
        self.cipher = cipher
        self.inverse = cipher.cipher_inverse()
        self.width = cipher.inputs_bit_size[cipher.inputs.index("plaintext")]
        if self.width != cipher.output_bit_size:
            raise ValueError("Plaintext and output widths must match")
        self.batch_size = batch_size
        self.parameters = set(cipher.inputs) - {"plaintext"}
        (self.inverse_data,) = set(self.inverse.inputs) - self.parameters

    def count(self, delta, nabla, trials, seed=0, fixed_parameters=None):
        if not 0 < delta < 1 << self.width or not 0 < nabla < 1 << self.width:
            raise ValueError("Require nonzero differences within the block width")
        if not isinstance(trials, int) or not 0 < trials < 1 << 64:
            raise ValueError("Require trials in the uint64 range")
        if not isinstance(seed, int) or not 0 <= seed < 1 << 64:
            raise ValueError("Require seed in the uint64 range")
        fixed = {} if fixed_parameters is None else dict(fixed_parameters)
        widths = dict(zip(self.cipher.inputs, self.cipher.inputs_bit_size))
        if any(name not in self.parameters or not isinstance(value, int)
               or not 0 <= value < 1 << widths[name] for name, value in fixed.items()):
            raise ValueError("Invalid fixed parameter")

        rng = np.random.default_rng(seed)
        alpha = np.frombuffer(delta.to_bytes(self.width // 8, "big"), dtype=np.uint8)[:, None]
        beta = np.frombuffer(nabla.to_bytes(self.width // 8, "big"), dtype=np.uint8)[:, None]
        full_hits = nondegenerate_hits = 0
        witness = None
        started = time.perf_counter()
        for offset in range(0, trials, self.batch_size):
            size = min(self.batch_size, trials - offset)
            inputs = {}
            for name, width in zip(self.cipher.inputs, self.cipher.inputs_bit_size):
                if name in fixed:
                    value = np.frombuffer(fixed[name].to_bytes(width // 8, "big"), dtype=np.uint8)
                    inputs[name] = np.broadcast_to(value[:, None], (width // 8, size))
                else:
                    inputs[name] = rng.integers(0, 256, (width // 8, size), dtype=np.uint8)
            first = inputs["plaintext"]
            second = first ^ alpha
            forward = self.cipher.evaluate_vectorized
            first_ciphertext = forward([inputs[name] for name in self.cipher.inputs])[0].T
            second_ciphertext = forward([
                second if name == "plaintext" else inputs[name]
                for name in self.cipher.inputs
            ])[0].T
            crossed_first = first_ciphertext ^ beta
            crossed_second = second_ciphertext ^ beta
            inverse = self.inverse.evaluate_vectorized
            returned_first = inverse([
                crossed_first if name == self.inverse_data else inputs[name]
                for name in self.inverse.inputs
            ])[0].T
            returned_second = inverse([
                crossed_second if name == self.inverse_data else inputs[name]
                for name in self.inverse.inputs
            ])[0].T
            full = np.all((returned_first ^ returned_second) == alpha, axis=0)
            nondegenerate = (full & np.any(returned_first != first, axis=0)
                             & np.any(returned_first != second, axis=0))
            full_hits += int(np.count_nonzero(full))
            nondegenerate_hits += int(np.count_nonzero(nondegenerate))
            if witness is None and np.any(nondegenerate):
                i = int(np.flatnonzero(nondegenerate)[0])
                to_hex = lambda value: hex(int.from_bytes(value[:, i].tobytes(), "big"))
                witness = {
                    "index": offset + i,
                    "plaintexts": list(map(to_hex, (first, second, returned_first, returned_second))),
                    "ciphertexts": list(map(to_hex, (
                        first_ciphertext, second_ciphertext, crossed_first, crossed_second,
                    ))),
                    "parameters": {name: to_hex(inputs[name]) for name in self.parameters},
                }
        return {
            "cipher": self.cipher.id, "trials": trials, "seed": seed,
            "exhaustive": False,
            "fixed_parameters": {name: hex(value) for name, value in fixed.items()},
            "full_hits": full_hits, "nondegenerate_hits": nondegenerate_hits,
            "returning_hits": full_hits - nondegenerate_hits,
            "witness": witness,
            "sampling_seconds": time.perf_counter() - started,
            "compiler": {"backend": "numpy", "compile_seconds": 0.0,
                         "batch_size": self.batch_size, "sampling_rng": "NumPy PCG64"},
        }
