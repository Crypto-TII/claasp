# CUDA graph evaluator

`Cipher.cuda_evaluator()` compiles a supported CLAASP cipher graph into one CUDA kernel and caches the shared library by a SHA-256 hash of the generated source. The method returns a reusable `CudaEvaluator` object. `Cipher.evaluate_using_cuda(inputs)` uses the cached object on that cipher instance. Passing `inverse=True` compiles the graph returned by `cipher_inverse()`; CLAASP must be able to construct a valid inverse graph.

```python
import numpy as np
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher

cipher = SpeckBlockCipher(number_of_rounds=22)
evaluator = cipher.cuda_evaluator()
plaintexts = np.zeros((4, 1000000), dtype=np.uint8)
keys = np.zeros((8, 1000000), dtype=np.uint8)
outputs = evaluator.evaluate([plaintexts, keys])
print(evaluator.compile_seconds, evaluator.last_evaluation_seconds)
```

Inputs are in `cipher.inputs` order (or `cipher.cipher_inverse().inputs` order when `inverse=True`). Each is a `uint8` matrix of shape `(input_bytes, samples)`, with the most significant byte in row zero, as in `evaluate_vectorized`. Outputs have shape `(samples, output_bytes)` and the same byte order. The evaluator allocates GPU buffers on the first batch and reuses them for subsequent batches, growing them as needed. Each call includes host array normalization, direct copies of each input matrix, kernel execution, and synchronization. Compilation is reported separately. The shared library cache defaults to the system temporary directory under `claasp_cuda_cache`; pass `cache_dir` to choose another location.

Supported word operations are modular addition and subtraction, XOR, AND, OR, NOT, constant rotation, and constant shift. Constants and intermediate/output wiring are supported. Word operations are limited to 64 bits, and cipher input and output widths must be byte aligned. Unsupported graph components fail before compilation with a `NotImplementedError` naming the component. CUDA is optional for normal CLAASP use. The default compiler is `/usr/local/cuda/bin/nvcc`, and the default host compiler is `/usr/bin/g++`; override with `CLAASP_NVCC` and `CLAASP_CUDA_HOST_COMPILER`. The compiler selects the visible GPU's compute capability; `CLAASP_CUDA_ARCH` overrides it.

## Boomerang counting

`CudaBoomerangCounter(cipher).count(delta, nabla, trials, seed, fixed_parameters)` generates trials and evaluates the four quartet branches in one fused kernel built from the forward and inverse graphs. It reports full, nondegenerate, and returning quartet counts. The first positive nondegenerate witness is checked by CLAASP's independent C evaluator. SplitMix64 sampling is reproducible from the recorded seed and trial index; fixed non-plaintext inputs are broadcast to every trial.

The counter result includes the cipher identifier, seed, fixed parameters, trial and hit counts, elapsed sampling time, GPU model, CUDA version, compiler time, and the independently verified witness when one is found. Callers can record their experiment configuration alongside this result.

## Model measurement interface

`MznHadipourBoomerangModel.measure_boomerang_differential` selects the evaluator without requiring callers to construct a counter. NumPy is the default; `evaluator="cuda"` calls `CudaBoomerangCounter`, while `evaluator="native"` selects the existing C++ sampler. A model instance reuses its counter for subsequent calls with the same evaluator and batch size.

```python
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.cipher_modules.models.cp.mzn_models.mzn_hadipour_boomerang_model import MznHadipourBoomerangModel

cipher = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=4)
model = MznHadipourBoomerangModel(cipher, {
    "top_part_number_of_rounds": 2,
    "middle_part_number_of_rounds": 1,
    "bottom_part_number_of_rounds": 1,
})
result = model.measure_boomerang_differential(
    input_pair_difference=1,
    output_cross_pair_difference=1,
    trials=1 << 30,
    seed=7,
    fixed_key=0,
    evaluator="cuda",
)
print(result["differential"], result["sampling_seconds"])
```

Omit `fixed_key` to sample a fresh uniform master key per trial of a block cipher. Keyless permutations require no key. `exclude_returning_quartets=True` selects the nondegenerate event; otherwise the reported probability includes returning quartets. The result retains both hit counts and reports `compile_seconds`, `setup_seconds` (including graph and inverse construction), `sampling_seconds`, `verification_seconds`, and total `elapsed_seconds`. Compilation can be near zero when the source cache is warm. The method measures the full-cipher endpoint event; it does not check the internal differences of a trail. NumPy and CUDA use different seeded random streams, so matching seeds do not imply matching sampled inputs. CUDA requires an NVIDIA GPU and `nvcc` as described above.

## Reproducing checks and benchmarks

On a CUDA host with CLAASP's Sage dependencies installed:

```sh
python -m pytest -q tests/unit/cipher_modules/cuda_evaluator_test.py
python tests/benchmark/cuda_evaluator_benchmark.py --output /tmp/cuda-benchmark.json
python tests/benchmark/cuda_evaluator_long_run.py --output /tmp/cuda-long-run.json
```

The benchmark uses separate 65,536 and 1,048,576 sample CUDA batches, and reports API wall time after compilation. The C API accepts one sample per call, so its reported rate includes its per-call code generation and compilation. `evaluate_vectorized` is measured on batches of 16,384 samples (4,096 for ChaCha). Both baselines and CUDA run on the same host.

The long-run benchmark alternates the reusable-buffer and allocate-per-call paths for the same graph and inputs. It reports evaluation time and throughput separately from compilation. Both scripts print the GPU model and CLAASP revision in their JSON output.
