"""CUDA evaluation of CLAASP ARX/AND-RX graphs.

The graph is compiled once per cipher shape. Inputs use the same big-endian byte
columns as ``evaluate_vectorized``; outputs are sample rows of big-endian bytes.
CUDA and nvcc are optional until a CUDA evaluator is constructed.
"""

import ctypes
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import weakref

import numpy as np


_OPERATIONS = {"XOR", "AND", "OR", "NOT", "MODADD", "MODSUB", "ROTATE", "SHIFT"}
_OUTPUT_TYPES = {"cipher_output", "intermediate_output"}
_EVALUATORS = weakref.WeakKeyDictionary()


def cuda_architecture():
    """Return nvcc's architecture flag for the selected GPU."""
    override = os.environ.get("CLAASP_CUDA_ARCH")
    if override:
        return override
    result = subprocess.run(
        ["nvidia-smi", "--query-gpu=index,uuid,compute_cap", "--format=csv,noheader"],
        capture_output=True,
        text=True,
        check=True,
    )
    rows = [line.split(", ") for line in result.stdout.splitlines()]
    visible = os.environ.get("CUDA_VISIBLE_DEVICES", "").split(",")[0]
    selected = next((row for row in rows if visible and visible in row[:2]), rows[0])
    capability = selected[2].strip().replace(".", "")
    if not capability.isdigit():
        raise RuntimeError(f"Cannot determine CUDA compute capability: {capability}")
    return f"sm_{capability}"


def _mask(n):
    return "0xffffffffffffffffULL" if n == 64 else f"{(1 << n) - 1}ULL"


def _chunks(size):
    return [(p, min(64, size - p)) for p in range(0, size, 64)]


def _source_bits(names, sizes, source, start, length):
    """Expression selecting a big-endian run of at most 64 source bits."""
    pieces = []
    end = start + length
    for p, width in _chunks(sizes[source]):
        lo, hi = max(p, start), min(p + width, end)
        if lo >= hi:
            continue
        var = names[source] if sizes[source] <= 64 else f"{names[source]}[{p // 64}]"
        n = hi - lo
        part = f"(({var} >> {p + width - hi}) & {_mask(n)})"
        shift = end - hi
        pieces.append(f"({part} << {shift})" if shift else part)
    if (
        sum(
            min(p + w, end) - max(p, start)
            for p, w in _chunks(sizes[source])
            if max(p, start) < min(p + w, end)
        )
        != length
    ):
        raise ValueError(f"Invalid bit position in {source}")
    return " | ".join(pieces) or "0ULL"


def _gather(names, sizes, links, positions, start, length):
    flat = [(link, bit) for link, group in zip(links, positions) for bit in group]
    selected = flat[start : start + length]
    if len(selected) != length:
        raise ValueError("Component input has fewer bits than expected")
    parts = []
    i = 0
    while i < length:
        link, bit = selected[i]
        j = i + 1
        while j < length and selected[j] == (link, bit + j - i):
            j += 1
        part = _source_bits(names, sizes, link, bit, j - i)
        if length - j:
            part = f"(({part}) << {length - j})"
        parts.append(part)
        i = j
    return " | ".join(parts) or "0ULL"


def generate_cuda_source(cipher, input_layout="columns"):
    """Generate a single fused CUDA kernel from a supported CLAASP cipher graph."""
    if input_layout not in ("columns", "samples"):
        raise ValueError("input_layout must be 'columns' or 'samples'")
    if any(n % 8 for n in [*cipher.inputs_bit_size, cipher.output_bit_size]):
        raise ValueError(
            "CUDA byte interface requires byte-aligned cipher inputs and output"
        )
    cipher.sort_cipher()
    names = {name: f"i{j}" for j, name in enumerate(cipher.inputs)}
    sizes = dict(zip(cipher.inputs, cipher.inputs_bit_size))
    stride = sum(cipher.inputs_bit_size) // 8
    output_bytes = cipher.output_bit_size // 8
    lines = []
    offset = 0
    for j, (name, width) in enumerate(zip(cipher.inputs, cipher.inputs_bit_size)):
        chunks = _chunks(width)

        def load(p, w):
            if input_layout == "columns":
                return f"load_be_columns(in, n, idx, {offset + p // 8}, {w // 8})"
            return f"load_be(in + (size_t)idx*{stride}+{offset + p // 8}, {w // 8})"

        if width <= 64:
            lines.append(f"unsigned long long i{j} = {load(0, width)};")
        else:
            exprs = [load(p, w) for p, w in chunks]
            lines.append(
                f"unsigned long long i{j}[{len(chunks)}] = {{{', '.join(exprs)}}};"
            )
        offset += width // 8
    output_seen = False
    for j, component in enumerate(cipher.all_components()):
        kind = component.type
        desc = component.description
        width = component.output_bit_size
        if width < 1:
            raise ValueError(f"Empty component {component.id}")
        if kind == "constant":
            expr = f"{int(str(desc[0] if isinstance(desc, (list, tuple)) else desc), 0)}ULL"
        elif kind == "word_operation":
            op = desc[0]
            if op not in _OPERATIONS or width > 64:
                raise NotImplementedError(
                    f"CUDA does not support {component.id}: {desc}"
                )
            operand_count = component.input_bit_size // width
            if op in ("ROTATE", "SHIFT", "NOT"):
                operand_count = 1
            operands = [
                _gather(
                    names,
                    sizes,
                    component.input_id_links,
                    component.input_bit_positions,
                    k * width,
                    width,
                )
                for k in range(operand_count)
            ]
            if op == "XOR":
                expr = " ^ ".join(f"({x})" for x in operands)
            elif op == "AND":
                expr = " & ".join(f"({x})" for x in operands)
            elif op == "OR":
                expr = " | ".join(f"({x})" for x in operands)
            elif op == "NOT":
                expr = f"~({operands[0]})"
            elif op == "MODADD":
                expr = " + ".join(f"({x})" for x in operands)
            elif op == "MODSUB":
                expr = " - ".join(f"({x})" for x in operands)
            elif op == "ROTATE":
                amount = int(desc[1]) % width
                expr = (
                    operands[0]
                    if amount == 0
                    else f"((({operands[0]}) >> {amount}) | (({operands[0]}) << {width - amount}))"
                )
            elif op == "SHIFT":
                amount = int(desc[1])
                expr = (
                    f"(({operands[0]}) {'>>' if amount >= 0 else '<<'} {abs(amount)})"
                    if abs(amount) < width
                    else "0ULL"
                )
        elif kind in _OUTPUT_TYPES:
            expr = None
        else:
            raise NotImplementedError(
                f"CUDA does not support {component.id}: {kind} {desc}"
            )
        var = f"v{j}"
        names[component.id] = var
        sizes[component.id] = width
        if expr is not None:
            if width > 64:
                raise NotImplementedError(
                    f"CUDA component wider than 64 bits: {component.id}"
                )
            lines.append(f"unsigned long long {var} = ({expr}) & {_mask(width)};")
        elif width <= 64:
            gathered = _gather(
                names,
                sizes,
                component.input_id_links,
                component.input_bit_positions,
                0,
                width,
            )
            lines.append(f"unsigned long long {var} = {gathered};")
        else:
            exprs = [
                _gather(
                    names,
                    sizes,
                    component.input_id_links,
                    component.input_bit_positions,
                    p,
                    w,
                )
                for p, w in _chunks(width)
            ]
            lines.append(
                f"unsigned long long {var}[{len(exprs)}] = {{{', '.join(exprs)}}};"
            )
        if kind == "cipher_output" or (
            "inverse" in cipher.id and desc == ["plaintext"]
        ):
            if width != cipher.output_bit_size:
                raise ValueError("CUDA output width differs from cipher output width")
            for b in range(output_bytes):
                value = _source_bits(names, sizes, component.id, b * 8, 8)
                lines.append(
                    f"out[(size_t)idx*{output_bytes}+{b}] = (unsigned char)({value});"
                )
            output_seen = True
    if not output_seen:
        # Inverse graphs often label their terminal output 'plaintext'.
        terminals = [
            c for c in cipher.all_components() if c.description == ["plaintext"]
        ]
        if not terminals:
            raise ValueError("No cipher output found in graph")
        last = terminals[-1]
        for b in range(output_bytes):
            value = _source_bits(names, sizes, last.id, b * 8, 8)
            lines.append(
                f"out[(size_t)idx*{output_bytes}+{b}] = (unsigned char)({value});"
            )
    body = "\n  ".join(lines)
    offset = 0
    copies = []
    for j, width in enumerate(cipher.inputs_bit_size):
        byte_width = width // 8
        copies.append(
            f"e=cudaMemcpy(di+(size_t)n*{offset},inputs[{j}],(size_t)n*{byte_width},"
            "cudaMemcpyHostToDevice); if(e) goto cleanup;"
        )
        offset += byte_width
    copy_code = "\n  ".join(copies)
    return f"""#include <cuda_runtime.h>
#include <stdint.h>
static __device__ __forceinline__ unsigned long long load_be(const unsigned char* p, int n) {{
  unsigned long long x=0; for(int j=0;j<n;j++) x=(x<<8)|p[j]; return x;
}}
static __device__ __forceinline__ unsigned long long
load_be_columns(const unsigned char* p, int n, int idx, int row, int bytes) {{
  unsigned long long x=0; for(int j=0;j<bytes;j++) x=(x<<8)|p[(size_t)(row+j)*(size_t)n+(size_t)idx]; return x;
}}
__global__ void evaluate_kernel(const unsigned char* in, unsigned char* out, int n) {{
  size_t idx=(size_t)blockIdx.x*blockDim.x+threadIdx.x; if(idx>=(size_t)n) return;
  {body}
}}
extern "C" int evaluate_batch(const unsigned char* in, unsigned char* out, int n) {{
  if(n==0) return 0;
  unsigned char *di=0,*do_=0;
  size_t ni=(size_t)n*{stride}, no=(size_t)n*{output_bytes};
  cudaError_t e=cudaMalloc((void**)&di,ni); if(e) return (int)e;
  e=cudaMalloc((void**)&do_,no); if(e) {{cudaFree(di);return (int)e;}}
  e=cudaMemcpy(di,in,ni,cudaMemcpyHostToDevice);
  if(!e) {{evaluate_kernel<<<(n+255)/256,256>>>(di,do_,n);e=cudaGetLastError();}}
  if(!e) e=cudaMemcpy(out,do_,no,cudaMemcpyDeviceToHost);
  cudaError_t f=cudaFree(di); cudaFree(do_); return (int)(e?e:f);
}}
extern "C" int evaluate_inputs(const unsigned char* const* inputs, unsigned char* out, int n) {{
  if(n==0) return 0;
  unsigned char *di=0,*do_=0;
  size_t ni=(size_t)n*{stride}, no=(size_t)n*{output_bytes};
  cudaError_t e=cudaMalloc((void**)&di,ni); if(e) return (int)e;
  e=cudaMalloc((void**)&do_,no); if(e) goto cleanup;
  {copy_code}
  evaluate_kernel<<<(n+255)/256,256>>>(di,do_,n);
  e=cudaGetLastError(); if(e) goto cleanup;
  e=cudaMemcpy(out,do_,no,cudaMemcpyDeviceToHost);
cleanup:
  if(di) cudaFree(di); if(do_) cudaFree(do_); return (int)e;
}}
struct EvalContext {{
  unsigned char *di, *do_;
  size_t capacity;
}};
extern "C" void* create_evaluator_context() {{
  return new EvalContext{{0, 0, 0}};
}}
extern "C" void destroy_evaluator_context(void* handle) {{
  EvalContext* ctx=(EvalContext*)handle;
  if(!ctx) return;
  if(ctx->di) cudaFree(ctx->di);
  if(ctx->do_) cudaFree(ctx->do_);
  delete ctx;
}}
extern "C" int evaluate_inputs_reuse(void* handle, const unsigned char* const* inputs,
                                      unsigned char* out, int n) {{
  if(!handle) return (int)cudaErrorInvalidValue;
  if(n==0) return 0;
  EvalContext* ctx=(EvalContext*)handle;
  cudaError_t e;
  if((size_t)n>ctx->capacity) {{
    if(ctx->di) cudaFree(ctx->di);
    if(ctx->do_) cudaFree(ctx->do_);
    ctx->di=0; ctx->do_=0; ctx->capacity=0;
    e=cudaMalloc((void**)&ctx->di,(size_t)n*{stride}); if(e) return (int)e;
    e=cudaMalloc((void**)&ctx->do_,(size_t)n*{output_bytes}); if(e) return (int)e;
    ctx->capacity=(size_t)n;
  }}
  unsigned char* di=ctx->di;
  {copy_code}
  evaluate_kernel<<<(n+255)/256,256>>>(di,ctx->do_,n);
  e=cudaGetLastError(); if(e) return (int)e;
  e=cudaMemcpy(out,ctx->do_,(size_t)n*{output_bytes},cudaMemcpyDeviceToHost);
cleanup:
  return (int)e;
}}
"""


class CudaEvaluator:
    """Reusable compiled evaluator. ``compile_seconds`` excludes batch evaluation."""

    def __init__(self, cipher, cache_dir=None, nvcc=None):
        self.source = generate_cuda_source(cipher)
        self.input_widths = tuple(n // 8 for n in cipher.inputs_bit_size)
        self.output_width = cipher.output_bit_size // 8
        self.nvcc = nvcc or os.environ.get("CLAASP_NVCC", "/usr/local/cuda/bin/nvcc")
        self.host_compiler = os.environ.get("CLAASP_CUDA_HOST_COMPILER", "/usr/bin/g++")
        self.architecture = cuda_architecture()
        digest = hashlib.sha256((self.architecture + self.source).encode()).hexdigest()
        self.source_sha256 = digest
        base = Path(cache_dir or Path(tempfile.gettempdir()) / "claasp_cuda_cache")
        base.mkdir(parents=True, exist_ok=True)
        library = base / f"{digest}.so"
        start = time.perf_counter()
        if not library.exists():
            source_file = base / f"{digest}.cu"
            source_file.write_text(self.source)
            tmp = base / f"{digest}.{os.getpid()}.so"
            try:
                subprocess.run(
                    [
                        self.nvcc,
                        "-O3",
                        "-std=c++14",
                        f"-arch={self.architecture}",
                        "-ccbin",
                        self.host_compiler,
                        "-Xcompiler",
                        "-fPIC",
                        "--shared",
                        str(source_file),
                        "-o",
                        str(tmp),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                os.replace(tmp, library)
            except subprocess.CalledProcessError as error:
                raise RuntimeError(
                    f"CUDA compilation failed: {error.stderr}"
                ) from error
            finally:
                tmp.unlink(missing_ok=True)
        self.compile_seconds = time.perf_counter() - start
        self.library = ctypes.CDLL(str(library))
        self._evaluate = self.library.evaluate_batch
        self._evaluate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
        self._evaluate.restype = ctypes.c_int
        self._evaluate_inputs = self.library.evaluate_inputs
        self._evaluate_inputs.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        self._evaluate_inputs.restype = ctypes.c_int
        self._create_context = self.library.create_evaluator_context
        self._create_context.argtypes = []
        self._create_context.restype = ctypes.c_void_p
        self._destroy_context = self.library.destroy_evaluator_context
        self._destroy_context.argtypes = [ctypes.c_void_p]
        self._destroy_context.restype = None
        self._evaluate_inputs_reuse = self.library.evaluate_inputs_reuse
        self._evaluate_inputs_reuse.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        self._evaluate_inputs_reuse.restype = ctypes.c_int
        self._context = self._create_context()
        if not self._context:
            raise MemoryError("Could not allocate CUDA evaluator context")
        self._finalizer = weakref.finalize(self, self._destroy_context, self._context)
        self._context_lock = threading.Lock()

    def evaluate(self, inputs):
        """Evaluate column-major uint8 inputs; return sample-major uint8 outputs."""
        start = time.perf_counter()
        if len(inputs) != len(self.input_widths):
            raise ValueError("Expected one input matrix per cipher input")
        arrays = [np.asarray(a, dtype=np.uint8) for a in inputs]
        if any(
            a.ndim != 2 or a.shape[0] != width
            for a, width in zip(arrays, self.input_widths)
        ):
            raise ValueError("Input matrices must have shape (input bytes, batch size)")
        n = arrays[0].shape[1]
        if any(a.shape[1] != n for a in arrays) or n > 2**31 - 1:
            raise ValueError("Input batch sizes must agree and fit a CUDA int")
        arrays = [np.ascontiguousarray(array) for array in arrays]
        result = np.empty((n, self.output_width), dtype=np.uint8)
        pointers = (ctypes.c_void_p * len(arrays))(
            *(array.ctypes.data for array in arrays)
        )
        with self._context_lock:
            code = self._evaluate_inputs_reuse(
                self._context, pointers, result.ctypes.data, n
            )
        self.last_evaluation_seconds = time.perf_counter() - start
        if code:
            raise RuntimeError(f"CUDA runtime error {code}")
        return result

    __call__ = evaluate


def get_cached_evaluator(cipher, inverse=False, cache_dir=None):
    """Keep loaded CUDA libraries outside the cipher graph for safe copying."""
    cache = _EVALUATORS.setdefault(cipher, {})
    key = (bool(inverse), str(cache_dir))
    if key not in cache:
        graph = cipher.cipher_inverse() if inverse else cipher
        cache[key] = CudaEvaluator(graph, cache_dir=cache_dir)
    return cache[key]
