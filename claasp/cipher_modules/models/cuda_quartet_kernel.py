"""Fused, graph-generated CUDA quartet sampler for long measurements."""

import ctypes
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import time

from claasp.cipher_modules.cuda_evaluator import cuda_architecture, generate_cuda_source

_MASK64 = (1 << 64) - 1
_GOLDEN = 0x9E3779B97F4A7C15
_MUL1 = 0xBF58476D1CE4E5B9
_MUL2 = 0x94D049BB133111EB


def _next(state):
    state = (state + _GOLDEN) & _MASK64
    z = ((state ^ (state >> 30)) * _MUL1) & _MASK64
    z = ((z ^ (z >> 27)) * _MUL2) & _MASK64
    return state, (z ^ (z >> 31)) & 255


def sample_row(seed, index, fixed_mask, fixed_values):
    """Reconstruct one GPU sample for independent witness verification."""
    state = (seed ^ ((index * _GOLDEN) & _MASK64)) & _MASK64
    result = bytearray(len(fixed_mask))
    for i, mask in enumerate(fixed_mask):
        state, byte = _next(state)
        result[i] = fixed_values[i] if mask else byte
    return bytes(result)


def _device_function(cipher, name):
    source = generate_cuda_source(cipher, input_layout="samples")
    body = source.split("if(idx>=(size_t)n) return;\n  ", 1)[1].split(
        '\n}\nextern "C"', 1
    )[0]
    return (
        f"static __device__ __forceinline__ void {name}(const unsigned char* in, unsigned char* out) {{\n"
        f"  const int idx=0;\n  {body}\n}}\n"
    )


def generate_quartet_source(cipher, inverse):
    """Fuse random sampling and four graph evaluations in one CUDA kernel."""
    if "plaintext" not in cipher.inputs:
        raise ValueError("A plaintext input is required")
    if any(
        w % 8
        for w in [
            *cipher.inputs_bit_size,
            *inverse.inputs_bit_size,
            cipher.output_bit_size,
        ]
    ):
        raise ValueError("CUDA quartet inputs and output must be byte aligned")
    widths = dict(zip(cipher.inputs, cipher.inputs_bit_size))
    plaintext_width = widths["plaintext"]
    if plaintext_width != cipher.output_bit_size:
        raise ValueError("Plaintext and ciphertext width must agree")
    forward_offsets = {}
    cursor = 0
    for name, width in zip(cipher.inputs, cipher.inputs_bit_size):
        forward_offsets[name] = cursor
        cursor += width // 8
    forward_stride = cursor
    reverse_offsets = {}
    cursor = 0
    ciphertext_names = []
    setup = []
    for name, width in zip(inverse.inputs, inverse.inputs_bit_size):
        reverse_offsets[name] = cursor
        if name in forward_offsets:
            if width != widths[name]:
                raise ValueError(f"Inverse input width mismatch: {name}")
            for i in range(width // 8):
                setup.append(
                    f"rev_in[{cursor + i}]=fwd_in[{forward_offsets[name] + i}];"
                )
        else:
            ciphertext_names.append(name)
            if width != cipher.output_bit_size:
                raise ValueError("Inverse ciphertext width mismatch")
        cursor += width // 8
    if len(ciphertext_names) != 1:
        raise ValueError("Inverse graph must have exactly one ciphertext input")
    reverse_stride = cursor
    cto = reverse_offsets[ciphertext_names[0]]
    plain = forward_offsets["plaintext"]
    out = cipher.output_bit_size // 8
    forward = _device_function(cipher, "forward_one")
    backward = _device_function(inverse, "backward_one")
    return f"""#include <cuda_runtime.h>
#include <stdint.h>
static __device__ __forceinline__ unsigned long long load_be(const unsigned char* p, int n) {{
  unsigned long long x=0; for(int j=0;j<n;j++) x=(x<<8)|p[j]; return x;
}}
{forward}
{backward}
static __device__ __forceinline__ unsigned long long next_random(unsigned long long& s) {{
  s += {_GOLDEN}ULL;
  unsigned long long z=s;
  z=(z^(z>>30))*{_MUL1}ULL;
  z=(z^(z>>27))*{_MUL2}ULL;
  return z^(z>>31);
}}
__global__ void count_kernel(unsigned long long offset, int n, unsigned long long seed,
                             const unsigned char* fixed_mask, const unsigned char* fixed_values,
                             const unsigned char* delta, const unsigned char* nabla,
                             unsigned long long* counts) {{
  int lane=blockIdx.x*blockDim.x+threadIdx.x; if(lane>=n) return;
  unsigned long long index=offset+(unsigned long long)lane;
  unsigned long long state=seed^(index*{_GOLDEN}ULL);
  unsigned char fwd_in[{forward_stride}], fwd0[{out}], fwd1[{out}];
  unsigned char rev_in[{reverse_stride}], p2[{out}], p3[{out}];
  for(int j=0;j<{forward_stride};j++) {{
    unsigned char v=(unsigned char)next_random(state);
    fwd_in[j]=fixed_mask[j]?fixed_values[j]:v;
  }}
  forward_one(fwd_in,fwd0);
  for(int j=0;j<{out};j++) fwd_in[{plain}+j]^=delta[j];
  forward_one(fwd_in,fwd1);
  for(int j=0;j<{out};j++) fwd_in[{plain}+j]^=delta[j];
  {" ".join(setup)}
  for(int j=0;j<{out};j++) rev_in[{cto}+j]=fwd0[j]^nabla[j];
  backward_one(rev_in,p2);
  for(int j=0;j<{out};j++) rev_in[{cto}+j]=fwd1[j]^nabla[j];
  backward_one(rev_in,p3);
  bool full=true, distinct=false;
  for(int j=0;j<{out};j++) {{
    full &= ((p2[j]^p3[j])==delta[j]);
    distinct |= (p3[j]!=fwd_in[{plain}+j]);
  }}
  if(full) {{
    atomicAdd(counts,1ULL);
    if(distinct) {{atomicAdd(counts+1,1ULL);atomicMin(counts+2,index);}}
  }}
}}
extern "C" int count_quartets(unsigned long long trials, unsigned long long seed, int batch_size,
                              const unsigned char* mask, const unsigned char* fixed,
                              const unsigned char* delta, const unsigned char* nabla,
                              unsigned long long* counts) {{
  if(trials==0 || batch_size<1) return -1;
  unsigned char *dm=0,*df=0,*dd=0,*dn=0;
  unsigned long long *dc=0;
  cudaError_t e=cudaMalloc((void**)&dm,{forward_stride}); if(e) return (int)e;
  e=cudaMalloc((void**)&df,{forward_stride}); if(e) goto cleanup;
  e=cudaMalloc((void**)&dd,{out}); if(e) goto cleanup;
  e=cudaMalloc((void**)&dn,{out}); if(e) goto cleanup;
  e=cudaMalloc((void**)&dc,3*sizeof(unsigned long long)); if(e) goto cleanup;
  e=cudaMemcpy(dm,mask,{forward_stride},cudaMemcpyHostToDevice); if(e) goto cleanup;
  e=cudaMemcpy(df,fixed,{forward_stride},cudaMemcpyHostToDevice); if(e) goto cleanup;
  e=cudaMemcpy(dd,delta,{out},cudaMemcpyHostToDevice); if(e) goto cleanup;
  e=cudaMemcpy(dn,nabla,{out},cudaMemcpyHostToDevice); if(e) goto cleanup;
  e=cudaMemcpy(dc,counts,3*sizeof(unsigned long long),cudaMemcpyHostToDevice); if(e) goto cleanup;
  for(unsigned long long offset=0;offset<trials;) {{
    int n=(int)((trials-offset)<(unsigned long long)batch_size?(trials-offset):(unsigned long long)batch_size);
    count_kernel<<<(n+255)/256,256>>>(offset,n,seed,dm,df,dd,dn,dc);
    e=cudaGetLastError(); if(e) goto cleanup;
    offset+=(unsigned long long)n;
  }}
  e=cudaMemcpy(counts,dc,3*sizeof(unsigned long long),cudaMemcpyDeviceToHost);
cleanup:
  if(dm) cudaFree(dm); if(df) cudaFree(df); if(dd) cudaFree(dd); if(dn) cudaFree(dn); if(dc) cudaFree(dc);
  return (int)e;
}}
"""


class CudaQuartetKernel:
    """Compiled CUDA quartet counter with separate compile and count times."""

    def __init__(self, cipher, inverse, cache_dir=None):
        self.source = generate_quartet_source(cipher, inverse)
        self.input_widths = tuple(width // 8 for width in cipher.inputs_bit_size)
        self.inputs = tuple(cipher.inputs)
        self.output_width = cipher.output_bit_size // 8
        self.architecture = cuda_architecture()
        digest = hashlib.sha256((self.architecture + self.source).encode()).hexdigest()
        self.source_sha256 = digest
        base = Path(cache_dir or Path(tempfile.gettempdir()) / "claasp_cuda_cache")
        base.mkdir(parents=True, exist_ok=True)
        library = base / f"quartet_{digest}.so"
        start = time.perf_counter()
        if not library.exists():
            source_file = base / f"quartet_{digest}.cu"
            source_file.write_text(self.source)
            tmp = base / f"quartet_{digest}.{os.getpid()}.so"
            nvcc = os.environ.get("CLAASP_NVCC", "/usr/local/cuda/bin/nvcc")
            host = os.environ.get("CLAASP_CUDA_HOST_COMPILER", "/usr/bin/g++")
            try:
                result = subprocess.run(
                    [
                        nvcc,
                        "-O3",
                        "-std=c++14",
                        f"-arch={self.architecture}",
                        "-ccbin",
                        host,
                        "-Xcompiler",
                        "-fPIC",
                        "--shared",
                        str(source_file),
                        "-o",
                        str(tmp),
                    ],
                    capture_output=True,
                    text=True,
                )
                if result.returncode:
                    raise RuntimeError(
                        f"CUDA quartet compilation failed: {result.stderr}"
                    )
                os.replace(tmp, library)
            finally:
                tmp.unlink(missing_ok=True)
        self.compile_seconds = time.perf_counter() - start
        self.library = ctypes.CDLL(str(library))
        self._count = self.library.count_quartets
        self._count.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self._count.restype = ctypes.c_int

    def count(self, delta, nabla, trials, seed, fixed, batch_size):
        mask = bytearray(sum(self.input_widths))
        values = bytearray(len(mask))
        cursor = 0
        for name, width in zip(self.inputs, self.input_widths):
            if name in fixed:
                mask[cursor : cursor + width] = b"\x01" * width
                values[cursor : cursor + width] = int(fixed[name]).to_bytes(
                    width, "big"
                )
            cursor += width
        delta_bytes = int(delta).to_bytes(self.output_width, "big")
        nabla_bytes = int(nabla).to_bytes(self.output_width, "big")
        c_mask = ctypes.create_string_buffer(bytes(mask))
        c_values = ctypes.create_string_buffer(bytes(values))
        c_delta = ctypes.create_string_buffer(delta_bytes)
        c_nabla = ctypes.create_string_buffer(nabla_bytes)
        counts = (ctypes.c_uint64 * 3)(0, 0, _MASK64)
        start = time.perf_counter()
        status = self._count(
            trials, seed, batch_size, c_mask, c_values, c_delta, c_nabla, counts
        )
        self.last_count_seconds = time.perf_counter() - start
        if status:
            raise RuntimeError(f"CUDA quartet runtime error {status}")
        return tuple(counts), bytes(mask), bytes(values)
