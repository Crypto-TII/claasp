"""Count external quartet events using the generic 64-lane graph compiler."""

import ctypes
import time

from claasp.cipher_modules.graph_normalization import binary_modadd_copy
from claasp.cipher_modules.models.native_bitslice import (
    POINTER,
    WORD,
    Circuit,
    compile_source,
)

_HEADER = """
#include <cstdint>
#include <random>
using W = uint64_t;
constexpr W ZERO = 0, ONES = ~W(0);
"""

_LOOP = """
extern "C" void tally(W trials, W seed, bool exhaustive,
                      const W* delta, const W* nabla,
                      const W* fixed_mask, const W* fixed_values,
                      W* counts, W* checks) {
    constexpr W lane_patterns[] = {
        0xaaaaaaaaaaaaaaaaULL, 0xccccccccccccccccULL,
        0xf0f0f0f0f0f0f0f0ULL, 0xff00ff00ff00ff00ULL,
        0xffff0000ffff0000ULL, 0xffffffff00000000ULL
    };
    std::mt19937_64 rng(seed);
    W input[input_bits], reverse[reverse_bits];
    W y0[width], y1[width], x2[width], x3[width];
    for (W offset = 0; offset < trials;) {
        const W lanes = trials - offset < 64 ? trials - offset : 64;
        const W mask = lanes == 64 ? ONES : (W(1) << lanes) - 1;
        for (int i = 0; i < input_bits; ++i) {
            if (fixed_mask[i]) {
                input[i] = fixed_values[i];
            } else if (!exhaustive) {
                input[i] = rng();
            } else {
                const int bit = input_bits - 1 - i;
                input[i] = bit < 6 ? lane_patterns[bit] : ((offset >> bit) & 1 ? ONES : ZERO);
            }
        }
        for (int i = 0; i < reverse_bits; ++i)
            if (reverse_map[i] >= 0) reverse[i] = input[reverse_map[i]];
        forward64(input, y0);
        for (int i = 0; i < width; ++i) input[data_offset+i] ^= delta[i];
        forward64(input, y1);
        for (int i = 0; i < width; ++i) {
            input[data_offset+i] ^= delta[i];
            reverse[reverse_offset+i] = y0[i] ^ nabla[i];
        }
        backward64(reverse, x2);
        for (int i = 0; i < width; ++i) reverse[reverse_offset+i] = y1[i] ^ nabla[i];
        backward64(reverse, x3);
        W fails = 0, differs = 0;
        for (int i = 0; i < width; ++i) {
            fails |= x2[i] ^ x3[i] ^ delta[i];
            differs |= input[data_offset+i] ^ x3[i];
        }
        const W full = ~fails & mask;
        const W nd = full & differs;
        if (offset == 0) {
            for (int i = 0; i < input_bits; ++i) checks[i] = input[i];
            for (int i = 0; i < width; ++i) {
                checks[input_bits+i] = x2[i];
                checks[input_bits+width+i] = x3[i];
                checks[input_bits+2*width+i] = y0[i];
                checks[input_bits+3*width+i] = y1[i];
            }
        }
        if (nd && counts[1] == 0) {
            const int lane = __builtin_ctzll(nd);
            counts[2] = offset + lane;
            W* witness = checks + input_bits + 4*width;
            for (int i = 0; i < input_bits; ++i) witness[i] = (input[i] >> lane) & 1;
            for (int i = 0; i < width; ++i) {
                witness[input_bits+i] = (x2[i] >> lane) & 1;
                witness[input_bits+width+i] = (x3[i] >> lane) & 1;
                witness[input_bits+2*width+i] = (y0[i] >> lane) & 1;
                witness[input_bits+3*width+i] = (y1[i] >> lane) & 1;
            }
        }
        counts[0] += __builtin_popcountll(full);
        counts[1] += __builtin_popcountll(nd);
        offset += lanes;
    }
}
"""


def _layout(cipher):
    offset = 0
    layout = {}
    for name, size in zip(cipher.inputs, cipher.inputs_bit_size):
        width = int(size)
        layout[name] = (offset, width)
        offset += width
    return layout


class NativeCounter:
    """Compile a square permutation and its generated inverse once.

    Accepts a CLAASP graph with a named plaintext input. Non-data inputs
    are shared across the quartet. Call count(delta, nabla, trials, seed)
    for Monte Carlo or omit trials to enumerate up to 32 joint input bits.
    Every run independently replays the initial batch and first ND hit.
    """

    def __init__(self, cipher):
        self.cipher = cipher
        self.layout = _layout(cipher)
        self.data_offset, self.width = self.layout["plaintext"]
        if self.width != cipher.output_bit_size:
            raise ValueError("Plaintext and output widths must match")
        normalized = binary_modadd_copy(cipher)
        inverse = normalized.cipher_inverse()
        inverse_layout = _layout(inverse)
        params = self.layout.keys() - {"plaintext"}
        (reverse_data,) = inverse_layout.keys() - params
        reverse_offset, reverse_width = inverse_layout[reverse_data]
        if reverse_width != self.width:
            raise ValueError("Inverse data width differs")
        forward, backward = Circuit(normalized), Circuit(inverse)
        self.input_bits = forward.input_bits
        reverse_map = [-1] * backward.input_bits
        for name in params:
            source, size = self.layout[name]
            target, inverse_size = inverse_layout[name]
            if inverse_size != size:
                raise ValueError("Inverse parameter width differs")
            reverse_map[target : target + size] = range(source, source + size)
        constants = {
            "input_bits": forward.input_bits,
            "reverse_bits": backward.input_bits,
            "width": self.width,
            "data_offset": self.data_offset,
            "reverse_offset": reverse_offset,
        }
        definitions = "".join(
            f"constexpr int {k} = {v};\n" for k, v in constants.items()
        )
        mapping = (
            "constexpr int reverse_map[] = {" + ",".join(map(str, reverse_map)) + "};\n"
        )
        source = (
            _HEADER
            + definitions
            + mapping
            + forward.source("forward64")
            + backward.source("backward64")
            + _LOOP
        )
        started = time.monotonic()
        self.library, self.metadata = compile_source(source)
        self.prepare_seconds = time.monotonic() - started
        self.tally = self.library.tally
        self.tally.argtypes = [
            WORD,
            WORD,
            ctypes.c_bool,
            POINTER,
            POINTER,
            POINTER,
            POINTER,
            POINTER,
            POINTER,
        ]
        self.tally.restype = None

    def _replay(self, words, lane, delta, nabla):
        def unpack(start, size):
            value = 0
            for bit in range(start, start + size):
                value = (value << 1) | ((words[bit] >> lane) & 1)
            return value

        inputs = {name: unpack(*item) for name, item in self.layout.items()}
        x0 = inputs["plaintext"]
        x2, x3, y0, y1 = [
            unpack(self.input_bits + i * self.width, self.width) for i in range(4)
        ]
        points = [x0, x0 ^ delta, x2, x3]
        outputs = [y0, y1, y0 ^ nabla, y1 ^ nabla]
        for x, expected in zip(points, outputs):
            inputs["plaintext"] = x
            actual = self.cipher.evaluate([inputs[name] for name in self.cipher.inputs])
            if actual != expected:
                raise AssertionError("Native quartet failed independent scalar replay")
        return (
            points,
            outputs,
            {k: hex(v) for k, v in inputs.items() if k != "plaintext"},
        )

    def count(
        self,
        delta,
        nabla,
        trials=None,
        seed=0,
        fixed_parameters=None,
        replay_controls=True,
    ):
        """Return exact counts on a tiny joint domain or sampled full/ND counts.

        Positive differences must fit the block. Exhaustive mode requires at
        most 32 joint input bits. Sampled mode fills independent bit planes
        using a reproducible MT19937-64 stream. ``fixed_parameters`` may bind
        named non-plaintext inputs for a sampled run without recompiling the
        cipher. It is rejected in exhaustive mode, where the existing bound
        graph method determines the enumerated domain. Set ``replay_controls``
        to false only for exploratory bulk screens after a scalar control run;
        positive nondegenerate witnesses are always replayed. A sample count
        is a validation budget. Returned counts separate returning cases.
        """
        if any(not 0 < value < 1 << self.width for value in (delta, nabla)):
            raise ValueError("Require nonzero differences within block width")
        exhaustive = trials is None
        fixed_parameters = {} if fixed_parameters is None else fixed_parameters
        if not isinstance(fixed_parameters, dict):
            raise TypeError("fixed_parameters must be a mapping")
        if exhaustive and fixed_parameters:
            raise ValueError("Use a bound graph for exhaustive fixed-parameter counts")
        if exhaustive:
            if self.input_bits > 32:
                raise ValueError("Exhaustive counting is limited to 32 input bits")
            trials = 1 << self.input_bits
        if not 0 < trials < 1 << 64 or not 0 <= seed < 1 << 64:
            raise ValueError("Invalid trial count or seed")

        def planes(value):
            return (WORD * self.width)(
                *(
                    (1 << 64) - 1 if value >> bit & 1 else 0
                    for bit in reversed(range(self.width))
                )
            )

        mask_bits = [0] * self.input_bits
        value_bits = [0] * self.input_bits
        for name, value in fixed_parameters.items():
            if name == "plaintext" or name not in self.layout:
                raise ValueError("Only named non-plaintext inputs may be fixed")
            offset, size = self.layout[name]
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < 1 << size
            ):
                raise ValueError("Fixed input value is outside its width")
            for bit in range(size):
                mask_bits[offset + bit] = (1 << 64) - 1
                value_bits[offset + bit] = (
                    ((1 << 64) - 1) if value >> (size - 1 - bit) & 1 else 0
                )
        fixed_mask = (WORD * self.input_bits)(*mask_bits)
        fixed_values = (WORD * self.input_bits)(*value_bits)

        counts = (WORD * 3)()
        record_width = self.input_bits + 4 * self.width
        checks = (WORD * (2 * record_width))()
        start = time.monotonic()
        self.tally(
            trials,
            seed,
            exhaustive,
            planes(delta),
            planes(nabla),
            fixed_mask,
            fixed_values,
            counts,
            checks,
        )
        seconds = time.monotonic() - start
        controls = min(64, trials) if replay_controls else 0
        for lane in range(controls):
            self._replay(checks, lane, delta, nabla)
        full, nd, witness_index = counts
        witness = None
        if nd:
            points, outputs, params = self._replay(
                checks[record_width:], 0, delta, nabla
            )
            if len(set(points)) != 4 or points[2] ^ points[3] != delta:
                raise AssertionError("Reported nondegenerate witness fails closure")
            witness = {
                "index": witness_index,
                "plaintexts": list(map(hex, points)),
                "ciphertexts": list(map(hex, outputs)),
                "parameters": params,
            }
        return {
            "cipher": self.cipher.id,
            "trials": trials,
            "seed": seed,
            "exhaustive": exhaustive,
            "fixed_parameters": {
                name: hex(value) for name, value in fixed_parameters.items()
            },
            "full_hits": full,
            "nondegenerate_hits": nd,
            "returning_hits": full - nd,
            "initial_scalar_controls": controls,
            "witness": witness,
            "sampling_seconds": seconds,
            "compiler": self.metadata,
        }
