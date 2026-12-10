"""Compile exact CLAASP value graphs into 64-lane Boolean C++ evaluators.

Each uint64_t holds one bit from 64 independent executions. Wiring is free;
word arithmetic uses exact carries/borrows, rotations use wiring or Boolean
multiplexers, and small lookup tables use their complete algebraic normal form.
This is a value backend, with no differential or probability approximation.
"""

import ctypes
import hashlib
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

WORD = ctypes.c_uint64
POINTER = ctypes.POINTER(WORD)


class Circuit:
    """Emit one forward value circuit from a supported native CLAASP graph.

    ``cipher`` supplies the graph. The generated function consumes MSB-first
    flat input-bit arrays in its declared input order and returns MSB-first
    output-bit arrays. Each bit array element is a uint64_t with lane zero in
    its least significant bit. Unsupported components raise NotImplementedError.
    ``source(name)`` returns the complete C++ function, without executing it.
    """

    def __init__(self, cipher):
        self.cipher = cipher
        self.lines = []
        self.number = 0
        self.values = {}
        offset = 0
        for name, width in zip(cipher.inputs, cipher.inputs_bit_size):
            self.values[name] = [
                "in[" + str(offset + i) + "]" for i in range(int(width))
            ]
            offset += int(width)
        self.input_bits = offset
        for component in cipher.all_components():
            width = int(component.output_bit_size)
            if component.type == "constant":
                value = int(component.description[0], 0)
                output = [
                    "ONES" if (value >> (width - 1 - i)) & 1 else "ZERO"
                    for i in range(width)
                ]
            else:
                inputs = [
                    self.values[name][int(bit)]
                    for name, positions in zip(
                        component.input_id_links, component.input_bit_positions
                    )
                    for bit in positions
                ]
                output = self.component(component, inputs)
            if len(output) != width:
                raise ValueError("Component width mismatch: " + component.id)
            self.values[component.id] = output
        outputs = [c.id for c in cipher.all_components() if c.type == "cipher_output"]
        if len(outputs) != 1:
            raise ValueError("Require one explicit final output")
        self.output = self.values[outputs[0]]

    def emit(self, expression):
        name = "v" + str(self.number)
        self.number += 1
        self.lines.append("const W " + name + " = " + expression + ";")
        return name

    def arithmetic(self, inputs, width, operation, count):
        if len(inputs) != count * width or count < 1:
            raise ValueError("Arithmetic operand width mismatch")
        if operation == "MODSUB" and count != 2:
            raise NotImplementedError("Only binary subtraction")
        accumulator = inputs[:width]
        for stage in range(1, count):
            right = inputs[stage * width : (stage + 1) * width]
            carry = "ZERO"
            result = [None] * width
            for bit in reversed(range(width)):
                a, b = accumulator[bit], right[bit]
                result[bit] = self.emit("(" + a + " ^ " + b + " ^ " + carry + ")")
                if bit:
                    formula = (
                        "("
                        + a
                        + " & "
                        + b
                        + ") | ("
                        + carry
                        + " & ("
                        + a
                        + " ^ "
                        + b
                        + "))"
                        if operation == "MODADD"
                        else "(~"
                        + a
                        + " & "
                        + b
                        + ") | ("
                        + carry
                        + " & ~("
                        + a
                        + " ^ "
                        + b
                        + "))"
                    )
                    carry = self.emit("(" + formula + ")")
            accumulator = result
        return accumulator

    def lookup(self, inputs, table, width):
        n = len(inputs)
        if n > 8 or len(table) != 1 << n:
            raise NotImplementedError("Lookup inputs must have at most eight bits")
        if any(not 0 <= int(value) < 1 << width for value in table):
            raise ValueError("Lookup output outside its width")
        result = []
        for bit in range(width):
            coefficients = [(int(v) >> (width - 1 - bit)) & 1 for v in table]
            for position in range(n):
                for value in range(1 << n):
                    if value >> position & 1:
                        coefficients[value] ^= coefficients[value ^ (1 << position)]
            terms = []
            for value, coefficient in enumerate(coefficients):
                if coefficient:
                    factors = [inputs[n - 1 - i] for i in range(n) if value >> i & 1]
                    terms.append("(" + " & ".join(factors) + ")" if factors else "ONES")
            result.append(self.emit("(" + " ^ ".join(terms) + ")" if terms else "ZERO"))
        return result

    def component(self, component, inputs):
        width = int(component.output_bit_size)
        kind = component.type
        if kind in ("cipher_output", "intermediate_output", "concatenate"):
            return inputs
        if kind == "permutation":
            return [inputs[i] for i in component._bit_perm()]
        if kind == "sbox":
            return self.lookup(inputs, component.description, width)
        if kind != "word_operation":
            raise NotImplementedError(
                "Unsupported native bit-slice component: " + component.id
            )
        operation = component.description[0]
        if operation in ("XOR", "AND", "OR"):
            count = int(component.description[1])
            if len(inputs) != count * width:
                raise ValueError("Boolean operand count mismatch")
            symbol = {"XOR": " ^ ", "AND": " & ", "OR": " | "}[operation]
            return [
                self.emit("(" + symbol.join(inputs[i::width]) + ")")
                for i in range(width)
            ]
        if operation in ("MODADD", "MODSUB"):
            if component.description[2] not in (None, 1 << width):
                raise NotImplementedError("Only word-size modular arithmetic")
            return self.arithmetic(
                inputs, width, operation, int(component.description[1])
            )
        if operation == "ROTATE_BY_VARIABLE_AMOUNT":
            if len(inputs) <= width:
                raise ValueError("Missing variable rotation amount")
            result = inputs[:width]
            direction = int(component.description[1])
            for bit, selector in enumerate(reversed(inputs[width:])):
                step = (direction * (1 << bit)) % width
                if step:
                    result = [
                        self.emit(
                            "(("
                            + result[i]
                            + " & ~"
                            + selector
                            + ") | ("
                            + result[(i - step) % width]
                            + " & "
                            + selector
                            + "))"
                        )
                        for i in range(width)
                    ]
            return result
        if len(inputs) != width:
            raise ValueError("Unary operation width mismatch")
        if operation == "NOT":
            return [self.emit("~" + value) for value in inputs]
        amount = int(component.description[1])
        if operation == "ROTATE":
            return [inputs[(i - amount) % width] for i in range(width)]
        if operation == "SHIFT":
            return [
                inputs[i - amount] if 0 <= i - amount < width else "ZERO"
                for i in range(width)
            ]
        raise NotImplementedError(
            "Unsupported native bit-slice operation: " + operation
        )

    def source(self, name):
        """Return the generated C++ evaluator with the supplied internal function name."""
        if not name.isidentifier():
            raise ValueError("Require a C identifier")
        body = self.lines + [
            "out[" + str(i) + "] = " + value + ";"
            for i, value in enumerate(self.output)
        ]
        return (
            'extern "C" void '
            + name
            + "(const W* in, W* out) {\n"
            + "\n".join(body)
            + "\n}\n"
        )


def compile_source(source):
    """Build/cache a native C++ shared library and return it with its provenance.

    ``source`` is generated C++ text. Cache identity includes compiler version,
    flags, machine and source. Compilation uses argv, never a shell. Files stay
    in a temporary cache outside the repositories. A POSIX C++17 compiler is
    required; compilation errors propagate. No uploaded binary is trusted.
    """
    compiler = shutil.which("c++")
    if compiler is None:
        raise RuntimeError("A C++17 compiler is required")
    version = subprocess.check_output([compiler, "--version"], text=True)
    flags = [
        "-O3",
        "-std=c++17",
        "-fPIC",
        "-dynamiclib" if platform.system() == "Darwin" else "-shared",
    ]
    identity = hashlib.sha256(
        (source + version + repr(flags) + platform.machine()).encode()
    ).hexdigest()
    folder = Path(tempfile.gettempdir()) / "boomerang-native-bitslice" / identity
    folder.mkdir(parents=True, exist_ok=True)
    code = folder / "circuit.cpp"
    binary = folder / "circuit.so"
    import fcntl

    with (folder / "build.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not binary.exists():
            code.write_text(source)
            result = subprocess.run(
                [compiler, *flags, str(code), "-o", str(binary)],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode:
                raise RuntimeError(result.stderr)
    metadata = {
        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "compiler": version.strip(),
        "flags": flags,
        "machine": platform.machine(),
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }
    return ctypes.CDLL(str(binary)), metadata


class NativeValues:
    """Compile a graph and evaluate batches of one through 64 integer inputs.

    ``cipher`` supplies the native graph. ``batch(named)`` accepts a dictionary
    of equal-sized integer lists keyed by every declared input. Values are
    packed MSB-first into 64 bit planes, evaluated exactly, and unpacked in the
    same lane order. Return integer outputs. This does not assume a square or
    invertible graph, and estimates no probabilities.

    Example: ``NativeValues(cipher).batch({'plaintext': [0, 1], 'key': [0, 0]})``.
    """

    def __init__(self, cipher):
        self.cipher = cipher
        self.circuit = Circuit(cipher)
        source = (
            "#include <cstdint>\nusing W=uint64_t;\nconstexpr W ZERO=0, ONES=~W(0);\n"
            + self.circuit.source("eval64")
        )
        self.library, self.metadata = compile_source(source)
        self.evaluate = self.library.eval64
        self.evaluate.argtypes = [POINTER, POINTER]
        self.evaluate.restype = None

    def batch(self, named):
        """Return exact outputs for one to 64 equally sized named input batches."""
        if set(named) != set(self.cipher.inputs):
            raise ValueError("Supply every declared input")
        sizes = {len(v) for v in named.values()}
        if len(sizes) != 1 or not 1 <= next(iter(sizes)) <= 64:
            raise ValueError("Require one to 64 lanes")
        count = next(iter(sizes))
        packed = []
        for name, width in zip(self.cipher.inputs, self.cipher.inputs_bit_size):
            width = int(width)
            if any(not 0 <= value < 1 << width for value in named[name]):
                raise ValueError("Input outside its declared width")
            packed.extend(
                sum(
                    ((value >> (width - 1 - bit)) & 1) << lane
                    for lane, value in enumerate(named[name])
                )
                for bit in range(width)
            )
        output = (WORD * int(self.cipher.output_bit_size))()
        self.evaluate((WORD * len(packed))(*packed), output)
        return [
            sum(
                ((output[bit] >> lane) & 1) << (len(output) - 1 - bit)
                for bit in range(len(output))
            )
            for lane in range(count)
        ]
