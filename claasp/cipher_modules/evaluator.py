# ****************************************************************************
# Copyright 2023 Technology Innovation Institute
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
# ****************************************************************************


from subprocess import PIPE, Popen
from types import ModuleType

from claasp.cipher_modules import code_generator


def evaluate(cipher, cipher_input, intermediate_output=False, verbosity=False):
    python_code_string = code_generator.generate_python_code_string(cipher, verbosity)
    f_module = ModuleType("evaluate")
    exec(python_code_string, f_module.__dict__)

    if intermediate_output:
        return f_module.evaluate(cipher_input)

    return f_module.evaluate(cipher_input)[0]


def evaluate_using_c(cipher, inputs, intermediate_output, verbosity):
    cipher.generate_evaluate_c_code_shared_library(intermediate_output, verbosity)
    name = code_generator.evaluate_c_name(cipher)
    c_cipher_inputs = [hex(value) for value in inputs]
    process = Popen(
        [code_generator.TII_C_LIB_PATH + name + ".o"] + c_cipher_inputs, stdout=PIPE
    )
    output = process.stdout

    if verbosity and intermediate_output:
        line = output.readline().decode("utf-8")

        while line != "{\n":
            print(line[:-1].decode("utf-8"))
            line = output.readline().decode("utf-8")

        dict_str = line

        for line in output.readlines():
            dict_str += line.decode("utf-8")

        function_output = eval(dict_str)
    elif verbosity and not intermediate_output:
        output_lines = output.readlines()
        for line in output_lines[:-1]:
            print(line[:-1].decode("utf-8"))

        function_output = int(output_lines[-1].decode("utf-8")[:-1], 16)
    elif intermediate_output:
        dict_str = ""

        for line in output.readlines():
            dict_str += line.decode("utf-8")

        function_output = eval(dict_str)
    else:
        function_output = int(output.read().decode("utf-8")[:-1], 16)

    code_generator.delete_generated_evaluate_c_shared_library(cipher)

    return function_output


def compile_vectorized_evaluation_function(
    cipher,
    intermediate_output=False,
    verbosity=False,
    evaluate_api=False,
):
    r"""
    Return a function that evaluates ``cipher`` on a whole batch of inputs at once.

    Evaluating a cipher in vectorized form takes two steps:

    1. **Compile** -- write Python source code for the cipher graph with
       :func:`~claasp.cipher_modules.code_generator.generate_byte_based_vectorized_python_code_string`
       and load it with ``exec`` into an in-memory module.  This depends only
       on the cipher, not on the inputs, and nothing is written to disk.
    2. **Evaluate** -- run that code on a batch of inputs, processing every
       sample in the batch with the same NumPy operations.

    This function performs step 1 once and returns a function that performs
    step 2.  The returned function can be called any number of times with
    different batches, so the compilation cost is paid only once.  Use it when
    the same cipher is evaluated on many batches, as in statistical tests such
    as :class:`~claasp.cipher_modules.rotational_diffusion_tests.RotationalDiffusionTests`.
    For a single evaluation, :func:`evaluate_vectorized` does both steps in one
    call.

    The returned function is tied to ``cipher`` as it was when compiled; if the
    cipher is modified afterwards, compile a new function.

    INPUT:

    - ``cipher`` -- **Cipher object**; the cipher to compile
    - ``intermediate_output`` -- **boolean** (default: ``False``); if ``True``,
      the returned function also reports the values of every intermediate
      output component (for example ``round_output``), not only the final
      ``cipher_output``.  This choice is fixed at compilation time
    - ``verbosity`` -- **boolean** (default: ``False``); if ``True``, the
      generated code prints the output of every component when evaluated
    - ``evaluate_api`` -- **boolean** (default: ``False``); if ``True``, the
      returned function takes and returns integers instead of byte arrays

    OUTPUT:

    A function taking one argument, ``cipher_input``: a list with one NumPy
    ``uint8`` array per cipher input, in the order of ``cipher.inputs``.  Each
    array has shape ``(number_of_bytes, number_of_samples)``: column ``j``
    holds sample ``j``, most significant byte first.  The function returns:

    - when ``intermediate_output`` is ``False``, a list whose last entry is the
      cipher output as a ``uint8`` array of shape
      ``(number_of_samples, number_of_bytes)``;
    - when ``intermediate_output`` is ``True``, a dictionary mapping each output
      tag (such as ``"round_output"`` or ``"cipher_output"``) to the list of
      arrays of its components, in evaluation order.

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.evaluator import compile_vectorized_evaluation_function
        sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
        sage: speck = SpeckBlockCipher(number_of_rounds=22)
        sage: speck.inputs
        ['plaintext', 'key']
        sage: evaluate_speck = compile_vectorized_evaluation_function(speck)

    Two samples: the official Speck32/64 test vector, and the all-zero
    plaintext and key::

        sage: plaintext = np.array([[0x65, 0x00], [0x74, 0x00], [0x69, 0x00], [0x4c, 0x00]], dtype=np.uint8)
        sage: key = np.array([[0x19, 0x00], [0x18, 0x00], [0x11, 0x00], [0x10, 0x00],
        ....:                 [0x09, 0x00], [0x08, 0x00], [0x01, 0x00], [0x00, 0x00]], dtype=np.uint8)
        sage: ciphertexts = evaluate_speck([plaintext, key])[-1]
        sage: ciphertexts.shape
        (2, 4)
        sage: [hex(int.from_bytes(bytes(row), "big")) for row in ciphertexts]
        ['0xa86842f2', '0x2bb9c642']

    The same function can be called again on another batch without compiling
    the cipher again::

        sage: evaluate_speck([plaintext[:, :1], key[:, :1]])[-1].tolist()
        [[168, 104, 66, 242]]

    With ``intermediate_output=True``, every tagged output is returned::

        sage: evaluate_speck_rounds = compile_vectorized_evaluation_function(speck, intermediate_output=True)
        sage: outputs = evaluate_speck_rounds([plaintext, key])
        sage: sorted(outputs)
        ['cipher_output', 'round_key_output', 'round_output']
        sage: len(outputs["round_output"])
        21
    """
    python_code_string = (
        code_generator.generate_byte_based_vectorized_python_code_string(
            cipher,
            store_intermediate_outputs=intermediate_output,
            verbosity=verbosity,
            integers_inputs_and_outputs=evaluate_api,
        )
    )
    f_module = ModuleType("evaluate")
    exec(python_code_string, f_module.__dict__)

    def evaluate_batch(cipher_input):
        return f_module.evaluate(cipher_input, intermediate_output)

    return evaluate_batch


def evaluate_vectorized(
    cipher,
    cipher_input,
    intermediate_output=False,
    verbosity=False,
    evaluate_api=False,
):
    """
    Evaluate ``cipher`` once on the batch ``cipher_input``.

    This compiles the cipher with :func:`compile_vectorized_evaluation_function`
    and immediately calls the resulting function on ``cipher_input``.  The
    arguments and the result have the same meaning as there.  To evaluate the
    same cipher on many batches, compile once with
    :func:`compile_vectorized_evaluation_function` and reuse the function.
    """
    evaluate_batch = compile_vectorized_evaluation_function(
        cipher,
        intermediate_output=intermediate_output,
        verbosity=verbosity,
        evaluate_api=evaluate_api,
    )
    return evaluate_batch(cipher_input)


def evaluate_with_intermediate_outputs_continuous_diffusion_analysis(
    cipher,
    cipher_input,
    sbox_precomputations,
    sbox_precomputations_mix_columns,
    verbosity=False,
):
    python_code_string = (
        code_generator.generate_python_code_string_for_continuous_diffusion_analysis(
            cipher, verbosity
        )
    )
    python_code_string = python_code_string.replace(
        "def evaluate(input):",
        "def evaluate(input, sbox_precomputations, sbox_precomputations_mix_columns):",
    )

    f_module = ModuleType("evaluate_continuous_diffusion_analysis")
    exec(python_code_string, f_module.__dict__)

    return f_module.evaluate(
        cipher_input, sbox_precomputations, sbox_precomputations_mix_columns
    )
