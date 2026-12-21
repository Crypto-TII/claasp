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

import importlib
import importlib.util
import inspect
import os
import sys
import warnings
from copy import deepcopy
from functools import partial
from itertools import product

import claasp
from claasp import editor
from claasp.cipher_modules import code_generator, evaluator, tester
from claasp.cipher_modules.inverse_cipher import *
from claasp.cipher_modules.inverse_cipher import (
    _apply_inversion_step,
    _AvailableBits,
    _cipher_view_components_with_inputs,
    _get_all_equivalent_bits,
    _inversion_stall_message,
)
from claasp.cipher_modules.models.algebraic.algebraic_model import AlgebraicModel
from claasp.components.cipher_output_component import CipherOutput
from claasp.compound_xor_differential_cipher import convert_to_compound_xor_cipher
from claasp.name_mappings import CIPHER_INVERSE_SUFFIX
from claasp.rounds import Rounds

tii_path = inspect.getfile(claasp)
tii_dir_path = os.path.dirname(tii_path)
TII_C_LIB_PATH = f"{tii_dir_path}/cipher/"


def _values_or_one_bit(values, size):
    if values is None:
        return [1 << i for i in range(size)]
    if not all(0 < value < 1 << size for value in values):
        raise ValueError(f"plaintext_values, key_values and output_values must be nonzero and fit in "
                         f"their size ({size} bits here)")
    return list(values)


class Cipher:
    def __init__(
        self,
        family_name,
        cipher_type,
        cipher_inputs,
        cipher_inputs_bit_size,
        cipher_output_bit_size,
        cipher_reference_code=None,
    ):
        """
        Construct an instance of the Cipher class.

        This class is used to store compact representations of a editor.

        INPUT:

        - ``family_name`` -- **string**; the name of the family of the cipher (e.g. sha, aes, speck, etc,
          with no postfix)
        - ``cipher_type`` -- **string**; type of the cipher (e.g. block, stream, hash...)
        - ``cipher_inputs`` -- **list**; list of inputs of the cipher (e.g., key, plaintext...)
        - ``cipher_inputs_bit_size`` -- **list**; list of the lengths of the inputs
        - ``cipher_output_bit_size`` -- **integer**; number of bits of the output
        - ``cipher_reference_code`` -- **string**; generated python code

        EXAMPLES::

        sage: from claasp.cipher import Cipher
        sage: from claasp.name_mappings import PERMUTATION
        sage: cipher = Cipher("cipher_name", PERMUTATION, ["input"], [6], 6)
        sage: cipher.add_round()
        sage: sbox_0_0 = cipher.add_sbox_component(["input"], [[0,1,2]], 4, [6,7,0,1,2,3,4,5])
        sage: sbox_0_1 = cipher.add_sbox_component(["input"], [[3,4,5]], 4, [7,0,1,2,3,4,5,6])
        sage: rotate_0_2 = cipher.add_rotate_component([sbox_0_0.id, sbox_0_1.id], [[0,1,2],[3,4,5]], 6, 3)
        sage: cipher.add_round()
        sage: sbox_1_0 = cipher.add_sbox_component([rotate_0_2.id], [[0,1,2]], 4, [6,7,0,1,2,3,4,5])
        sage: sbox_1_1 = cipher.add_sbox_component([rotate_0_2.id], [[3,4,5]], 4, [7,0,1,2,3,4,5,6])
        sage: rotate_1_2 = cipher.add_rotate_component([sbox_1_0.id, sbox_1_1.id], [[0,1,2],[3,4,5]], 6, 3)
        sage: cipher.id == "cipher_name_i6_o6_r2"
        True
        sage: cipher.number_of_rounds
        2
        sage: cipher.print()
        cipher_id = cipher_name_i6_o6_r2
        cipher_type = permutation
        cipher_inputs = ['input']
        cipher_inputs_bit_size = [6]
        cipher_output_bit_size = 6
        cipher_number_of_rounds = 2
        <BLANKLINE>
           # round = 0 - round component = 0
           id = sbox_0_0
           type = sbox
           input_bit_size = 3
           input_id_link = ['input']
           input_bit_positions = [[0, 1, 2]]
           output_bit_size = 4
           description = [6, 7, 0, 1, 2, 3, 4, 5]
        <BLANKLINE>
           # round = 0 - round component = 1
           id = sbox_0_1
           type = sbox
           input_bit_size = 3
           input_id_link = ['input']
           input_bit_positions = [[3, 4, 5]]
           output_bit_size = 4
           description = [7, 0, 1, 2, 3, 4, 5, 6]
        <BLANKLINE>
           # round = 0 - round component = 2
           id = rot_0_2
           type = word_operation
           input_bit_size = 6
           input_id_link = ['sbox_0_0', 'sbox_0_1']
           input_bit_positions = [[0, 1, 2], [3, 4, 5]]
           output_bit_size = 6
           description = ['ROTATE', 3]
        <BLANKLINE>
           # round = 1 - round component = 0
           id = sbox_1_0
           type = sbox
           input_bit_size = 3
           input_id_link = ['rot_0_2']
           input_bit_positions = [[0, 1, 2]]
           output_bit_size = 4
           description = [6, 7, 0, 1, 2, 3, 4, 5]
        <BLANKLINE>
           # round = 1 - round component = 1
           id = sbox_1_1
           type = sbox
           input_bit_size = 3
           input_id_link = ['rot_0_2']
           input_bit_positions = [[3, 4, 5]]
           output_bit_size = 4
           description = [7, 0, 1, 2, 3, 4, 5, 6]
        <BLANKLINE>
           # round = 1 - round component = 2
           id = rot_1_2
           type = word_operation
           input_bit_size = 6
           input_id_link = ['sbox_1_0', 'sbox_1_1']
           input_bit_positions = [[0, 1, 2], [3, 4, 5]]
           output_bit_size = 6
           description = ['ROTATE', 3]
        cipher_reference_code = None
        """
        self._family_name = family_name
        self._type = cipher_type
        self._inputs = cipher_inputs
        self._inputs_bit_size = cipher_inputs_bit_size
        self._output_bit_size = cipher_output_bit_size
        self._rounds = Rounds()
        self._reference_code = cipher_reference_code
        self._id = self.make_cipher_id()
        self._file_name = self.make_file_name()

    def __repr__(self):
        return self.id

    def _are_there_not_forbidden_components(self, forbidden_types, forbidden_descriptions):
        return self._rounds.are_there_not_forbidden_components(forbidden_types, forbidden_descriptions)

    def add_and_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_and_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_cipher_output_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_cipher_output_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_constant_component(self, output_bit_size, value):
        return editor.add_constant_component(self, output_bit_size, value)

    def add_fsr_component(self, input_id_links, input_bit_positions, output_bit_size, description):
        return editor.add_fsr_component(self, input_id_links, input_bit_positions, output_bit_size, description)

    def add_intermediate_output_component(self, input_id_links, input_bit_positions, output_bit_size, output_tag):
        return editor.add_intermediate_output_component(
            self, input_id_links, input_bit_positions, output_bit_size, output_tag
        )

    def add_linear_layer_component(self, input_id_links, input_bit_positions, output_bit_size, description):
        return editor.add_linear_layer_component(
            self, input_id_links, input_bit_positions, output_bit_size, description
        )

    def add_mix_column_component(
        self,
        input_id_links,
        input_bit_positions,
        output_bit_size,
        mix_column_description,
    ):
        return editor.add_mix_column_component(
            self,
            input_id_links,
            input_bit_positions,
            output_bit_size,
            mix_column_description,
        )

    def add_modadd_component(self, input_id_links, input_bit_positions, output_bit_size, modulus=None):
        return editor.add_modadd_component(self, input_id_links, input_bit_positions, output_bit_size, modulus)

    def add_modmul_component(self, input_id_links, input_bit_positions, output_bit_size, modulus=None):
        return editor.add_modmul_component(self, input_id_links, input_bit_positions, output_bit_size, modulus)

    def add_modsub_component(self, input_id_links, input_bit_positions, output_bit_size, modulus=None):
        return editor.add_modsub_component(self, input_id_links, input_bit_positions, output_bit_size, modulus)

    def add_idea_modmul_component(self, input_id_links, input_bit_positions, output_bit_size, modulus=None):
        return editor.add_idea_modmul_component(self, input_id_links, input_bit_positions, output_bit_size, modulus)

    def add_not_component(self, input_id_links, input_bit_positions, output_bit_size):

        return editor.add_not_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_or_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_or_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_permutation_component(
        self,
        input_id_links,
        input_bit_positions,
        output_bit_size,
        permutation_description,
        word_size=1,
    ):
        return editor.add_permutation_component(
            self,
            input_id_links,
            input_bit_positions,
            output_bit_size,
            permutation_description,
            word_size,
        )

    def add_reverse_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_reverse_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_rotate_component(self, input_id_links, input_bit_positions, output_bit_size, parameter):
        return editor.add_rotate_component(self, input_id_links, input_bit_positions, output_bit_size, parameter)

    def add_round(self):
        editor.add_round(self)

    def add_round_key_output_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_round_key_output_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_round_output_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_round_output_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_sbox_component(self, input_id_links, input_bit_positions, output_bit_size, description):
        return editor.add_sbox_component(self, input_id_links, input_bit_positions, output_bit_size, description)

    def add_shift_component(self, input_id_links, input_bit_positions, output_bit_size, parameter):
        return editor.add_shift_component(self, input_id_links, input_bit_positions, output_bit_size, parameter)

    def add_shift_rows_component(self, input_id_links, input_bit_positions, rotation_amount=1, word_bit_size=8,
                                 number_of_words=4):
        return editor.add_shift_rows_component(
            self,
            input_id_links,
            input_bit_positions,
            rotation_amount,
            word_bit_size,
            number_of_words,
        )

    def add_sigma_component(
        self,
        input_id_links,
        input_bit_positions,
        output_bit_size,
        rotation_amounts_parameter,
    ):
        return editor.add_sigma_component(
            self,
            input_id_links,
            input_bit_positions,
            output_bit_size,
            rotation_amounts_parameter,
        )

    def add_theta_gaston_component(
        self,
        input_id_links,
        input_bit_positions,
        output_bit_size,
        rotation_amounts_parameter,
    ):
        return editor.add_theta_gaston_component(
            self,
            input_id_links,
            input_bit_positions,
            output_bit_size,
            rotation_amounts_parameter,
        )

    def add_theta_keccak_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_theta_keccak_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_theta_xoodoo_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_theta_xoodoo_component(self, input_id_links, input_bit_positions, output_bit_size)

    def add_variable_rotate_component(self, input_id_links, input_bit_positions, output_bit_size, parameter):
        return editor.add_variable_rotate_component(
            self, input_id_links, input_bit_positions, output_bit_size, parameter
        )

    def add_variable_shift_component(self, input_id_links, input_bit_positions, output_bit_size, parameter):
        return editor.add_variable_shift_component(
            self, input_id_links, input_bit_positions, output_bit_size, parameter
        )

    def add_word_permutation_component(
        self,
        input_id_links,
        input_bit_positions,
        output_bit_size,
        permutation_description,
        word_size,
    ):
        return editor.add_word_permutation_component(
            self,
            input_id_links,
            input_bit_positions,
            output_bit_size,
            permutation_description,
            word_size,
        )

    def add_xor_component(self, input_id_links, input_bit_positions, output_bit_size):
        return editor.add_xor_component(self, input_id_links, input_bit_positions, output_bit_size)

    def as_python_dictionary(self):
        return {
            "cipher_id": self._id,
            "cipher_type": self._type,
            "cipher_inputs": self._inputs,
            "cipher_inputs_bit_size": self._inputs_bit_size,
            "cipher_output_bit_size": self._output_bit_size,
            "cipher_number_of_rounds": self.number_of_rounds,
            "cipher_rounds": self._rounds.rounds_as_python_dictionary(),
            "cipher_reference_code": self._reference_code,
        }

    def component_from(self, round_number, index):
        return self._rounds.component_from(round_number, index)

    def delete_generated_evaluate_c_shared_library(self):
        """
        Delete the file named <id_cipher>_evaluate.c and the corresponding executable.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher as fancy
            sage: fancy().delete_generated_evaluate_c_shared_library() # doctest: +SKIP
        """
        code_generator.delete_generated_evaluate_c_shared_library(self)

    def evaluate(self, cipher_input, intermediate_output=False, verbosity=False):
        """
        Return the output of the cipher.

        INPUT:

        - ``cipher_input`` -- **list**; block cipher inputs
        - ``intermediate_output`` -- **boolean** (default: `False`); set this flag to True to return a dictionary with
          each intermediate output
        - ``verbosity`` -- **boolean** (default: `False`); set this flag to True to print the input/output of each
          component

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.identity_cipher import IdentityCipher as identity
            sage: identity().evaluate([0x01234567])
            19088743
        """
        return evaluator.evaluate(self, cipher_input, intermediate_output, verbosity)

    def evaluate_using_c(self, inputs, intermediate_output=False, verbosity=False):
        """
        Return the output of the cipher.

        INPUT:

        - ``inputs``
        - ``intermediate_output`` -- **boolean** (default: `False`); Set this flag to True in order to return a
          dictionary with each intermediate output
        - ``verbosity`` -- **boolean** (default: `False`); Set this flag to True in order to print the input/output of
          each component

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher as fancy
            sage: fancy(number_of_rounds=2).evaluate_using_c([0x012345,0x89ABCD], True) # random
            {'round_key_output': [3502917, 73728],
             'round_output': [9834215],
             'cipher_output': [7457252]}
        """
        return evaluator.evaluate_using_c(self, inputs, intermediate_output, verbosity)

    def cuda_evaluator(self, inverse=False, cache_dir=None):
        """Return a reusable CUDA evaluator for this graph (or its valid inverse).

        CUDA is optional. The first call compiles the graph; subsequent calls on
        this cipher instance reuse the loaded library. Compilation duration is
        available as ``compile_seconds`` on the returned evaluator.
        """
        from claasp.cipher_modules.cuda_evaluator import get_cached_evaluator

        return get_cached_evaluator(self, inverse=inverse, cache_dir=cache_dir)

    def evaluate_using_cuda(self, cipher_input, inverse=False):
        """Evaluate uint8 input matrices and return sample-major output bytes.

        Each input has shape ``(input_bytes, samples)`` as in
        :meth:`evaluate_vectorized`. The output has shape
        ``(samples, output_bytes)`` with most significant byte first.
        """
        return self.cuda_evaluator(inverse=inverse).evaluate(cipher_input)

    def cipher_inverse(self):
        """
        Return the graph representation of the inverse of the cipher under analysis

        EXAMPLE::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: key = 0xabcdef01abcdef01
            sage: plaintext = 0x01234567
            sage: cipher = SpeckBlockCipher(number_of_rounds=2)
            sage: ciphertext = cipher.evaluate([plaintext, key])
            sage: cipher_inv = cipher.cipher_inverse()
            sage: cipher_inv.evaluate([ciphertext, key]) == plaintext
            True

        TEST::

            sage: from claasp.ciphers.permutations.ascon_sbox_sigma_permutation import AsconSboxSigmaPermutation
            sage: plaintext = 0
            sage: cipher = AsconSboxSigmaPermutation(number_of_rounds=1)
            sage: ciphertext = cipher.evaluate([plaintext])
            sage: cipher_inv = cipher.cipher_inverse()
            sage: cipher_inv.evaluate([ciphertext]) == plaintext
            True
        """
        inverted_cipher = Cipher(
            f"{self.id}{CIPHER_INVERSE_SUFFIX}",
            f"{self.type}",
            [],
            [],
            self.output_bit_size,
        )

        inverted_cipher_components = []
        cipher_components_tmp = _cipher_view_components_with_inputs(self)
        available_bits = _AvailableBits()
        key_schedule_component_ids = get_key_schedule_component_ids(self)
        all_equivalent_bits = _get_all_equivalent_bits(self)
        while cipher_components_tmp:
            # Rebuild the worklist each pass instead of list.remove(c) mid-iteration: remove() is an
            # O(n) scan (O(n^2) over a pass) and mutating the list while iterating it silently skips
            # the element after each removed one. Collect the still-unprocessed components and, if a
            # whole pass makes no progress, the inversion is stalled.
            unprocessed_components = []
            for c in cipher_components_tmp:
                inverted_component = _apply_inversion_step(
                    c, available_bits, all_equivalent_bits, key_schedule_component_ids, self
                )
                if inverted_component is not None:
                    inverted_cipher_components.append(inverted_component)
                else:
                    unprocessed_components.append(c)
            if len(unprocessed_components) == len(cipher_components_tmp):
                raise ValueError(_inversion_stall_message(cipher_components_tmp))
            cipher_components_tmp = unprocessed_components

        # STEP 3 - rebuild cipher
        for _ in range(self.number_of_rounds):
            inverted_cipher.add_round()
        for component in inverted_cipher_components:
            if component.type == CIPHER_INPUT:
                inverted_cipher.inputs.append(component.id)
                inverted_cipher.inputs_bit_size.append(component.output_bit_size)
            elif component.type == CIPHER_OUTPUT:
                inverted_cipher._rounds.round_at(self.number_of_rounds - 1)._components.append(component)
            elif component.id in key_schedule_component_ids:
                inverted_cipher._rounds.round_at(0)._components.append(component)
            else:
                inverted_cipher._rounds.round_at(self.number_of_rounds - 1 - component.round)._components.append(
                    component
                )

        # STEP 3b - order the inverse inputs in one-to-one correspondence with the forward
        # cipher's inputs: each surviving forward input (key, tweak, ...) keeps its position, and
        # the forward input replaced by the inverse's ciphertext input (the original cipher_output,
        # now an input here) takes that input's slot. Otherwise the input order would depend on the
        # worklist processing order rather than mirroring the forward primitive.
        bit_size_by_input = dict(zip(inverted_cipher.inputs, inverted_cipher.inputs_bit_size))
        new_inverse_inputs = [input_id for input_id in inverted_cipher.inputs if input_id not in self.inputs]
        ordered_inputs = []
        new_inputs_placed = False
        for forward_input in self.inputs:
            if forward_input in bit_size_by_input:
                ordered_inputs.append(forward_input)
            elif not new_inputs_placed:
                ordered_inputs.extend(new_inverse_inputs)
                new_inputs_placed = True
        if not new_inputs_placed:
            ordered_inputs.extend(new_inverse_inputs)
        inverted_cipher._inputs = ordered_inputs
        inverted_cipher._inputs_bit_size = [bit_size_by_input[input_id] for input_id in ordered_inputs]

        inverted_cipher.sort_cipher()

        return inverted_cipher

    def get_partial_cipher(self, start_round=None, end_round=None, keep_key_schedule=True):
        """
        Return a new cipher made of the rounds ``[start_round, end_round]`` of this cipher.

        Components outside the range are pruned and the dangling links are rewired onto the slice
        boundary. When ``start_round > 0`` the slice's data input is re-rooted to the state entering
        ``start_round``; ``keep_key_schedule`` controls whether the key schedule is retained.

        INPUT:

        - ``start_round`` -- **integer** (default: 0); first round to keep
        - ``end_round`` -- **integer** (default: last round); last round to keep
        - ``keep_key_schedule`` -- **bool** (default: True); keep the full key-schedule components

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(number_of_rounds=4)
            sage: partial = speck.get_partial_cipher(1, 2)
            sage: partial.inputs
            ['intermediate_output_0_6', 'key']
            sage: partial.all_components_ids()[-1]
            'intermediate_output_3_11'
        """
        if start_round is None:
            start_round = 0
        if end_round is None:
            end_round = self.number_of_rounds - 1

        assert end_round < self.number_of_rounds
        assert start_round <= end_round

        inputs = deepcopy(self.inputs)
        partial_cipher = Cipher(
            f"{self.family_name}_partial_{start_round}_to_{end_round}",
            f"{self.type}",
            inputs,
            deepcopy(self._inputs_bit_size),
            self.output_bit_size,
        )
        for round in self.rounds_as_list:
            partial_cipher.rounds_as_list.append(deepcopy(round))

        editor._extract_partial_cipher(self, partial_cipher, start_round, end_round, keep_key_schedule)

        return partial_cipher

    def add_suffix_to_components(self, suffix, component_id_list=None):
        renamed_inputs = self.inputs
        if component_id_list is None:
            component_id_list = self.all_components_ids() + self.inputs
            renamed_inputs = [f"{input}{suffix}" if input in component_id_list else input for input in self.inputs]
        renamed_cipher = Cipher(
            f"{self.family_name}",
            f"{self.type}",
            renamed_inputs,
            self.inputs_bit_size,
            self.output_bit_size,
        )
        for round in self.rounds_as_list:
            renamed_cipher.add_round()
            for component_number in range(round.number_of_components):
                component = round.component_from(component_number)
                renamed_input_id_links = [
                    f"{id}{suffix}" if id in component_id_list else id for id in component.input_id_links
                ]
                if component.id in component_id_list:
                    renamed_component_id = f"{component.id}{suffix}"
                else:
                    renamed_component_id = component.id
                renamed_component = Component(
                    renamed_component_id,
                    component.type,
                    Input(
                        component.input_bit_size,
                        renamed_input_id_links,
                        component.input_bit_positions,
                    ),
                    component.output_bit_size,
                    component.description,
                )
                renamed_component.__class__ = component.__class__
                renamed_cipher.rounds.current_round.add_component(renamed_component)

        return renamed_cipher

    def cipher_partial_inverse(self, start_round=None, end_round=None, keep_key_schedule=False):
        """
        Returns the inverted portion of a cipher.

        INPUT:

        - ``start_round`` -- **integer**; initial round number of the partial cipher
        - ``end_round`` -- **integer**; final round number of the partial cipher

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: key = 0xabcdef01abcdef01
            sage: plaintext = 0x01234567
            sage: speck = SpeckBlockCipher(number_of_rounds=3)
            sage: result = speck.evaluate([plaintext, key], intermediate_output=True)
            sage: partial_speck = speck.cipher_partial_inverse(1, 2, keep_key_schedule=True)
            sage: partial_speck.evaluate([result[0], key]) == result[2]['intermediate_output_0_6'][0]
            True

        """

        partial_cipher = self.get_partial_cipher(start_round, end_round, True)
        partial_cipher_inverse = partial_cipher.cipher_inverse()

        key_schedule_component_ids = get_key_schedule_component_ids(partial_cipher_inverse)
        key_schedule_components = [
            partial_cipher_inverse.component_from_id(id) for id in key_schedule_component_ids if INPUT_KEY not in id
        ]

        if not keep_key_schedule:
            editor.remove_components(partial_cipher_inverse, key_schedule_components)

        return partial_cipher_inverse

    def evaluate_vectorized(
        self,
        cipher_input,
        intermediate_output=False,
        verbosity=False,
        evaluate_api=False,
        bit_based=False,
    ):
        """
        Return the output of the cipher for multiple inputs.

        The inputs are given as a list cipher_input,such that cipher_inputs[0] contains the first input,
        and cipher_inputs[1] the second.
        Each of the inputs is given as a numpy ndarray of np.uint8, of shape n*m, where n is the size
        (in bytes) of the input, and m is the number of samples.

        The return is a list of m*n ndarrays (format transposed compared to the input format),
        where the list is of size 1 if intermediate_output is False, and NUMBER_OF_ROUNDS otherwise.

        This function determines automatically if a bit-based evaluation is required,
        and does the transformation transparently. The inputs and outputs are similar to evaluate_vectorized_byte.

        INPUT:

        - ``cipher_input`` -- **list**; block cipher inputs (ndarray of uint8 representing one byte each, n rows, m columns,
          with m the number of inputs to evaluate)
        - ``intermediate_output`` -- **boolean** (default: `False`)
        - ``verbosity`` -- **boolean** (default: `False`); set this flag to True in order to print the input/output of
          each component
        - ``evaluate_api`` -- **boolean** (default: `False`); if set to True, takes integer inputs (as the evaluate function)
          and returns integer inputs; it is expected that
          cipher.evaluate(x) == cipher.evaluate_vectorized(x, evaluate_api = True) is True.

        EXAMPLES::

            sage: import numpy as np
            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher as speck
            sage: speck = speck(block_bit_size=32, key_bit_size=64, number_of_rounds=22)
            sage: K=np.random.randint(256, size=(8,2), dtype=np.uint8)
            sage: X=np.random.randint(256, size=(4,2), dtype=np.uint8)
            sage: result=speck.evaluate_vectorized([X, K])
            sage: K0Lib=int.from_bytes(K[:,0].tobytes(), byteorder='big')
            sage: K1Lib=int.from_bytes(K[:,1].tobytes(), byteorder='big')
            sage: X0Lib=int.from_bytes(X[:,0].tobytes(), byteorder='big')
            sage: X1Lib=int.from_bytes(X[:,1].tobytes(), byteorder='big')
            sage: C0Lib=speck.evaluate([X0Lib, K0Lib])
            sage: C1Lib=speck.evaluate([X1Lib, K1Lib])
            sage: int.from_bytes(result[-1][0].tobytes(), byteorder='big') == C0Lib
            True
            sage: int.from_bytes(result[-1][1].tobytes(), byteorder='big') == C1Lib
            True
        """
        return evaluator.evaluate_vectorized(self, cipher_input, intermediate_output, verbosity, evaluate_api)

    def evaluate_with_intermediate_outputs_continuous_diffusion_analysis(
        self,
        cipher_input,
        sbox_precomputations,
        sbox_precomputations_mix_columns,
        verbosity=False,
    ):
        """
        Return the output of the continuous generalized cipher.

        INPUT:

        - ``cipher_input`` -- **list of Decimal**; block cipher input message
        - ``sbox_precomputations`` **dictionary**
        - ``sbox_precomputations_mix_columns`` **dictionary**
        - ``verbosity`` -- **boolean** (default: `False`); set this flag to True in order to print the input/output of
          each component


        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher as speck
            sage: from decimal import *
            sage: plaintext_input = [Decimal('1') for i in range(32)]
            sage: plaintext_input[10] = Decimal('0.802999073954890452142763024312444031238555908203125')
            sage: key_input = [Decimal('-1') for i in range(64)]
            sage: cipher_inputs = [plaintext_input, key_input]
            sage: output = speck(number_of_rounds=2).evaluate_with_intermediate_outputs_continuous_diffusion_analysis(
            ....:     cipher_inputs,
            ....:     {},
            ....:     {}
            ....: )
            sage: output[0][0] == Decimal('-1.000000000')
            True
        """
        return evaluator.evaluate_with_intermediate_outputs_continuous_diffusion_analysis(
            self,
            cipher_input,
            sbox_precomputations,
            sbox_precomputations_mix_columns,
            verbosity,
        )

    def generate_bit_based_c_code(self, intermediate_output=False, verbosity=False):
        """
        Return a string containing the C code that defines the self.evaluate() method.

        INPUT:

        - ``intermediate_output`` -- **boolean** (default: `False`); set this flag to True in order to return a
          dictionary with each intermediate output
        - ``verbosity`` -- **boolean** (default: `False`); set this flag to True in order to make the code print the
          input/output of each component

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher as fancy
            sage: s = fancy().generate_bit_based_c_code()
            sage: s[:8] == '#include'
            True
        """
        return code_generator.generate_bit_based_c_code(self, intermediate_output, verbosity)

    def generate_evaluate_c_code_shared_library(self, intermediate_output=False, verbosity=False):
        """
        Store the C code in a file named <id_cipher>_evaluate.c, and build the corresponding executable.

        INPUT:

        - ``intermediate_output`` -- **boolean** (default: `False`); set this flag to True in order to make the C code
          print a dictionary with each intermediate output
        - ``verbosity`` -- **boolean** (default: `False`); set this flag to True in order to make the C code print the
          input/output of each component

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher as fancy
            sage: fancy().generate_evaluate_c_code_shared_library() # doctest: +SKIP
        """
        code_generator.generate_evaluate_c_code_shared_library(self, intermediate_output, verbosity)

    def generate_word_based_c_code(self, word_size, intermediate_output=False, verbosity=False):
        """
        Return a string containing the optimized C code that defines the self.evaluate() method.

        INPUT:

        - ``word_size`` -- **integer**; the size of the word
        - ``intermediate_output`` -- **boolean** (default: `False`); set this flag to True in order to return a
          dictionary with each intermediate output
        - ``verbosity`` -- **boolean** (default: `False`); set this flag to True in order to make the code print the
          input/output of each component

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher as speck
            sage: word_based_c_code = speck().generate_word_based_c_code(20)
            sage: word_based_c_code[:8] == '#include'
            True
        """
        return code_generator.generate_word_based_c_code(self, word_size, intermediate_output, verbosity)

    def all_components(self):
        return self._rounds.all_components()

    def all_components_ids(self):
        return self._rounds.all_components_ids()

    def get_all_inputs_bit_positions(self):
        return {cipher_input: range(bit_size) for cipher_input, bit_size in zip(self._inputs, self._inputs_bit_size)}

    def component_from_id(self, component_id):
        """
        Return the component according to the id given as input.

        INPUT:

        - ``id_component`` -- **string**; id of a component

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher
            sage: fancy = FancyBlockCipher(number_of_rounds=2)
            sage: component = fancy.component_from_id('sbox_0_0')
            sage: component.description
            [0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15]
        """
        return self._rounds.component_from_id(component_id)

    def get_successor_components(self, component):
        return self._rounds.get_successor_components(component.id)

    def components_in_round(self, round_number):
        return self._rounds.components_in_round(round_number)

    def get_current_component_id(self):
        """
        Use this function to get the current component id.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.name_mappings import PERMUTATION
            sage: cipher = Cipher("cipher_name", PERMUTATION, ["input"], [4], 4)
            sage: cipher.add_round()
            sage: constant_0_0 = cipher.add_constant_component(4, 0xF)
            sage: constant_0_1 = cipher.add_constant_component(4, 0xF)
            sage: cipher.add_round()
            sage: constant_1_0 = cipher.add_constant_component(4, 0xF)
            sage: cipher.get_current_component_id()
            'constant_1_0'
        """
        if self.current_round_number is None:
            return "no component in this cipher"
        index_of_last_component = self._rounds.current_round_number_of_components - 1
        return self._rounds.component_from(self.current_round_number, index_of_last_component).id

    def get_number_of_components_in_round(self, round_number):
        return self._rounds.number_of_components(round_number)

    def round_from_component_id(self, component_id):
        """
        Return the round according to the round of the component id given as input.

        INPUT:

        - ``id_component`` -- **string**; id of a component

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher
            sage: fancy = FancyBlockCipher(number_of_rounds=2)
            sage: fancy.round_from_component_id('xor_1_14')
            1
        """
        return self._rounds.round_from_component_id(component_id)

    def impossible_differential_search(self, technique="sat", solver=None, scenario="single-key", **options):
        """
        Return a list of impossible differentials if there are any; otherwise return an empty list.

        See :meth:`find_impossible_property` for the arguments; ``options`` are ``plaintext_values``,
        ``key_values`` and ``output_values``.
        """
        return self.find_impossible_property(
            type="differential", technique=technique, solver=solver, scenario=scenario, **options
        )

    def is_algebraically_secure(self, timeout):
        """
        Return `True` if the cipher is resistant against algebraic attack.

        INPUT:

        - ``timeout`` -- **integer**; the timeout for the Grobner basis computation in seconds
        """
        algebraic_model = AlgebraicModel(self)
        return algebraic_model.is_algebraically_secure(timeout)

    def is_andrx(self):
        """
        Return True if the cipher is AndRX, False otherwise.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.midori_block_cipher import MidoriBlockCipher
            sage: midori = MidoriBlockCipher(number_of_rounds=20)
            sage: midori.is_andrx()
            False
        """
        forbidden_types = {"sbox", "mix_column", "linear_layer"}
        forbidden_descriptions = {
            "OR",
            "MODADD",
            "MODSUB",
            "SHIFT",
            "SHIFT_BY_VARIABLE_AMOUNT",
        }

        return self._are_there_not_forbidden_components(forbidden_types, forbidden_descriptions)

    def is_arx(self):
        """
        Return True if the cipher is ARX, False otherwise.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.midori_block_cipher import MidoriBlockCipher
            sage: midori = MidoriBlockCipher(number_of_rounds=20)
            sage: midori.is_arx()
            False
        """
        forbidden_types = {"sbox", "mix_column", "linear_layer"}
        forbidden_descriptions = {
            "OR",
            "AND",
            "MODSUB",
            "SHIFT",
            "SHIFT_BY_VARIABLE_AMOUNT",
        }

        return self._are_there_not_forbidden_components(forbidden_types, forbidden_descriptions)

    def is_power_of_2_word_based(self):
        """
        Return the word size if the cipher is word based (64, 32, 16 or 8 bits), False otherwise.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.xtea_block_cipher import XTeaBlockCipher
            sage: XTeaBlockCipher(number_of_rounds=32).is_power_of_2_word_based()
            32
            sage: from claasp.ciphers.block_ciphers.midori_block_cipher import MidoriBlockCipher
            sage: MidoriBlockCipher(number_of_rounds=16).is_power_of_2_word_based()
            False
        """
        return self._rounds.is_power_of_2_word_based()

    def is_shift_arx(self):
        """
        Return True if the cipher is Shift-ARX, False otherwise.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.xtea_block_cipher import XTeaBlockCipher
            sage: xtea = XTeaBlockCipher(number_of_rounds=32)
            sage: xtea.is_shift_arx()
            True
        """
        forbidden_types = {SBOX, MIX_COLUMN, LINEAR_LAYER}
        forbidden_descriptions = {"AND", "OR", "MODSUB"}

        return self._are_there_not_forbidden_components(forbidden_types, forbidden_descriptions)

    def _uniform_sbox_size(self):
        """
        Return the common S-box ``input_bit_size`` if the cipher has at least one S-box and all
        S-boxes share the same size, otherwise ``None``.

        Shared by :meth:`is_spn` and :meth:`has_uniform_sboxes` so that the "does this cipher have
        a single, well-defined S-box size" check lives in one place.
        """
        _, _, _, set_of_sbox_sizes = self.get_sizes_of_components_by_type()
        if len(set_of_sbox_sizes) != 1:
            return None
        return next(iter(set_of_sbox_sizes))

    def is_spn(self):
        """
        Return True if the cipher is SPN.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyaes_block_cipher import ToyAESBlockCipher
            sage: aes = ToyAESBlockCipher(number_of_rounds=2)
            sage: aes.is_spn()
            True
        """
        spn_components = {
            CIPHER_OUTPUT,
            CONSTANT,
            INTERMEDIATE_OUTPUT,
            MIX_COLUMN,
            SBOX,
            "ROTATE",
            "XOR",
        }
        (
            set_of_components,
            set_of_mix_column_sizes,
            set_of_rotate_and_shift_values,
            set_of_sbox_sizes,
        ) = self.get_sizes_of_components_by_type()
        if (len(set_of_sbox_sizes) > 1) or (len(set_of_mix_column_sizes) > 1):
            return False
        sbox_size = self._uniform_sbox_size() or 0
        mix_column_size = 0
        if len(set_of_mix_column_sizes) > 0:
            mix_column_size = set_of_mix_column_sizes.pop()
        if sbox_size == 0 and mix_column_size == 0 or sbox_size != mix_column_size:
            return False
        check_size = max([sbox_size, mix_column_size])
        for value in set_of_rotate_and_shift_values:
            if value % check_size != 0:
                return False
        return set_of_components <= spn_components

    def has_uniform_sboxes(self):
        """
        Return True if the cipher has at least one S-box, all S-boxes have the same input_bit_size,
        all S-boxes are square (``input_bit_size == output_bit_size``), and all components belong
        to the standard SPN or permutation component set.

        Less restrictive than :meth:`is_spn`: does not require MixColumns to be present or to have
        the same cell size as the S-boxes, and allows bit/word permutation components and SHIFT
        components (e.g. Mantis). Suitable as a compatibility check for the first-step active
        S-box count model.

        The square-S-box requirement matters because the first-step CP model derives its word
        activity arrays from the S-box's ``output_bit_size`` (see
        :meth:`Sbox.cp_xor_differential_first_step_constraints
        <claasp.components.sbox_component.Sbox.cp_xor_differential_first_step_constraints>`) while
        the common word size used everywhere else is taken from the S-box's ``input_bit_size``
        (see :meth:`is_two_step_trail_search_friendly`); for a non-square S-box, such as DES's 6-to-4
        S-boxes, the two disagree and the model would be built incorrectly.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyaes_block_cipher import ToyAESBlockCipher
            sage: ToyAESBlockCipher(number_of_rounds=1).has_uniform_sboxes()
            True
            sage: from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
            sage: UblockBlockCipher(number_of_rounds=2).has_uniform_sboxes()
            True
            sage: from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
            sage: PresentBlockCipher(number_of_rounds=1).has_uniform_sboxes()
            True
            sage: from claasp.ciphers.block_ciphers.mantis_block_cipher import MantisBlockCipher
            sage: MantisBlockCipher(number_of_rounds=2).has_uniform_sboxes()
            True
            sage: from claasp.ciphers.block_ciphers.des_block_cipher import DESBlockCipher
            sage: DESBlockCipher(number_of_rounds=1).has_uniform_sboxes()
            False
        """
        spn_components = {
            CIPHER_OUTPUT,
            CONSTANT,
            INTERMEDIATE_OUTPUT,
            MIX_COLUMN,
            PERMUTATION_COMPONENT,
            SBOX,
            "ROTATE",
            "SHIFT",
            "XOR",
        }
        if self._uniform_sbox_size() is None:
            return False
        if any(
            component.type == SBOX and component.input_bit_size != component.output_bit_size
            for component in self.all_components()
        ):
            return False
        set_of_components, _, _, _ = self.get_sizes_of_components_by_type()
        return set_of_components <= spn_components

    def is_two_step_trail_search_friendly(self):
        """
        Return True if the cipher is compatible with the two-step XOR differential trail search
        for counting the minimum number of active S-boxes.

        The word size is determined by the common S-box input size. Checks performed:

        - All S-boxes must have the same ``input_bit_size`` and all component types must belong
          to the supported set (checked via :meth:`has_uniform_sboxes`)
        - MixColumn cell sizes (``description[2]``) must be multiples of word_size

        Key schedule components with non-aligned rotations (e.g. LBlock) do not affect correctness
        when key differences are fixed to zero (the standard setting for differential trail
        searches), so they are not checked here.

        Note that :meth:`~claasp.cipher_modules.models.cp.mzn_model.MznModel.initialise_model`
        calls this method for every CP model, not just the two-step search, so any diagnostic
        emitted from here (e.g. via the ``warnings`` module) would fire on unrelated model
        construction and break doctests throughout the codebase; that is why this is a docstring
        note rather than a runtime warning.

        EXAMPLES::

            sage: from claasp.ciphers.toys.toyaes_block_cipher import ToyAESBlockCipher
            sage: ToyAESBlockCipher(number_of_rounds=1).is_two_step_trail_search_friendly()
            True
            sage: ToyAESBlockCipher(number_of_rounds=2).is_two_step_trail_search_friendly()
            True
            sage: from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
            sage: UblockBlockCipher(number_of_rounds=2).is_two_step_trail_search_friendly()
            True
            sage: from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
            sage: PresentBlockCipher(number_of_rounds=1).is_two_step_trail_search_friendly()
            True
        """
        if not self.has_uniform_sboxes():
            return False
        word_size = next(c.input_bit_size for c in self.all_components() if c.type == SBOX)
        for component in self.all_components():
            if component.type == MIX_COLUMN and component.description[2] % word_size != 0:
                return False
        return True

    def model(self, technique, problem):
        """
        Returns a model for a given technique and problem.

        INPUT:

          - ``technique`` -- **string** ; sat, smt, milp or cp
          - ``problem`` -- **string** ; xor_differential, xor_linear, cipher_model (more to be added as more model types are added to the library)
        """
        if technique == "cp":
            technique = "mzn"
            formalism = "cp"
        if problem == "xor_differential":
            constructor_name = f"{technique[0].capitalize()}{technique[1:]}XorDifferentialModel"
        elif problem == "xor_linear":
            constructor_name = f"{technique[0].capitalize()}{technique[1:]}XorLinearModel"
        elif problem == "cipher_model":
            constructor_name = f"{technique[0].capitalize()}{technique[1:]}CipherModel"

        module_name = f"claasp.cipher_modules.models.{technique}.{technique}_models.{technique}_{problem}_model"
        if technique == "mzn":
            module_name = f"claasp.cipher_modules.models.{formalism}.{technique}_models.{technique}_{problem}_model"

        module = importlib.import_module(module_name)
        constructor = getattr(module, constructor_name)
        return constructor(self)

    def get_sizes_of_components_by_type(self):
        set_of_sbox_sizes = set()
        set_of_mix_column_sizes = set()
        set_of_components = set()
        set_of_rotate_and_shift_values = set()
        for component in self._rounds.all_components():
            if component.type == SBOX:
                set_of_sbox_sizes.add(component.input_bit_size)
            if component.type == MIX_COLUMN:
                set_of_mix_column_sizes.add(component.description[2])
            if component.type == WORD_OPERATION:
                set_of_components.add(component.description[0])
                if component.description[0] == "ROTATE" or component.description[0] == "SHIFT":
                    set_of_rotate_and_shift_values.add(component.description[1])
            else:
                set_of_components.add(component.type)
        return (
            set_of_components,
            set_of_mix_column_sizes,
            set_of_rotate_and_shift_values,
            set_of_sbox_sizes,
        )

    def make_cipher_id(self):
        return editor.make_cipher_id(
            self._family_name,
            self._inputs,
            self._inputs_bit_size,
            self._output_bit_size,
            self.number_of_rounds,
        )

    def make_file_name(self):
        return editor.make_file_name(self._id)

    def print(self):
        """
        Print the structure of the cipher into the sage terminal.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.name_mappings import PERMUTATION
            sage: cipher = Cipher("cipher_name", PERMUTATION, ["input"], [32], 32)
            sage: cipher.add_round()
            sage: constant_0_0 = cipher.add_constant_component(16, 0xAB01)
            sage: constant_0_1 = cipher.add_constant_component(16, 0xAB01)
            sage: cipher.print()
            cipher_id = cipher_name_i32_o32_r1
            cipher_type = permutation
            cipher_inputs = ['input']
            cipher_inputs_bit_size = [32]
            cipher_output_bit_size = 32
            cipher_number_of_rounds = 1
            <BLANKLINE>
                # round = 0 - round component = 0
                id = constant_0_0
                type = constant
                input_bit_size = 0
                input_id_link = ['']
                input_bit_positions = [[]]
                output_bit_size = 16
                description = ['0xab01']
            <BLANKLINE>
                # round = 0 - round component = 1
                id = constant_0_1
                type = constant
                input_bit_size = 0
                input_id_link = ['']
                input_bit_positions = [[]]
                output_bit_size = 16
                description = ['0xab01']
            cipher_reference_code = None
        """
        print("cipher_id = " + self._id)
        print("cipher_type = " + self._type)
        print(f"cipher_inputs = {self._inputs}")
        print(f"cipher_inputs_bit_size = {self._inputs_bit_size}")
        print(f"cipher_output_bit_size = {self._output_bit_size}")
        print(f"cipher_number_of_rounds = {self._rounds.number_of_rounds}")
        self._rounds.print_rounds()
        if self._reference_code:
            print(f"cipher_reference_code = {self._reference_code}")
        else:
            print("cipher_reference_code = None")

    def print_as_python_dictionary(self):
        """
        Use this function to print the cipher as a python dictionary into the sage terminal.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.name_mappings import BLOCK_CIPHER, INPUT_KEY, INPUT_PLAINTEXT
            sage: cipher = Cipher("cipher_name", BLOCK_CIPHER, [INPUT_KEY, INPUT_PLAINTEXT], [32, 32], 32)
            sage: cipher.add_round()
            sage: constant_0_0 = cipher.add_constant_component(16, 0xAB01)
            sage: constant_0_1 = cipher.add_constant_component(16, 0xAB01)
            sage: cipher.print_as_python_dictionary()
            cipher = {
            'cipher_id': 'cipher_name_k32_p32_o32_r1',
            'cipher_type': 'block_cipher',
            'cipher_inputs': ['key', 'plaintext'],
            'cipher_inputs_bit_size': [32, 32],
            'cipher_output_bit_size': 32,
            'cipher_number_of_rounds': 1,
            'cipher_rounds' : [
              # round 0
              [
              {
                # round = 0 - round component = 0
                'id': 'constant_0_0',
                'type': 'constant',
                'input_bit_size': 0,
                'input_id_link': [''],
                'input_bit_positions': [[]],
                'output_bit_size': 16,
                'description': ['0xab01'],
              },
              {
                # round = 0 - round component = 1
                'id': 'constant_0_1',
                'type': 'constant',
                'input_bit_size': 0,
                'input_id_link': [''],
                'input_bit_positions': [[]],
                'output_bit_size': 16,
                'description': ['0xab01'],
              },
              ],
              ],
            'cipher_reference_code': None,
            }
        """
        print("cipher = {")
        print(f"'cipher_id': '{self._id}',")
        print(f"'cipher_type': '{self._type}',")
        print(f"'cipher_inputs': {self._inputs},")
        print(f"'cipher_inputs_bit_size': {self._inputs_bit_size},")
        print(f"'cipher_output_bit_size': {self._output_bit_size},")
        print(f"'cipher_number_of_rounds': {self._rounds.number_of_rounds},")
        print("'cipher_rounds' : [")
        self._rounds.print_rounds_as_python_dictionary()
        print("  ],")
        if self._reference_code:
            print(f"'cipher_reference_code': \n'''{self._reference_code}''',")
        else:
            print("'cipher_reference_code': None,")
        print("}")

    def add_prefix(self, prefix='upper_'):
        """Prepend ``prefix`` in component IDs and input links, in place.

        INPUT: ``prefix`` -- string (default: ``'upper_'``). This namespaces
        the graph for analyses such as boomerang searches. Round numbers and
        bit positions are preserved. The caller must avoid ID collisions.

        OUTPUT: None. IDs and links are updated; cryptographic values are
        unaffected. A nonmatching prefix is left unchanged when removing.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: obj = SpeckBlockCipher(number_of_rounds=1)
            sage: obj.add_prefix()
            sage: obj.inputs[0]
            'upper_plaintext'
            sage: obj.remove_prefix()
            sage: obj.inputs[0]
            'plaintext'
        """
        self._rounds.add_prefix(prefix)
        self._inputs = [prefix + i for i in self._inputs]

    def remove_prefix(self, prefix='upper_'):
        """Remove one leading occurrence of ``prefix`` in component IDs and input links, in place.

        INPUT: ``prefix`` -- string (default: ``'upper_'``). This namespaces
        the graph for analyses such as boomerang searches. Round numbers and
        bit positions are preserved. The caller must avoid ID collisions.

        OUTPUT: None. IDs and links are updated; cryptographic values are
        unaffected. A nonmatching prefix is left unchanged when removing.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: obj = SpeckBlockCipher(number_of_rounds=1)
            sage: obj.add_prefix()
            sage: obj.inputs[0]
            'upper_plaintext'
            sage: obj.remove_prefix()
            sage: obj.inputs[0]
            'plaintext'
        """
        self._rounds.remove_prefix(prefix)
        self._inputs = [i[len(prefix):] if i.startswith(prefix) else i for i in self._inputs]

    def print_as_python_dictionary_to_file(self, file_name=""):
        """
        Use this function to print the cipher as a python dictionary to a file.

        INPUT:

        - ``file_name`` -- **string**; a python string representing a valid file name

        EXAMPLES::

            sage: from claasp.cipher import Cipher
            sage: from claasp.name_mappings import BLOCK_CIPHER, INPUT_KEY, INPUT_PLAINTEXT
            sage: cipher = Cipher("cipher_name", BLOCK_CIPHER, [INPUT_KEY, INPUT_PLAINTEXT], [32, 32], 32)
            sage: cipher.print_as_python_dictionary_to_file("claasp/ciphers/dictionary_example.py")
            sage: os.remove("claasp/ciphers/dictionary_example.py")
        """
        original_stdout = sys.stdout  # Save a reference to the original standard output
        if file_name == "":
            file_name = self._file_name
        with open(file_name, "w") as f:
            sys.stdout = f  # Change the standard output to the file we created.
            self.print_as_python_dictionary()
        sys.stdout = original_stdout  # Reset the standard output to its original value

    def print_evaluation_python_code(self, verbosity=False):
        """
        Print the python code that implement the evaluation function of the cipher.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.identity_cipher import IdentityCipher as identity
            sage: identity().print_evaluation_python_code() # random
            from copy import copy
            from bitstring import BitArray
            from claasp.cipher_modules.generic_functions import *

            def evaluate(input):
                plaintext_output = copy(BitArray(uint=input[0], length=32))
                key_output = copy(BitArray(uint=input[1], length=32))
                intermediate_output = {}
                intermediate_output['cipher_output'] = []
                intermediate_output['round_key_output'] = []
                components_io = {}
                component_input = BitArray(1)
            <BLANKLINE>
                # round: 0, component: 0, component_id: concatenate_0_0
                component_input = select_bits(key_output, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31])
                output_bit_size = 32
                concatenate_0_0_output = component_input
                components_io['concatenate_0_0'] = [component_input.uint, concatenate_0_0_output.uint]
            <BLANKLINE>
                # round: 0, component: 1, component_id: intermediate_output_0_1
                component_input = select_bits(concatenate_0_0_output, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31])
                output_bit_size = 32
                intermediate_output_0_1_output = component_input
                intermediate_output['round_key_output'].append(intermediate_output_0_1_output.uint)
                components_io['intermediate_output_0_1'] = [component_input.uint, intermediate_output_0_1_output.uint]
            <BLANKLINE>
                # round: 0, component: 2, component_id: concatenate_0_2
                component_input = select_bits(plaintext_output, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31])
                output_bit_size = 32
                concatenate_0_2_output = component_input
                components_io['concatenate_0_2'] = [component_input.uint, concatenate_0_2_output.uint]
            <BLANKLINE>
                # round: 0, component: 3, component_id: cipher_output_0_3
                component_input = select_bits(concatenate_0_2_output, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31])
                output_bit_size = 32
                cipher_output_0_3_output = component_input
                intermediate_output['cipher_output'].append(cipher_output_0_3_output.uint)
                cipher_output = cipher_output_0_3_output.uint
                components_io['cipher_output_0_3'] = [component_input.uint, cipher_output_0_3_output.uint]
            <BLANKLINE>
                return cipher_output, intermediate_output, components_io
            <BLANKLINE>
        """
        generated_code = code_generator.generate_python_code_string(self, verbosity)
        print(generated_code)

    def print_evaluation_python_code_to_file(self, file_name):
        """
        Use this function to print the python code to a file.

        INPUT:

        - ``file_name`` -- **string**; name of the output file

        EXAMPLES::

            sage: from claasp.ciphers.single_component_ciphers.identity_cipher import IdentityCipher as identity
            sage: identity = identity()
            sage: identity.file_name
            'identity_cipher_p32_o32_r1.py'
            sage: identity.print_evaluation_python_code_to_file(identity.id + 'evaluation.py') # doctest: +SKIP
        """
        original_stdout = sys.stdout  # Save a reference to the original standard output

        with open(file_name, "w") as f:
            sys.stdout = f  # Change the standard output to the file we created.
            self.print_evaluation_python_code()
        sys.stdout = original_stdout  # Reset the standard output to its original value

    def print_input_information(self):
        """
        Print a list of the inputs with their corresponding bit size.

        Possible cipher inputs are:
            * plaintext
            * key
            * tweak
            * initialization vector
            * nonce
            * constant
            * etc.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher
            sage: fancy = FancyBlockCipher()
            sage: fancy.print_input_information()
            plaintext of bit size 24
            key of bit size 24
        """
        for cipher_input, bit_size in zip(self._inputs, self._inputs_bit_size):
            print(f"{cipher_input} of bit size {bit_size}")

    def polynomial_system(self):
        """
        Return a polynomial system for the cipher.

        INPUT:

        - None

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=1)
            sage: speck.polynomial_system()
            Polynomial Sequence with 64 Polynomials in 112 Variables
        """
        algebraic_model = AlgebraicModel(self)
        return algebraic_model.polynomial_system()

    def polynomial_system_at_round(self, r):
        """
        Return a polynomial system for the cipher at round `r`.

        INPUT:

        - ``r`` -- **integer**; round index

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
            sage: SpeckBlockCipher(number_of_rounds=1).polynomial_system_at_round(0)
            Polynomial Sequence with 64 Polynomials in 112 Variables
        """
        algebraic_model = AlgebraicModel(self)
        return algebraic_model.polynomial_system_at_round(r)

    def remove_key_schedule(self, keep_round_key_injection=True):
        return editor.remove_key_schedule(self, keep_round_key_injection)

    def remove_round_component(self, round_id, component):
        editor.remove_round_component(self, round_id, component)

    def remove_round_component_from_id(self, round_id, component_id):
        editor.remove_round_component_from_id(self, round_id, component_id)

    def sort_cipher(self):
        return editor.sort_cipher(self)

    def test_against_reference_code(self, number_of_tests=5):
        """
        Test the graph representation against its reference implementation (if available) with random inputs.

        INPUT:

        - ``number_of_tests`` -- **integer** (default: `5`); number of tests to execute

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.xtea_block_cipher import XTeaBlockCipher as xtea
            sage: xtea(number_of_rounds=32).test_against_reference_code()
            True
        """
        return tester.test_against_reference_code(self, number_of_tests)

    def test_vector_check(self, list_of_test_vectors_input, list_of_test_vectors_output):
        """
        Testing the cipher with list of test vectors input and list of test vectors output.

        INPUT:

        - ``list_of_test_vectors_input`` -- **list**; list of input testing vectors
        - ``list_of_test_vectors_output`` -- **list**; list of the expected output of the corresponding input testing
          vectors. That is, list_of_test_vectors_output[i] = cipher.evaluate(list_of_test_vectors_input[i])

        OUTPUT:

        - ``test_result`` -- output of the testing. True if all the cipher.evaluate(input)=output for every input
          test vectors, and False, otherwise.

        EXAMPLES::

            sage: from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher as speck
            sage: speck = speck(number_of_rounds=22)
            sage: key1 = 0x1918111009080100
            sage: plaintext1 = 0x6574694c
            sage: ciphertext1 = 0xa86842f2
            sage: key2 = 0x1918111009080100
            sage: plaintext2 = 0x6574694d
            sage: ciphertext2 = 0x2b5f25d6
            sage: input_list=[[plaintext1, key1], [plaintext2, key2]]
            sage: output_list=[ciphertext1, ciphertext2]
            sage: speck.test_vector_check(input_list, output_list)
            True
            sage: input_list.append([0x11111111, 0x1111111111111111])
            sage: output_list.append(0xFFFFFFFF)
            sage: speck.test_vector_check(input_list, output_list)
            Testing Failed
            index: 2
            input:  [286331153, 1229782938247303441]
            output:  4294967295
            False
        """
        return tester.test_vector_check(self, list_of_test_vectors_input, list_of_test_vectors_output)

    def inputs_size_to_dict(self):
        inputs_dictionary = {}
        for i, name in enumerate(self.inputs):
            inputs_dictionary[name] = self.inputs_bit_size[i]
        return inputs_dictionary

    def find_impossible_property(
        self,
        type,
        technique="sat",
        solver=None,
        scenario="single-key",
        plaintext_values=None,
        key_values=None,
        output_values=None,
    ):
        """
        Return the impossible differentials or the zero-correlation linear approximations found by a sweep.

        From [SGLYTQH2017]_: for every input and output value of the sweep, the solver is asked whether a trail
        connects them, with no bound on the trail weight. If none exists the property is reported: the
        differential is impossible, or the linear approximation has correlation zero. A property that holds only
        because of the key schedule or of dependencies between rounds is not found this way.

        By default the plaintext, key and output values are all values with exactly one bit set. Four scenarios
        set which input values are swept:

        - ``"single-key"`` -- the key difference is zero and the plaintext difference goes over the plaintext
          values.
        - ``"variable-key"`` -- the plaintext difference is zero and the key difference goes over the key values.
        - ``"related-key"`` -- the plaintext difference goes over zero and the plaintext values, and the key
          difference over zero and the key values, in every combination except both zero. This covers the
          ``"single-key"`` and ``"variable-key"`` cases, plus the cases where both are nonzero.
        - ``"no-key"`` -- the plaintext difference goes over the plaintext values and the key, if any, is not
          constrained. This is the scenario for keyless permutations and functions.

        ``"single-key"``, ``"variable-key"`` and ``"related-key"`` need a key input and raise ``ValueError``
        without one.

        For ``type="linear"`` only ``"single-key"`` and ``"no-key"`` are accepted; both leave the key mask
        unconstrained, so the key schedule is replaced by independent round keys.

        With ``technique="sat"``, no ``solver`` and ``pycryptosat`` installed, the model is built once and the
        queries are solved incrementally (see ``get_xor_differential_trail_checker`` and
        ``get_xor_linear_trail_checker`` of the SAT models); otherwise each query builds its own model.

        Each result of ``"single-key"`` and ``"no-key"`` is a pair ``(plaintext_difference, output_difference)``;
        each result of ``"variable-key"`` and ``"related-key"`` is a triple
        ``(plaintext_difference, key_difference, output_difference)``.

        INPUT:

        - ``type`` -- **string**; {"differential", "linear"}: the type of property to search for
        - ``technique`` -- **string** (default: ``"sat"``); {"sat", "smt", "milp", "cp"}: the technique to use
        - ``solver`` -- **string** (default: `None`); the solver to use; `None` selects the incremental search
          for ``"sat"`` and the default solver of ``technique`` otherwise
        - ``scenario`` -- **string** (default: ``"single-key"``); {"single-key", "variable-key", "related-key",
          "no-key"}
        - ``plaintext_values`` -- **list** (default: `None`); the nonzero plaintext differences or masks to sweep,
          as integers (most significant bit first); `None` selects all values with one bit set; not used by
          ``"variable-key"``
        - ``key_values`` -- **list** (default: `None`); the same for the key differences; used only by
          ``"variable-key"`` and ``"related-key"``
        - ``output_values`` -- **list** (default: `None`); the same for the output differences or masks
        """
        self._check_impossible_property_arguments(type, scenario, plaintext_values, key_values)
        inputs_dictionary = self.inputs_size_to_dict()
        last_component_id = self.all_components()[-1].id
        sizes = {
            INPUT_PLAINTEXT: inputs_dictionary[INPUT_PLAINTEXT],
            INPUT_KEY: inputs_dictionary.get(INPUT_KEY, 0),
            last_component_id: self.output_bit_size,
        }
        plaintext_values = _values_or_one_bit(plaintext_values, sizes[INPUT_PLAINTEXT])
        key_values = _values_or_one_bit(key_values, sizes[INPUT_KEY])
        output_values = _values_or_one_bit(output_values, sizes[last_component_id])
        if scenario == "variable-key":
            input_values = [(0, k) for k in key_values]
        elif scenario == "related-key":
            input_values = [(p, k) for p in [0] + plaintext_values for k in [0] + key_values if p or k]
        else:
            input_values = [(p, 0) for p in plaintext_values]
        fix_key = type == "differential" and scenario != "no-key"
        trail_exists = self._xor_trail_checker(type, technique, solver, sizes)

        impossible = []
        for (plaintext_value, key_value), output_value in product(input_values, output_values):
            values = {INPUT_PLAINTEXT: plaintext_value, last_component_id: output_value}
            if fix_key:
                values[INPUT_KEY] = key_value
            if not trail_exists(values):
                impossible.append((plaintext_value, key_value, output_value))
        if scenario in ("single-key", "no-key"):
            impossible = [(p, o) for p, _, o in impossible]
        return impossible

    def _check_impossible_property_arguments(self, type, scenario, plaintext_values, key_values):
        types = ("differential", "linear")
        if type not in types:
            raise ValueError(f"unknown type {type!r}; expected one of {types}")
        scenarios = ("single-key", "variable-key", "related-key", "no-key")
        if scenario not in scenarios:
            raise ValueError(f"unknown scenario {scenario!r}; expected one of {scenarios}")
        if type == "linear" and scenario in ("variable-key", "related-key"):
            raise ValueError(f"scenario={scenario!r} is not defined for type='linear'; "
                             "use 'single-key' (key mask unconstrained) or 'no-key'")
        if scenario != "no-key" and INPUT_KEY not in self.inputs:
            raise ValueError(f"scenario={scenario!r} requires a cipher with a key input; this cipher has none "
                             "(use scenario='no-key' for a keyless permutation or function)")
        ignored = {"variable-key": "plaintext_values", "single-key": "key_values", "no-key": "key_values"}.get(scenario)
        if ignored and {"plaintext_values": plaintext_values, "key_values": key_values}[ignored] is not None:
            raise ValueError(f"{ignored} is not used by scenario={scenario!r}")

    def _xor_trail_checker(self, type, technique, solver, sizes):
        if technique == "sat" and solver is None:
            if importlib.util.find_spec("pycryptosat") is not None:
                return getattr(self.model("sat", f"xor_{type}"), f"get_xor_{type}_trail_checker")()
            warnings.warn("pycryptosat is not installed: each query builds and solves its own SAT model")
        return partial(self._xor_trail_exists, type, technique, solver, sizes)

    def _xor_trail_exists(self, type, technique, solver, sizes, values):
        # The find_one_xor_*_trail methods of the SAT, SMT and CP models bound the trail weight by the smallest
        # input size by default, which would report every property whose trails are heavier as impossible. SAT and
        # SMT drop the bound with -1; CP needs a bound above the largest possible trail weight. MILP has no default.
        from claasp.cipher_modules.models.utils import integer_to_bit_list, is_satisfiable, set_fixed_variables

        fixed_values = [
            set_fixed_variables(component_id, "equal", list(range(sizes[component_id])),
                                integer_to_bit_list(value, sizes[component_id], "big"))
            for component_id, value in values.items()
        ]
        bound = {
            "sat": {"upper_bound": -1},
            "smt": {"upper_bound": -1},
            "cp": {"upper_bound": sum(component.output_bit_size for component in self.all_components())},
        }.get(technique, {})
        solver_option = {} if solver is None else {"solver_name": solver}
        model = self.model(technique, f"xor_{type}")
        # only UNSATISFIABLE proves the property impossible; a solver that did not decide raises
        return is_satisfiable(getattr(model, f"find_one_xor_{type}_trail")(fixed_values, **bound, **solver_option))

    def zero_correlation_linear_search(self, technique="sat", solver=None, scenario="single-key", **options):
        """
        Return a list of zero-correlation linear approximations if there are any; otherwise return an empty list.

        See :meth:`find_impossible_property` for the arguments; ``scenario`` is ``"single-key"`` or ``"no-key"``,
        and ``options`` are ``plaintext_values`` and ``output_values``.
        """
        return self.find_impossible_property(
            type="linear", technique=technique, solver=solver, scenario=scenario, **options
        )

    def convert_to_compound_xor_cipher(self):
        convert_to_compound_xor_cipher(self)

    @property
    def current_round(self):
        return self._rounds.current_round

    @property
    def current_round_number(self):
        return self._rounds.current_round_number

    @property
    def current_round_number_of_components(self):
        return self.current_round.number_of_components

    @property
    def family_name(self):
        return self._family_name

    @property
    def file_name(self):
        return self._file_name

    @file_name.setter
    def file_name(self, file_name):
        self._file_name = file_name

    @property
    def id(self):
        return self._id

    @id.setter
    def id(self, cipher_id):
        self._id = cipher_id

    @property
    def inputs(self):
        return self._inputs

    @inputs.setter
    def inputs(self, inputs):
        self._inputs = inputs

    @property
    def inputs_bit_size(self):
        return self._inputs_bit_size

    @inputs_bit_size.setter
    def input_bit_size(self, input_bit_size):
        self._inputs_bit_size = input_bit_size

    @property
    def number_of_rounds(self):
        return self._rounds.number_of_rounds

    @property
    def output_bit_size(self):
        return self._output_bit_size

    @property
    def reference_code(self):
        return self._reference_code

    @property
    def rounds(self):
        return self._rounds

    @property
    def rounds_as_list(self):
        return self._rounds.rounds

    @property
    def type(self):
        return self._type

    def create_networx_graph_from_input_ids(self):
        import networkx as nx

        data = self.as_python_dictionary()["cipher_rounds"]
        # Create a directed graph
        G = nx.DiGraph()

        # Flatten the list of lists
        flat_data = [item for sublist in data for item in sublist]

        # Add nodes
        for item in flat_data:
            G.add_node(item["id"])

        # Add edges based on input_id_link
        for item in flat_data:
            for input_id in item.get("input_id_link", []):
                # Adding an edge from input_id to the current item's id
                G.add_edge(input_id, item["id"])

        return G

    def create_top_and_bottom_subgraphs_from_components_graph(self, e0_bottom_ids, e1_top_ids):
        import networkx as nx

        def induced_subgraph_of_predecessors(DG, nodes):
            visited = set()

            def dfs(v):
                if v not in visited:
                    visited.add(v)
                    for predecessor in DG.predecessors(v):
                        dfs(predecessor)

            for node in nodes:
                dfs(node)

            return DG.subgraph(visited)

        def get_descendants_subgraph(G, start_nodes):
            """
            Extract a subgraph containing only the descendants (successors) of a given list of nodes from a graph.

            Parameters:
            - G (nx.DiGraph): The original directed graph.
            - start_nodes (list): The list of nodes to start the search from.

            Returns:
            - H (nx.DiGraph): The subgraph containing start_nodes and their descendants.
            """
            # Create an empty directed subgraph
            H = nx.DiGraph()

            # Add nodes from start_nodes to the subgraph and their descendants
            for node in start_nodes:
                if node in G:
                    H.add_node(node)
                    for successor in nx.dfs_successors(G, source=node):
                        H.add_edge(node, successor)
                        H.add_node(successor)

            return H

        graph_cipher = self.create_networx_graph_from_input_ids()
        ancestors_ids = induced_subgraph_of_predecessors(graph_cipher, e0_bottom_ids)
        descendants_ids = get_descendants_subgraph(graph_cipher, e1_top_ids)
        return ancestors_ids, descendants_ids

    def update_input_id_links_from_component_id(self, component_id, new_input_id_links):
        round_number = self.round_from_component_id(component_id)
        self._rounds.rounds[round_number].update_input_id_links_from_component_id(component_id, new_input_id_links)
        self._rounds._invalidate_indexes()
