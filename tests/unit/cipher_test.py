import importlib.util
import os
import os.path
import sys
from decimal import Decimal
from io import StringIO

import numpy as np
import pytest
import platform

from claasp.cipher import Cipher
from claasp.cipher_modules.algebraic_tests import AlgebraicTests
from claasp.ciphers.block_ciphers.ballet_block_cipher import BalletBlockCipher
from claasp.ciphers.block_ciphers.bea1_block_cipher import BEA1BlockCipher
from claasp.ciphers.block_ciphers.des_block_cipher import DESBlockCipher
from claasp.ciphers.block_ciphers.hight_block_cipher import HightBlockCipher
from claasp.ciphers.block_ciphers.kasumi_block_cipher import KasumiBlockCipher
from claasp.ciphers.block_ciphers.lblock_block_cipher import LBlockBlockCipher
from claasp.ciphers.block_ciphers.lea_block_cipher import LeaBlockCipher
from claasp.ciphers.block_ciphers.lowmc_block_cipher import LowMCBlockCipher
from claasp.ciphers.block_ciphers.midori_block_cipher import MidoriBlockCipher
from claasp.ciphers.block_ciphers.present_block_cipher import PresentBlockCipher
from claasp.ciphers.block_ciphers.qarmav2_with_mixcolumn_block_cipher import QARMAv2MixColumnBlockCipher
from claasp.ciphers.block_ciphers.raiden_block_cipher import RaidenBlockCipher
from claasp.ciphers.block_ciphers.simon_block_cipher import SimonBlockCipher
from claasp.ciphers.block_ciphers.skinny_block_cipher import SkinnyBlockCipher
from claasp.ciphers.block_ciphers.sparx_block_cipher import SparxBlockCipher
from claasp.ciphers.block_ciphers.speck_block_cipher import SpeckBlockCipher
from claasp.ciphers.block_ciphers.splight_block_cipher import SplightBlockCipher
from claasp.ciphers.block_ciphers.tea_block_cipher import TeaBlockCipher
from claasp.ciphers.block_ciphers.threefish_block_cipher import ThreefishBlockCipher
from claasp.ciphers.block_ciphers.twofish_block_cipher import TwofishBlockCipher
from claasp.ciphers.block_ciphers.ublock_block_cipher import UblockBlockCipher
from claasp.ciphers.block_ciphers.xtea_block_cipher import XTeaBlockCipher
from claasp.ciphers.permutations.ascon_sbox_sigma_permutation import AsconSboxSigmaPermutation
from claasp.ciphers.permutations.chacha_permutation import ChachaPermutation
from claasp.ciphers.permutations.chaskeypi_permutation import ChaskeyPiPermutation
from claasp.ciphers.block_ciphers.gift_sbox_block_cipher import GiftSboxBlockCipher
from claasp.ciphers.permutations.keccak_invertible_permutation import KeccakInvertiblePermutation
from claasp.ciphers.permutations.keccak_sbox_permutation import KeccakSboxPermutation
from claasp.ciphers.permutations.photon_permutation import PhotonPermutation
from claasp.ciphers.permutations.salsa_permutation import SalsaPermutation
from claasp.ciphers.permutations.sparkle_permutation import SparklePermutation
from claasp.ciphers.permutations.spongent_pi_permutation import SpongentPiPermutation
from claasp.ciphers.permutations.tinyjambu_permutation import TinyJambuPermutation
from claasp.ciphers.permutations.xoodoo_invertible_permutation import XoodooInvertiblePermutation
from claasp.ciphers.single_component_ciphers.identity_cipher import IdentityCipher
from claasp.ciphers.toys.fancy_block_cipher import FancyBlockCipher
from claasp.ciphers.toys.toyaes_block_cipher import ToyAESBlockCipher
from claasp.ciphers.toys.toyspn1 import ToySPN1
from claasp.name_mappings import BLOCK_CIPHER, INPUT_KEY, INPUT_PLAINTEXT, PERMUTATION
from claasp.cipher_modules import code_generator

EVALUATION_PY = 'evaluation.py'
DICTIONARY_EXAMPLE_PY = "claasp/ciphers/dictionary_example.py"


def test_algebraic_tests():
    toyspn = ToySPN1(number_of_rounds=2)
    d = AlgebraicTests(toyspn).algebraic_tests(10)
    assert d == {
        'input_parameters': {'cipher': toyspn, 'timeout_in_seconds': 10, 'test_name': 'algebraic_tests'},
        'test_results': {'number_of_variables': [24, 42],
                         'number_of_equations': [34, 74],
                         'number_of_monomials': [54, 102],
                         'max_degree_of_equations': [2, 2],
                         'test_passed': [False, False]}}

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=1)
    d = AlgebraicTests(speck).algebraic_tests(1)
    assert d == {'input_parameters': {'cipher': speck,
                                      'timeout_in_seconds': 1,
                                      'test_name': 'algebraic_tests'},
                 'test_results': {'number_of_variables': [112],
                                  'number_of_equations': [64],
                                  'number_of_monomials': [157],
                                  'max_degree_of_equations': [2],
                                  'test_passed': [True]}}


@pytest.mark.skipif(platform.machine() in ("aarch64", "arm64"),
                    reason="SAT solve exceeds isolate-timeout on slower ARM runners")
def test_algebraic_tests_toy_aes():
    aes = ToyAESBlockCipher(word_size=2, state_size=2, number_of_rounds=1)
    d = AlgebraicTests(aes).algebraic_tests(5)
    compare_result = {'input_parameters': {'cipher': aes,
                                           'timeout_in_seconds': 5,
                                           'test_name': 'algebraic_tests'},
                      'test_results': {'number_of_variables': [52],
                                       'number_of_equations': [66],
                                       'number_of_monomials': [88],
                                       'max_degree_of_equations': [2],
                                       'test_passed': [False]}}

    assert d == compare_result


def test_delete_generated_evaluate_c_shared_library():
    fancy = FancyBlockCipher()
    base = code_generator.TII_C_LIB_PATH + code_generator.evaluate_c_name(fancy)
    c_file = base + ".c"
    o_file = base + ".o"
    generic_o_file = code_generator.TII_C_LIB_PATH + code_generator.generic_c_functions_o_name(fancy)
    for path in (c_file, o_file, generic_o_file):
        open(path, 'a').close()
    fancy.delete_generated_evaluate_c_shared_library()
    assert os.path.exists(c_file) is False
    assert os.path.exists(o_file) is False
    assert os.path.exists(generic_o_file) is False


def test_evaluate_using_c():
    assert FancyBlockCipher(number_of_rounds=2).evaluate_using_c([0x012345, 0x89ABCD], True) == {
        'round_key_output': [3502917, 73728],
        'round_output': [9834215],
        'cipher_output': [7457252]}


def test_evaluate_vectorized():
    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=22)
    K = np.random.randint(256, size=(8, 2), dtype=np.uint8)
    X = np.random.randint(256, size=(4, 2), dtype=np.uint8)
    result = speck.evaluate_vectorized([X, K])
    K0Lib = int.from_bytes(K[:, 0].tobytes(), byteorder='big')
    K1Lib = int.from_bytes(K[:, 1].tobytes(), byteorder='big')
    X0Lib = int.from_bytes(X[:, 0].tobytes(), byteorder='big')
    X1Lib = int.from_bytes(X[:, 1].tobytes(), byteorder='big')
    C0Lib = speck.evaluate([X0Lib, K0Lib])
    C1Lib = speck.evaluate([X1Lib, K1Lib])
    print(result, C0Lib, C1Lib)
    assert int.from_bytes(result[-1][0].tobytes(), byteorder='big') == C0Lib

    assert int.from_bytes(result[-1][1].tobytes(), byteorder='big') == C1Lib

    speck = SpeckBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    speck_inv = speck.cipher_inverse()
    K = np.random.randint(256, size=(8, 2), dtype=np.uint8)
    C = np.random.randint(256, size=(4, 2), dtype=np.uint8)
    result = speck_inv.evaluate_vectorized([C, K])
    K0Lib = int.from_bytes(K[:, 0].tobytes(), byteorder='big')
    K1Lib = int.from_bytes(K[:, 1].tobytes(), byteorder='big')
    C0Lib = int.from_bytes(C[:, 0].tobytes(), byteorder='big')
    C1Lib = int.from_bytes(C[:, 1].tobytes(), byteorder='big')
    P0Lib = speck_inv.evaluate([C0Lib, K0Lib])
    P1Lib = speck_inv.evaluate([C1Lib, K1Lib])

    assert int.from_bytes(result[-1][0].tobytes(), byteorder='big') == P0Lib
    assert int.from_bytes(result[-1][1].tobytes(), byteorder='big') == P1Lib


def test_evaluate_with_intermediate_outputs_continuous_diffusion_analysis():
    plaintext_input = [Decimal('1') for _ in range(32)]
    plaintext_input[10] = Decimal('0.802999073954890452142763024312444031238555908203125')
    key_input = [Decimal('-1') for _ in range(64)]
    cipher_inputs = [plaintext_input, key_input]
    output = SpeckBlockCipher(number_of_rounds=2).evaluate_with_intermediate_outputs_continuous_diffusion_analysis(
        cipher_inputs, {}, {})
    assert output[0][0] == Decimal('-1.000000000')


def test_model():
    speck = SpeckBlockCipher(number_of_rounds=1)
    assert speck.model("cp", "xor_differential").__class__.__name__ == "MznXorDifferentialModel"
    assert speck.model("sat", "xor_differential").__class__.__name__ == "SatXorDifferentialModel"
    assert speck.model("smt", "xor_linear").__class__.__name__ == "SmtXorLinearModel"
    assert speck.model("milp", "xor_linear").__class__.__name__ == "MilpXorLinearModel"


def test_generate_bit_based_c_code():
    bit_based_c_code = FancyBlockCipher().generate_bit_based_c_code()
    assert bit_based_c_code[:8] == '#include'
    assert '\tprint_bitstring(output, 16);' in bit_based_c_code

    bit_based_c_code = SpeckBlockCipher().generate_bit_based_c_code(True, True)
    assert '\tprintf("\\nROUND 0\\n\\n");\n' in bit_based_c_code


def test_generate_word_based_c_code():
    word_based_c_code = SpeckBlockCipher().generate_word_based_c_code(20)
    assert word_based_c_code[:8] == '#include'

    word_based_c_code = SpeckBlockCipher().generate_word_based_c_code(20, True, True)
    assert '\tprintf("\\nROUND 0\\n\\n");\n' in word_based_c_code
    assert '\t\tprintf("\\"%s\\" : [", descriptions[i]);' in word_based_c_code


def test_component_from_id():
    fancy = FancyBlockCipher(number_of_rounds=2)
    component = fancy.component_from_id('sbox_0_0')
    assert component.description == [0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15]


def test_get_current_component_id():
    cipher = Cipher("cipher_name", PERMUTATION, ["input"], [4], 4)
    cipher.add_round()
    cipher.add_constant_component(4, 0xF)
    cipher.add_constant_component(4, 0xF)
    cipher.add_round()
    cipher.add_constant_component(4, 0xF)
    assert cipher.get_current_component_id() == 'constant_1_0'


def test_round_from_component_id():
    fancy = FancyBlockCipher(number_of_rounds=2)
    assert fancy.round_from_component_id('xor_1_14') == 1


def _find_dangling_input_links(cipher):
    component_ids = {c.id for c in cipher.all_components()}
    declared_inputs = set(cipher.inputs)

    dangling = []
    for component in cipher.all_components():
        for link in component.input_id_links:
            if link and link not in component_ids and link not in declared_inputs:
                dangling.append((component.id, link))

    return dangling


def test_get_partial_cipher_has_no_dangling_input_links():
    cipher_factories = [
        lambda: SpeckBlockCipher(number_of_rounds=6),
        lambda: ToyAESBlockCipher(number_of_rounds=6),
        lambda: SimonBlockCipher(number_of_rounds=6),
        lambda: PresentBlockCipher(number_of_rounds=6),
    ]

    for cipher_factory in cipher_factories:
        for start_round, end_round in [(0, 1), (2, 3)]:
            partial_cipher = cipher_factory().get_partial_cipher(
                start_round=start_round,
                end_round=end_round,
                keep_key_schedule=False,
            )
            assert _find_dangling_input_links(partial_cipher) == []


def test_get_partial_cipher_removes_expected_components_for_chacha_6_rounds():
    cipher = ChachaPermutation(number_of_rounds=6, round_mode="half")

    start_round, end_round = 0, 1
    rounds_to_remove = cipher.rounds_as_list[:start_round] + cipher.rounds_as_list[end_round + 1 :]
    expected_removed_ids = {
        component.id
        for current_round in rounds_to_remove
        for component in current_round.components
    }

    partial_cipher = cipher.get_partial_cipher(
        start_round=start_round,
        end_round=end_round,
        keep_key_schedule=False,
    )

    partial_component_ids = {component.id for component in partial_cipher.all_components()}
    assert expected_removed_ids.isdisjoint(partial_component_ids)


def test_get_partial_cipher_removes_picture_component_subset_for_speck():
    cipher = SpeckBlockCipher(number_of_rounds=6)

    picture_component_ids = {
        "rot_2_1",
        "modadd_2_2",
        "constant_2_0",
        "rot_2_6",
        "rot_2_4",
        "xor_2_3",
        "modadd_2_7",
        "xor_2_5",
        "rot_2_9",
        "xor_2_8",
        "intermediate_output_2_11",
        "xor_2_10",
        "intermediate_output_2_12",
        "rot_3_1",
        "modadd_3_2",
        "constant_3_0",
        "rot_3_6",
        "rot_3_4",
        "xor_3_3",
        "modadd_3_7",
        "xor_3_5",
        "rot_3_9",
        "xor_3_8",
        "intermediate_output_3_11",
        "xor_3_10",
        "intermediate_output_3_12",
        "rot_4_1",
        "modadd_4_2",
        "constant_4_0",
        "rot_4_6",
        "rot_4_4",
        "xor_4_3",
        "modadd_4_7",
        "xor_4_5",
        "rot_4_9",
        "xor_4_8",
        "intermediate_output_4_11",
        "xor_4_10",
        "intermediate_output_4_12",
        "rot_5_1",
        "modadd_5_2",
        "constant_5_0",
        "rot_5_6",
        "rot_5_4",
        "xor_5_3",
        "modadd_5_7",
        "xor_5_5",
        "rot_5_9",
        "xor_5_8",
        "intermediate_output_5_11",
        "xor_5_10",
        "cipher_output_5_12",
    }

    partial_cipher = cipher.get_partial_cipher(start_round=0, end_round=1, keep_key_schedule=False)
    partial_component_ids = {component.id for component in partial_cipher.all_components()}
    expected_partial_component_ids = {'rot_0_3', 'xor_0_2', 'rot_1_6', 'modadd_1_7', 'xor_0_4', 'xor_1_10', 'intermediate_output_1_12', 'rot_0_0', 'intermediate_output_0_6', 'modadd_0_1', 'rot_1_9', 'xor_1_8'}
    assert picture_component_ids.isdisjoint(partial_component_ids)
    assert expected_partial_component_ids == partial_component_ids

#
# def test_impossible_differential_search():
#     speck6 = SpeckBlockCipher(number_of_rounds=6)
#     # impossible_differentials = speck6.impossible_differential_search("smt", "yices-smt2")
#     impossible_differentials = speck6.impossible_differential_search("cp", "Chuffed")
#
#     assert ((0x400000, 1) in impossible_differentials) and ((0x400000, 2) in impossible_differentials) and (
#             (0x400000, 0x8000) in impossible_differentials)


def test_is_algebraically_secure():
    aes = ToyAESBlockCipher(word_size=4, state_size=2, number_of_rounds = 1)
    assert aes.is_algebraically_secure(200) is False


def test_is_andrx():
    midori = MidoriBlockCipher(number_of_rounds=20)
    assert midori.is_andrx() is False


def test_is_arx():
    midori = MidoriBlockCipher(number_of_rounds=20)
    assert midori.is_arx() is False


def test_is_power_of_2_word_based():
    assert XTeaBlockCipher(number_of_rounds=32).is_power_of_2_word_based() == 32

    assert MidoriBlockCipher(number_of_rounds=16).is_power_of_2_word_based() is False


def test_is_shift_arx():
    xtea = XTeaBlockCipher(number_of_rounds=32)
    assert xtea.is_shift_arx() is True


def test_is_spn():
    aes = ToyAESBlockCipher(number_of_rounds=2)
    assert aes.is_spn() is True


def test_has_uniform_sboxes_accepts_permutation_diffusion_ciphers():
    assert ToyAESBlockCipher(number_of_rounds=1).has_uniform_sboxes() is True
    assert UblockBlockCipher(number_of_rounds=2).has_uniform_sboxes() is True
    assert PresentBlockCipher(number_of_rounds=1).has_uniform_sboxes() is True
    assert SpeckBlockCipher(number_of_rounds=1).has_uniform_sboxes() is False


def test_has_uniform_sboxes_rejects_mixed_sbox_sizes():
    cipher = Cipher("mixed_sboxes", BLOCK_CIPHER, [INPUT_PLAINTEXT], [8], 8)
    cipher.add_round()
    cipher.add_sbox_component([INPUT_PLAINTEXT], [[0, 1, 2, 3]], 4, list(range(16)))
    cipher.add_sbox_component([INPUT_PLAINTEXT], [[4, 5, 6]], 3, list(range(8)))

    assert cipher.has_uniform_sboxes() is False


def test_has_uniform_sboxes_rejects_unsupported_component_types():
    cipher = Cipher("unsupported_component", BLOCK_CIPHER, [INPUT_PLAINTEXT], [8], 8)
    cipher.add_round()
    sbox = cipher.add_sbox_component([INPUT_PLAINTEXT], [[0, 1, 2, 3]], 4, list(range(16)))
    cipher.add_and_component([sbox.id], [list(range(4))], 4)

    assert cipher.has_uniform_sboxes() is False


def test_has_uniform_sboxes_accepts_shift_components():
    from claasp.ciphers.block_ciphers.mantis_block_cipher import MantisBlockCipher

    assert MantisBlockCipher(number_of_rounds=2).has_uniform_sboxes() is True

    cipher = Cipher("with_shift", BLOCK_CIPHER, [INPUT_PLAINTEXT], [8], 8)
    cipher.add_round()
    sbox = cipher.add_sbox_component([INPUT_PLAINTEXT], [[0, 1, 2, 3]], 4, list(range(16)))
    cipher.add_shift_component([sbox.id], [list(range(4))], 4, 1)

    assert cipher.has_uniform_sboxes() is True


def test_has_uniform_sboxes_rejects_linear_layer_components():
    cipher = Cipher("with_linear_layer", BLOCK_CIPHER, [INPUT_PLAINTEXT], [8], 8)
    cipher.add_round()
    sbox = cipher.add_sbox_component([INPUT_PLAINTEXT], [[0, 1, 2, 3]], 4, list(range(16)))
    cipher.add_linear_layer_component([sbox.id], [list(range(4))], 4, [[1, 0, 0, 0]] * 4)

    assert cipher.has_uniform_sboxes() is False
    assert cipher.is_two_step_trail_search_friendly() is False


def test_is_two_step_trail_search_friendly_checks_mix_column_cell_alignment():
    friendly = Cipher("friendly", BLOCK_CIPHER, [INPUT_PLAINTEXT], [8], 8)
    friendly.add_round()
    sbox = friendly.add_sbox_component([INPUT_PLAINTEXT], [[0, 1, 2, 3]], 4, list(range(16)))
    friendly.add_mix_column_component([sbox.id], [list(range(4))], 4, [[[1]], 0, 4])

    unfriendly = Cipher("unfriendly", BLOCK_CIPHER, [INPUT_PLAINTEXT], [8], 8)
    unfriendly.add_round()
    sbox = unfriendly.add_sbox_component([INPUT_PLAINTEXT], [[0, 1, 2, 3]], 4, list(range(16)))
    unfriendly.add_mix_column_component([sbox.id], [list(range(4))], 4, [[[1]], 0, 3])

    assert friendly.is_two_step_trail_search_friendly() is True
    assert unfriendly.is_two_step_trail_search_friendly() is False
    assert SpeckBlockCipher(number_of_rounds=1).is_two_step_trail_search_friendly() is False


def test_polynomial_system():
    tea = TeaBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=1)
    assert str(tea.polynomial_system()) == 'Polynomial Sequence with 288 Polynomials in 384 Variables'


def test_polynomial_system_at_round():
    assert str(FancyBlockCipher(number_of_rounds=1).polynomial_system_at_round(0)) == \
           'Polynomial Sequence with 228 Polynomials in 144 Variables'


def test_print():
    old_stdout = sys.stdout
    cipher = Cipher("cipher_name", PERMUTATION, ["input"], [32], 32)
    cipher.add_round()
    cipher.add_constant_component(16, 0xAB01)
    cipher.add_constant_component(16, 0xAB01)
    result = StringIO()
    sys.stdout = result
    cipher.print()
    sys.stdout = old_stdout
    assert result.getvalue() == """cipher_id = cipher_name_i32_o32_r1
cipher_type = permutation
cipher_inputs = ['input']
cipher_inputs_bit_size = [32]
cipher_output_bit_size = 32
cipher_number_of_rounds = 1

    # round = 0 - round component = 0
    id = constant_0_0
    type = constant
    input_bit_size = 0
    input_id_link = ['']
    input_bit_positions = [[]]
    output_bit_size = 16
    description = ['0xab01']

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


def test_print_as_python_dictionary_to_file():
    cipher = Cipher("cipher_name", BLOCK_CIPHER, [INPUT_KEY, INPUT_PLAINTEXT], [32, 32], 32)
    cipher.print_as_python_dictionary_to_file(DICTIONARY_EXAMPLE_PY)
    assert os.path.isfile(DICTIONARY_EXAMPLE_PY)
    os.remove(DICTIONARY_EXAMPLE_PY)


def test_print_evaluation_python_code():
    old_stdout = sys.stdout
    result = StringIO()
    sys.stdout = result
    IdentityCipher().print_evaluation_python_code(verbosity=True)
    sys.stdout = old_stdout
    python_code = result.getvalue()

    assert "def evaluate(input):" in python_code
    assert "components_io['cipher_output_0_0'] = [component_input.uint, cipher_output_0_0_output.uint]" in python_code
    assert ("component_input = select_bits(plaintext_output, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,"
        " 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31])" in python_code)


def test_print_evaluation_python_code_to_file():
    identity = IdentityCipher()
    assert identity.file_name == 'identity_cipher_p32_o32_r1.py'
    identity.print_evaluation_python_code_to_file(identity.id + EVALUATION_PY)
    assert os.path.isfile(identity.id + EVALUATION_PY)
    os.remove(identity.id + EVALUATION_PY)


def test_print_input_information():
    fancy = FancyBlockCipher()
    old_stdout = sys.stdout
    result = StringIO()
    sys.stdout = result
    fancy.print_input_information()
    sys.stdout = old_stdout
    assert result.getvalue() == """plaintext of bit size 24
key of bit size 24
"""


def test_print_as_python_dictionary():
    old_stdout = sys.stdout
    cipher = Cipher("cipher_name", BLOCK_CIPHER, [INPUT_KEY, INPUT_PLAINTEXT], [32, 32], 32)
    cipher.add_round()
    cipher.add_constant_component(16, 0xAB01)
    cipher.add_constant_component(16, 0xAB01)
    result = StringIO()
    sys.stdout = result
    cipher.print_as_python_dictionary()
    sys.stdout = old_stdout
    assert result.getvalue() == """cipher = {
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


def test_inputs_size_to_dict():
    speck = SpeckBlockCipher(number_of_rounds=1, key_bit_size=64, block_bit_size=32)
    input_sizes = speck.inputs_size_to_dict()
    assert input_sizes['key'] == 64
    assert input_sizes['plaintext'] == 32


def test_vector_check():
    speck = SpeckBlockCipher(number_of_rounds=22)
    key1 = 0x1918111009080100
    plaintext1 = 0x6574694c
    ciphertext1 = 0xa86842f2
    key2 = 0x1918111009080100
    plaintext2 = 0x6574694d
    ciphertext2 = 0x2b5f25d6
    input_list = [[plaintext1, key1], [plaintext2, key2]]
    output_list = [ciphertext1, ciphertext2]
    assert speck.test_vector_check(input_list, output_list) is True

    input_list.append([0x11111111, 0x1111111111111111])
    output_list.append(0xFFFFFFFF)
    assert speck.test_vector_check(input_list, output_list) is False


# 4-round Speck with 8-bit block, 16-bit key and rotations (3, 1). The sets below are exact: they come from the
# correlations and the differential transitions of all 2^8 plaintexts under all 2^16 keys (single key). The sweep
# over 1-bit values finds all of them.
SPECK_8_16_ROUNDS_4_ZERO_CORRELATION = [
    (1, 1), (1, 16), (2, 1), (4, 1), (4, 2), (4, 4), (4, 16), (4, 32), (4, 64), (8, 1), (16, 1), (32, 1), (64, 1),
    (128, 1), (128, 16),
]
SPECK_8_16_ROUNDS_4_IMPOSSIBLE_DIFFERENTIALS = [
    (1, 1), (2, 1), (2, 2), (2, 8), (2, 32), (2, 128), (4, 1), (4, 2), (4, 4), (4, 16), (4, 32), (8, 1), (8, 4),
    (8, 8), (8, 16), (8, 64), (8, 128), (16, 1), (16, 8), (16, 128), (32, 1), (32, 4), (32, 8), (32, 16), (32, 64),
    (32, 128), (64, 2), (64, 4), (64, 8), (64, 32), (64, 64), (64, 128), (128, 1),
]


def _speck_8_16(number_of_rounds):
    return SpeckBlockCipher(
        block_bit_size=8, key_bit_size=16, rotation_alpha=3, rotation_beta=1, number_of_rounds=number_of_rounds
    )


def _skip_without_pycryptosat(solver):
    if solver is None:
        pytest.importorskip("pycryptosat")


# solver None runs the incremental search, a named solver the per-query search
@pytest.mark.parametrize("solver", [None, "KISSAT_EXT"], ids=["incremental", "per-query"])
@pytest.mark.parametrize(
    "type, expected",
    [("linear", SPECK_8_16_ROUNDS_4_ZERO_CORRELATION), ("differential", SPECK_8_16_ROUNDS_4_IMPOSSIBLE_DIFFERENTIALS)],
    ids=["linear", "differential"],
)
def test_find_impossible_property_finds_exact_sets(type, expected, solver):
    _skip_without_pycryptosat(solver)
    # trails heavier than the input size count, and the linear key mask is not constrained
    found = _speck_8_16(4).find_impossible_property(type, "sat", solver)
    assert sorted(found) == expected


@pytest.mark.parametrize("technique", ["sat", "smt", "cp", "milp"])
def test_find_impossible_property_given_values(technique):
    # exact, from the sets above
    speck = _speck_8_16(4)
    zero_correlation = speck.zero_correlation_linear_search(
        technique, plaintext_values=[0x80, 0x81], output_values=[0x01, 0x02, 0x10]
    )
    assert sorted(zero_correlation) == [(0x80, 0x01), (0x80, 0x10), (0x81, 0x01)]
    impossible_differentials = speck.impossible_differential_search(
        technique, plaintext_values=[0x01, 0x02], output_values=[0x01, 0x02, 0x08]
    )
    assert sorted(impossible_differentials) == [(0x01, 0x01), (0x02, 0x01), (0x02, 0x02), (0x02, 0x08)]


def test_find_impossible_property_with_a_solver_answering_unknown(monkeypatch):
    """
    Goal: a solver answering neither SATISFIABLE nor UNSATISFIABLE raises, instead of a property read as possible.

    Method: the SMT model answers UNKNOWN. Only UNSATISFIABLE proves a property impossible, but UNKNOWN was read as a
    trail found, so the impossible differential (0x01, 0x01) was missing from the result.
    """
    from claasp.cipher_modules.models.smt.smt_models.smt_xor_differential_model import SmtXorDifferentialModel
    from claasp.cipher_modules.models.solver_errors import SolverInconclusiveError

    def find_one_answering_unknown(self, *args, **kwargs):
        return {"status": "UNKNOWN", "components_values": {}, "total_weight": None}

    monkeypatch.setattr(SmtXorDifferentialModel, "find_one_xor_differential_trail", find_one_answering_unknown)
    with pytest.raises(SolverInconclusiveError, match="answered 'UNKNOWN', neither SATISFIABLE nor UNSATISFIABLE"):
        _speck_8_16(4).impossible_differential_search(
            "smt", solver="Z3_EXT", plaintext_values=[0x01], output_values=[0x01]
        )


@pytest.mark.parametrize(
    "arguments, message",
    [
        ({"type": "boomerang"}, "unknown type"),
        ({"plaintext_values": [0, 1]}, "nonzero"),
        ({"output_values": [1 << 8]}, "fit in their size"),
        ({"key_values": [1]}, "key_values is not used"),
        ({"scenario": "variable-key", "plaintext_values": [1]}, "plaintext_values is not used"),
        ({"type": "linear", "scenario": "variable-key"}, "not defined for type='linear'"),
        ({"type": "linear", "scenario": "related-key"}, "not defined for type='linear'"),
    ],
)
def test_find_impossible_property_invalid_arguments_raise(arguments, message):
    speck = _speck_8_16(1)
    with pytest.raises(ValueError, match=message):
        speck.find_impossible_property(**{"type": "differential", **arguments})


def test_find_impossible_property_warns_without_pycryptosat(monkeypatch):
    find_spec = importlib.util.find_spec

    def find_spec_without_pycryptosat(name, *args):
        return None if name == "pycryptosat" else find_spec(name, *args)

    monkeypatch.setattr(importlib.util, "find_spec", find_spec_without_pycryptosat)
    speck = _speck_8_16(4)
    with pytest.warns(UserWarning, match="pycryptosat is not installed"):
        found = speck.impossible_differential_search("sat", plaintext_values=[1], output_values=[1, 2])
    assert found == [(1, 1)]


def test_find_impossible_property_keyed_scenarios_without_key_raise():
    # a keyless permutation has no key: the keyed scenarios must be refused, not silently remapped
    keccak = KeccakSboxPermutation(number_of_rounds=1, word_size=1)
    for scenario in ("single-key", "variable-key", "related-key"):
        with pytest.raises(ValueError, match=scenario):
            keccak.find_impossible_property(type="differential", scenario=scenario)
    with pytest.raises(ValueError, match="single-key"):
        keccak.impossible_differential_search("sat", "KISSAT_EXT")


def test_find_impossible_property_unknown_scenario_raises():
    speck = SpeckBlockCipher(number_of_rounds=1)
    with pytest.raises(ValueError, match="unknown scenario"):
        speck.find_impossible_property(type="differential", scenario="non-key")


def test_impossible_differential_search_on_keyless_permutation():
    keccak = KeccakSboxPermutation(number_of_rounds=1, word_size=1)
    impossible_differentials = keccak.impossible_differential_search("sat", "KISSAT_EXT", scenario="no-key")
    assert isinstance(impossible_differentials, list)


def test_zero_correlation_linear_search_on_keyless_permutation():
    keccak = KeccakSboxPermutation(number_of_rounds=1, word_size=1)
    zero_correlation_linear_approximations = keccak.zero_correlation_linear_search("sat", "KISSAT_EXT", scenario="no-key")
    assert isinstance(zero_correlation_linear_approximations, list)


def test_find_impossible_property_no_key_scenario_on_keyed_cipher():
    # "no-key" on a keyed cipher leaves the key unconstrained, so it must not crash and must return a list
    speck = SpeckBlockCipher(number_of_rounds=3)
    result = speck.find_impossible_property(type="differential", solver="KISSAT_EXT", scenario="no-key")
    assert isinstance(result, list)


def test_find_impossible_property_variable_key_and_related_key():
    # variable-key: zero plaintext difference, 1-bit key difference
    # related-key: every combination of <= 1-bit plaintext and key differences (except both zero), so it
    # contains the single-key and variable-key results, plus cases with both a plaintext and a key bit active
    speck = SpeckBlockCipher(block_bit_size=8, key_bit_size=16, number_of_rounds=2)
    single_key = speck.find_impossible_property(type="differential", solver="KISSAT_EXT", scenario="single-key")
    variable_key = speck.find_impossible_property(type="differential", solver="KISSAT_EXT", scenario="variable-key")
    related_key = speck.find_impossible_property(type="differential", solver="KISSAT_EXT", scenario="related-key")
    assert all(p == 0 and bin(k).count("1") == 1 for p, k, _ in variable_key)
    assert all(p or k for p, k, _ in related_key)
    assert [(p, o) for p, k, o in related_key if k == 0] == sorted(single_key)
    assert sorted(t for t in related_key if t[0] == 0) == sorted(variable_key)


def test_cipher_inverse():
    key = 0xabcdef01abcdef01
    plaintext = 0x01234567
    cipher = SpeckBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x2b7e151628aed2a6abf7158809cf4f3c
    plaintext = 0x6bc1bee22e409f96e93d7e117393172a
    cipher = ToyAESBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([key, plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext]) == plaintext

    key = 0x0e2ddd5c5b4ca9d4
    plaintext = 0xb779ee0a
    cipher = TeaBlockCipher(block_bit_size=32, key_bit_size=64, number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x98edeafc899338c45fad
    plaintext = 0x42c20fd3b586879e
    cipher = PresentBlockCipher(number_of_rounds=1)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    plaintext = 0
    cipher = AsconSboxSigmaPermutation(number_of_rounds=1)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    key = 0x1211100a09080201
    plaintext = 0x6120676e
    cipher = SimonBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x687ded3b3c85b3f35b1009863e2a8cbf
    plaintext = 0x42c20fd3b586879e
    cipher = MidoriBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0xffffeeee
    plaintext = 0x5778
    cipher = SkinnyBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    plaintext = 0x1234
    cipher = SpongentPiPermutation(number_of_rounds=1)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    key = 0x1de1c3c2c65880074c32dce537b22ab3
    plaintext = 0xbd7d764dff0ada1e
    cipher = XTeaBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    plaintext = 0x1234
    cipher = PhotonPermutation(number_of_rounds=1)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    key = 0x0f1e2d3c4b5a69788796a5b4c3d2e1f0
    plaintext = 0x101112131415161718191a1b1c1d1e1f
    cipher = LeaBlockCipher(block_bit_size=128, key_bit_size=128, number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    plaintext = 0x1234
    cipher = SparklePermutation(number_of_steps=1)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    plaintext = 0x1234
    cipher = XoodooInvertiblePermutation(number_of_rounds=1)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    key = 0x000102030405060708090A0B0C0D0E0F
    plaintext = 0x000102030405060708090A0B0C0D0E0F
    cipher = GiftSboxBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x1de1c3c2c65880074c32dce537b22ab3
    plaintext = 0xbd7d764dff0ada1e
    cipher = RaidenBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x000000066770000000a0000000000001
    plaintext = 0x0011223344556677
    cipher = HightBlockCipher(block_bit_size=64, key_bit_size=128, number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    cipher = DESBlockCipher(number_of_rounds=4)
    key = 0x133457799BBCDFF1
    plaintext = 0x0123456789ABCDEF
    ciphertext = cipher.evaluate([key, plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext]) == plaintext

    cipher = SalsaPermutation(number_of_rounds=2)
    plaintext = 0xffff
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    cipher = BEA1BlockCipher(number_of_rounds=1)
    key = 0x8cdd0f3459fb721e798655298d5c1
    plaintext = 0x47a57eff5d6475a68916
    ciphertext = cipher.evaluate([key, plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext]) == plaintext

    plaintext = 0x1234
    cipher = KeccakInvertiblePermutation(number_of_rounds=2, word_size=8)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    cipher = ChachaPermutation(number_of_rounds=3)
    plaintext = 0x0001
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    cipher = TwofishBlockCipher(key_length=256, number_of_rounds=2)
    key = 0xD43BB7556EA32E46F2A282B7D45B4E0D57FF739D4DC92C1BD7FC01700CC8216F
    plaintext = 0x90AFE91BB288544F2C32DC239B2635E6
    ciphertext = cipher.evaluate([key, plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext]) == plaintext

    cipher = LBlockBlockCipher(number_of_rounds=2)
    key = 0x012345689abcdeffedc
    plaintext = 0x012345689abcdef
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    qarmav2 = QARMAv2MixColumnBlockCipher(number_of_rounds=2)
    key = 0x0123456789abcdeffedcba9876543210
    plaintext = 0x0000000000000000
    tweak = 0x7e5c3a18f6d4b2901eb852fc9630da74
    ciphertext = qarmav2.evaluate([key, plaintext, tweak])
    cipher_inv = qarmav2.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext, tweak]) == plaintext

    key = 0x0123456789abcdeffedcba9876543210
    plaintext = 0x0123456789abcdeffedcba9876543210
    cipher = UblockBlockCipher(block_bit_size=128, key_bit_size=128, number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x0123456789abcdeffedcba9876543210
    plaintext = 0x0123456789abcdeffedcba9876543210
    cipher = BalletBlockCipher(block_bit_size=128, key_bit_size=128, number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x0123456789abcdeffedcba9876543210
    plaintext = 0x0123456789abcdef
    cipher = SplightBlockCipher(block_bit_size=64, key_bit_size=128, number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    plaintext = 0x0123456789abcdeffedcba9876543210
    cipher = ChaskeyPiPermutation(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext]) == plaintext

    key = 0x9900aabbccddeeff1122334455667788
    plaintext = 0xfedcba0987654321
    cipher = KasumiBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([key, plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext]) == plaintext

    key = 0x00112233445566778899aabbccddeeff
    plaintext = 0x0123456789abcdef
    cipher = SparxBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    key = 0x800000000000000000000000000000000000000000000000
    plaintext = 0xABFF00000000000000000000000000000000000000000000
    cipher = LowMCBlockCipher(block_bit_size=192, key_bit_size=192, number_of_rounds=4)
    ciphertext = cipher.evaluate([plaintext, key])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key]) == plaintext

    plaintext = 0xF8F9FAFBFCFDFEFFF0F1F2F3F4F5F6F7E8E9EAEBECEDEEEFE0E1E2E3E4E5E6E7
    key = 0x17161514131211101F1E1D1C1B1A191827262524232221202F2E2D2C2B2A2928
    tweak = 0x07060504030201000F0E0D0C0B0A0908
    cipher = ThreefishBlockCipher(number_of_rounds=2)
    ciphertext = cipher.evaluate([plaintext, key, tweak])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([ciphertext, key, tweak]) == plaintext

    key = 0x1234
    plaintext = 0xffff
    cipher = TinyJambuPermutation(number_of_rounds=2)
    ciphertext = cipher.evaluate([key, plaintext])
    cipher_inv = cipher.cipher_inverse()
    assert cipher_inv.evaluate([key, ciphertext]) == plaintext
