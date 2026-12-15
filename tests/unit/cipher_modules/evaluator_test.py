import numpy as np

from claasp.cipher_modules import evaluator
from claasp.ciphers.single_component_ciphers.identity_cipher import IdentityCipher


def test_compiled_vectorized_evaluation_function_can_be_reused():
    identity = IdentityCipher(block_bit_size=16)
    evaluate_batch = evaluator.compile_vectorized_evaluation_function(identity)
    first_inputs = [np.array([[0x12], [0x34]], dtype=np.uint8)]
    second_inputs = [np.array([[0xab], [0xcd]], dtype=np.uint8)]

    first_output = evaluate_batch(first_inputs)
    second_output = evaluate_batch(second_inputs)

    assert first_output[-1].tolist() == [[0x12, 0x34]]
    assert second_output[-1].tolist() == [[0xab, 0xcd]]
