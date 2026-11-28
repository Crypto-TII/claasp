"""Tests for binary-linear two-subset division-step validation."""

import pytest

from claasp.cipher_modules.binary_linear_division_step import is_valid_binary_linear_division_step


def test_valid_and_singular_minors():
    matrix = [0b0011, 0b0110, 0b1100, 0b1001]
    assert is_valid_binary_linear_division_step(matrix, 0b0001, 0b0001)
    assert is_valid_binary_linear_division_step(matrix, 0b0011, 0b0011)
    assert not is_valid_binary_linear_division_step([0b11, 0b11], 0b11, 0b11)
    assert not is_valid_binary_linear_division_step(matrix, 0b0011, 0b0001)


def test_indexing_and_zero_mask():
    assert is_valid_binary_linear_division_step([0b010, 0b001, 0b100], 0b001, 0b010)
    assert not is_valid_binary_linear_division_step([0b010, 0b001, 0b100], 0b001, 0b001)
    assert is_valid_binary_linear_division_step([0b1], 0, 0)


@pytest.mark.parametrize("rows,input_mask,output_mask", [
    ([], 0, 0),
    ([4, 0], 0, 0),
    ([0, 1], -1, 0),
    ([0, 1], 0, 4),
])
def test_invalid_inputs(rows, input_mask, output_mask):
    with pytest.raises(ValueError):
        is_valid_binary_linear_division_step(rows, input_mask, output_mask)
