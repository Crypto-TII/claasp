# ****************************************************************************
# Copyright 2026 Technology Innovation Institute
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

"""Exact binary-linear division-step checks independent of a MILP solver."""

from numbers import Integral


def _binary_rank(rows):
    """Return the rank of integer-encoded rows over GF(2)."""
    pivots = {}
    for row in rows:
        while row:
            pivot = row.bit_length() - 1
            if pivot not in pivots:
                pivots[pivot] = row
                break
            row ^= pivots[pivot]
    return len(pivots)


def is_valid_binary_linear_division_step(matrix_rows, input_mask, output_mask):
    r"""Test a weight-preserving two-subset step through a binary linear layer.

    ``matrix_rows[i]`` is row ``i`` of an ``n`` by ``n`` binary matrix, encoded
    as an integer. Bit ``i`` of both masks corresponds to row or column ``i``.
    The step is valid exactly when the selected square minor
    ``M[supp(output_mask), supp(input_mask)]`` has full rank over GF(2).
    This check can reject spurious candidate trails from a relaxed MILP
    encoding before they are used as certificates.

    INPUT:

    - ``matrix_rows`` -- **sequence of nonnegative integers**; binary matrix
      rows, with least-significant-bit indexing
    - ``input_mask`` -- **nonnegative integer**; selected input columns
    - ``output_mask`` -- **nonnegative integer**; selected output rows

    OUTPUT:

    - **bool**; whether the selected minor is nonsingular

    EXAMPLES::

        sage: from claasp.cipher_modules.binary_linear_division_step import is_valid_binary_linear_division_step
        sage: is_valid_binary_linear_division_step([0b11, 0b11], 0b11, 0b11)
        False
        sage: is_valid_binary_linear_division_step([0b10, 0b01], 0b11, 0b11)
        True
    """
    n = len(matrix_rows)
    if not n:
        raise ValueError("matrix_rows must not be empty")
    if any(not isinstance(row, Integral) or row < 0 or row >= 1 << n for row in matrix_rows):
        raise ValueError("matrix_rows must contain n-bit nonnegative integers")
    if any(not isinstance(mask, Integral) or mask < 0 or mask >= 1 << n for mask in (input_mask, output_mask)):
        raise ValueError("input_mask and output_mask must be n-bit nonnegative integers")
    matrix_rows = tuple(map(int, matrix_rows))
    input_mask, output_mask = int(input_mask), int(output_mask)
    weight = input_mask.bit_count()
    if output_mask.bit_count() != weight:
        return False
    selected_rows = (matrix_rows[i] & input_mask for i in range(n) if output_mask & (1 << i))
    return _binary_rank(selected_rows) == weight
