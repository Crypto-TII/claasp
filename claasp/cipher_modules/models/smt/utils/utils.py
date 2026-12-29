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
import numpy as np
import pickle
import re

from claasp.cipher_modules.models.sat.utils.utils import _run_solver_process
from claasp.cipher_modules.models.solver_errors import SolverCrashedError

# ------------------------ #
#    - Build formulae -    #
# ------------------------ #


def smt_and(formulae):
    """
    Return a string representing the AND of formulae in SMT-LIB standard.

    INPUT:

    - ``formulae`` -- **list**; the formulae which are operands

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_and
        sage: smt_and(['a', 'c', 'e'])
        '(and a c e)'
    """
    return f"(and {' '.join(formulae)})"


def smt_assert(formula):
    """
    Return a string representing assert in SMT-LIB standard.

    INPUT:

    - ``formula`` -- **string**; the formula that must be asserted

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_assert
        sage: smt_assert('(= a b c)')
        '(assert (= a b c))'
    """
    return f"(assert {formula})"


def smt_distinct(variable_0, variable_1):
    """
    Return a string representing the Boolean inequality in SMT-LIB standard.

    INPUT:

    - ``variable_0`` -- **string**; the first variable
    - ``variable_1`` -- **string**; the second variable

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_distinct
        sage: smt_distinct('a', 'q')
        '(distinct a q)'
    """
    return f"(distinct {variable_0} {variable_1})"


def smt_equivalent(formulae):
    """
    Return a string representing the equivalence of formulae in SMT-LIB standard.

    INPUT:

    - ``formulae`` -- **list**; the formulae that must be equivalent

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_equivalent
        sage: smt_equivalent(['a', 'b', 'c', 'd'])
        '(= a b c d)'
    """
    return f"(= {' '.join(formulae)})"


def smt_implies(antecedent, consequent):
    """
    Return a string representing the implication in SMT-LIB standard.

    INPUT:

    - ``antecedent`` -- **string**; the formula that is the antecedent
    - ``consequent`` -- **string**; the formula that is the consequent

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_implies
        sage: smt_implies('(and a c)', '(or l f)')
        '(=> (and a c) (or l f))'
    """
    return f"(=> {antecedent} {consequent})"


def smt_ite(condition, consequent, alternative):
    """
    Return a string representing the if-then-else in SMT-LIB standard.

    INPUT:

    - ``condition`` -- **string**; the formula that is the condition
    - ``consequent`` -- **string**; the formula that is the consequent
    - ``antecedent`` -- **string**; the formula that is the antecedent

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_ite
        sage: smt_ite('t', '(and a b)', '(and a e)')
        '(ite t (and a b) (and a e))'
    """
    return f"(ite {condition} {consequent} {alternative})"


def smt_not(formula):
    """
    Return a string representing the negation of the formula in SMT-LIB standard.

    INPUT:

    - ``formula`` -- **string**; the formula that must be negated

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_not
        sage: smt_not('(xor a e)')
        '(not (xor a e))'
    """
    return f"(not {formula})"


def smt_or(formulae):
    """
    Return a string representing the OR of formulae in SMT-LIB standard.

    INPUT:

    - ``formulae`` -- **list of str**; the formulae which are operands

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_or
        sage: smt_or(['b', 'd', 'f'])
        '(or b d f)'
    """
    return f"(or {' '.join(formulae)})"


def smt_xor(formulae):
    """
    Return a string representing the XOR of formulae in SMT-LIB standard.

    INPUT:

    - ``formulae`` -- **list of str**; the formulae which are operands

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_xor
        sage: smt_xor(['b', 'd', 'f'])
        '(xor b d f)'
    """
    return f"(xor {' '.join(formulae)})"


def smt_carry(x, y, previous_carry):
    """
    Return a list of strings.

    The list represents the Boolean equality
    ``carry = Or(And(x, y), And(x, previous_carry), And(y, previous_carry))`` in SMT-LIB standard. It
    represents the general form of a carry when performing modular addition between two bitvectors.

    INPUT:

    - ``x`` -- **string**; the bit of the first addendum
    - ``y`` -- **string**; the bit of the second addendum
    - ``previous_carry`` -- **string**; the previous carry

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_carry
        sage: smt_carry('x_3', 'y_3', 'c_2')
        '(or (and x_3 y_3) (and x_3 c_2) (and y_3 c_2))'
    """
    operand_0 = smt_and((x, y))
    operand_1 = smt_and((x, previous_carry))
    operand_2 = smt_and((y, previous_carry))

    return smt_or((operand_0, operand_1, operand_2))


def smt_lipmaa(hw, alpha, beta, gamma, beta_1):
    """
    Return a string representing the Lipmaa-Moriai algorithm in SMT-LIB standard.

    INPUT:

    - ``hw`` -- **string**; the variable for the Hamming weight bit
    - ``alpha`` -- **string**; the bit in the first mask
    - ``beta`` -- **string**; the bit in the second mask
    - ``gamma`` -- **string**; the bit in the result mask
    - ``beta_1`` -- **string**; the next bit in the second mask

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import smt_lipmaa
        sage: smt_lipmaa('hw', 'alpha', 'beta', 'gamma', 'beta_1')
        '(or hw (not (xor alpha beta gamma beta_1)))'
    """
    return smt_or((hw, smt_not(smt_xor((alpha, beta, gamma, beta_1)))))


# --------------------------- #
#    - Running the solver -    #
# --------------------------- #


def run_smt_solver(solver_specs, smt_input, timeout=None):
    r"""
    Call the SMT solver specified in ``solver_specs``, giving it ``smt_input`` on its standard input, and return its
    answer (``'sat'``, ``'unsat'`` or ``'unknown'``), its time, its memory and its whole output.

    The answer is on the first line of the output: anything else (an error, or nothing when the solver crashed) is no
    answer, and raises ``SolverCrashedError``. If ``timeout`` is not `None`, the solver is cut off after ``timeout``
    seconds and :py:class:`~claasp.cipher_modules.models.sat.utils.utils.SolverCutOff` is raised (see
    :py:func:`~claasp.cipher_modules.models.sat.utils.utils._run_solver_process`).

    INPUT:

    - ``solver_specs`` -- **dict**; the specifications of the solver, one of ``SMT_SOLVERS_EXTERNAL`` in
      :py:mod:`claasp.cipher_modules.models.smt.solvers`
    - ``smt_input`` -- **string**; the model, in SMT-LIB
    - ``timeout`` -- **number** (default: `None`); the wall-clock time after which the solver is cut off

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.solvers import SMT_SOLVERS_EXTERNAL
        sage: from claasp.cipher_modules.models.smt.utils.utils import run_smt_solver
        sage: z3_specs = [specs for specs in SMT_SOLVERS_EXTERNAL if specs['solver_name'] == 'Z3_EXT'][0]
        sage: smt_input = '(declare-const a Bool)\n(assert a)\n(check-sat)\n(get-model)\n(exit)\n'
        sage: answer, solver_time, solver_memory, solver_output = run_smt_solver(z3_specs, smt_input, timeout=60)
        sage: answer
        'sat'
    """
    solver_name = solver_specs["solver_name"]
    command = [solver_specs["keywords"]["command"]["executable"]] + solver_specs["keywords"]["command"]["options"]
    solver_process = _run_solver_process(solver_name, command, smt_input, timeout)
    solver_output = solver_process.stdout
    # the answer, sat, unsat or unknown (the solver stopped before deciding, e.g. at a limit), is on the first line;
    # anything else (an error, or nothing when the solver crashed) is no answer, and the rest of the output is then
    # possibly missing
    answer = next(iter(solver_output.splitlines()), "").strip()
    if answer not in ("sat", "unsat", "unknown"):
        reason = f"answered {answer}" if answer else "printed no answer"
        raise SolverCrashedError.from_process(solver_name, reason, solver_process)
    solver_time = float(re.search(rf"{solver_specs['keywords']['time']}\s+(\d+(?:\.\d+)?)", solver_output).group(1))
    solver_memory = float(
        re.search(rf"{solver_specs['keywords']['memory']}\s+(\d+(?:\.\d+)?)", solver_output).group(1)
    )

    return answer, solver_time, solver_memory, solver_output


# ---------------------------- #
#    - Parsing SMT output -    #
# ---------------------------- #


def get_component_hex_value(component, out_suffix, variable2value):
    output_bit_size = component.output_bit_size
    value = 0
    for i in range(output_bit_size):
        value <<= 1
        if f"{component.id}_{i}{out_suffix}" in variable2value:
            value ^= variable2value[f"{component.id}_{i}{out_suffix}"]
        hex_digits = output_bit_size // 4 + (output_bit_size % 4 != 0)
        hex_value = f"{value:#0{hex_digits + 2}x}"

    return hex_value


def interleave_bits(x, y, n):
    """
    Interleave the bits of x and y.

    INPUT:

    - ``x`` -- **integer**; the value whose bits land on the even positions
    - ``y`` -- **integer**; the value whose bits land on the odd positions
    - ``n`` -- **integer**; the bit size of ``x`` and ``y``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import interleave_bits
        sage: interleave_bits(0b11, 0b00, 2), interleave_bits(0b00, 0b11, 2)
        (5, 10)

    The bits of ``x`` land on the even positions, those of ``y`` on the odd ones.
    """
    z = 0

    for i in range(n):
        z |= (x & (1 << i)) << i | (y & (1 << i)) << (i + 1)

    return z


def to_quasidifferential_basis(x):
    """
    Transform x into the quasidifferential basis.

    INPUT:

    - ``x`` -- **NumPy array**; a vector whose length is a power of 4

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.models.smt.utils.utils import to_quasidifferential_basis
        sage: to_quasidifferential_basis(np.array([1, 0, 0, 0], dtype=float)).tolist()
        [1.0, 0.0, 1.0, 0.0]
        sage: to_quasidifferential_basis(np.array([1, 0], dtype=float))
        Traceback (most recent call last):
        ...
        ValueError: Input length must be divisible by 4.
    """
    if len(x) == 1:
        return x

    if len(x) % 4 != 0:
        raise ValueError("Input length must be divisible by 4.")

    block_length = len(x) // 4

    x_00 = to_quasidifferential_basis(x[:block_length])
    x_01 = to_quasidifferential_basis(x[block_length : 2 * block_length])
    x_10 = to_quasidifferential_basis(x[2 * block_length : 3 * block_length])
    x_11 = to_quasidifferential_basis(x[3 * block_length :])

    return np.concatenate([x_00 + x_11, x_01 + x_10, x_00 - x_11, x_01 - x_10])


def interleaved_transition_matrix(sbox_function, n, m):
    """
    Build the interleaved transition matrix of ``sbox_function``.

    This is the NumPy equivalent of the Sage implementation.

    INPUT:

    - ``sbox_function`` -- **function**; the S-box, from integer to integer
    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import interleaved_transition_matrix
        sage: interleaved_transition_matrix(lambda x: x, 1, 1).tolist()
        [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 1.0]]
    """
    size_rows = 2 ** (2 * m)
    size_cols = 2 ** (2 * n)

    transition_matrix = np.zeros((size_rows, size_cols), dtype=np.float64)

    for x in range(2**n):
        for y in range(2**n):
            i = interleave_bits(x, y, n)
            j = interleave_bits(sbox_function(x), sbox_function(y), m)

            transition_matrix[j, i] = 1

    return transition_matrix


def quasidifferential_transition_matrix(sbox_function, n, m):
    """
    Compute the quasidifferential transition matrix of ``sbox_function``.

    INPUT:

    - ``sbox_function`` -- **function**; the S-box, from integer to integer
    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import quasidifferential_transition_matrix
        sage: quasidifferential_transition_matrix(lambda x: x ^^ 1, 1, 1).tolist()
        [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0], [0.0, 0.0, -1.0, 0.0], [0.0, 0.0, 0.0, -1.0]]

    The one-bit NOT, still in the interleaved order.
    """
    quasidifferential_matrix = interleaved_transition_matrix(sbox_function, n, m)

    # Transform columns.
    for i in range(2 ** (2 * n)):
        quasidifferential_matrix[:, i] = to_quasidifferential_basis(quasidifferential_matrix[:, i])

    # Transform rows.
    for i in range(2 ** (2 * m)):
        quasidifferential_matrix[i, :] = to_quasidifferential_basis(quasidifferential_matrix[i, :])

    return quasidifferential_matrix / (2**n)


def _diff_target_indices(n, m, a, b, u, v):
    """
    Target position with the DIFFERENCE as the major index.

    INPUT:

    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box
    - ``a`` -- **integer**; the input difference
    - ``b`` -- **integer**; the output difference
    - ``u`` -- **integer**; the input mask
    - ``v`` -- **integer**; the output mask

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import _diff_target_indices
        sage: _diff_target_indices(2, 2, 1, 2, 3, 0)
        (8, 7)
    """
    return 2**m * b + v, 2**n * a + u


def _mask_target_indices(n, m, a, b, u, v):
    """
    Target position with the MASK as the major index.

    INPUT:

    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box
    - ``a`` -- **integer**; the input difference
    - ``b`` -- **integer**; the output difference
    - ``u`` -- **integer**; the input mask
    - ``v`` -- **integer**; the output mask

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import _mask_target_indices
        sage: _mask_target_indices(2, 2, 1, 2, 3, 0)
        (2, 13)
    """
    return 2**m * v + b, 2**n * u + a


def _fill_deinterleaved_block(deinterleaved_matrix, qdt_matrix, n, m, u, v, target_indices):
    """
    Copy into ``deinterleaved_matrix`` the block of ``qdt_matrix`` selected by ``u`` and ``v``.

    ``u`` is the input mask and ``v`` the output mask; each entry is placed at the position given by
    ``target_indices``.

    INPUT:

    - ``deinterleaved_matrix`` -- **NumPy array**; the matrix to fill, updated in place
    - ``qdt_matrix`` -- **NumPy array**; the interleaved quasidifferential transition matrix
    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box
    - ``u`` -- **integer**; the input mask
    - ``v`` -- **integer**; the output mask
    - ``target_indices`` -- **function**; either ``_diff_target_indices`` or
      ``_mask_target_indices``

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.models.smt.utils.utils import (
        ....:     _diff_target_indices, _fill_deinterleaved_block, quasidifferential_transition_matrix)
        sage: qdt = quasidifferential_transition_matrix(lambda x: x ^^ 1, 1, 1)
        sage: block = np.zeros((4, 4))
        sage: _fill_deinterleaved_block(block, qdt, 1, 1, 1, 1, _diff_target_indices)
        sage: block.tolist()
        [[0.0, 0.0, 0.0, 0.0], [0.0, -1.0, 0.0, 0.0], [0.0, 0.0, 0.0, 0.0], [0.0, 0.0, 0.0, -1.0]]
    """
    for a in range(2**n):
        source_col = interleave_bits(a, u, n)

        for b in range(2**m):
            source_row = interleave_bits(b, v, m)
            target_row, target_col = target_indices(n, m, a, b, u, v)

            deinterleaved_matrix[target_row, target_col] = qdt_matrix[source_row, source_col]


def deinterleave_qdt_matrix(qdt_matrix, n, m, primary: str = "diff"):
    """
    Convert an interleaved QDT matrix to the requested ordering.

    ``primary`` selects which of the two quantities is used as the major index of the result:
    ``"diff"`` (the default, expected by the quasidifferential SMT model) or ``"mask"``.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; the interleaved quasidifferential transition matrix
    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box
    - ``primary`` -- **string** (default: `diff`); the major index of the result, either ``'diff'``
      or ``'mask'``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import deinterleave_qdt_matrix, quasidifferential_transition_matrix
        sage: qdt = quasidifferential_transition_matrix(lambda x: x ^^ 1, 1, 1)
        sage: deinterleave_qdt_matrix(qdt, 1, 1).tolist()
        [[1.0, 0.0, 0.0, 0.0], [0.0, -1.0, 0.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, -1.0]]
        sage: deinterleave_qdt_matrix(qdt, 1, 1, primary='mask').tolist()
        [[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0], [0.0, 0.0, -1.0, 0.0], [0.0, 0.0, 0.0, -1.0]]
        sage: deinterleave_qdt_matrix(qdt, 1, 1, primary='other')
        Traceback (most recent call last):
        ...
        ValueError: primary must be either 'diff' or 'mask'.

    With the difference as the major index, the one-bit NOT has coefficient ``-1`` exactly where the
    output mask is 1: the sign factor ``(-1)^v``.
    """
    if primary == "diff":
        target_indices = _diff_target_indices
    elif primary == "mask":
        target_indices = _mask_target_indices
    else:
        raise ValueError("primary must be either 'diff' or 'mask'.")

    deinterleaved_matrix = np.zeros_like(qdt_matrix)

    for u in range(2**n):
        for v in range(2**m):
            _fill_deinterleaved_block(deinterleaved_matrix, qdt_matrix, n, m, u, v, target_indices)

    return deinterleaved_matrix


def _non_power_of_two_magnitudes(qdt_matrix):
    """
    Return the magnitudes of the non-zero coefficients of ``qdt_matrix`` that are not powers of two.

    A coefficient of the matrix is a correlation, a signed number of the form ``k / 2**n``. What the
    model stores is not the coefficient but its weight, ``-log2|coefficient|``, and it stores it as a
    count of Boolean indicators, so the weight has to be a whole number. That holds exactly when the
    magnitude is ``2**-k``. The magnitudes returned here are therefore the ones the model has no way
    of expressing, and an empty result means the matrix is usable as it stands.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; a quasidifferential transition matrix, or a block of one

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.models.smt.utils.utils import _non_power_of_two_magnitudes
        sage: _non_power_of_two_magnitudes(np.array([[0.5, 0.0], [0.0, -1.0]])).tolist()
        []
        sage: _non_power_of_two_magnitudes(np.array([[0.375, 0.0], [0.0, -0.25]])).tolist()
        [0.375]
    """
    magnitudes = np.unique(np.abs(qdt_matrix[qdt_matrix != 0]))
    exponents = np.log2(magnitudes)

    return magnitudes[np.abs(exponents - np.round(exponents)) > 1e-9]


def check_qdt_feasibility(qdt_matrix):
    """
    Check that the non-zero coefficients of a quasidifferential transition matrix are powers of two.

    The weight of a transition is ``-log2|coefficient|``, and the SMT model encodes it as a
    thermometer of Boolean indicators, so it must be an integer. A coefficient of 3/8 has weight
    1.415 and would be recorded as 1 -- a silently optimistic weight, pooled with the genuine
    weight-1 transitions, and a correlation of 2^-1 instead of 3/8 in the sum of Theorem 4.1.

    A characteristic uses one differential per S-box, and only that differential's ``2**m`` by
    ``2**n`` block is written out, so pass the block. The whole matrix is for an S-box whose
    differences are undecided, where the whole table is written out. Testing the whole matrix in the
    first case would reject the GIFT S-box over the two differentials that hold 3/8, even for a
    characteristic that uses neither.

    This mirrors ``claasp.components.sbox_component.check_table_feasibility``, which already refuses
    a DDT with a non-power-of-two entry for the SAT, SMT and MILP differential models. The two
    checks are NOT equivalent: a power-of-two DDT can still yield a non-power-of-two QDT, since a
    mask-carrying cell sums +-1 over a power-of-two number of terms and may land anywhere in
    between. Of 31 random 4-bit permutations whose DDT is all powers of two, 14 had a QDT cell that
    is not.

    INPUT:

    - ``qdt_matrix`` -- a NumPy array of quasidifferential coefficients

    OUTPUT:

    - None; raises ``ValueError`` when a non-zero coefficient is not a power of two

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.models.smt.utils.utils import check_qdt_feasibility
        sage: check_qdt_feasibility(np.array([[1, 1/2], [0, 1/4]], dtype=float))
        sage: check_qdt_feasibility(np.array([[3/8]], dtype=float))
        Traceback (most recent call last):
        ...
        ValueError: The S-box QDT of the cipher contains 0.375 which is not a power of two. Currently, SMT cannot handle it.
    """
    offending = _non_power_of_two_magnitudes(qdt_matrix)

    if offending.size:
        raise ValueError(
            f"The S-box QDT of the cipher contains {offending[0]} which is not a "
            f"power of two. Currently, SMT cannot handle it."
        )


def _weight_table_for_differential(qdt_matrix, n, m, b, a):
    """
    Return the weight table of a single differential transition (``a`` -> ``b``) of the QDT.

    The result maps each weight loss to the list of ``(v, u)`` mask pairs achieving it. An empty
    dictionary means the differential admits no valid quasidifferential transition.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; the quasidifferential transition matrix, deinterleaved with
      the difference as the major index
    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box
    - ``b`` -- **integer**; the output difference
    - ``a`` -- **integer**; the input difference

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import (
        ....:     _weight_table_for_differential, deinterleave_qdt_matrix, quasidifferential_transition_matrix)
        sage: qdt = deinterleave_qdt_matrix(quasidifferential_transition_matrix(lambda x: x ^^ 1, 1, 1), 1, 1)
        sage: _weight_table_for_differential(qdt, 1, 1, 0, 0)
        {0: [(0, 0), (1, 1)]}
        sage: _weight_table_for_differential(qdt, 1, 1, 1, 0)
        {}
    """
    table = {}

    for v in range(2**m):
        for u in range(2**n):
            coefficient = qdt_matrix[2**m * b + v, 2**n * a + u]

            if coefficient == 0:
                continue

            w_loss = int(-np.log2(abs(coefficient)))
            table.setdefault(w_loss, []).append((v, u))

    return table


def generate_weight_tables(qdt_matrix, n, m):
    """
    Return the weight tables of the quasidifferential transition matrix.

    They are indexed by differential transition:

        {(b, a): {weight_loss: [(v, u), ...], ...}, ...}

    Every ``(b, a)`` pair is present, with two different ways of carrying no transition:

    - an empty dictionary, when the differential has no non-zero coefficient, so it cannot happen
    - ``None``, when it has a coefficient the model cannot weight, so it can happen but not be
      modelled

    The caller must not take the second for the first. An empty dictionary makes a characteristic
    impossible, whereas ``None`` makes it unanswerable, so a characteristic that selects such a
    differential is refused rather than reported as having no transition. Only that differential is
    marked, the rest of the S-box being tabulated as usual.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; the quasidifferential transition matrix, deinterleaved with
      the difference as the major index
    - ``n`` -- **integer**; the input bit size of the S-box
    - ``m`` -- **integer**; the output bit size of the S-box

    EXAMPLES::

        sage: from claasp.cipher_modules.models.smt.utils.utils import (
        ....:     deinterleave_qdt_matrix, generate_weight_tables, quasidifferential_transition_matrix)
        sage: qdt = deinterleave_qdt_matrix(quasidifferential_transition_matrix(lambda x: x ^^ 1, 1, 1), 1, 1)
        sage: generate_weight_tables(qdt, 1, 1)
        {(0, 0): {0: [(0, 0), (1, 1)]}, (0, 1): {}, (1, 0): {}, (1, 1): {0: [(0, 0), (1, 1)]}}
    """
    weights = {}

    for b in range(2**m):
        for a in range(2**n):
            # The coefficients of the differential a -> b, one entry per mask pair (v, u).
            block = qdt_matrix[2**m * b : 2**m * (b + 1), 2**n * a : 2**n * (a + 1)]

            if _non_power_of_two_magnitudes(block).size:
                weights[(b, a)] = None
            else:
                weights[(b, a)] = _weight_table_for_differential(qdt_matrix, n, m, b, a)

    return weights
