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
"""
Helpers of the SAT XOR quasidifferential model [BR2022]_.

The quasidifferential transition matrix (QDT) of an S-box and its weight tables, and the CNF templates the model
builds from Boolean relations with the logic minimizer Espresso.

The QDT functions are the ones of the SMT model, in ``claasp.cipher_modules.models.smt.utils.utils``, kept here so that
the SAT models do not import from the SMT package.
"""

import itertools
import subprocess
from functools import lru_cache

import numpy as np

from claasp.cipher_modules.models.sat.utils.utils import cnf_xor


def interleave_bits(x, y, n):
    """
    Interleave the bits of ``x`` and ``y``: bit ``i`` of ``x`` goes to bit ``2i``, bit ``i`` of ``y`` to bit ``2i + 1``.

    INPUT:

    - ``x`` -- **integer**; the value whose bits go to the even positions
    - ``y`` -- **integer**; the value whose bits go to the odd positions
    - ``n`` -- **integer**; the bit size of ``x`` and ``y``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import interleave_bits
        sage: bin(interleave_bits(0b11, 0b00, 2))
        '0b101'
    """
    z = 0
    for i in range(n):
        z |= (x & (1 << i)) << i | (y & (1 << i)) << (i + 1)

    return z


def to_quasidifferential_basis(x):
    """
    Change a vector indexed by interleaved pairs to the quasidifferential basis (Definition 3.1 of [BR2022]_).

    INPUT:

    - ``x`` -- **NumPy array**; a vector whose length is a power of 4

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import to_quasidifferential_basis
        sage: to_quasidifferential_basis(np.array([1.0, 0.0, 0.0, 0.0]))
        array([1., 0., 1., 0.])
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
    Return the transition matrix of the map ``(x, y) -> (S(x), S(y))``, rows and columns indexed by interleaved pairs.

    INPUT:

    - ``sbox_function`` -- **function**; the S-box
    - ``n`` -- **integer**; the input bit size
    - ``m`` -- **integer**; the output bit size

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import interleaved_transition_matrix
        sage: interleaved_transition_matrix(lambda x: x ^^ 1, 1, 1)
        array([[0., 0., 0., 1.],
               [0., 0., 1., 0.],
               [0., 1., 0., 0.],
               [1., 0., 0., 0.]])
    """
    transition_matrix = np.zeros((2 ** (2 * m), 2 ** (2 * n)), dtype=np.float64)
    for x in range(2**n):
        for y in range(2**n):
            transition_matrix[interleave_bits(sbox_function(x), sbox_function(y), m), interleave_bits(x, y, n)] = 1

    return transition_matrix


def quasidifferential_transition_matrix(sbox_function, n, m):
    """
    Return the quasidifferential transition matrix of an S-box, rows and columns indexed by interleaved pairs.

    INPUT:

    - ``sbox_function`` -- **function**; the S-box
    - ``n`` -- **integer**; the input bit size
    - ``m`` -- **integer**; the output bit size

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import quasidifferential_transition_matrix
        sage: quasidifferential_transition_matrix(lambda x: x, 1, 1)
        array([[1., 0., 0., 0.],
               [0., 1., 0., 0.],
               [0., 0., 1., 0.],
               [0., 0., 0., 1.]])
    """
    quasidifferential_matrix = interleaved_transition_matrix(sbox_function, n, m)
    for i in range(2 ** (2 * n)):
        quasidifferential_matrix[:, i] = to_quasidifferential_basis(quasidifferential_matrix[:, i])
    for i in range(2 ** (2 * m)):
        quasidifferential_matrix[i, :] = to_quasidifferential_basis(quasidifferential_matrix[i, :])

    return quasidifferential_matrix / (2**n)


def _diff_target_indices(n, m, a, b, u, v):
    return 2**m * b + v, 2**n * a + u


def _mask_target_indices(n, m, a, b, u, v):
    return 2**m * v + b, 2**n * u + a


def deinterleave_qdt_matrix(qdt_matrix, n, m, primary="diff"):
    """
    Reorder a QDT so that its rows and columns are indexed by ``(difference, mask)`` pairs.

    With ``primary="diff"``, the coefficient of ``(a, u) -> (b, v)`` is at row ``2**m * b + v`` and column
    ``2**n * a + u``; with ``primary="mask"`` the mask comes first.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; a QDT indexed by interleaved pairs
    - ``n`` -- **integer**; the input bit size
    - ``m`` -- **integer**; the output bit size
    - ``primary`` -- **string** (default: `diff`); ``'diff'`` or ``'mask'``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import (
        ....:     deinterleave_qdt_matrix, quasidifferential_transition_matrix)
        sage: qdt = deinterleave_qdt_matrix(quasidifferential_transition_matrix(lambda x: x, 1, 1), 1, 1)
        sage: qdt[2 * 1 + 1, 2 * 1 + 1]
        1.0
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
            for a in range(2**n):
                source_col = interleave_bits(a, u, n)
                for b in range(2**m):
                    target_row, target_col = target_indices(n, m, a, b, u, v)
                    deinterleaved_matrix[target_row, target_col] = qdt_matrix[interleave_bits(b, v, m), source_col]

    return deinterleaved_matrix


def _non_power_of_two_magnitudes(qdt_matrix):
    magnitudes = np.unique(np.abs(qdt_matrix[qdt_matrix != 0]))
    exponents = np.log2(magnitudes)

    return magnitudes[np.abs(exponents - np.round(exponents)) > 1e-9]


def check_qdt_feasibility(qdt_matrix):
    """
    Raise ``ValueError`` if a non-zero coefficient of ``qdt_matrix`` is not a power of two.

    The model holds the weight ``-log2|coefficient|`` of a transition as a count of Boolean indicators, so it must be
    an integer. Pass the block of the differential a characteristic selects, or the whole matrix when the
    differences of the S-box are not decided.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; a QDT, or a block of one

    EXAMPLES::

        sage: import numpy as np
        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import check_qdt_feasibility
        sage: check_qdt_feasibility(np.array([0.5, -0.25, 0.0]))
        sage: check_qdt_feasibility(np.array([0.375]))
        Traceback (most recent call last):
        ...
        ValueError: The S-box QDT of the cipher contains 0.375 which is not a power of two. Currently, SAT cannot handle it.
    """
    offending = _non_power_of_two_magnitudes(qdt_matrix)
    if offending.size:
        raise ValueError(
            f"The S-box QDT of the cipher contains {offending[0]} which is not a "
            f"power of two. Currently, SAT cannot handle it."
        )


def _weight_table_for_differential(qdt_matrix, n, m, b, a):
    table = {}
    for v in range(2**m):
        for u in range(2**n):
            coefficient = qdt_matrix[2**m * b + v, 2**n * a + u]
            if coefficient == 0:
                continue
            table.setdefault(int(-np.log2(abs(coefficient))), []).append((v, u))

    return table


def generate_weight_tables(qdt_matrix, n, m):
    """
    Group the transitions of each differential of a deinterleaved QDT by weight.

    ``weights[(b, a)][weight]`` is the list of the ``(v, u)`` mask pairs of the differential ``a -> b`` having that
    weight. A differential holding a coefficient that is not a power of two maps to ``None``.

    INPUT:

    - ``qdt_matrix`` -- **NumPy array**; a QDT deinterleaved with ``primary="diff"``
    - ``n`` -- **integer**; the input bit size
    - ``m`` -- **integer**; the output bit size

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import (
        ....:     deinterleave_qdt_matrix, generate_weight_tables, quasidifferential_transition_matrix)
        sage: qdt = deinterleave_qdt_matrix(quasidifferential_transition_matrix(lambda x: x, 1, 1), 1, 1)
        sage: generate_weight_tables(qdt, 1, 1)
        {(0, 0): {0: [(0, 0), (1, 1)]}, (0, 1): {}, (1, 0): {}, (1, 1): {0: [(0, 0), (1, 1)]}}
    """
    weights = {}
    for b in range(2**m):
        for a in range(2**n):
            block = qdt_matrix[2**m * b : 2**m * (b + 1), 2**n * a : 2**n * (a + 1)]
            if _non_power_of_two_magnitudes(block).size:
                weights[(b, a)] = None
            else:
                weights[(b, a)] = _weight_table_for_differential(qdt_matrix, n, m, b, a)

    return weights


def get_qdt_transitions(weights):
    """
    Flatten weight tables into one dictionary per transition, with keys ``a``, ``u``, ``b``, ``v`` and ``weight``.

    INPUT:

    - ``weights`` -- **dictionary**; weight tables, as built by ``generate_weight_tables``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import get_qdt_transitions
        sage: get_qdt_transitions({(2, 1): {1: [(3, 4)]}, (0, 0): None})
        [{'a': 1, 'b': 2, 'u': 4, 'v': 3, 'weight': 1}]
    """
    transitions = []
    for (b, a), weight_dict in weights.items():
        if weight_dict is None:
            continue
        for weight, mask_pairs in weight_dict.items():
            for v, u in mask_pairs:
                transitions.append({"a": a, "u": u, "b": b, "v": v, "weight": weight})

    return transitions


@lru_cache(maxsize=None)
def sbox_qdt(sbox_values, input_bit_size, output_bit_size):
    """
    Return the deinterleaved QDT of an S-box and its transitions.

    INPUT:

    - ``sbox_values`` -- **tuple**; the S-box (a tuple, so that the result can be cached)
    - ``input_bit_size`` -- **integer**; the input bit size
    - ``output_bit_size`` -- **integer**; the output bit size

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import sbox_qdt
        sage: qdt, transitions = sbox_qdt((0, 1, 3, 2), 2, 2)
        sage: len(transitions), {transition["weight"] for transition in transitions}
        (16, {0})
    """
    qdt = quasidifferential_transition_matrix(lambda x: sbox_values[x], input_bit_size, output_bit_size)
    qdt = deinterleave_qdt_matrix(qdt, input_bit_size, output_bit_size, primary="diff")
    transitions = get_qdt_transitions(generate_weight_tables(qdt, input_bit_size, output_bit_size))

    return qdt, transitions


# ----------------------------------------------------------------- #
#             - CNF templates minimized with Espresso -             #
# ----------------------------------------------------------------- #


def cnf_template_from_points(number_of_variables, points):
    """
    Return a CNF template whose solutions are exactly ``points``, minimized with Espresso.

    A template is a list of clauses, each a tuple of ``(is_negated, variable_index)`` pairs; ``instantiate_template``
    turns it into clauses over actual variables. The template is a product of sums of the complement of ``points``
    (``espresso -epos``), so it accepts the points and nothing else.

    INPUT:

    - ``number_of_variables`` -- **integer**; the number of variables of the relation
    - ``points`` -- **iterable**; the solutions of the relation, as strings of ``0`` and ``1``

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import cnf_template_from_points
        sage: sorted(cnf_template_from_points(2, ["00", "11"]))
        [((0, 0), (1, 1)), ((1, 0), (0, 1))]
    """
    points = sorted(set(points))
    if not points:
        raise ValueError("The relation has no solution, so it has no CNF.")
    if len(points) == 2**number_of_variables:
        return []
    espresso_input = "\n".join([f".i {number_of_variables}", ".o 1"] + [f"{point} 1" for point in points] + [".e"])
    espresso_process = subprocess.run(["espresso", "-epos"], input=espresso_input + "\n", capture_output=True, text=True)
    if espresso_process.returncode != 0:
        raise RuntimeError(f"espresso failed: {espresso_process.stderr.strip()}")
    template = []
    for line in espresso_process.stdout.splitlines():
        cube = line.split()[0] if line.strip() else ""
        if len(cube) != number_of_variables or set(cube) - set("01-"):
            continue
        # The cube is a set of non-solutions: the clause excludes it, negating each variable the cube sets to 1.
        template.append(tuple((int(bit), index) for index, bit in enumerate(cube) if bit != "-"))

    return template


@lru_cache(maxsize=None)
def cnf_template_from_predicate(number_of_variables, predicate):
    """
    Return a CNF template of the relation ``predicate`` on ``number_of_variables`` Boolean variables.

    ``predicate`` takes a tuple of bits and returns whether it is a solution. Templates are cached by predicate, so
    pass module-level functions.

    INPUT:

    - ``number_of_variables`` -- **integer**; the number of variables of the relation
    - ``predicate`` -- **function**; the relation

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import cnf_template_from_predicate
        sage: def xor_is_zero(bits):
        ....:     return bits[0] == bits[1]
        sage: sorted(cnf_template_from_predicate(2, xor_is_zero))
        [((0, 0), (1, 1)), ((1, 0), (0, 1))]
    """
    points = (
        "".join(map(str, bits))
        for bits in itertools.product((0, 1), repeat=number_of_variables)
        if predicate(bits)
    )

    return tuple(cnf_template_from_points(number_of_variables, points))


def instantiate_template(template, variable_ids):
    """
    Return the clauses of a CNF template over the variables ``variable_ids``.

    INPUT:

    - ``template`` -- **list**; a template, as returned by ``cnf_template_from_points``
    - ``variable_ids`` -- **list**; the variable of each index of the template

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import instantiate_template
        sage: instantiate_template([((0, 0), (1, 1)), ((1, 0), (0, 1))], ["x", "y"])
        ['x -y', '-x y']
    """
    return [" ".join(f"{'-' * is_negated}{variable_ids[index]}" for is_negated, index in clause) for clause in template]


def value_literals(bit_ids, value):
    """
    Return the literals stating that ``bit_ids``, most significant bit first, hold ``value``.

    INPUT:

    - ``bit_ids`` -- **list**; the variables of the bits
    - ``value`` -- **integer**; the value

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import value_literals
        sage: value_literals(["x_0", "x_1", "x_2"], 0b101)
        ['x_0', '-x_1', 'x_2']
    """
    size = len(bit_ids)

    return [bit_id if (value >> (size - 1 - index)) & 1 else f"-{bit_id}" for index, bit_id in enumerate(bit_ids)]


def cnf_xor_chain(result, variables, auxiliary_prefix):
    """
    Return the variables and clauses of ``result = Xor(variables)``, chained through auxiliary variables.

    ``cnf_xor`` writes ``2**k`` clauses for ``k`` operands. Here the XOR is split into links of at most three
    operands, each with its own auxiliary result, so the clauses grow linearly.

    INPUT:

    - ``result`` -- **string**; the variable of the result
    - ``variables`` -- **list**; the operands
    - ``auxiliary_prefix`` -- **string**; the prefix of the auxiliary variables

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import cnf_xor_chain
        sage: variables, clauses = cnf_xor_chain("r", ["a", "b"], "t")
        sage: variables, len(clauses)
        ([], 4)
        sage: variables, clauses = cnf_xor_chain("r", [f"x{i}" for i in range(8)], "t")
        sage: variables, len(clauses)
        (['t_0', 't_1', 't_2'], 28)
    """
    variables = list(variables)
    auxiliary_variables = []
    clauses = []
    while len(variables) > 3:
        auxiliary = f"{auxiliary_prefix}_{len(auxiliary_variables)}"
        auxiliary_variables.append(auxiliary)
        clauses.extend(cnf_xor(auxiliary, variables[:3]))
        variables = [auxiliary] + variables[3:]
    clauses.extend(cnf_xor(result, variables))

    return auxiliary_variables, clauses


def _thermometer(weight, width):
    # The first ``weight`` indicators are true and the others false.
    return "1" * weight + "0" * (width - weight)


@lru_cache(maxsize=None)
def sbox_qdt_cnf_template(sbox_values, input_bit_size, output_bit_size):
    """
    Return the CNF template of all the quasidifferential transitions of an S-box, and its number of weight indicators.

    The variables of the template are, in order: the input difference ``a``, the input mask ``u``, the output
    difference ``b``, the output mask ``v`` (each most significant bit first) and the weight indicators, a
    thermometer whose first ``weight`` indicators are true. The whole QDT must hold powers of two only.

    INPUT:

    - ``sbox_values`` -- **tuple**; the S-box
    - ``input_bit_size`` -- **integer**; the input bit size
    - ``output_bit_size`` -- **integer**; the output bit size

    EXAMPLES:

    ``(0, 1, 3, 2)`` is linear, so every transition has weight 0 and no indicator is needed::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import sbox_qdt_cnf_template
        sage: template, max_weight = sbox_qdt_cnf_template((0, 1, 3, 2), 2, 2)
        sage: max_weight
        0
    """
    qdt, transitions = sbox_qdt(sbox_values, input_bit_size, output_bit_size)
    check_qdt_feasibility(qdt)
    max_weight = max(transition["weight"] for transition in transitions)
    n, m = input_bit_size, output_bit_size
    points = (
        f"{t['a']:0{n}b}{t['u']:0{n}b}{t['b']:0{m}b}{t['v']:0{m}b}{_thermometer(t['weight'], max_weight)}"
        for t in transitions
    )
    template = cnf_template_from_points(2 * n + 2 * m + max_weight, points)

    return template, max_weight


@lru_cache(maxsize=None)
def sbox_qdt_cnf_template_for_differential(sbox_values, input_bit_size, output_bit_size, a, b):
    """
    Return the CNF template of the quasidifferential transitions of one differential ``a -> b`` of an S-box.

    The variables of the template are, in order: the input mask ``u``, the output mask ``v`` and the weight
    indicators. Only the block of the differential must hold powers of two. ``ValueError`` is raised if the
    differential is impossible.

    INPUT:

    - ``sbox_values`` -- **tuple**; the S-box
    - ``input_bit_size`` -- **integer**; the input bit size
    - ``output_bit_size`` -- **integer**; the output bit size
    - ``a`` -- **integer**; the input difference
    - ``b`` -- **integer**; the output difference

    EXAMPLES:

    The differential ``1 -> 1`` of the identity holds for every pair of equal masks, with weight 0::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import sbox_qdt_cnf_template_for_differential
        sage: template, max_weight = sbox_qdt_cnf_template_for_differential((0, 1), 1, 1, 1, 1)
        sage: sorted(template), max_weight
        ([((0, 0), (1, 1)), ((1, 0), (0, 1))], 0)
    """
    qdt, transitions = sbox_qdt(sbox_values, input_bit_size, output_bit_size)
    rows, columns = 2**output_bit_size, 2**input_bit_size
    check_qdt_feasibility(qdt[rows * b : rows * (b + 1), columns * a : columns * (a + 1)])
    transitions = [t for t in transitions if t["a"] == a and t["b"] == b]
    if not transitions:
        raise ValueError(
            f"the differential {a:#x} -> {b:#x} has no quasidifferential transition, so the characteristic is impossible"
        )
    max_weight = max(transition["weight"] for transition in transitions)
    n, m = input_bit_size, output_bit_size
    points = (f"{t['u']:0{n}b}{t['v']:0{m}b}{_thermometer(t['weight'], max_weight)}" for t in transitions)
    template = cnf_template_from_points(n + m + max_weight, points)

    return template, max_weight


# ----------------------------------------------------------------- #
#       - Per-bit relations of Theorems 5.1 and 5.2 [BR2022]_ -      #
# ----------------------------------------------------------------- #


def and_quasidifferential_bit_relation(bits):
    """
    Return whether ``(a, b, c, u, v, w, hw)`` is a valid bit of an AND (or OR) transition, with its weight bit.

    ``a``, ``b`` are the input differences, ``c`` the output difference, ``u``, ``v`` the input masks, ``w`` the
    output mask (Theorem 5.1):

    - ``c => (a or b)``;
    - ``(u or v) => (a or b or w)``;
    - ``(a and u) xor (b and v) == (c and w)``;
    - the local weight is ``hw = a or b or w``.

    INPUT:

    - ``bits`` -- **tuple**; the seven bits

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import and_quasidifferential_bit_relation
        sage: and_quasidifferential_bit_relation((0, 0, 0, 0, 0, 1, 1))
        True
        sage: and_quasidifferential_bit_relation((0, 0, 1, 0, 0, 0, 0))
        False
    """
    a, b, c, u, v, w, hw = bits

    return bool(
        (not c or a or b)
        and (not (u or v) or a or b or w)
        and ((a & u) ^ (b & v)) == (c & w)
        and hw == (a | b | w)
    )


def modadd_quasidifferential_bit_relation(bits):
    """
    Return whether ``(a', b', c', u', v', w', hw)`` is a valid bit, below the most significant one, of a modular
    addition transition, in the primed variables of Theorem 5.2.

    - ``(u' or v') => (a' or b' or w')``;
    - ``(a' and u') xor (b' and v') == (c' and w')``;
    - the local weight is ``hw = a' or b' or w'``.

    INPUT:

    - ``bits`` -- **tuple**; the seven bits

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import modadd_quasidifferential_bit_relation
        sage: modadd_quasidifferential_bit_relation((0, 0, 1, 0, 0, 0, 0))
        True
    """
    a, b, c, u, v, w, hw = bits

    return bool((not (u or v) or a or b or w) and ((a & u) ^ (b & v)) == (c & w) and hw == (a | b | w))


def modadd_quasidifferential_top_bit_relation(bits):
    """
    Return whether ``(a', b', u', v')`` is a valid most significant bit of a modular addition transition.

    There ``c' = w' = 0`` and the bit has no weight (Theorem 5.2):

    - ``(u' or v') => (a' or b')``;
    - ``(a' and u') xor (b' and v') == 0``;
    - ``(not a' and not b') or ((a' and u') == (u' xor v'))``.

    INPUT:

    - ``bits`` -- **tuple**; the four bits

    EXAMPLES::

        sage: from claasp.cipher_modules.models.sat.utils.quasidifferential_utils import modadd_quasidifferential_top_bit_relation
        sage: modadd_quasidifferential_top_bit_relation((0, 0, 0, 0)), modadd_quasidifferential_top_bit_relation((0, 0, 1, 0))
        (True, False)
    """
    a, b, u, v = bits

    return bool(
        (not (u or v) or a or b)
        and ((a & u) ^ (b & v)) == 0
        and ((not a and not b) or (a & u) == (u ^ v))
    )
