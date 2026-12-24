Monomial prediction and division property: basic
================================================

Monomial prediction counts the monomial trails of a Boolean circuit: a
monomial of the inputs occurs in the ANF of an output bit exactly when an odd
number of trails connects them. ``primitive.analysis.algebraic_degree`` and
``primitive.analysis.superpoly`` lower a primitive to a circuit of XOR, AND,
constants and small exact lookups, then optimize or enumerate its trails with
a portable MILP solver (GLPK by default).

Supported word operations
-------------------------

Besides XOR, AND, OR, NOT, rotations, shifts, modular additions and S-boxes,
the lowering covers

* rotations and shifts by a variable amount (``VariableRotate`` and
  ``VariableShift``): bit ``i`` of the amount selects a conditional stage
  ``z'_j = z_j + s_i z_j + s_i z_src(j)``. A shift takes its amount modulo the
  word width, so an amount that can reach the width requires a power-of-two
  width;
* IDEA multiplication modulo ``2**n + 1`` (``IDEAMultiply``), where the word 0
  stands for ``2**n``: the result is ``(lo - hi + [lo < hi]) mod 2**n`` for
  the full product ``lo + 2**n hi``. Its additions use one exact full-adder
  lookup per bit, whose monomial transitions are ``a + b + c = s + 2c'``.
  Operands inverted through ``inverse_inputs`` are rejected.

The lowered circuit computes the same function as the primitive, so complete
path parity is exact, while the optimum alone is an upper bound. With
``glpsol`` installed:

.. code-block:: python

   from claasp.primitives import VariableRotate

   rotate = VariableRotate(bit_size=4, amount_bit_size=2, direction="left")
   result = rotate.analysis.algebraic_degree(
       output_bit=0, variable_input="amount", exact=True
   ).require_complete()
   assert result.exact_degree == 2

Two-subset division property with exact linear layers
-----------------------------------------------------

``primitive.analysis.two_subset_division_property()`` proves output bits
balanced over a cube when its model is infeasible. COPY and XOR admit some
steps through a linear layer ``L`` that no real trail takes. With
``exact_linear_layers=True``, the linear layers of an SPN, as extracted by
``SpnStructure``, follow the exact rule of Zhang and Rijmen: a step
``a -> b`` is valid exactly when ``wt(a) == wt(b)`` and ``L[b, a]`` is
invertible over GF(2). After each solve every linear layer of the witness is
checked; a singular step is cut off by inequalities that every valid step
satisfies, and the model is solved again. Infeasibility therefore still
proves balance, and more bits can be proved:

.. doctest::

   >>> from claasp.primitives import Present
   >>> analysis = Present(number_of_rounds=2).analysis.two_subset_division_property(
   ...     exact_linear_layers=True
   ... )
   >>> analysis.exact_linear_layers
   True

.. code-block:: python

   verdicts = analysis.is_balanced_over_cube_scan(range(64), range(16))

The cuts are kept for the following output bits of the scan. The part before
the first substitution layer keeps the COPY and XOR rules. A primitive that
is not an SPN raises ``ValueError``.

Hub intervals of division trails
--------------------------------

A forward search ending at masks ``f`` and a backward search starting at
masks ``b`` meet at a hub ``H`` when every ``f`` is below ``H`` and ``H`` is
below every ``b`` bitwise. These hubs form an interval:

.. doctest::

   >>> from claasp.analysis import (
   ...     find_relaxed_division_hub_interval,
   ...     verify_relaxed_division_hub_junctions,
   ... )
   >>> interval = find_relaxed_division_hub_interval([0b001, 0b010], [0b111], bit_size=3)
   >>> interval.to_terminal()
   Hub interval on 3 bits: 011 to 111 (2 hubs)

The interval is relaxed. Gluing also requires the first transition of each
backward trail to be valid from every forward endpoint, which
``verify_relaxed_division_hub_junctions`` checks with a caller-supplied
relation; each trail must still be validated on its own:

.. doctest::

   >>> verify_relaxed_division_hub_junctions(
   ...     [0b001, 0b010], [0b111], [0b011], bit_size=3,
   ...     first_step_is_valid=lambda source, target: source & ~target == 0,
   ... ).hub_count
   2

``DivisionPropertyPathSearch.find_relaxed_division_hub_interval`` does the
same with the state width of an analysed primitive.
