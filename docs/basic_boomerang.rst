Boomerang analysis: basic
=========================

A boomerang characteristic joins an upper differential trail and a lower
differential trail through a middle switch. The analysis facade searches the
two outer trails and connects them with an exact local switch relation.

One-layer switch search
-----------------------

``find_one_boomerang_trail`` and ``find_lowest_weight_boomerang_trail``
choose the switch layer with ``switch_round`` (default: the middle round) or
explicit ``components``. The layer type selects the formulation:

* a layer of modular additions uses the restricted ARX large-switch model;
* a full-state layer of bijective S-boxes uses each S-box's exact boomerang
  connectivity table (BCT). Upper and lower trails end and start at the S-box
  inputs and outputs, and zero BCT entries are excluded.

The searched and minimized weight is ``outer_weight``, the sum of the upper
and lower characteristic weights. S-box trails also report the exact local
``switch_weight`` and the characteristic estimate
``total_weight = 2 * outer_weight + switch_weight``. Optimality refers to the
outer weight within this model; neither value is the exact boomerang
probability of the whole primitive. Key differences are zero. The default
solver runs the ``z3`` executable.

.. doctest::

   >>> from claasp.primitives import ToySPN1
   >>> result = ToySPN1(number_of_rounds=2).analysis.find_lowest_weight_boomerang_trail(
   ...     switch_round=1)
   >>> result.status.value, result.is_optimal
   ('satisfiable', True)
   >>> result.trail.outer_weight, result.trail.switch_weight, result.trail.total_weight
   (2.0, 0.0, 4.0)
   >>> [(name, entry.count) for name, entry in result.trail.switches]
   [('round_1_sbox_0', 8), ('round_1_sbox_1', 8)]

S-box switch tables
-------------------

``SBoxBoomerangSemantics`` counts local quartets of a bijective S-box
exhaustively. Its ``switch_counts(table)`` returns the nonzero entries of one
table:

* ``bct`` keys are (upper input, lower output) differences (Cid et al.,
  EUROCRYPT 2018);
* ``ubct`` also retains the upper output difference and ``lbct`` the lower
  input difference (Wang and Peyrin, ToSC 2019(3));
* ``ebct`` retains both (Delaune, Derbez and Vavrille, ToSC 2020(4)).

The extended tables connect the first and last S-box layers of a multi-round
middle. Counts are numerators; divide by the table size for a probability.

.. doctest::

   >>> from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics
   >>> present = (12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2)
   >>> semantics = SBoxBoomerangSemantics(present)
   >>> semantics.connectivity(1, 2).count
   4
   >>> entry = semantics.connectivity(1, 2, upper_output_difference=7, lower_input_difference=13)
   >>> entry.table.value, entry.count, entry.weight
   ('ebct', 4, 2.0)

``find_sbox_boomerang_transition`` maximizes or checks one entry of the
selected ``table`` for a graph S-box with MiniZinc. Fix any of
``input_difference``, ``output_difference``, ``upper_output_difference`` and
``lower_input_difference``; the decoder recomputes the returned entry.

.. code-block:: python

   from claasp.primitives import Present

   result = Present(number_of_rounds=1).analysis.find_sbox_boomerang_transition(
       "sbox_1_0", table="ubct", input_difference=1, output_difference=2
   )
   print(result.characteristic.table.value, result.characteristic.count)
