XOR differential-linear trails: advanced
========================================

Truncated differential-linear table formulation
-----------------------------------------------

``find_optimal_xor_differential_linear_trail`` selects its characteristic
model with ``formulation``. The default ``"deterministic_truncated"`` composes
an exact XOR-differential prefix, a deterministic-truncated middle and an
XOR-linear suffix, and optimizes the exact score ``P_D * C_L**2`` with SAT.
``"truncated_differential_linear_table"`` selects the TDLT model of Bellini,
Gerault, Grados, Garai and Peyrin (IACR ePrint 2026/3319) and solves it with
MiniZinc:

* the prefix of ``prefix_rounds`` whole rounds propagates truncated
  differences (``0``, ``1`` or ``?``) with the legacy probabilistic-truncated
  modular-addition costs;
* the middle is the first layer of plaintext-dependent modular additions in
  the next round; each one takes truncated input differences and emits a
  linear output mask;
* every component depending on a middle addition forms the XOR-linear suffix.
  A suffix mask may read a prefix wire only where its difference is known.

Inputs other than the plaintext, and everything computed only from them such
as a key schedule, are fixed: zero difference in the prefix and a constant
in the suffix.

.. doctest::

   >>> from claasp.primitives import ToySpeck
   >>> from claasp.representations.constraints.cp import (
   ...     WordTruncatedXorDifferentialLinearCPModel)
   >>> model = WordTruncatedXorDifferentialLinearCPModel(ToySpeck(4), prefix_rounds=2)
   >>> model.middle_component_ids
   ('modular_add_2_1',)

A middle addition is feasible when its truncated differential-linear table
entry is nonzero. The entry sums the signed output parity
``(-1) ** (mask . ((x + y) XOR ((x XOR a) + (y XOR b))))`` over every pair of
operands and every filling of the ``?`` bits:

.. doctest::

   >>> from claasp.representations.constraints.cp import (
   ...     TruncatedDifferentialLinearModularAddTransition)
   >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
   >>> TruncatedDifferentialLinearModularAddTransition(
   ...     "add", TruncatedXorDifference.parse("01"),
   ...     TruncatedXorDifference.parse("00"), 0b01).signed_sum
   -16

MiniZinc evaluates the entry with a four-state carry-pair recursion modulo a
prime. A nonzero residue proves a nonzero entry; an entry that is a nonzero
multiple of the prime is missed, so optimality is relative to the model.
The objective is ``differential + 2 * linear`` weight in bits: the middle
contributes no weight. Every returned characteristic is decoded and
rechecked in Python, including the exact table entry.

.. code-block:: python

   from claasp.primitives import Speck

   result = Speck(number_of_rounds=4).analysis.find_optimal_xor_differential_linear_trail(
       prefix_rounds=2, formulation="truncated_differential_linear_table")
   result.require_complete().to_terminal()

Without ``prefix_rounds`` every prefix length is tried. ``middle_rounds`` is
rejected because the middle is a single addition layer. The weight is a
model objective, not a measured correlation; use the experiments in
:doc:`verification_differential_linear` for statistical evidence.
