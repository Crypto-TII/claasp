Quasi-differential analysis: advanced
=====================================

Entry points and backends
-------------------------

The analysis facade has three quasidifferential searches:

* ``find_one_xor_quasidifferential_trail`` returns one checked trail, or
  ``None`` after the solver proves that no trail satisfies the constraints;
* ``find_lowest_weight_xor_quasidifferential_trail`` returns a trail of
  maximum absolute coefficient, with ``is_optimal=True``;
* ``enumerate_xor_quasidifferential_trails`` lists distinct trails up to
  ``maximum_trails`` and reports whether the listing is complete.

``primitive.analysis.quasidifferential()`` returns the analysis object behind
them. It also sums signed trails with ``estimate_fixed_key_probability``.

Every search builds one CNF model. ``backend="sat"`` solves it with Kissat,
and ``backend="smt"`` or ``backend="auto"`` with Z3. Any other backend raises
``ValueError``. An explicit ``solver=`` object overrides the backend default.
The model, the decoded trails and the optimality proof do not depend on the
backend. Keyword options such as ``fixed_differences``, ``fixed_masks``,
``output_difference``, ``maximum_weight`` and ``maximum_table_entries`` go to
``QuasidifferentialSATModel`` (``claasp.representations.constraints.sat.quasidifferential``).

Masks on public inputs and on the output default to zero. Key masks are free,
and key differences default to zero.

Fixed-key probability
---------------------

Give a key to sum the trails with their key-dependent signs. The trails of
two rounds of SPECK64/128 without its key schedule, with every state
difference fixed, are those of Beyne and Rijmen, Fig. 5: the characteristic
of weight 9, and one trail of weight 11 with the mask ``18000000`` on the
first round key. Up to weight 11 the probability is
:math:`2^{-9} + (-1)^{k_1 \cdot \mathtt{18000000}} 2^{-11}`:

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from fractions import Fraction

   from claasp.primitives import Speck
   from claasp.transformations import remove_key_schedule

   speck = Speck(block_bit_size=64, key_bit_size=128, number_of_rounds=2)
   primitive = remove_key_schedule(speck).primitive
   states = (0x4000409210420040, 0x8202000000120200, 0x0090000000001000)
   differences = {"plaintext": states[0]}
   for number, state in enumerate(states[1:]):
       differences[f"xor_{number}_2"] = state >> 32
       differences[f"xor_{number}_4"] = state & 0xFFFFFFFF

   analysis = primitive.analysis.quasidifferential()
   for first_round_key, sign in ((0, 1), (0x08000000, -1)):
       result = analysis.estimate_fixed_key_probability(
           states[0],
           states[-1],
           {"round_key_0": first_round_key, "round_key_1": 0},
           backend="sat",
           fixed_differences=differences,
           maximum_weight=11,
       )
       assert not result.complete and result.trail_count == 2
       assert result.signed_sum == Fraction(1, 2**9) + sign * Fraction(1, 2**11)

The weight cap makes the sum incomplete, so ``result.probability`` raises
``RuntimeError`` here. Without ``maximum_weight`` the 24 trails of this
characteristic are all summed, ``result.complete`` is ``True`` and
``result.probability`` is the exact probability for that key.

Without fixed internal differences the sum covers every characteristic of
the differential. ``key=None`` averages over the keys: trails with a nonzero
key mask then contribute zero. ``maximum_trails`` also makes the sum
incomplete.

Enumeration and completeness
----------------------------

Each trail found is excluded by a clause over every variable of the model:
the differences and masks of every wire, and the mask of each read of a
forked wire. Trails that differ only in how a mask splits between the inputs
of a nonlinear component are therefore distinct. On the 6-round SIMON32/64
characteristic of Beyne and Rijmen, Appendix E, this gives the published
average probability :math:`2^{-21}`, rather than the :math:`2^{-23}` obtained
when the two operands of each bitwise-and are treated as independent.

Deterministic trail bases and weak keys
---------------------------------------

The trails of a characteristic whose absolute coefficient equals its
probability :math:`2^{-w}` are its deterministic trails. They form a vector
space, so a basis of :math:`d` of them stands for all :math:`2^d`. Each basis
trail with key mask :math:`m` gives the key equation :math:`m \cdot k = 1`
when its sign is negative and :math:`m \cdot k = 0` otherwise. For the keys
solving every equation the characteristic has probability
:math:`2^{d - w}`, and zero for the others.

``find_deterministic_xor_quasidifferential_trail_basis(weight, ...)`` takes
the characteristic weight and the constraints fixing the characteristic, and
needs :math:`d + 2` solver calls. Two rounds of ToySPN1 and the
characteristic ``09 -> 3d -> 29``:

.. plot::
   :context: close-figs
   :nofigs:
   :include-source:

   from fractions import Fraction

   from claasp.primitives import ToySPN1

   toy = ToySPN1(number_of_rounds=2)
   basis = toy.analysis.find_deterministic_xor_quasidifferential_trail_basis(
       8,
       backend="sat",
       fixed_differences={"plaintext": 0x09, "round_0_rotation": 0x3D},
       output_difference=0x29,
   )
   assert (basis.dimension, basis.key_rank) == (3, 3)
   assert basis.weak_key_fraction == Fraction(1, 8)
   assert basis.probability_in_class == Fraction(1, 32)

Key masks pack the secret inputs in graph order, the first secret input in the
most significant bits. Lookup components must be modelled as S-boxes. A
bit-level decomposition of an S-box into AND gates splits its deterministic
trails into cancelling pairs of higher weight, so use the S-box realization
of a primitive, for example ``AradiSBox`` rather than ``Aradi``.

``primitive.analysis.quasidifferential().estimate_fixed_key_probability_distribution(...)``
finds every characteristic of a differential up to ``maximum_weight``, takes
the basis of each, and joins their weak-key classes into a distribution: a
mapping from each probability to the share of keys that get it. Heavier trails
are left out, so this is an estimate. On the differential ``09 -> 29`` it
matches counting over every key and plaintext:

.. plot::
   :context:
   :nofigs:
   :include-source:

   analysis = toy.analysis.quasidifferential()
   estimate = analysis.estimate_fixed_key_probability_distribution(
       0x09, 0x29, maximum_weight=8, backend="sat"
   )
   assert estimate.distribution == {
       Fraction(0): Fraction(23, 32),
       Fraction(1, 32): Fraction(1, 8),
       Fraction(1, 16): Fraction(1, 8),
       Fraction(1, 8): Fraction(1, 32),
   }

``combine_deterministic_trail_bases`` joins bases computed separately.

Key-independent differentials
-----------------------------

``check_differential_key_dependence(input_difference, output_difference)``
enumerates every trail of the differential with free key masks, over every
characteristic, and sums the trails in each class of keys that give the same
parities to their key masks. The result says whether the probability depends
on the key (``key_dependent``), whether it is zero for every key
(``impossible``), and gives the exact ``distribution``. Without
``maximum_weight`` and with a complete listing the verdict is exact;
otherwise ``complete`` is ``False`` and the verdict holds for the trails found.

``find_key_independent_xor_differential`` checks candidates in order of
increasing characteristic weight, or those given in ``candidates``, and stops
at the first differential with the same nonzero probability for every key:

.. plot::
   :context:
   :nofigs:
   :include-source:

   search = toy.analysis.find_key_independent_xor_differential(
       backend="sat", maximum_candidates=4
   )
   assert (search.found.input_difference, search.found.output_difference) == (0x01, 0x10)
   assert search.found.distribution == {Fraction(1, 16): Fraction(1)}

The weight window is the lowest characteristic weight of each candidate plus
``extra_weight``. Differentials of probability zero for every key are listed in
``search.impossible_differentials`` and never returned as found. A search that
finds nothing says nothing about the differentials it did not check.

Published results reproduced by the tests
-----------------------------------------

``tests/integration/test_quasidifferential_published_results.py`` runs each
case below with both backends in a few seconds:

* SPECK64/128, two rounds of the characteristic of Table 6: the trails of
  weight 9 and 11 above, and none of weight 10;
* SPECK32/64, the 6-round characteristic of Table 7, row i: one trail of
  weight 13, two of weight 15 with masks ``0003`` and ``0180`` on
  :math:`k_5`, two of weight 17, and the fixed-key probability
  :math:`(1 \pm 1/4)(1 \pm 1/4) 2^{-13}` of each key class;
* SPECK32/64, the 8-round characteristic of Table 7, row iii: a basis of
  three deterministic trails whose key equations span the published
  conditions on :math:`k_2` and :math:`k_3`, and probability :math:`2^{-24}`
  for one key in eight;
* SIMON32/64, the characteristic of Table 24: four trails with zero key
  masks that add up to the average probability :math:`2^{-21}`, and four
  trails of its last round that add up to :math:`2^{-6}`.

The weak-key distribution of the 2-round ARADI differential of Beyne, Neyt and
Sajjad, Example 2, with the real key schedule, is reproduced by an
``extended`` test that takes about half a minute.

References
----------

* Tim Beyne and Vincent Rijmen, `Differential Cryptanalysis in the Fixed-Key
  Model <https://eprint.iacr.org/2022/837>`_, CRYPTO 2022: quasidifferential
  trails, their signed coefficients and the fixed-key probability.
* T. Beyne, A. Neyt and A. Sajjad, `Differential Cryptanalysis of
  ARADI <https://doi.org/10.46586/tosc.avomjbv793gq>`_, ToSC 2026(3): bases of
  deterministic trails and the weak-key distribution of a differential.
