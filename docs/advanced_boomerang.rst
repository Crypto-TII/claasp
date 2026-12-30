Boomerang analysis: advanced
============================

Quadratic Feistel windows
-------------------------

``QuadraticFeistelBoomerangAnalysis`` certifies an isolated three-round
boomerang window of a XOR-Feistel network ``(L, R) -> (R xor f(L) xor k, L)``
whose round function ``f`` has algebraic degree at most two. The window
retains the upper transition ``(alpha, beta) -> (gamma, alpha)``, a middle
round and the lower transition ``(c, d) -> (e, c)`` on both pairs. The
quadratic polar identity reduces the event to three binary affine systems, so
``analyze`` returns either an exact probability with a replayable
``witness`` or an XOR contradiction certificate.

``middle_round_key=None`` averages over a uniform middle key. An integer fixes
it; the count then uses quadratic character sums, parameterized by the
upper/lower derivative overlap and capped by ``max_overlap``.
``exclude_returning=True`` removes returning two-point quartets exactly.
Probabilities describe the isolated, unconditioned window and must not be
multiplied across overlapping windows. For ``word_bits <= 10`` the degree of
``f`` is verified; for wider words it is the caller's assumption.

.. doctest::

   >>> from claasp.analysis import QuadraticFeistelBoomerangAnalysis
   >>> analysis = QuadraticFeistelBoomerangAnalysis(2, (0, 0, 0, 1))
   >>> result = analysis.analyze(2, 0, 0, 2, 1, 0)
   >>> result.probability, result.witness.round_keys
   (Fraction(1, 8), (0, 1, 0))
   >>> analysis.analyze(1, 0, 0, 2, 0, 0).system("joint").contradiction_rows()
   ((0, 1),)
   >>> fixed = analysis.analyze(0, 1, 1, 0, 1, 1, middle_round_key=3, exclude_returning=True)
   >>> fixed.probability, fixed.returning_probability
   (Fraction(1, 2), Fraction(1, 2))

Local boomerang models
----------------------

``LocalBoomerangModel`` builds the local Hadipour boomerang model of any ARX
graph for a round split ``(upper, middle, lower)``. The upper XOR-differential
trail covers the first ``upper + middle`` rounds and the lower trail the last
``middle + lower`` rounds. Each two-operand modular addition of the middle
rounds becomes a local switch: the BCT for one middle round, and the UBCT then
the LBCT for two. The additions of one middle round must be parallel. The
model minimizes twice each outer differential weight plus the sum of local
switch weights. The switch uses the hundredth-bit secant and step
approximation capped at 32 bits. It follows Wang, Wang and Sun,
`SAT-aided Automatic Search of Boomerang Distinguishers for ARX Ciphers
<https://doi.org/10.46586/tosc.v2023.i1.152-191>`_. Secret inputs keep a zero
difference, and both endpoint differences are nonzero.

``mps()`` compiles the model with the MiniZinc SCIP target without solving and
returns a ``LocalBoomerangMPS``. It checks that every product has the expected
structure and produces the exact MILP and SMT exports. For SPECK32/64 the
2/1/1 and 4/2/4 splits have 224 and 448 quadratic rows.

.. code-block:: python

   from pathlib import Path
   from claasp.primitives import Speck
   from claasp.representations.constraints.local_boomerang import LocalBoomerangModel

   model = LocalBoomerangModel(Speck(number_of_rounds=4), split=(2, 1, 1))
   exports = model.mps()
   Path("local.mps").write_text(exports.quadratic_mps())
   Path("exact.mps").write_text(exports.linear_mps())
   Path("threshold.smt2").write_text(exports.smt_threshold("20.25"))

For a product ``z = p*c``, a retained equality links ``c`` to a bounded
integer. One binary selector chooses its value ``k``. A continuous part
``t[k]`` is bounded above by the probability bound times its selector.
The parts sum to ``p`` and their weighted sum is ``z``. Feasible assignments
extend or project with the same objective. The SMT export retains the real
variables. Kissat, Chuffed and CP-SAT require an additional finite-domain
proof before they can support these thresholds.

The switch tables and score come from the SPECK32/64 local models assembled
from legacy commit ``a85365fa``. Those models are kept as test fixtures, and
the tests check that the generated SPECK model reaches the same optimum and
the same weights on a fixed trail. To reproduce an existing quadratic
benchmark file, pass its MPS text to ``LocalBoomerangMPS(source_mps)``.
