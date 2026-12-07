Boomerang analysis: advanced
============================

Local SPECK32/64 benchmark exports
----------------------------------

The local Hadipour benchmark minimizes twice each outer differential weight
plus the sum of local switch weights. The switch uses the hundredth-bit secant
and step approximation capped at 32 bits. It follows Wang, Wang and Sun,
`SAT-aided Automatic Search of Boomerang Distinguishers for ARX Ciphers
<https://doi.org/10.46586/tosc.v2023.i1.152-191>`_. The defaults use zero key
differences, nonzero endpoint differences, and local connectivity.

Use ``SpeckLocalBoomerangModel.from_split`` to compile the bundled model for
2/1/1 or 4/2/4 with the MiniZinc SCIP target. Model generation runs the
MiniZinc compiler only. It checks the 224 or 448 quadratic rows and verifies
the structure of each product before producing the exact MILP and SMT exports.

.. code-block:: python

   from pathlib import Path
   from claasp.representations.constraints.speck_local_boomerang import (
       SpeckLocalBoomerangModel,
   )

   model = SpeckLocalBoomerangModel.from_split((2, 1, 1))
   Path("local.mps").write_text(model.quadratic_mps())
   Path("exact.mps").write_text(model.linear_mps())
   Path("threshold.smt2").write_text(model.smt_threshold("20.25"))

For a product ``z = p*c``, a retained equality links ``c`` to a bounded
integer. One binary selector chooses its value ``k``. A continuous part
``t[k]`` is bounded above by the probability bound times its selector.
The parts sum to ``p`` and their weighted sum is ``z``. Feasible assignments
extend or project with the same objective. The SMT export retains the real
variables. Kissat, Chuffed and CP-SAT require an additional finite-domain
proof before they can support these thresholds.

The bundled MiniZinc models were assembled from legacy commit ``a85365fa``.
The sources use indexed constraints for bit wiring and retain the legacy
switch tables and score. To reproduce an existing quadratic benchmark file,
pass its MPS text to ``SpeckLocalBoomerangModel(source_mps, split=...)``.
The alternate constructor ``from_minizinc(source, split=...)`` accepts a
custom assembled source with the same model structure.
