Boomerang analysis: advanced
============================

**TODO**

Local SPECK32/64 benchmark exports
---------------------------------

The local Hadipour benchmark minimizes twice each outer differential weight
plus the sum of local switch weights. The switch uses the hundredth-bit secant
and step approximation capped at 32 bits. It follows Wang, Wang and Sun,
`SAT-aided Automatic Search of Boomerang Distinguishers for ARX Ciphers
<https://doi.org/10.46586/tosc.v2023.i1.152-191>`_. The defaults use zero key
differences, nonzero endpoint differences, and local connectivity.

Pass the saved MiniZinc/SCIP quadratic MPS from legacy commit ``a85365fa``
to ``SpeckLocalBoomerangModel``. It checks 224 or 448 quadratic rows for
the 2/1/1 or 4/2/4 split and verifies the structure of each product.
The same request yields the original MPS, an exact MILP and a Z3 threshold.

.. code-block:: python

   from pathlib import Path
   from claasp.representations.constraints.speck_local_boomerang import (
       SpeckLocalBoomerangModel,
   )

   model = SpeckLocalBoomerangModel(
       Path("boomerang-2-1-1.mps").read_text(), split=(2, 1, 1)
   )
   Path("exact.mps").write_text(model.linear_mps())
   Path("threshold.smt2").write_text(model.smt_threshold("20.25"))

For a product ``z = p*c``, a retained equality links ``c`` to a bounded
integer. One binary selector chooses its value ``k``. A continuous part
``t[k]`` is bounded above by the probability bound times its selector.
The parts sum to ``p`` and their weighted sum is ``z``. Feasible assignments
extend or project with the same objective. The SMT export retains the real
variables. Kissat, Chuffed and CP-SAT require an additional finite-domain
proof before they can support these thresholds.

The alternate constructor ``from_minizinc(source, split=...)`` compiles the
assembled legacy formulation with MiniZinc in compile-only mode. It
uses the same quadratic MPS writer as the differential–linear exporter.
This route generates the 224 and 448 product rows without running SCIP.
The legacy source can be obtained with
``MznHadipourBoomerangModel(..., middle_model="local")`` after calling
``build_hadipour_boomerang_model()`` and ``assemble_model()``.
