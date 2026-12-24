Quasi-differential analysis: basic
==================================

A quasidifferential trail attaches a mask to every difference of a
characteristic. Its coefficient is signed, and the signed sum of all trails
with given input and output differences is the probability of that
differential for one fixed key. This differs from the key-averaged
probability of the characteristic.

Find the strongest signed trail of two rounds of SPECK32/64:

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Speck

   primitive = Speck(number_of_rounds=2)
   trail = primitive.analysis.find_lowest_weight_xor_quasidifferential_trail(backend="sat")

``backend="sat"`` solves the model with Kissat. ``backend="smt"`` and the
default ``backend="auto"`` solve the same CNF model with Z3. The ``kissat``
or ``z3`` executable must be on your ``PATH``. Pass ``solver=`` to use another
solver object with a ``solve(formula)`` method.

Print the trail:

.. code-block:: python

   trail.to_terminal()

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   trail.to_terminal(file=output)
   Path("_build").mkdir(exist_ok=True)
   Path("_build/quasidifferential_basic_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/quasidifferential_basic_terminal.txt
   :language: text

The weight is :math:`-\log_2` of the absolute coefficient. A negative
coefficient is kept as it is, because it is not a probability.

Enumerate every trail of a differential
---------------------------------------

One round of SIMON32/64 sends the difference ``08a80000`` to ``23a008a8``.
The bitwise-and reads two rotations of the same word, so several trails
differ only in how the mask of that word splits between the two reads.
Enumeration lists each of them:

.. plot::
   :context: close-figs
   :nofigs:
   :include-source:

   from fractions import Fraction

   from claasp.primitives import Simon

   result = Simon(number_of_rounds=1).analysis.enumerate_xor_quasidifferential_trails(
       backend="sat",
       fixed_differences={"plaintext": 0x08A80000},
       output_difference=0x23A008A8,
       nonzero_input=False,
   )
   assert result.complete and len(result.trails) == 4
   assert sum(trail.coefficient for trail in result.trails) == Fraction(1, 64)

The four trails add up to the exact probability :math:`2^{-6}` of the round.
``result.complete`` is ``False`` when ``maximum_trails`` stops the listing.
Check it, or call ``result.require_complete()``, before you use the sum as a
probability.

Next steps
----------

:doc:`advanced_quasi_differential` sums the trails for one key and lists the
published results that the tests reproduce. :doc:`verification_quasi_differential`
describes how each trail is checked.
