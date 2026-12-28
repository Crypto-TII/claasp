XOR differential-linear trails: basic
=====================================

**TODO**

Differential-linear cryptanalysis combines differential and linear
cryptanalysis to construct distinguishers for cryptographic primitives.

A differential-linear distinguisher consists of three parts:

* A differential part, which propagates an input XOR difference.
* A middle part, which connects the differential and linear parts.
* A linear part, which propagates a linear mask towards the output.

The goal is to find an input difference and an output mask for which
the parity selected by the output mask exhibits a non-zero correlation
across output differences.

In this example, we use CLAASP to find an optimal XOR differential-linear
characteristic for a reduced-round version of Speck.

Finding an optimal differential-linear trail
--------------------------------------------

We instantiate Speck32/64 reduced to three rounds and search for
an optimal XOR differential-linear characteristic using the
default analysis settings.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Speck

   primitive = Speck(number_of_rounds=3)
   result = primitive.analysis.find_optimal_xor_differential_linear_trail()

Displaying the results
----------------------

The search result can be displayed using ``to_terminal()``.

.. code-block:: python

   result.to_terminal()

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   output = StringIO()
   result.to_terminal(file=output)
   Path("_build").mkdir(exist_ok=True)
   Path("_build/differential_linear_basic_terminal.txt").write_text(
       output.getvalue(), encoding="utf-8"
   )

.. literalinclude:: _build/differential_linear_basic_terminal.txt
   :language: text

The partition indicates that one round is assigned to each of the
three parts: differential, middle and linear.

The component-product score corresponds to :math:`P_D \cdot C_L^2`,
where :math:`P_D` is the differential probability and :math:`C_L`
is the linear correlation. The middle part provides deterministic
support constraints rather than a probability estimate.

The differential characteristic can be displayed separately.

.. code-block:: python

   result.trail.differential.to_terminal()

.. plot::
   :context:
   :nofigs:
   :include-source: false

   output = StringIO()
   result.trail.differential.to_terminal(file=output)
   Path("_build/differential_linear_basic_differential.txt").write_text(
       output.getvalue(), encoding="utf-8"
   )

.. literalinclude:: _build/differential_linear_basic_differential.txt
   :language: text

Similarly, the linear characteristic can be displayed using:

.. code-block:: python

   result.trail.linear.to_terminal()

.. plot::
   :context:
   :nofigs:
   :include-source: false

   output = StringIO()
   result.trail.linear.to_terminal(file=output)
   Path("_build/differential_linear_basic_linear.txt").write_text(
       output.getvalue(), encoding="utf-8"
   )

.. literalinclude:: _build/differential_linear_basic_linear.txt
   :language: text

Interpretation
--------------

The differential characteristic provides the input difference,
while the linear characteristic provides the output mask.

The key difference is zero, so both encryptions use the same key.

Both the differential and linear components have zero weight,
resulting in a component-product score of 1.

The optimization is complete, meaning that the characteristic is
optimal under the selected model. However, this score does not
represent the experimentally measured correlation of the complete
differential-linear distinguisher.

Visualizing the results
-----------------------

The contributions of the differential and linear components to the
optimization objective can also be visualized using ``plot()``.

.. plot::
   :context: close-figs
   :include-source:

   result.plot()

In this example, both contributions are zero, as expected from the
weights reported in the terminal output.

Plotting requires the optional ``presentation`` dependencies described
in :doc:`getting_started`.

The :doc:`advanced guide <advanced_differential_linear>` covers
additional search settings and model formulations.