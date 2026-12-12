Impossible differentials and zero-correlation hulls: basic
==========================================================

An impossible differential is an input and output difference pair with
probability zero. A zero-correlation linear hull is an input and output mask
pair with correlation zero. Both describe the endpoints of a primitive.

Check one difference pair and one mask pair on the two-bit identity
permutation. The identity preserves input differences and gives zero
correlation for distinct input and output masks. These examples use Kissat,
which must be available on your ``PATH``.

.. doctest::

   >>> from claasp.primitives import Identity
   >>> analysis = Identity(2).analysis
   >>> impossible = analysis.verify_impossible_differential(1, 2)
   >>> zero_hull = analysis.verify_zero_correlation_linear_hull(1, 2)
   >>> impossible.verified, zero_hull.verified
   (True, True)

Use the same result to print the certificate or create a figure. Plotting
requires the optional presentation dependencies in :doc:`getting_started`.

.. code-block:: python

   impossible.to_terminal()
   zero_hull.to_plot(show=False)

Search for the first verified pair when you do not have endpoints in mind.
The search starts with concrete nonzero input and output values.

.. doctest::

   >>> pair = analysis.find_zero_correlation_linear_hull(minimize_weight=True)
   >>> pair.input_pattern.bit_count() + pair.output_pattern.bit_count()
   2

Continue with :doc:`advanced_impossible_differentials` for bounded searches and
contradiction traces, and :doc:`verification_impossible` for the scope of each
certificate.
