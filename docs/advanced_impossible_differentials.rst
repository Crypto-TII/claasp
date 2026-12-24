Impossible differentials and zero-correlation hulls: advanced
=============================================================

Bounded endpoint discovery
--------------------------

Use ``find_impossible_differentials()`` and
``find_zero_correlation_linear_hulls()`` to examine nonzero endpoint pairs.
Pass ``input_candidates`` and ``output_candidates`` to restrict the domain on
wider primitives. A result is complete when every pair in that domain has
been checked. A limit can stop enumeration early.

.. doctest::

   >>> from claasp.primitives import Identity
   >>> analysis = Identity(2).analysis
   >>> pairs = analysis.find_impossible_differentials(limit=2)
   >>> len(pairs.proofs), pairs.complete
   (2, False)

The search builds the exact support model once and fixes each pair's
endpoint bits, with no bound on the trail weight, so a pair whose only trails
are heavy is not reported. By default every pair is a separate Kissat run. Pass
``solver=Z3Solver()`` to keep one Z3 process for the whole search. It loads
the model once and decides each pair under assumptions, which is much faster
on large candidate domains:

.. doctest::

   >>> from claasp.drivers.solvers import Z3Solver
   >>> from claasp.primitives import ToySpeck
   >>> result = ToySpeck(4).analysis.find_impossible_differentials(
   ...     input_candidates=(1,), output_candidates=(1, 16), solver=Z3Solver()
   ... )
   >>> [(proof.input_pattern, proof.output_pattern) for proof in result.proofs]
   [(1, 1)]

On four rounds, ``1 -> 16`` has trails, but none of weight 8 or less.

For single-pair searches, ``minimize_weight=True`` orders the candidates by
the sum of the input and output Hamming weights. The two longest-round
methods search the available prefixes of the configured primitive from
longest to shortest.

Contradiction traces
--------------------

A trace shows why forward and backward propagation cannot meet at an
internal boundary. A truncated difference trace must disagree at a known
bit or word. The linear trace records sets of possible middle masks. Disjoint
sets give a contradiction.

.. doctest::

   >>> from claasp.primitives import ToySpeck
   >>> analysis = ToySpeck(2).analysis
   >>> trace = analysis.find_impossible_differential_trail(input_diff=1, output_diff=2)
   >>> trace.boundary.is_impossible
   True
   >>> linear_trace = analysis.find_zero_correlation_linear_trail(1, 2)
   >>> linear_trace.middle_round, linear_trace.is_contradictory
   (1, True)

Use ``find_differential_contradiction_point()`` or
``find_linear_contradiction_point()`` to get the split directly. The linear
search bounds the size of the middle-mask domain with
``maximum_middle_masks``. Use ``trace.to_terminal()`` or
``trace.to_plot(show=False)`` to inspect the differential trace.

Six-round SPECK32/64
~~~~~~~~~~~~~~~~~~~~

Search for a deterministic truncated contradiction in SPECK32/64:

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Speck

   speck6 = Speck(number_of_rounds=6)
   result = speck6.analysis.search_impossible_differentials()

Print the outcome:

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
   Path("_build/impossible_differentials_basic_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/impossible_differentials_basic_terminal.txt
   :language: text

The forward and backward states disagree at bit 26 of the middle state.

The ``!`` row sits between the two meeting differences in the same column.
Named key inputs are hidden by default in both terminal output and plots.
Use ``result.to_terminal(include_key=True)`` or
``result.plot(include_key=True)`` to include them, including zero differences.
This display choice does not change the retained trail.

For dots instead of zeros, use
``result.to_terminal(value_format="dot_one")``. Add ``details=True`` to show
retained component states in the same notation. Unknown ``?`` and abstract
nonzero-word ``*`` values keep their meaning.

Plot the two states at the contradiction:

.. plot::
   :context: close-figs
   :include-source:

   result.plot()

Truncated searches and clusters
-------------------------------

Use ``find_truncated_impossible_differentials()`` for deterministic
propagation of bit or word activity. Pass ``representation="wordwise"`` to
use word states. ``find_truncated_zero_correlation_linear_hulls()`` checks
concrete expansions of wildcard masks.

The cluster searches maximize the number of ``?`` positions among
certified patterns in the declared finite domain. The multidimensional
search returns a basis whose nonzero XOR combinations have all been checked.

.. doctest::

   >>> analysis = Identity(2).analysis
   >>> clusters = analysis.find_impossible_differential_clusters(limit=10)
   >>> clusters.maximum_unknown_count
   1
   >>> basis = analysis.find_multidimensional_zero_correlation_basis(((1, 2), (3, 1)))
   >>> basis.dimension
   2

See :doc:`verification_impossible` for what the endpoint and trace certificates
establish.
