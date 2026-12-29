XOR differential-linear trails: advanced
================================================

A differential-linear (DL) distinguisher splits the primitive into three consecutive parts: a differential **prefix**, a **middle** that connects the differential and the linear approximation, and a linear **suffix**. This page shows how CLAASP v5 lets you choose this split, using a four-round Speck instance with two round for the differential part, one for the middle and one for the linear part.

For the default search with no restrictions, see :doc:`basic_differential_linear`.
To check a result experimentally, see :doc:`verification_differential_linear`.

How the partition is expressed
------------------------------

In CLAASP v5 the partition is expressed in **whole rounds**, not as lists of component identifiers. You give two integers:

* ``prefix_rounds``: the number of rounds in the differential prefix;
* ``middle_rounds``: the number of rounds in the middle.

The suffix is not a parameter, it is made of the remaining rounds.

Each of the three parts must contain at least one round. If you omit one or both parameters, the search tries every partition that satisfies the constraint and keeps the best one.

Fix the partition
-----------------

Let us instantiate Speck with four rounds, so that the prefix contains two rounds, whereas the middle and the suffix each contain exactly one round.
We now ask for the optimal characteristic with a prefix of two rounds and a middle of one round. Therefore, the suffix is the last round.

.. plot::
   :context: reset
   :nofigs:
   :include-source:

   from claasp.primitives import Speck

   speck = Speck(number_of_rounds=4)
   result = speck.analysis.find_optimal_xor_differential_linear_trail(
       prefix_rounds=2,
       middle_rounds=1,
   )

The search uses the default formulation, ``"deterministic_truncated"``. It composes an exact XOR-differential prefix, a deterministic-truncated middle and an XOR-linear suffix, and optimizes the product of the prefix probability and the squared suffix correlation. By default it needs the Kissat SAT solver to be available in the environment. It is also possible to change the solver, by passing the parameter ``solver``.

.. note::

   With three rounds, as in the basic part, the only valid partition is ``(1, 1, 1)``. Passing ``prefix_rounds=1`` and ``middle_rounds=1`` would therefore select the same partition as a search without constraints. The parameters become useful on longer instances, where they remove the other partitions from the search.

Check that the search completed
-------------------------------

The returned object records the selected partition, the score of the best characteristic found and whether the optimization finished. Call ``require_complete()`` before treating the score as optimal for the model. It raises ``RuntimeError`` if the search was cut off.

.. code-block:: python

   result = result.require_complete()

   print(result.partition)
   print(result.score)

.. plot::
   :context:
   :nofigs:
   :include-source: false

   from contextlib import redirect_stdout
   from io import StringIO
   from pathlib import Path

   output = StringIO()
   with redirect_stdout(output):
       result = result.require_complete()

       print(result.partition)
       print(result.score)
   Path("_build").mkdir(exist_ok=True)
   Path("_build/differential_linear_advanced_partition.txt").write_text(
       output.getvalue(), encoding="utf-8"
   )

.. literalinclude:: _build/differential_linear_advanced_partition.txt
   :language: text


``result.partition`` is the triple ``(prefix, middle, suffix)`` that gave the best score, and ``result.score`` is the exact rational value of :math:`P_D \cdot C_L^2` for that characteristic.

Display the report
------------------

You can print a short summary with ``to_terminal()``.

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
   Path("_build/differential_linear_advanced_terminal.txt").write_text(
       output.getvalue(), encoding="utf-8"
   )

.. literalinclude:: _build/differential_linear_advanced_terminal.txt
   :language: text

The summary prints four things: a title line, the selected partition, the component-product score and whether the model optimization is complete.

.. plot::
   :context: close-figs
   :include-source:

   result.plot()

The plot splits the objective of the characteristic into two bars, expressed in bits: the weight of the differential prefix (``differential``) and twice the weight of the linear suffix (``2 × linear``). The factor two appears because the suffix correlation enters the score squared. The middle adds no bar, because it is deterministic and carries no probability estimate.

In this example, the differential bar is 1 and the linear bar is 0. The score is therefore :math:`2^{-1} = 1/2`, as reported in the terminal output: all the cost comes from the prefix, and the linear suffix has correlation 1.

Configure the model
-------------------

Besides the partition, the search can be configured with the following parameters of ``find_optimal_xor_differential_linear_trail``:

* ``formulation``: the characteristic model. The default, ``"deterministic_truncated"``, is solved with SAT. The alternative, ``"truncated_differential_linear_table"``, is solved with MiniZinc and has its own requirements: it rejects ``middle_rounds`` and ``strategy``, and its middle is a single layer of modular additions;
* ``solver``: the solver used for the search. The default is Kissat for the first formulation and MiniZinc for the second;
* ``input_difference`` and ``output_mask``: integers that fix the plaintext difference and the output mask. If omitted, the search optimizes over them;
* ``strategy``: ``"binary"`` (default) or ``"from_above"``;
* ``timeout_seconds``: the time limit.

The running time of the search depends on the selected solver and on the number of rounds: using a different solver, or analyzing more rounds, may change it considerably.

Invalid partitions
------------------

Both parameters must be positive integers, and the chosen values must leave a nonempty suffix. Otherwise CLAASP raises ``ValueError`` before starting the search. For example, a prefix of two rounds and a middle of two rounds on a four-round primitive leave no round for the suffix:

.. code-block:: python

   speck.analysis.find_optimal_xor_differential_linear_trail(
       prefix_rounds=2,
       middle_rounds=2,
   )

.. code-block:: text

   ValueError: the selected partition needs nonempty prefix, middle and suffix