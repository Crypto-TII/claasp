Rotational diffusion tests
==========================

Does rotating every 64-bit lane of the Keccak-f[1600] input leave a visible
trace in the output of a few rounds? Rotate each lane left by 63 positions,
rotate each output lane back, and compare the two outputs bit by bit:

.. doctest::

   >>> from claasp.primitives import Keccak
   >>> primitive = Keccak(number_of_rounds=4)
   >>> result = primitive.analysis.rotational_diffusion(
   ...     number_of_samples=64, rotations=(63,), validation_samples=64
   ... )
   >>> [item.distinguisher_found for item in result.rounds]
   [True, True, True, False]
   >>> result.first_round_without_distinguisher
   4

The word size, 64, is taken from the primitive. Each round output is measured
separately: for every rotation and output bit, the result counts how often the
aligned bits differ. The ``top`` (default 10) bits farthest from one half are
kept per round and measured again on independent validation pairs. A round
has a distinguisher when one kept bit passes a Bonferroni-corrected test both
times, at ``significance_level=0.01``, with the same direction of bias. The
round constants of Keccak spoil the rotational symmetry, yet three rounds
still keep bits that always agree or always differ:

>>> best = result.rounds[0].best
>>> best.rotation, best.discovery.bias, best.validation.bias
(63, 0.5, 0.5)

Print the round-by-round summary; ``details=True`` adds the kept bits:

.. code-block:: python

   result.to_terminal()

.. plot::
   :context: reset
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   from claasp.primitives import Keccak

   result = Keccak(number_of_rounds=4).analysis.rotational_diffusion(
       number_of_samples=64, rotations=(63,), validation_samples=64
   )
   output = StringIO()
   result.to_terminal(file=output)
   Path("_build").mkdir(exist_ok=True)
   Path("_build/rotational_basic_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/rotational_basic_terminal.txt
   :language: text

Plot the largest absolute bias of every round; red points mark the rounds
with a distinguisher:

.. plot::
   :context:
   :include-source:

   result.plot()

Only the selected input, here ``plaintext``, is rotated; other inputs, such as
a key, are random but equal inside each pair. Samples are drawn from a Python
generator seeded by ``seed`` (default 0), so the result is reproducible; the
validation pairs follow the discovery pairs in the same stream. The evidence
is empirical: a round without a distinguisher is not a proof of rotational
resistance.
