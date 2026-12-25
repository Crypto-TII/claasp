Resistance against invariant attacks
====================================

An invariant attack uses a nonconstant Boolean function of the state that
every round preserves up to a constant, for some weak keys. Do the round
constants of Skinny-64-64 rule such invariants out?

.. doctest::

   >>> from claasp.primitives import Skinny
   >>> result = Skinny().analysis.verify_round_constant_invariant_resistance()
   >>> result.verdict.value, result.closure_dimension, result.state_size
   ('proven_dimension_criterion', 64, 64)

The check reads the primitive as substitution layers separated by affine
parts ``x -> L x + k_r + c_r``, as described by Beierle, Canteaut, Leander and
Rotella, `Proving Resistance against Invariant Attacks: How to Choose the
Round Constants <https://eprint.iacr.org/2017/463>`_ (CRYPTO 2017). Rounds
whose round keys are equal up to a constant give differences of their
constants. The smallest subspace containing them that ``L`` maps to itself
has dimension ``closure_dimension``. When it is at least ``n - 1`` and one
S-box layer has no linear invariant, no invariant is kept by the S-box layer
and by every affine part, for any key. That is the case for Skinny-64-64.

Midori-64 is different: its constant differences span only 16 of the 64
dimensions, and the remaining S-box coset check would need ``2**52`` cosets,
above the default budget ``max_codimension=24``, so it is skipped:

.. doctest::

   >>> from claasp.primitives import Midori
   >>> result = Midori().analysis.verify_round_constant_invariant_resistance()
   >>> result.verdict.value, result.closure_dimension, result.coset_check.status.value
   ('not_proven', 16, 'skipped')

``not_proven`` means that neither argument applies; it does not mean that an
invariant exists, although Midori-64 does have weak-key invariants. Print the
verdict and the dimension reached after each constant difference:

.. code-block:: python

   result.to_terminal()

.. plot::
   :context: reset
   :nofigs:
   :include-source: false

   from io import StringIO
   from pathlib import Path

   from claasp.primitives import Midori

   result = Midori().analysis.verify_round_constant_invariant_resistance()
   output = StringIO()
   result.to_terminal(file=output)
   Path("_build").mkdir(exist_ok=True)
   Path("_build/invariant_basic_terminal.txt").write_text(output.getvalue(), encoding="utf-8")

.. literalinclude:: _build/invariant_basic_terminal.txt
   :language: text

The check needs a key schedule made of affine operations; AES and PRESENT,
whose key schedules use S-boxes, are rejected with ``ValueError``. The coset
check samples the S-box layer with a seeded NumPy generator (``seed``,
default 0) and is the costly part: its time grows with the number of cosets.
