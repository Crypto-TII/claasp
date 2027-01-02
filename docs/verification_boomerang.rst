Boomerang analysis: verification
================================

V5 provides a seeded endpoint experiment that runs on any primitive it can
invert. It does not expose a general boomerang characteristic validator or
concrete-trail realizability checker through this guide.

Distinguisher probability/correlation evaluation
------------------------------------------------

``run_boomerang_experiment()`` measures the boomerang return rate by evaluating
the primitive's own graph and the graph of its inverse. It draws a fresh key
and state for each sample,
so its result describes that key-averaged experiment, not an arbitrary fixed
key or the product of one selected pair of differential trail probabilities.

.. doctest::

   >>> from claasp.analysis import run_boomerang_experiment
   >>> from claasp.primitives import Speck
   >>> result = run_boomerang_experiment(
   ...     Speck(number_of_rounds=2), 1, 1, samples=64, seed=7
   ... )
   >>> result.samples, 0 <= result.rate <= 1
   (64, True)

The observed rate is empirical rather than an exact probability. See
:doc:`advanced_boomerang` for the search context and
:doc:`trail_search_introduction` for the distinction between a characteristic
and an endpoint experiment.
