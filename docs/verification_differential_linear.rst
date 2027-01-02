XOR differential-linear trails: verification
============================================

The differential prefix, connector and linear suffix have different roles.
Their local weights and an actual endpoint experiment must be interpreted
separately. V5 has no general concrete-realizability checker for an arbitrary
composed trail.

Characteristic validation
-------------------------

The fixed Speck32/64 regression fixture has an explicit local-transition check:

.. doctest::

   >>> from claasp.analysis import (
   ...     speck32_xor_differential_linear_legacy_fixture,
   ...     check_speck32_xor_differential_linear_fixture)
   >>> fixture = speck32_xor_differential_linear_legacy_fixture()
   >>> check_speck32_xor_differential_linear_fixture(fixture)
   True

This fixture-specific check recomputes the probability-bearing transitions and
the retained legacy objective. It is not a general graph-wide checker for any
supplied composed trail.

Distinguisher probability/correlation evaluation
------------------------------------------------

One seeded experiment runs on any primitive. It measures the parity of the
masked output difference over sampled input pairs, with the key, or any
other input, held fixed:

.. doctest::

   >>> from claasp.analysis import run_xor_differential_linear_experiment
   >>> from claasp.primitives import Speck
   >>> result = run_xor_differential_linear_experiment(
   ...     Speck(number_of_rounds=2), 1, 1, samples=64, seed=7,
   ...     fixed_parameters={"key": 0})
   >>> result.samples, -1 <= result.correlation <= 1
   (64, True)

This is statistical evidence for the stated primitive, rounds and key setting.
It is an endpoint experiment, not a characteristic checker.
See :doc:`advanced_differential_linear`.
