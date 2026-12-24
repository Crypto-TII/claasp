Statistical tests: advanced
===========================

This guide covers statistical-test datasets and result artifacts independently
of how the input data was generated. It does not construct or analyze a
primitive.

Reading external-suite reports
------------------------------

NIST STS and Dieharder remain optional external programs. Their text artifacts
can be parsed in a minimal CLAASP installation, without NumPy, SciPy, or the
executables themselves:

.. doctest::

   >>> from claasp.drivers.statistical import parse_dieharder_report
   >>> report = parse_dieharder_report(
   ...     "diehard_birthdays|0|100|100|0.50000000|PASSED\n"
   ... )
   >>> report.passed_count, report.weak_count, report.failed_count
   (1, 0, 0)
   >>> report.observations[0].test_name
   'diehard_birthdays'

The NIST summary parser retains all ten uniformity bins, duplicate subtests,
undefined ``----`` p-values, unavailable ``------`` proportions, and starred
failures. The baseline regression parses all 188 rows in each of the five
committed reference-suite reports. Empty or malformed reports raise an error
instead of fabricating a failed scientific observation.

Running the native NIST STS
---------------------------

``claasp.analysis.nist_sts.NISTTests`` is the NumPy/SciPy implementation of
the fifteen NIST SP 800-22 tests and needs no external executable. The
non-overlapping template test counts every template of one length from a
single pass over the sequence windows, and the rank test eliminates 32-bit
rows as integers; both give the same p-values as the per-template and
per-matrix computation.

``run_all_tests`` and ``assess`` accept the keyword-only ``max_workers``
option. The default, ``1``, runs in the calling process. A larger value runs
independent test families in that many worker processes; each worker receives
one copy of the sequences, and the families are merged in the requested order,
so the result does not depend on the worker count:

.. doctest::

   >>> import numpy as np
   >>> from claasp.analysis.nist_sts import NISTTests
   >>> rng = np.random.default_rng(0)
   >>> sequences = [rng.integers(0, 2, 2048, dtype=np.uint8) for _ in range(2)]
   >>> names = ["frequency", "runs", "rank"]
   >>> serial = NISTTests.run_all_tests(sequences, test_names=names)
   >>> parallel = NISTTests.run_all_tests(sequences, test_names=names, max_workers=2)
   >>> [test["test_name"] for test in parallel["tests"]]
   ['frequency', 'runs', 'rank']
   >>> parallel["tests"] == serial["tests"]
   True

Worker processes pay a start-up cost, so they help only when several
expensive families run on long sequences.


Running tests on supplied datasets
----------------------------------

**TODO**
