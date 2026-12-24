Contributing to CLAASP
======================

This guide covers the checks and conventions used for ordinary contributions.
Run commands from the repository root unless a section says otherwise.

Set up a development environment
--------------------------------

CLAASP supports CPython 3.11 and later. Install the package, test runner,
documentation tools, formatter, linter, and type checker with:

.. code-block:: console

   python -m pip install -e '.[dev,docs,quality]'

Optional solver, presentation, and machine-learning dependencies are not
needed for the core test suite.

Running tests
-------------

Run the routine dependency-free suite with:

.. code-block:: console

   PYTHONPATH=src python -m pytest

Run one file or one test while developing a focused change:

.. code-block:: console

   PYTHONPATH=src python -m pytest tests/unit/domains/test_package.py
   PYTHONPATH=src python -m pytest tests/unit/domains/test_package.py::test_array_type_rejects_invalid_shapes

The configured default excludes tests marked ``external`` and ``extended``.
Run every dependency-free test, including longer exhaustive checks, with:

.. code-block:: console

   PYTHONPATH=src python -m pytest -m 'not external'

Tests marked ``external`` require a program such as a solver or computer
algebra system. Run only the relevant external test after installing that
program; CI has dedicated jobs for supported integrations. Tests marked
``performance`` assert native wall-clock budgets and are not meaningful under
emulation.

The functional tree under ``tests/unit`` mirrors ``src/claasp``. Put a test
under the narrowest source package and module that owns the behavior.
Cross-module end-to-end behavior belongs in ``tests/integration``.
``tests/unit/repository`` is the deliberate exception for repository-wide
contracts such as generated catalogues, packaging policy, CI configuration,
and release metadata.

Run executable examples in public Python docstrings with:

.. code-block:: console

   PYTHONPATH=src python -m pytest --doctest-modules src/claasp

Documentation
-------------

The user and developer guides are independent Sphinx sites. Test every RST
doctest with:

.. code-block:: console

   make -C docs doctest

Build both HTML sites, treating warnings as errors, with:

.. code-block:: console

   make -C docs html

The entry pages are then:

.. code-block:: text

   docs/_build/user/user_guide.html
   docs/_build/developer/developer_guide.html

User-guide prose should describe the current public behavior. Temporary plans,
one-time migration evidence, and generated audits belong in their original
pull requests or release records, not in the published guides. Add executable
examples for stable behavior where practical.

Formatting, linting, and typing
-------------------------------

Run the same check-only commands as CI:

.. code-block:: console

   ruff format --check src tests tools docs/conf.py
   ruff check src tests tools docs/conf.py
   python tools/typecheck_closure.py --check

Apply formatting and safe lint fixes with:

.. code-block:: console

   ruff format src tests tools docs/conf.py
   ruff check --fix src tests tools docs/conf.py

The committed type-check baseline records known diagnostics exactly. If a
change removes an existing diagnostic, regenerate it with
``python tools/typecheck_closure.py --write`` and review the resulting JSON
diff. Do not add a new diagnostic or an inline suppression in place of fixing
a regression.

Static analysis on pull requests
--------------------------------

Pull requests into ``claasp-v5`` are analysed by SonarCloud. The Python 3.11
dependency-free test job records line coverage of ``src/claasp``, and the
``SonarCloud analysis`` job uploads it with the sources configured in
``sonar-project.properties``. Tests marked ``performance`` are left out of that
instrumented run, because tracing distorts their wall-clock budgets; the
Python 3.12 and 3.13 jobs still run them. The quality gate reports new issues,
coverage on new code and duplicated lines as a pull-request comment and check.
Pull requests from forks receive no SonarCloud token and are not analysed.
Reproduce the coverage report locally with:

.. code-block:: console

   python -m pip install pytest-cov==7.1.0
   PYTHONPATH=src python -m pytest -m "not external and not extended and not performance" \
       --cov --cov-report=xml:coverage.xml

Change checklist
----------------

Before opening a pull request:

#. Add or update focused tests for changed behavior.
#. Update the user guide for public behavior or the developer guide for an
   extension contract.
#. Run the relevant unit tests and documentation doctests.
#. Run formatting, linting, and type checking.
#. Keep generated files synchronized with their owning tool and review their
   diffs rather than editing generated output by hand.

Validating against published results
------------------------------------

``tests/fixtures/analysis/published_trail_weights.json`` records published
weights of the best single-key XOR differential and XOR linear
characteristics, each with the paper and table it comes from. Every solver
backend is checked against these same tables, so add a new published bound
there rather than in a backend's test file.

Each entry of ``bounds`` names a class exported by ``claasp.primitives``, the
constructor ``parameters`` of the published variant, the trail ``kind``
(``xor_differential`` or ``xor_linear``), and ``weights``, where
``weights[i]`` is the best weight over ``i + 1`` rounds: :math:`-\log_2` of
the probability, or of the absolute correlation. ``sources`` refers to keys
of ``references``, which hold the citations. Load it with the standard
library:

.. doctest::

   >>> import json
   >>> from pathlib import Path
   >>> published = json.loads(
   ...     Path("../tests/fixtures/analysis/published_trail_weights.json").read_text()
   ... )
   >>> speck32 = next(
   ...     bound for bound in published["bounds"]
   ...     if bound["primitive"] == "Speck" and bound["kind"] == "xor_linear"
   ...     and bound["parameters"]["block_bit_size"] == 32
   ... )
   >>> speck32["weights"][:4]
   [0, 0, 1, 3]

``tests/integration/test_published_trail_weights.py`` checks the MILP (GLPK)
and CP (MiniZinc) backends, and the dependency-free searches, against the
tables. Run only instances a backend proves within seconds; mark a heavier
check ``extended`` and keep solver-dependent checks ``external``. CI selects
the solver backends of each job with ``CLAASP_PUBLISHED_BACKENDS``.

Testing Singular export
-----------------------

When Singular is on ``PATH``, the normal unit suite executes generated
programs and verifies that Singular accepts them. Otherwise the integration is
skipped. CI has a dedicated job that installs Singular.

Benchmarking batch evaluation
-----------------------------

Compare the scalar-loop reference with the one-traversal backend using:

.. code-block:: console

   PYTHONPATH=src python tools/benchmark_batch.py --batch-size 32

The benchmark verifies equality before reporting timings. Timings are not CI
assertions because shared runners are noisy.
