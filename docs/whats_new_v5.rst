What's new in CLAASP v5
=======================

CLAASP v5 broadens the kinds of primitives that can be represented while
making the main Python interface easier to discover and use.

* **Typed values.** Values are described by their unit type and shape. A
  connection in a primitive graph may carry bits, fixed-width words,
  binary-field elements, or prime-field elements. Traditional and
  arithmetization-oriented primitives can therefore use the same graph model
  without being forced into an artificial bit representation.
* **Ordinary Python.** The core implementation is independent of SageMath and
  runs on CPython. External algebra systems and solvers are optional
  integrations.
* **Separate layers.** Graph construction, evaluation, intermediate
  representations, serialization, and source generation have distinct roles.
  A primitive can be reused across these workflows instead of being
  implemented separately for each one.
* **Explicit choices.** The public interface distinguishes a primitive
  description from its realization, execution strategy, and analysis backend.
  Supported choices are visible and experiments are easier to reproduce.
* **Revised API.** CLAASP v5 is a new major version with a deliberately revised
  interface. Code written for earlier releases may need to be adapted rather
  than relying on legacy names or compatibility aliases.

The following pages introduce these ideas gradually. See :doc:`concepts` for
the common vocabulary and :doc:`parameters` for arithmetization-oriented
primitives and verified parameter sets.

Explicit propagation names
--------------------------

Propagation model names identify the difference or mask semantics explicitly.
For example, use ``WordXorDifferentialSATModel`` and
``WordXorLinearSATModel``; SMT, MILP and CP use the same convention.
Composed models use ``XorDifferentialLinear``, as in
``WordDeterministicXorDifferentialLinearSATModel``. XOR refers to the
difference definition or parity checks, even when the primitive contains
modular addition. It does not assert that the primitive itself is linear.

Circle-linear trail search uses
``primitive.analysis.find_lowest_weight_circle_linear_trail(...)``. Advanced
callers can inspect ``CircleLinearTrailModel`` through
``primitive.analysis.circle_linear_trail_model(...)``. The default backend,
``perfect_subgroup_spn``, searches a restricted class of trails. Measure
endpoint correlations with ``primitive.analysis.circle_linear(...)``. When
moving from an earlier v5 checkout, update imports and call sites to use the
current API names.

The user guide's **Trail search and verification** group now separates search guides from
characteristic validation, concrete realizability and actual endpoint
probability/correlation evaluation. Each Verification page states the
capabilities currently available for its analysis.

Circle trail search
-------------------

Circle-linear and circle-differential search both support direct component
constraints with ``backend="sat"``, ``"smt"``, ``"milp"`` or ``"cp"``. These
backends search complete component transitions with the other primitive
inputs fixed explicitly. The result reports a product of local probabilities
or correlations. Endpoint evaluation measures the relationship through the
complete primitive.

The default circle-differential search enumerates concrete trails on bounded
input domains. Its reported probabilities are conditioned on the preceding
observations. Use ``primitive.analysis.circle_differential(...)`` for exact or
sampled endpoint and trail verification. The **Trail search and verification**
chapter of the user guide has advanced examples for both analyses.
