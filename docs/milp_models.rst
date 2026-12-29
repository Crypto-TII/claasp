MILP models
===========

CLAASP's linear-model core is independent of SageMath and Python solver
packages. Variables, affine expressions, constraints, domains, and objectives
are explicit immutable values.

Generic weighted Word trails
----------------------------

``WordXorDifferentialMILPModel`` and ``WordXorLinearMILPModel`` translate the exact
reviewed Boolean Word-graph relations to portable binary inequalities and add
the corresponding trail-weight objective.

.. doctest::

   >>> from claasp.primitives import ToySpeck
   >>> from claasp.representations.constraints.milp import WordXorDifferentialMILPModel
   >>> model = WordXorDifferentialMILPModel(
   ...     ToySpeck(2), fixed_weight=1,
   ...     fixed_input_differences={"key": 0}, nonzero_input="plaintext",
   ... )
   >>> formulation = model.milp_model()
   >>> (len(formulation.variables), len(formulation.constraints), len(formulation.objective.terms))
   (187, 501, 9)

The portable clause-to-inequality formulation remains distinct from recovered
component-specific convex-hull strategies and from optional Gurobi searches.

The core model objects can also be assembled directly:

.. doctest::

   >>> from claasp.representations.constraints.milp import *
   >>> variables = tuple(LinearVariable(name, VariableKind.BINARY) for name in ("x", "y"))
   >>> model = MILPModel(
   ...     variables,
   ...     (LinearConstraint(LinearExpression.from_terms({"x": 2, "y": 3}), ConstraintSense.LESS_EQUAL, 3, "capacity"),),
   ...     LinearExpression.from_terms({"x": 3, "y": 4}),
   ...     ObjectiveSense.MAXIMIZE,
   ... )
   >>> model.is_feasible({"x": 0, "y": 1})
   True
   >>> model.objective_value({"x": 0, "y": 1})
   4.0

The deterministic CPLEX-LP exporter is suitable for multiple external
optimizers:

.. doctest::

   >>> text = LPExporter().export(model)
   >>> text.startswith("Maximize\n objective: 3 x + 4 y")
   True

The first optional adapter invokes the open-source ``glpsol`` command:

.. code-block:: python

   from claasp.drivers.solvers import GLPKSolver, MILPStatus

   result = GLPKSolver().solve(model)
   assert result.status is MILPStatus.OPTIMAL
   assert result.objective_value == 4

Every returned assignment is checked against the portable model and its
objective is recomputed. Primitive trail lowering is layered on top of this
representation.

Weighted S-box trails
---------------------

The generic Word models state every recorded S-box relation by one binary
selector per allowed row of its transition table: each input, output and
weight bit equals the sum of the selectors of the rows where it is one, and
exactly one row is selected. The selectors replace that relation's own
clauses, so the formulation stays exact while its LP relaxation stays tight.
Decoding restores the clauses' helper variables before the full Boolean
relation and every transition are checked again. For two-round PRESENT:

.. doctest::

   >>> from claasp.primitives import Present
   >>> from claasp.representations.constraints.milp import WordXorDifferentialMILPModel
   >>> lowering = WordXorDifferentialMILPModel(
   ...     Present(number_of_rounds=2),
   ...     nonzero_input="plaintext", fixed_input_differences={"key": 0},
   ... )
   >>> trail_model = lowering.milp_model()
   >>> len(trail_model.constraints)
   1849

The dedicated GLPK integration obtains the established optimum weight 4 in
under a second. ``WordActiveSBoxesMILPModel`` adds one activity indicator per
S-box and minimizes their count (two for two-round PRESENT), and
``WordFixedActiveSBoxesMILPModel`` fixes that count and minimizes the exact
weight again (four at two active S-boxes).

The models take the registry of a shared ``PropagationProblem``, so a global
or per-component S-box override is selected before the MILP representation is
chosen:

.. doctest::

   >>> from claasp.semantics import XOR_DIFFERENTIAL
   >>> from claasp.semantics.cryptanalysis import PropagationProblem
   >>> shared = PropagationProblem(Present(number_of_rounds=2), XOR_DIFFERENTIAL)
   >>> overridable = WordXorDifferentialMILPModel(
   ...     Present(number_of_rounds=2), registry=shared.registry,
   ...     nonzero_input="plaintext", fixed_input_differences={"key": 0},
   ... )
   >>> len(overridable.milp_model().constraints)
   1849

Exact graph execution
---------------------

``BooleanGraphMILPModel`` translates complete Boolean execution clauses to
binary inequalities. Negative literals are represented as ``1-x``, positive
literals as ``x``, and every clause requires their sum to be at least one.
This exactly represents nonlinear Boolean operations; it does not drop
modular additions as the legacy partial execution builder did.

.. doctest::

   >>> from claasp.primitives import Speck
   >>> from claasp.representations.constraints.milp import BooleanGraphMILPModel
   >>> from claasp.representations.execution import ScalarEvaluator
   >>> primitive = Speck(number_of_rounds=1)
   >>> execution = BooleanGraphMILPModel(primitive)
   >>> values = ScalarEvaluator().evaluate(primitive, {
   ...     "plaintext": (0x6574, 0x694c), "key": (0x1918, 0x1110, 0x0908, 0x0100)})
   >>> execution.milp_model().is_feasible(execution.witness(values))
   True

``GLPKSolver`` also accepts CNF at the shared analysis facade, so
``primitive.analysis.recover_input(..., solver=GLPKSolver())`` needs no
solver-specific model assembly. The dedicated integration test reproduces
the full Speck-22 legacy output ``A86842F2``. Solver undefined outcomes are
``MILPStatus.UNKNOWN``, never an infeasibility proof; Boolean projection
rejects them explicitly. Solver registries and Sage backend aliases are not
v5 API contracts. Other optimizers remain optional third-party drivers.

Finite component relations
--------------------------

Exact finite relations provide the dependency-free baseline alongside recovered
convex-hull strategies. They do not require Sage, Espresso, or global pickled
inequality caches at runtime.
``FiniteBinaryRelationMILPModel`` selects one supported row and equates every
semantic column to that row. Row selectors are auxiliary variables: this
is not a minimum-facet or minimum-inequality claim.

.. doctest::

   >>> from claasp.representations.constraints.milp import SBoxTransitionMILPModel
   >>> from claasp.primitives.block_ciphers.present import PRESENT_SBOX
   >>> from claasp.semantics.cryptanalysis import TrailKind, SBoxTransitionSemantics, TruncatedXorDifference
   >>> relation = SBoxTransitionMILPModel(PRESENT_SBOX, TrailKind.XOR_LINEAR)
   >>> fixed = relation.milp_model(input_pattern=1, output_pattern=5)
   >>> transition = relation.decode_transition(relation.relation.witness((0, 0, 0, 1, 0, 1, 0, 1)))
   >>> (transition.weight, transition.sign)
   (1.0, -1)
   >>> semantics = SBoxTransitionSemantics(PRESENT_SBOX)
   >>> str(semantics.truncated_xor_differential(TruncatedXorDifference.parse("0001")))
   '???1'

The complete DDT is computed by derivative counting; the signed full Walsh
table uses an integer fast Walsh transform and is checked against independent
transition counts. These support eight-bit tables without confusing full
Walsh coefficients with half-Walsh legacy LAT entries or discarding nonzero
probability-one transitions. MILP logarithmic objective coefficients are
floating approximations; decoding retains exact counts and signs and checks
the objective against them.

Bitwise-AND inequality strategies
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``BitwiseAndOneHotMILPModel`` is the portable exhaustive-row baseline.
``BitwiseAndXorDifferentialMILPModel`` and
``BitwiseAndXorLinearMILPModel`` recover the compact legacy inequalities while
keeping strategy selection explicit:

.. doctest::

   >>> from claasp.representations.constraints.milp import (
   ...     BitwiseAndOneHotMILPModel,
   ...     BitwiseAndXorDifferentialMILPModel,
   ... )
   >>> portable = BitwiseAndOneHotMILPModel(2, TrailKind.XOR_DIFFERENTIAL)
   >>> recovered = BitwiseAndXorDifferentialMILPModel(2)
   >>> portable_model = portable.milp_model(left_pattern=1, right_pattern=0, output_pattern=1)
   >>> recovered_model = recovered.milp_model(left_pattern=1, right_pattern=0, output_pattern=1)
   >>> (len(portable_model.variables), len(recovered_model.variables))
   (22, 8)

The recovered differential relation uses four inequalities per output bit;
the linear relation uses two. Exhaustive one-bit GLPK tests compare both models
with ``BitwiseAndSemantics``, including impossible transitions, probability
weights, and signed linear transitions. Decoding independently rechecks the
result instead of trusting solver feasibility alone.

The ten-run ARM64 benchmark in
``tools/benchmark_milp_bitwise_and.py`` fixes the same
supported 32-bit transition for both strategies. The recovered differential
model uses 128 variables and 224 constraints versus 352 and 256 for one-hot;
the recovered linear model uses 96 and 160 versus 256 and 224. Median GLPK
solve times were 0.707 versus 1.352 milliseconds for differential and 0.602
versus 0.935 milliseconds for linear. This small fixed workload preserves the
legacy strategy as a practical alternative; it does not establish a universal
default.

The deterministic-truncated variants model the conservative rule separately:
AND outputs a known zero only when both input differences are known zero, and
outputs unknown otherwise. ``BitwiseAndDeterministicTruncatedOneHotMILPModel``
is the exhaustive portable baseline;
``BitwiseAndDeterministicTruncatedMILPModel`` recovers the legacy binary
indicator formulation:

.. doctest::

   >>> from claasp.representations.constraints.milp import (
   ...     BitwiseAndDeterministicTruncatedMILPModel,
   ... )
   >>> truncated_and = BitwiseAndDeterministicTruncatedMILPModel(2)
   >>> truncated_model = truncated_and.milp_model(
   ...     left_pattern="0?", right_pattern="00", output_pattern="0?"
   ... )
   >>> (len(truncated_model.variables), len(truncated_model.constraints))
   (8, 12)

All nine one-bit ternary input pairs are checked through GLPK and independently
decoded as ``TruncatedXorDifference`` values. The ten-run ARM64 benchmark in
``tools/benchmark_milp_truncated_and.py`` fixes the same
32-bit transition for both strategies. The recovered model uses 128 variables
and 192 constraints versus 384 and 224 for one-hot; median GLPK solve times
were 0.737 and 1.399 milliseconds respectively. This workload does not select
a repository-wide default.

Small-S-box inequality strategies
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The legacy full convex hull, greedy facet reduction, and minimum-cardinality
facet cover are available as explicitly named alternatives for four-bit
S-boxes. The portable one-hot ``SBoxTransitionMILPModel`` remains the default.
For example, load the generated PRESENT differential inequalities and select
the minimum-cardinality formulation explicitly:

.. doctest::

   >>> from claasp.representations.constraints.milp import (
   ...     SBoxMILPInequalityStrategy,
   ...     SBoxXorDifferentialMinimumMILPModel,
   ...     load_bundled_sbox_milp_inequalities,
   ... )
   >>> system = load_bundled_sbox_milp_inequalities(
   ...     "present", TrailKind.XOR_DIFFERENTIAL,
   ...     SBoxMILPInequalityStrategy.MINIMUM,
   ... )
   >>> relation = SBoxXorDifferentialMinimumMILPModel(system)
   >>> model = relation.milp_model(input_pattern=1, output_pattern=3)
   >>> transition = relation.decode_transition(relation.witness(1, 3))
   >>> (transition.numerator, transition.denominator, transition.weight)
   (4, 16, 2.0)
   >>> (len(model.variables), relation.inequality_count)
   (11, 25)

The committed JSON bundle recovers the algorithm from legacy CLAASP commit
``3aacc275``. The generator uses the exact-GMP ``cddexec_gmp`` program from
cddlib 0.94m for convex-hull conversion and GLPK 5.0 for minimum-cardinality
facet cover. Both are pinned generation tools in the canonical image. Loading
and constructing the resulting v5 models needs no generator dependency; GLPK
remains available separately as an optional runtime solver. Regenerate the data
with ordinary Python and verify that the resulting file is unchanged::

   python tools/generate_sbox_milp_inequalities.py \
       --name present --table 12,5,6,11,9,0,10,13,3,14,15,8,4,7,1,2 \
       --output src/claasp/representations/constraints/milp/data/present_sbox_milp_inequalities.json

GLPK may select a different member of a tied optimum when its version or model
ordering changes. The pinned toolchain makes the committed choice reproducible;
exhaustive tests independently verify the exact relation and the established
minimum cardinalities.

The reproducible GLPK benchmark in
``tools/benchmark_sbox_milp_strategies.py`` used ten runs
of one optimized PRESENT S-box transition in the canonical ARM64 Docker
image. Times below are medians in milliseconds; memory is the maximum reported
by GLPK. This deliberately small workload establishes a controlled comparison,
not a universal winner.

.. list-table::
   :header-rows: 1

   * - Semantics
     - Strategy
     - Variables
     - Constraints
     - Build ms
     - Solve ms
     - KiB
   * - Differential
     - one-hot
     - 105
     - 13
     - 0.331
     - 0.777
     - 110
   * - Differential
     - full hull
     - 11
     - 512
     - 1.488
     - 1.874
     - 566
   * - Differential
     - greedy
     - 11
     - 44
     - 0.138
     - 0.692
     - 88
   * - Differential
     - minimum
     - 11
     - 39
     - 0.122
     - 0.703
     - 83
   * - Linear
     - one-hot
     - 141
     - 13
     - 0.477
     - 0.921
     - 141
   * - Linear
     - full hull
     - 13
     - 1,071
     - 3.242
     - 3.695
     - 1,201
   * - Linear
     - greedy
     - 13
     - 61
     - 0.190
     - 0.753
     - 111
   * - Linear
     - minimum
     - 13
     - 53
     - 0.162
     - 0.705
     - 106

The reduced formulations use far fewer variables than one-hot and far fewer
constraints than the full hull, while solver times are close on this tiny
case. Complete trail searches require separate benchmarks before any
default-selection decision.

Large-S-box Espresso strategy
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Eight-bit S-boxes can explicitly select the recovered Espresso
product-of-sums formulation. The committed AES bundle is validated against all
65,536 input/output pairs when first loaded, then cached as immutable data.
Espresso is needed only to regenerate the bundle:

.. doctest::

   >>> from claasp.representations.constraints.milp import SBoxXorDifferentialEspressoMILPModel
   >>> aes_system = load_bundled_sbox_milp_inequalities(
   ...     "aes", TrailKind.XOR_DIFFERENTIAL,
   ...     SBoxMILPInequalityStrategy.ESPRESSO,
   ... )
   >>> aes_relation = SBoxXorDifferentialEspressoMILPModel(aes_system)
   >>> aes_model = aes_relation.milp_model(input_pattern=1, output_pattern=31)
   >>> aes_transition = aes_relation.decode_transition(aes_relation.witness(1, 31))
   >>> (aes_transition.numerator, aes_transition.denominator, aes_transition.weight)
   (4, 256, 6.0)
   >>> (len(aes_model.variables), aes_relation.inequality_count)
   (19, 8661)

The legacy ``-okiss`` parser expected header lines not emitted by the Espresso
2.3 executable in the CLAASP Docker image. The recovery therefore parses
standard ``espresso -epos`` output and rejects empty output instead of copying
the silent empty-constraint behavior. The generated clauses are independently
checked as bit-set relations before a model is exposed.

Regenerate the committed AES data with::

   PYTHONPATH=src python tools/generate_large_sbox_milp_inequalities.py \
       --name aes --builtin aes \
       --output src/claasp/representations/constraints/milp/data/aes_sbox_milp_inequalities.json

The five-run canonical-Docker benchmark is recorded in
``tools/benchmark_large_sbox_milp_strategies.py``. Construction
medians below use the immutable bundle cache; ``Cold ms`` includes the first
exhaustive bundle validation. Memory is the maximum reported by GLPK.

.. list-table::
   :header-rows: 1

   * - Semantics
     - Strategy
     - Variables
     - Constraints
     - Cold ms
     - Build ms
     - Solve ms
     - MiB
   * - Differential
     - one-hot
     - 32,402
     - 25
     - 223.5
     - 226.4
     - 316.7
     - 40.8
   * - Differential
     - Espresso
     - 19
     - 8,687
     - 1,739.1
     - 82.2
     - 94.2
     - 15.6
   * - Linear
     - one-hot
     - 60,962
     - 25
     - 437.9
     - 488.9
     - 670.7
     - 76.7
   * - Linear
     - Espresso
     - 33
     - 38,498
     - 5,693.7
     - 382.1
     - 300.5
     - 56.7

On this single-S-box workload Espresso trades many constraints for dramatically
fewer binary variables, smaller LP exports, lower GLPK memory, and lower solve
times after the one-time validation. One workload is not sufficient to change
the portable one-hot default.

``WordwiseXorDifference.xor_many`` preserves known-term cancellation, including
recovery of a lone nonzero term. ``propagate_dense_wordwise_activity`` retains
the legacy 256-row model-5 abstraction only for a field-linear layer whose
coefficients are proven nonzero. It does not apply to rings with zero divisors,
does not assume exact joint support, and is distinct from branch-number
activity tables. S-box undisturbed outputs likewise carry no probabilities.

ARX linear transitions
----------------------

Modular addition has a separate exact linear-mask lowering. Integer parity
variables express the XOR recurrence, while binary variables represent the
masks and unary correlation weight:

.. doctest::

   >>> from claasp.representations.constraints.milp import ModularAddXorLinearMILPModel
   >>> addition = ModularAddXorLinearMILPModel(16)
   >>> arx_model = addition.milp_model(left_mask=0x6081, right_mask=0x40c1, output_mask=0x4081)
   >>> (len(arx_model.variables), len(arx_model.constraints))
   (79, 128)

GLPK integration restores the four modular-add transitions of the legacy
four-round Speck32/64 weight-3 characteristic, including weights
``2 + 0 + 0 + 1`` and signs ``+,+,+,-``. Decoding recomputes each correlation
with the shared exact Walsh semantics.

Qualified legacy evidence
-------------------------

Fixed legacy results retain an explicit claim kind when their original model
cannot honestly be reproduced as an exact portable proof.  This keeps exact
values separate from lower bounds, abstractions, sampled observations, and
solver regressions:

.. doctest::

   >>> from claasp.semantics.cryptanalysis import legacy_wordwise_active_sbox_evidence
   >>> activity = legacy_wordwise_active_sbox_evidence()
   >>> activity.aes_exact
   (1, 5, 9, 25)
   >>> (activity.ublock_decomposed_lower_bounds, activity.ublock_published_exact)
   ((1, 6), (1, 8, 13))

The reduced-AES wordwise-impossible fixture likewise records an abstract
incompatibility witness rather than claiming a concrete field-valued
differential proof:

.. doctest::

   >>> from claasp.semantics.cryptanalysis import legacy_wordwise_impossible_fixture
   >>> impossible = legacy_wordwise_impossible_fixture()
   >>> (impossible.input_pattern, impossible.output_pattern)
   ('1003000000000000', '1000000000000000')
   >>> impossible.claim_kind
   'abstract-incompatibility-witness'

An executed uBlock solver regression is available with the same qualification
until a typed uBlock catalogue primitive can independently reproduce it:

.. doctest::

   >>> from claasp.analysis import ublock_three_round_legacy_cluster
   >>> cluster = ublock_three_round_legacy_cluster()
   >>> (cluster.trail_count, cluster.aggregate_weight, cluster.claim_kind)
   (8, 25.7146, 'legacy-solver-regression')

Permanently license-skipped proprietary expectations are not promoted to test
oracles.

Portable wordwise activity bounds
---------------------------------

The branch-number activity model has one objective for MILP, SAT, SMT and
MiniZinc. Its optimum is a lower bound on the minimum number of active
S-boxes in a concrete differential trail because the branch relations may
admit additional activity patterns. By default the plaintext difference is
nonzero and all other external differences are zero, including the CRAFT tweak.

.. doctest::

   >>> from claasp.analysis import WordwiseActivityAnalysis
   >>> from claasp.primitives import Craft
   >>> request = WordwiseActivityAnalysis(Craft(number_of_rounds=2)).model()
   >>> request.cnf_formula(maximum_activity=3).clause_count > 0
   True
   >>> request.smt_formula(maximum_activity=3).assertion_count > 0
   True
   >>> request.minizinc_model().solve.startswith("solve minimize")
   True

SAT and SMT answer the inclusive objective threshold. The MiniZinc program
uses bounded integer variables and supports minimization or the same threshold
as a feasibility query. Exporting a resolved request does not run a solver.
The model reads any SPN at bit level, whatever its unit types:

- S-boxes, constants and every component that is linear over GF(2) on the
  encoded bits are supported: XOR, binary-field addition, copies,
  permutations, rotations, shifts, NOT, bit and field linear maps, and affine
  maps. Modular additions and AND gates in the data path are not.
- Components that only see zero-difference inputs, such as a key schedule
  under a zero key difference, carry no difference and are left out.
- Each value's bits are split into parts that follow how the S-boxes read it,
  with one activity bit per part. Bitsliced ciphers such as Rectangle and
  Serpent therefore get column parts. Any partition gives a sound bound.
- Each linear component is split into independent blocks. For example, the
  16-byte AES MixColumns map becomes four 4-byte columns. Every block links
  its output parts to the input parts they read, and back when the block is
  invertible. It also states its exact branch number, computed from the ranks
  of its support patterns when the block has at most 16 parts.
- A larger dense binary linear map, such as the consolidated uBlock layer,
  needs an exact branch-number certificate, passed with the
  ``branch_numbers`` argument of ``WordwiseBranchNumberActiveSBoxesMILPModel``.
  ``WordwiseActivityAnalysis.model()`` finds which maps need one and computes
  it through its branch-number driver.

.. doctest::

   >>> from claasp.primitives import AES, Rectangle
   >>> aes = WordwiseActivityAnalysis(AES(number_of_rounds=2)).model().milp_model()
   >>> len(aes.objective.terms)
   32
   >>> rectangle = WordwiseActivityAnalysis(Rectangle(number_of_rounds=2)).model()
   >>> len(rectangle.milp_model().objective.terms)
   32

With GLPK, two-round optima are 5 for AES, 2 for PRESENT, Rectangle, SKINNY,
CRAFT and Baksheesh, 4 for Midori-64 and PRINCE, and 3 for Serpent. At two
and three rounds they never exceed the exact minimum found by
``WordActiveSBoxesMILPModel`` and usually equal it. Three-round PRESENT gives
3 against an exact 4.

The CRAFT and Midori-64 benchmark rows for 8, 12 and 16 rounds are covered by
generation tests. A one-round threshold test checks both sides of the independently
known minimum of one active S-box. It also checks MiniZinc optimum and interprets
a returned assignment against the original affine rows.
