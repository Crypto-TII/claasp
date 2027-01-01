Constraint-programming representations
======================================

``MiniZincModel`` is a
small immutable representation that owns MiniZinc language items; external
process execution belongs to ``MiniZincSolver`` under ``drivers``. Neither the
core graph nor the representation imports the MiniZinc Python package.

Generic weighted Word trails
----------------------------

``WordXorDifferentialCPModel`` and ``WordXorLinearCPModel`` provide portable generic
MiniZinc searches for the reviewed Word-graph subset. They translate the exact
Boolean relations, retain stable logical names, and independently recheck the
decoded characteristic.

.. doctest::

   >>> from claasp.primitives import ToySpeck
   >>> from claasp.representations.constraints.cp import WordXorDifferentialCPModel
   >>> model = WordXorDifferentialCPModel(
   ...     ToySpeck(2), fixed_weight=1,
   ...     fixed_input_differences={"key": 0}, nonzero_input="plaintext",
   ... )
   >>> query = model.cp_model()
   >>> (len(query.declarations), len(query.constraints))
   (187, 502)

The extra constraint is the weight limit stated as a linear sum next to its
clause form. This portable formulation is the compatibility baseline. It does not claim to
be equivalent in size or speed to the legacy ARX-specialized MiniZinc builder.

Fixed differential boundaries and relations
-------------------------------------------

``WordXorDifferentialCPModel`` takes packed, MSB-first input differences in
``fixed_input_differences`` and an ``output_difference``. Decoding recounts
every transition and checks the requested boundaries and weight bound.
``Constraints().same_as(first, second)`` and ``differs_from(first, second)``
relate the selected bits of two graph targets, for example the plaintext and
output differences; the relation is encoded in the formula and rechecked when
decoding.

.. doctest::

   >>> from claasp.analysis import Constraints
   >>> from claasp.primitives import Speck
   >>> from claasp.representations.constraints.cp import WordXorDifferentialCPModel
   >>> fixed = WordXorDifferentialCPModel(
   ...     Speck(number_of_rounds=3), maximum_weight=3,
   ...     fixed_input_differences={"plaintext": 0x00400000, "key": 0},
   ...     output_difference=0x8000840A,
   ...     constraints=Constraints().same_as("plaintext", "output", bit_positions=range(16)))
   >>> "trail_constraint_same" in fixed.cp_model().provenance
   True

The bounded regression preserves the legacy SAT dictionary-model fixture's
exact input/output differences and feasible weight three. The legacy
three-round comparison scenarios are SAT for either relation and UNSAT when
equal fixed boundaries are required to differ.

Typed exact/truncated composition
---------------------------------

``HybridXorDifferentialProblem`` replaces mutable per-component method-name
dictionaries with an explicit phase boundary. The first rounds are sliced at a
round output and searched exactly with ``WordXorDifferentialCPModel``; the
dependency-free three-valued graph semantics then derive a sound truncated
suffix through the remaining rounds of any supported graph. The result keeps
those meanings distinct: suffix unknowns are not exact witnesses and no
combined probability or optimum is claimed.

.. doctest::

   >>> from claasp.analysis import HybridXorDifferentialProblem
   >>> hybrid = HybridXorDifferentialProblem(Speck(number_of_rounds=3), exact_rounds=2, input_difference=0x00400000)
   >>> len(hybrid.prefix_model.primitive.graph.rounds)
   2
   >>> len(hybrid.propagate_suffix(0x80008000))
   2

The legacy mixed Speck SAT-feasibility fixture is preserved by a real
MiniZinc prefix solve and independent transition, wiring, and abstraction checks.

.. doctest::

   >>> from claasp.representations.constraints.cp import MiniZincModel
   >>> model = MiniZincModel(
   ...     declarations=("var 0..3: x;",),
   ...     constraints=("constraint x = 2;",),
   ...     provenance=("documentation example",),
   ... )
   >>> print(model.source())
   var 0..3: x;
   constraint x = 2;
   solve satisfy;
   <BLANKLINE>

The optional command-line driver requests MiniZinc's JSON output mode and
returns named logical values in ``CPResult``. For example, on a machine with
MiniZinc and Gecode installed:

.. code-block:: python

   from claasp.drivers.solvers import MiniZincSolver

   result = MiniZincSolver(solver="gecode").solve(model)
   assert result.is_satisfied
   assert result.values["x"] == 2

For an optimization model, ``result.values`` is the last solution MiniZinc
printed. ``result.complete`` is true only when MiniZinc finished its search
(it printed ``==========`` or proved that there is no solution), and
``result.is_optimal`` is true only for a complete ``SATISFIED`` result. A
best solution found so far therefore never looks like a proved optimum.
``=====UNSATorUNBOUNDED=====`` is read as ``UNSATISFIABLE``; MiniZinc errors,
nonzero exit codes and output without a status raise ``SolverCrashedError``.

``MiniZincSolver.solve_all`` requests every satisfying assignment. Its result
sets ``complete=True`` only after MiniZinc emits an exhaustive terminal marker;
an unknown or interrupted run cannot support an exact solution count.
``require_complete()`` enforces that proof boundary. Full enumeration is an
explicit solver capability: the dedicated bounded regression uses Chuffed,
while a backend that returns one assignment without an exhaustion marker is
reported as incomplete.

Primitive solving and key recovery
-----------------------------------

The CP representation can lower the portable Boolean formula already produced
from supported typed primitive components. MiniZinc-safe encoded identifiers are
kept internal and results are mapped back to stable graph names. Consequently
the ordinary analysis API works unchanged:

.. code-block:: python

   from claasp.primitives import Speck
   from claasp.drivers.solvers import MiniZincSolver

   primitive = Speck(number_of_rounds=1)
   plaintext = 0x6574694C
   ciphertext = primitive.evaluate(plaintext, 0x1918111009080100)
   result = primitive.analysis.recover_input(
       "key",
       known_inputs={"plaintext": plaintext},
       output=ciphertext,
       solver=MiniZincSolver(),
   )
   assert primitive.evaluate(plaintext, result.value("key")) == ciphertext

A dedicated external test also reproduces the legacy full 22-round
Speck32/64 fixed-input result ``0xa86842f2``. Both recovery and the legacy
fixture are checked with scalar evaluation rather than trusting solver status.

Shared differential trails
--------------------------

The generic ``WordXorDifferentialCPModel`` takes the registry of a
backend-neutral ``PropagationProblem`` through its ``registry`` argument, so
per-component S-box overrides are honored consistently with SAT, SMT and MILP.
The reviewed PRESENT-2 differential regression proves weight bound 3
unsatisfiable and weight bound 4 satisfiable using a real MiniZinc solver, and
checks the decoded characteristic independently.

``SBoxBoomerangTrailCPModel`` joins two such bounded characteristics through
one exact S-box boomerang connectivity table entry: one S-box-wide unit of the
upper output difference enters the switch and the same unit of the lower input
difference leaves it, while the solver maximizes the quartet count.

The generic ``WordXorDifferentialCPModel`` and ``WordXorLinearCPModel`` translate
the shared Boolean relation clause by clause. Each lookup table with integer
weights is also stated as a native ``table`` constraint, and the weight limit
as a linear sum. These repeat relations the clauses already encode, so the
solutions are unchanged, but Gecode propagates them far better: it proves the
legacy PRESENT-3 linear optimum of weight 4, with weight 3 unsatisfiable, in a
few seconds instead of timing out. The decoded trail's signed correlations,
transitions and graph boundaries are checked independently.

Truncated and impossible propagation
------------------------------------

Three-valued ``TruncatedXorDifference`` and paired-carry addition now belong
to ``claasp.semantics.cryptanalysis`` rather than the analysis facade.
``WordDeterministicTruncatedCPModel`` (described below) encodes them as CP
values 0, 1, and 2 (unknown) for any Word graph. On one Speck32/64 round its
external regression reproduces the legacy result
``????100000000000????100000000011`` and replays the decoded patterns through
the shared paired-carry semantics.

``SBoxDifferenceCPModel`` constructs an exact table from the semantic provider
selected by ``PropagationProblem``. A real MiniZinc solver proves PRESENT
transition ``1 -> 1`` impossible and ``1 -> 3`` feasible; the latter's weight
is independently obtained from the exhaustive DDT semantics.

Advanced CP models
------------------

Advanced models are organized by cryptanalytic semantics rather than by a
solver-specific class hierarchy. They cover exact ARX differential
optimization, generalized truncated domains, multi-round impossible search,
composed attacks, and continuous heuristics.

Composed attacks use backend-neutral result contracts before they acquire a CP
lowering. ``BoomerangTrail`` joins two XOR-differential trails through an
explicit four-difference ``BoomerangSwitchBoundary``. Its ``total_weight`` is
the probability exponent ``2 * w_upper + w_switch + 2 * w_lower``; CP search
results keep the cheaper one-pass objective ``w_upper + w_lower`` separately
as ``search_weight``. A
``XorDifferentialLinearTrail`` keeps its differential prefix,
probabilistic-truncated connector, and linear suffix separate and reports the
legacy exact objective rather than the cheaper search approximation. Solver
status and statistical corroboration therefore remain distinct evidence.

Exact bijective switches use ``SBoxBoomerangSemantics``, which evaluates the
standard boomerang connectivity table definition exhaustively.
``SBoxBoomerangCPModel`` lowers all nonzero entries and their quartet counts;
its decoder recomputes the selected entry independently. Its ``table`` option
selects the BCT or the extended UBCT, LBCT and EBCT tables described in the
user-guide boomerang chapter.

.. doctest::

   >>> from claasp.primitives import Present
   >>> from claasp.semantics.cryptanalysis import SBoxBoomerangSemantics
   >>> primitive = Present(number_of_rounds=1)
   >>> sbox = next(item for item in primitive.graph.components if item.component_id == "sbox_1_0")
   >>> bct = SBoxBoomerangSemantics(sbox.table)
   >>> bct.connectivity(1, 1).is_possible
   False
   >>> bct.connectivity(1, 2).count
   4
   >>> bct.connectivity(1, 2).weight
   2.0

The legacy Speck modular-add ``onlyLargeSwitch`` predicate is a separate
ARX-specific approximation, not a standard bijective S-box BCT. It remains the
next submilestone and must expose its approximation contract explicitly.

``ModularAddBoomerangSemantics`` defines that switch using quartet equations
and exhaustively counts all pairs of input words. It is intentionally limited
to widths up to eight: this is an independent correctness oracle for testing a
scalable bit automaton, not the 16-bit Speck lowering itself.

.. doctest::

   >>> from claasp.semantics.cryptanalysis import ModularAddBoomerangSemantics
   >>> switch = ModularAddBoomerangSemantics(4)
   >>> switch.connectivity(1, 0, 1, 0).count
   128
   >>> switch.connectivity(1, 0, 1, 0).weight
   1.0
   >>> switch.connectivity(3, 5, 7, 9).is_possible
   False

``ModularAddBoomerangAutomaton`` evaluates the same equations with only sixteen
carry/borrow states per bit. Its tests compare every four-difference entry for
three-bit addition against exhaustive enumeration, then exercise the same
algorithm at Speck's 16-bit word size. This automaton is exact; it is distinct
from the legacy ``onlyLargeSwitch`` restriction, whose one-half-switch bound
may deliberately discard exact quartets.

The distinction between exact and heuristic results is intentional. Exact
models must provide a solver witness plus an independent semantic checker; an
optimality claim also needs an unsatisfiable lower bound. Continuous models
must instead state numerical precision and tolerances and cannot certify an
exact impossibility result on their own.

Exact ARX differential optimization
-----------------------------------

``WordXorDifferentialCPModel`` composes the exact bit relation for modular-add
XOR differences with the wiring of any Word graph. The external regression
uses Chuffed to prove weight 8 unsatisfiable and weight 9 satisfiable for five
rounds of Speck32/64 with zero key difference, reproducing the legacy
optimized-CP result. Every decoded transition is then recounted with
independent semantics; no solver-reported probability is trusted.

Generic deterministic-truncated CP
----------------------------------

``ModularAddDeterministicTruncatedCPModel`` translates the recovered two-bit
paired-carry relation exactly into MiniZinc Boolean constraints. Complete Word
graphs use ``WordDeterministicTruncatedCPModel``:

.. doctest::

   >>> from claasp.primitives import ToySpeck
   >>> from claasp.representations.constraints.cp import (
   ...     WordDeterministicTruncatedCPModel,
   ... )
   >>> truncated = WordDeterministicTruncatedCPModel(
   ...     ToySpeck(2),
   ...     fixed_input_patterns={"plaintext": "00000001", "key": "0" * 16},
   ...     output_pattern="???0????",
   ... )
   >>> query = truncated.cp_model()
   >>> (len(query.declarations), len(query.constraints))
   (200, 829)

The model supports typed Word graphs and fixed boundary searches while
retaining direct CP provenance. Decoding replays the ternary graph semantics and rejects a
solver assignment that violates the paired-carry relation.

The ten-run ARM64 benchmark in
``tools/benchmark_cp_deterministic_truncated.py`` uses
the same ToySpeck-2 fixture as the SAT and SMT comparisons. Median MiniZinc
construction and Chuffed solve times were 1.646 and 39.042 milliseconds. The
query has the same 200 variables and 829 Boolean constraints; the result
establishes backend parity, not a cross-solver performance ranking.

Probabilistic truncated addition
--------------------------------

``ProbabilisticTruncatedModularAddCPModel`` represents the legacy counter-based
partial-difference relation without hiding its fixed-point convention. A cost
of 100 represents one bit of probability weight; ``scaled_weight`` retains the
exact integral solver value and ``weight`` exposes the corresponding value in
bits. Unknown bits are members of ``TruncatedXorDifference``, not magic values
in the public API.

.. doctest::

   >>> from claasp.semantics.cryptanalysis import TruncatedXorDifference
   >>> from claasp.representations.constraints.cp import ProbabilisticTruncatedModularAddCPModel
   >>> partial = TruncatedXorDifference.parse("000?")
   >>> model = ProbabilisticTruncatedModularAddCPModel(
   ...     TruncatedXorDifference.parse("0000"),
   ...     TruncatedXorDifference.parse("0001"),
   ...     partial,
   ... )
   >>> "counter_based_probabilistic_truncated_modadd" in model.cp_model().source()
   True

Docker/Chuffed integration tests preserve the two result-bearing local legacy
fixtures with scaled costs 309 and 700. Returned carries and costs are checked
again by ``check_probabilistic_truncated_modular_add`` rather than trusted from the
solver.

``WordProbabilisticTruncatedCPModel`` composes that strategy over any Word
graph built from wiring (identity, NOT, permutation, rotation, shift),
constants, XOR of any arity and modular additions. The difference enters
through ``active_input`` (the first public input by default); every other input
keeps a zero difference, so XOR with a key-derived word only renames the active
term. An unsupported component raises ``NotImplementedError`` naming it. Its
Docker/Chuffed regressions on Speck32/64 retain
the exact legacy two-round output
``???????????????1???????????????1`` at weight 1.0 and three-round output
``???????????????0???????????????1`` at weight 0.0. The portable
``ProbabilisticTruncatedTrail`` retains every transition, while decoding checks
each addition and graph boundary independently. Wordwise propagation remains
the next separate checkpoint.

The analysis facade runs this model as
``primitive.analysis.find_lowest_weight_probabilistic_truncated_xor_differential_trail(
input_pattern, output_pattern, active_input=None, solver=...)``, which minimizes the scaled weight
and returns the checked ``ProbabilisticTruncatedTrail``. CLAASP develop calls
the same counter-based model the probabilistic truncated model. The
look-ahead-window model is the separate windowed probabilistic truncated model,
``WordWindowedProbabilisticTruncatedCPModel``.

.. doctest::

   >>> from claasp.primitives import Speck
   >>> callable(
   ...     Speck(number_of_rounds=2).analysis.find_lowest_weight_probabilistic_truncated_xor_differential_trail
   ... )
   True

Wordwise truncated values
-------------------------

``WordwiseXorDifference`` replaces the legacy public pair of an ``active``
integer and a sentinel ``value``. Its four meanings are explicit:
``ZERO``, ``KNOWN``, ``NONZERO``, and ``UNKNOWN``. Concrete values are accepted
only for ``KNOWN`` and must be nonzero and fit the word width.

.. doctest::

   >>> from claasp.semantics.cryptanalysis import WordwiseDifferenceKind, WordwiseXorDifference
   >>> difference = WordwiseXorDifference.known(8, 0x53)
   >>> difference.through_bijection()
   WordwiseXorDifference(width=8, kind=<WordwiseDifferenceKind.NONZERO: 2>, value=None)
   >>> difference.xor(difference).kind is WordwiseDifferenceKind.ZERO
   True

``WordwiseDifferenceCPModel`` uses a native MiniZinc enum with the same four
names and projects solver values back to these types. It has no activity
integers or negative value sentinels. The old test asserting exactly
1,359 generated lines is superseded by semantic-invariant and Docker roundtrip
tests. The enabled legacy suite contains no fixed wordwise trail, so it is not
misrepresented as containing one.

The new, explicitly labelled v5 fixture starts with one nonzero plaintext-byte
difference and zero key difference. ``propagate_single_active_word`` finds the
round that permutes the state words and then applies one linear map over all
of them, reading ShiftRows and MixColumns out of the typed AES graph without
being told the primitive is AES. Bijective SubBytes
preserves nonzero activity; ShiftRows selects the affected column; and the one
nonzero summand in each of its four MixColumns rows guarantees four nonzero
output bytes without assuming that unknown terms cannot cancel.

.. doctest::

   >>> from claasp.primitives import AES
   >>> from claasp.semantics.cryptanalysis import propagate_single_active_word
   >>> output = propagate_single_active_word(AES(number_of_rounds=1), 0)
   >>> [word.kind.name for word in output]
   ['NONZERO', 'NONZERO', 'NONZERO', 'NONZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO', 'ZERO']

Docker then projects this fixed semantic result through
``WordwiseDifferenceCPModel`` and checks that the solver cannot change any
typed boundary value.

Impossible trails
-----------------

The legacy result inventory retains the seven-round Speck UNSAT search and
the exact Simon-32/64 eleven-round input, output, and two middle-boundary
patterns. Generated declaration counts are excluded. A typed
forward/backward contradiction boundary and independent checker represent the
semantic result; hybrid models use component semantic overrides rather than a
separate solver-class hierarchy.

``ImpossiblePropagationBoundary`` holds the two partial patterns and reports
only positions fixed to opposite Boolean differences; unknown values never
create a false contradiction. ``ImpossibleBoundaryCPModel`` proves that such a
position exists and decodes the solver assignment through the same typed
boundary, which is checked independently.

.. doctest::

   >>> from claasp.semantics.cryptanalysis import ImpossiblePropagationBoundary, TruncatedXorDifference
   >>> boundary = ImpossiblePropagationBoundary(
   ...     TruncatedXorDifference.parse("01??0"),
   ...     TruncatedXorDifference.parse("00?11"),
   ... )
   >>> boundary.contradictory_positions
   (1, 4)
   >>> boundary.is_impossible
   True

Backward ARX propagation uses ``truncated_modular_subtract`` and
``propagate_two_word_arx_inverse_round``. Both enumerate paired borrow states
in pure Python, independently of the MiniZinc boundary encoding.

The public ``find_impossible_xor_differential`` searches a selected round
split with the generic bitwise impossible model, which composes the forward
and inverse dataflows of any supported graph. Its ``backend`` argument selects
``'sat'`` (the default), ``'milp'`` or ``'cp'``; ``WordImpossibleCPModel`` is
the CP form. The SAT backend preserves both legacy results in its Kissat
regression, each in under a second:

* Speck32/64 with seven rounds, a split after round three, zero key
  difference, and nonzero external differences has no contradictory
  deterministic-truncated middle boundary.
* For Simon32/64 with eleven rounds, starting from
  ``00000000000000000000000000000001``, six forward rounds produce
  ``22222222222222220222222122222202``; starting from the recorded output
  ``00000020200000000000000000000000``, five inverse rounds produce
  ``22222222002222202222222022222222``. Here ``2`` denotes unknown. The two
  middle patterns contradict at bit 23.

The CP form lowers the same clauses to MiniZinc, so it gives the same answers
but is much slower: Gecode does not finish the Simon fixture within minutes.

``HybridImpossibleCPModel`` adds the tagged hybrid representation of
Bellini et al. (Section 4.2) for any bit-level SPN. It cuts the graph after
``middle_round`` rounds, propagates the upper half forward from
``active_input`` and the inverted lower half backward from the output, and
gives each S-box application its own nonlinear tag. A middle state then
contradicts at a known bit or where one direction carries one tag across a
whole S-box group while the other is zero there. Every other input keeps a zero
difference, so round-key additions only rename symbols.

.. doctest::

   >>> from claasp.primitives import Present
   >>> from claasp.representations.constraints.cp import HybridImpossibleCPModel
   >>> model = HybridImpossibleCPModel(Present(number_of_rounds=2), middle_round=1)
   >>> model.nonlinear_groups[0], model.nonlinear_groups[16]
   ((0, 16, 32, 48), (0, 1, 2, 3))

Pinning the input and output patterns keeps Gecode fast: a single active bit
at both ends of two-round PRESENT, four-round PRESENT, or two-round CRAFT is
solved in about a second.

Table-level activity conditions
-------------------------------

Dependency-free helpers preserve the legacy CP activity results without Sage
or a solver:

.. doctest::

   >>> from claasp.semantics.cryptanalysis import branch_number_activity_table, possible_active_sbox_counts
   >>> len(branch_number_activity_table(4, 4, 5))
   94
   >>> midori_sb0 = (12, 10, 13, 3, 14, 11, 15, 7, 8, 9, 1, 5, 0, 2, 4, 6)
   >>> sorted(possible_active_sbox_counts([midori_sb0], 9))
   [3, 4]

A branch number must be supplied as a proven bound; retained rows need not
have concrete witnesses for a general matrix. Active S-box counts use exact
rational DDT probabilities and ignore graph wiring: these are necessary
table-level conditions, not whole-primitive trail claims. Probability-one
active transitions require an explicit finite ``maximum_active`` bound.

.. automodule:: claasp.representations.constraints.cp
   :members:

.. automodule:: claasp.drivers.solvers.minizinc
   :members:

Truncated differential-linear table
-----------------------------------

``WordTruncatedXorDifferentialLinearCPModel`` is a native MiniZinc model for
ARX Word graphs: a probabilistic-truncated prefix, one layer of modular
additions checked with their truncated differential-linear table, and an
XOR-linear suffix with the exact modular-addition correlation constraints.
``decode_trail`` rechecks every part in Python and returns a
``TruncatedXorDifferentialLinearTrail``. The user guide's advanced
differential-linear page describes the search formulation.

Published differential–linear formulation over any ARX graph
------------------------------------------------------------

``WordDifferentialLinearCPModel`` builds the published differential–linear
model from a primitive and a ``(upper, middle, lower)`` round split. It
removes the key schedule, so the model is the single-key distinguisher of
the published formulation, and joins a differential trail over the upper
rounds, the continuous carry recurrence over the middle rounds, and a
linear trail over the lower rounds. The differential and linear parts use
the mixed-integer relations of Fu et al.; the middle part and the piecewise
objective, including its fallback value of one, follow Bellini et al.,
`Fully Automated Differential-Linear Attacks Against ARX Ciphers
<https://doi.org/10.1007/978-3-031-30872-7_10>`_. Each per-round relation
reproduces exactly the true transitions and weights of the component it
models, so a one-round part lists precisely the differentials or linear
approximations with nonzero probability.

.. code-block:: python

   from pathlib import Path
   from claasp.primitives import Speck
   from claasp.representations.constraints.cp import WordDifferentialLinearCPModel

   model = WordDifferentialLinearCPModel(Speck(number_of_rounds=7), split=(2, 2, 3))
   Path("speck-223.mps").write_text(model.quadratic_mps())
   Path("speck-223.smt2").write_text(model.smt_threshold("12.5"))

``differential_query`` and ``linear_query`` return the outer parts on their
own, which is how the relations are checked against exhaustive search.
MiniZinc flattens the model without starting a solver. The MPS preserves
the numerical MIP flattening, including how the compiler handles strict
float conditions. Gurobi requires nonconvex quadratic support. The SMT
program interprets emitted decimals as exact rationals, retains the strict
positive-correlation requirement, and enumerates each discrete variable's
finite values by disjunction. The two backends may differ at numerical
branch boundaries. The SMT certificate applies to the approximate objective
under this rational interpretation.
