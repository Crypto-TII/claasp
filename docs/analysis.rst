Analyzing a primitive
======================

Analysis constraints refer to primitive inputs, outputs, components, and indexed
logical units—not DIMACS or backend variable names. Problems and projected
results therefore remain meaningful when the solver changes.

.. doctest::

   >>> from claasp import PrimitiveBuilder, UnitArrayType
   >>> from claasp.analysis import AnalysisProblem, FixedValue
   >>> from claasp.components import Add
   >>> from claasp.unit_types import Bit
   >>> builder = PrimitiveBuilder("xor", {
   ...     "plaintext": UnitArrayType(Bit(), (1,)),
   ...     "key": UnitArrayType(Bit(), (1,)),
   ... })
   >>> builder.add_round()
   Round(number=0)
   >>> output = builder.add_component(Add((builder.input("plaintext"), builder.input("key"))))
   >>> primitive = builder.build(output)
   >>> problem = AnalysisProblem(
   ...     primitive,
   ...     constraints=(
   ...         FixedValue(primitive.graph.input("plaintext"), 1),
   ...         FixedValue(primitive.graph.output, 0),
   ...     ),
   ...     projections={"key": primitive.graph.input("key")},
   ... )
   >>> [type(item).__name__ for item in problem.constraints]
   ['FixedValue', 'FixedValue']

With the optional ``minisat`` executable installed, the common key-recovery
workflow is deliberately shorter:

.. code-block:: python

   result = primitive.analysis.recover_input(
       "key",
       known_inputs={"plaintext": 1},
       output=0,
   )
   assert result.is_satisfiable
   assert result.value("key") == 1

``Equal``, ``NotEqual``, ``Nonzero``, and ``HammingWeight`` provide reusable
backend-neutral constraints. ``MinimizeWeight`` records an objective, while a
backend that cannot optimize rejects it explicitly. Results retain status,
runtime, backend name, model statistics, projections, and the raw solver
result for reproducibility.

Word-oriented recovery
----------------------

The same API lowers word-native ARX operations to Boolean constraints. Inputs
and projections remain ordinary packed integers; users do not manually split
words into solver bits. For example, MiniSat can recover a key consistent with
a one-round Speck32/64 plaintext/ciphertext pair:

.. code-block:: python

   from claasp.primitives import Speck

   primitive = Speck(number_of_rounds=1)
   plaintext = 0x6574694C
   ciphertext = primitive.evaluate(plaintext, 0x1918111009080100)
   result = primitive.analysis.recover_input(
       "key",
       known_inputs={"plaintext": plaintext},
       output=ciphertext,
   )
   assert result.is_satisfiable
   assert primitive.evaluate(plaintext, result.value("key")) == ciphertext

A reduced-round pair may admit several keys. Build an ``AnalysisProblem`` with
the desired key projection and call ``enumerate_solutions(problem, limit=N)``
to request distinct projected solutions. The facade adds blocking clauses and
stops either at ``N`` or when the model becomes unsatisfiable.

Differential and linear semantics
---------------------------------

Trail objects and component transition probabilities are independent of any
SAT, SMT, MILP, or CP syntax. This also gives analysis results a second,
solver-independent checker. For the published PRESENT S-box, for example:

.. doctest::

   >>> from claasp.analysis import SBoxTransitionSemantics
   >>> from claasp.primitives.block_ciphers.present import PRESENT_SBOX
   >>> semantics = SBoxTransitionSemantics(PRESENT_SBOX)
   >>> transition = semantics.xor_differential(0x1, 0x3)
   >>> (transition.numerator, transition.denominator, transition.weight)
   (4, 16, 2.0)
   >>> semantics.check(transition)
   True

Linear transitions retain their correlation sign as well as their absolute
weight. Impossible transitions have zero numerator and infinite weight.

Use ``primitive.analysis.find_optimal_trail(kind=...)`` for the common trail
kinds. The string values ``"xor_differential"`` and ``"xor_linear"`` are also
the values of ``claasp.analysis.TrailKind``, so editors can offer a typed enum
without making the beginner-facing call verbose. ``backend="auto"`` chooses
the default exact search available for that primitive and trail kind. Advanced
callers can select ``claasp.analysis.TrailSearchBackend`` and pass ``solver=``
where the selected solver-backed search supports it. Unsupported combinations
raise an explicit exception; CLAASP never substitutes a different backend or
search meaning silently.

The more explicit ``find_lowest_weight_xor_differential_trail()`` and
``find_lowest_weight_xor_linear_trail()`` methods are also available when code
benefits from naming the trail kind directly in the method call.

For XOR-differential search on a two-word ARX graph, the explicit
``backend="dependency_free"`` selection runs an exact Matsui-style
branch-and-bound search. It uses rational transition probabilities and a
monotone partial-carry bound, and independently checks the returned trail.
The round shape is recognised from the graph wiring, so every Speck block
size and any other cipher whose round is
``L' = (L >>> alpha) + R``, ``R' = (R <<< beta) xor L'`` takes the same path.
The default ``backend="auto"`` uses the reviewed solver-backed search with
Kissat; select ``backend="dependency_free"`` when no external solver should
be required.

.. doctest::

   >>> from claasp.primitives import Speck, ToySpeck
   >>> result = Speck(number_of_rounds=2).analysis.find_optimal_trail(
   ...     kind="xor_differential", backend="dependency_free")
   >>> (result.trail.total_weight, result.is_optimal, result.metadata.solver)
   (1.0, True, None)
   >>> toy = ToySpeck(number_of_rounds=2).analysis.find_optimal_trail(
   ...     kind="xor_differential", backend="dependency_free")
   >>> (toy.trail.total_weight, toy.is_optimal)
   (0.0, True)

SPN trail search
----------------

The substitution layer and the bit permutation of every round are read from
the graph wiring, so any substitution-permutation primitive over a bit state
is searched, whatever its family is called. A branch-and-bound over S-box DDT
transitions proves the optimum of growing suffixes, each proved optimum
bounding the longer search that follows it. The result distinguishes a proven
optimum from a mere feasible trail and records structured search metadata and
the complete data-state propagation:

.. doctest::

   >>> from claasp.primitives import Present
   >>> primitive = Present(number_of_rounds=2)
   >>> result = primitive.analysis.find_optimal_trail(
   ...     kind="xor_differential", backend="dependency_free"
   ... )
   >>> (result.trail.total_weight, result.lower_bound, result.is_optimal)
   (4.0, 4.0, True)
   >>> (result.metadata.solver, len(result.component_transitions))
   (None, 37)

Deeper graphs are searched by calling
``claasp.analysis.spn.find_spn_xor_differential`` directly; three-round
PRESENT has minimum trail weight 8, that is four active S-boxes:

.. doctest::

   >>> from claasp.analysis.spn import find_spn_xor_differential
   >>> result = find_spn_xor_differential(Present(number_of_rounds=3))
   >>> (result.trail.total_weight, result.is_optimal, len(result.trail.steps))
   (8.0, True, 4)

Every returned transition and the wiring of every substitution layer are
recomputed by an independent checker, in the regression suite and before the
search returns.

Generic exact trail search
--------------------------

``primitive.analysis.find_optimal_trail()`` defaults to XOR-differential
search.  The facade inspects unit types and components and uses the generic exact
SAT optimizer for supported Word graphs; it never sends an unrelated graph to
a PRESENT- or ARX-specific validator.  String and typed kinds are accepted:

.. code-block:: python

   from claasp.primitives import Simon

   differential = Simon(number_of_rounds=3).analysis.find_optimal_trail()
   linear = Simon(number_of_rounds=3).analysis.find_optimal_trail(kind="xor_linear")
   assert differential.trail.total_weight == 4
   assert linear.trail.total_weight == 2

The result separates the trail from the evidence used to prove it:

* ``result.trail.total_weight`` is :math:`-\log_2` of the trail probability
  (or absolute correlation for a linear trail).
* ``result.lower_bound`` is the best proved lower bound. When it equals the
  trail weight, ``result.is_optimal`` is true.
* ``result.round_transitions`` contains the values and probabilities shown by
  the default report; ``result.component_transitions`` contains the individual
  graph operations used by the detailed report.
* ``result.metadata`` records the search method, solver, version, runtime, and
  memory measurement when available.

``backend="auto"`` selects an exact SAT search with Kissat when the graph is
supported, including a specialized solver-backed path for reviewed Speck
configurations. ``backend="sat"`` selects the generic SAT representation and
accepts a custom solver. ``backend="dependency_free"`` explicitly selects a
reviewed implementation that needs no external solver and raises a capability
error when none exists.

The default input policy activates ``plaintext`` for a keyed block cipher,
the sole input of a permutation or function, and fixes key/tweak differences
or masks according to single-key/single-tweak semantics.  Use
``nonzero_input``, ``fixed_input_differences``, ``fixed_input_masks``, and
``fixed_inputs`` to override that policy.  Ambiguous multi-input functions
require an explicit active input.

Search strategies and time cut-offs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The solver-backed optimizer asks the solver whether a trail of weight at most
``w`` exists, for a sequence of bounds ``w``. ``strategy=`` chooses that
sequence; every strategy returns the same optimum when it runs to the end:

* ``"binary"`` (the default) finds one trail and bisects between the proved
  lower bound and the lightest trail found.
* ``"from_below"`` tries ``w = 0, 1, 2, ...``. Each UNSAT answer proves a
  higher lower bound, and the first trail found is optimal.
* ``"from_above"`` finds one trail and then asks for a strictly lighter one
  until the solver proves that none exists. Each answer is a lighter trail,
  so a search stopped early still has a good trail.

The values are those of ``claasp.analysis.TrailSearchStrategy``.
``timeout_seconds=`` cuts off each solver query after that many seconds. The
first cut-off ends the search: the lightest trail found is returned, and
``result.lower_bound`` keeps the lower bound proved so far, so
``result.is_optimal`` is false unless both meet. A cut-off before any trail
was found raises ``TimeoutError``. Three weight limits bound the queries:
``maximum_weight`` bounds the first query (``RuntimeError`` when no trail is
that light), ``minimum_weight`` is a caller-certified lower bound, like
``matsui_bounds``, and ``target_weight`` stops the search as soon as a trail
of at most that weight is found. With ``log_file``, each query is logged with
the weight of the trail it found, a cut-off query with status ``"cut_off"``,
and a final ``"event": "conclusion"`` line says why the search ended.

.. doctest::

   >>> from claasp.analysis import TrailSearchStrategy
   >>> from claasp.primitives import ToySpeck
   >>> result = ToySpeck(3).analysis.find_lowest_weight_xor_differential_trail(
   ...     strategy=TrailSearchStrategy.FROM_ABOVE, timeout_seconds=60)
   >>> (result.trail.total_weight, result.lower_bound, result.is_optimal)
   (1.0, 1.0, True)

The same options are accepted by ``find_optimal_trail()`` and
``find_lowest_weight_xor_linear_trail()``. They require integral transition
weights: a primitive whose S-box gives fractional weights rejects them with
``NotImplementedError``. ``find_optimal_xor_differential_linear_trail()``
accepts ``strategy="binary"`` or ``"from_above"`` and ``timeout_seconds``; a
cut-off returns the best characteristic found with ``complete=False``.

When a solver gives no answer
-----------------------------

Every solver driver reports one of three outcomes, with the same spelling for
SAT, SMT, MILP, CP and MaxSAT solvers:

* a decided answer, such as ``SatStatus.SATISFIABLE``,
  ``SatStatus.UNSATISFIABLE``, ``MILPStatus.OPTIMAL`` or
  ``MILPStatus.INFEASIBLE``;
* ``UNKNOWN`` (``SatStatus.UNKNOWN``, ``MILPStatus.UNKNOWN``,
  ``CPStatus.UNKNOWN`` or ``MaxSATStatus.UNKNOWN``) when the solver stopped
  before deciding, for example at its own time or conflict limit. It is never
  read as "no solution";
* ``SolverCrashedError`` when the solver crashed, was killed, or printed
  nothing that can be read. Its first message line names the solver and the
  reason, for example ``Kissat failed (killed by SIGKILL)``, and the error
  keeps the exit code and the captured output.

A search that needs an exact answer, such as ``find_optimal_trail``, a
lowest-weight search, an enumeration or an impossibility proof, raises
``SolverInconclusiveError`` when a solver answers ``UNKNOWN`` instead of
returning a result that could be wrong. The weight-bounded trail searches,
which accept ``strategy=``, treat an ``UNKNOWN`` answer like a time cut-off:
they return the lightest trail found with ``is_optimal`` false, and raise
``SolverInconclusiveError`` only when no trail was found. All these errors
derive from ``SolverError``, a ``RuntimeError``:

.. doctest::

   >>> from claasp.drivers.solvers import SatResult, SatStatus, SolverInconclusiveError
   >>> from claasp.primitives import ToySpeck
   >>> class StoppedSolver:
   ...     def solve(self, formula):
   ...         return SatResult(SatStatus.UNKNOWN, None, 0.0, "s UNKNOWN", "")
   >>> try:
   ...     ToySpeck(2).analysis.find_optimal_trail(backend="sat", solver=StoppedSolver())
   ... except SolverInconclusiveError as error:
   ...     print(error)
   solver did not complete the search for a nonzero characteristic

``timeout_seconds`` on a command-line driver is a wall-clock limit: when it
expires the solver process is stopped and ``subprocess.TimeoutExpired`` is
raised. Searches that keep a best-so-far result, such as the boomerang and
minimax searches, catch it and return status ``unknown`` with
``is_optimal=False`` and a diagnostic saying why the minimum is not proved.
A search never reports an unproved bound as optimal; for CP optimization,
``CPResult.is_optimal`` is true only when MiniZinc finished its search, and
``CPResult.complete`` tells a proved optimum from a best solution so far.

ARX trail search
----------------

Modular-add transitions are counted exactly with a paired-carry automaton;
they are not approximated by random sampling. The graph-facing API finds the
two-round Speck32/64 optimum:

.. doctest::

   >>> from claasp.primitives import Speck
   >>> primitive = Speck(number_of_rounds=2)
   >>> result = primitive.analysis.find_optimal_trail(
   ...     kind="xor_differential", backend="dependency_free"
   ... )
   >>> (result.trail.total_weight, result.is_optimal)
   (1.0, True)
   >>> len(result.component_transitions)
   10

The ten reported transitions cover every rotation, modular addition, and XOR
on the two-round data-state path. The default search fixes the key difference
to zero, so its all-zero key schedule is omitted. An independent checker
recomputes both modular-add probabilities and the rotations/XOR wiring.
The explicit dependency-free method uses exact Matsui branch-and-bound.
Automatic selection uses the reviewed Speck SAT adapter with Kissat; explicit
SAT selection uses the generic SAT representation. Both solver-backed paths
use binary search over the maximum permitted weight. Either backend may return
a different representative when several trails have the same minimum weight.

Truncated and impossible differences
------------------------------------

Deterministic truncated differences use the explicit symbols ``0``, ``1``,
and ``?``. Modular addition propagates them with a sound paired-carry
reachability computation:

.. doctest::

   >>> from claasp.analysis import TruncatedXorDifference, truncated_modular_add
   >>> left = TruncatedXorDifference.parse("1000")
   >>> zero = TruncatedXorDifference.parse("0000")
   >>> str(truncated_modular_add(left, zero))
   '1000'

For exact S-box differences, impossibility can be queried directly through
the graph facade:

.. doctest::

   >>> from claasp.primitives import Present
   >>> primitive = Present(number_of_rounds=1)
   >>> primitive.analysis.is_xor_differential_transition_possible("sbox_1_0", 1, 1)
   False

The public facade also exposes multi-round workflows. Sound
deterministic propagation is dependency-free for any graph built from wiring,
XOR, AND, OR, NOT, modular addition or subtraction, and S-boxes, such as
Speck, Simon, PRESENT and ChaCha; each boundary is the active state after one
more round. Probabilistic-truncated Speck optimization, impossible middle
boundaries, and exact S-box boomerang transitions use the CP driver and decode
through independent semantic checkers::

   boundaries = Speck(number_of_rounds=3).analysis \
       .propagate_truncated_xor_difference(
           "00000000011000000000000000000000"
       )
   assert len(boundaries.boundaries) == 4

These are capability-checked operations. An unsupported graph raises an error
that names the primitive, analysis kind, backend, and first missing semantic
rule; it is never redirected to a different primitive family's model.

Continuous diffusion
--------------------

``Analysis.continuous_evaluate`` propagates MUR2020 continuous
correlations through the typed graph. The dependency-free implementation
covers constants, structural wiring, XOR, AND, OR, NOT, modular add/subtract,
fixed and data-dependent shifts/rotations, S-boxes, binary linear maps, and
binary-extension-field mixing. It is exercised on Speck, Simon, and AES graphs. Results are explicitly
``heuristic`` and never carry SAT or optimality status. Components without a
defined continuous rule fail at the exact graph node.

Linear trail search
-------------------

Linear search uses the same graph facade, the same wiring recognition and the
same proved suffix bounds, with the S-box LAT in place of its DDT, and retains
each correlation sign. For three-round PRESENT, the minimum trail weight is 4:

.. doctest::

   >>> from claasp.primitives import Present
   >>> result = Present(number_of_rounds=3).analysis.find_optimal_trail(
   ...     kind="xor_linear", backend="dependency_free"
   ... )
   >>> (result.trail.total_weight, result.is_optimal)
   (4.0, True)
   >>> any(step.transition.sign == -1 for step in result.trail.steps)
   True

ARX linear masks use an exact signed carry automaton as well. The two-word
ARX round shape is read from the graph wiring, so any such primitive is
searched by the same Matsui branch-and-bound: Wallen's carry automaton gives
each modular-addition approximation its exact signed correlation, the
absolute Walsh sums of a mask prefix prune its completions, and the proved
optimum of every suffix bounds the next longer search. Three-round
Speck32/64 has minimum linear trail weight 1:

.. doctest::

   >>> from claasp.primitives import Speck
   >>> result = Speck(number_of_rounds=3).analysis.find_optimal_trail(
   ...     kind="xor_linear", backend="dependency_free"
   ... )
   >>> (result.trail.total_weight, result.is_optimal)
   (1.0, True)
   >>> (hex(result.trail.input_pattern.value), hex(result.trail.output_pattern.value))
   ('0x804001', '0x2c102010')

Word-graph characteristics can also be enumerated with
``primitive.analysis.enumerate_xor_linear_trails(maximum_weight, solver=solver)``.
The default fixes the key value to zero and folds its dependent subgraph;
``nonzero_input="key"`` includes key-schedule masks instead. Results retain graph/realization identities, solver
version, signed component correlations, and proof-completeness metadata.
``require_complete()`` rejects a caller-limited enumeration. Characteristics
are not a sum over trails or a whole-primitive linear-hull claim.

.. doctest::

   >>> from claasp.primitives import ToySpeck
   >>> toy = ToySpeck()
   >>> toy.family_name
   'toy_speck'
   >>> hex(toy.evaluate(0x53, 0x1234))
   '0xe2'

Word-graph differential enumeration is available through
``primitive.analysis.enumerate_xor_differential_trails(maximum_weight,
solver=...)``. The default fixes key difference zero; choose
``nonzero_input="key"`` for related-key propagation. Supply ``fixed_weight``
instead of a maximum for an exact-weight search. Always call
``require_complete()`` before using an exhaustive count. Component-product
probabilities and bounded cluster sums are not experimental whole-primitive
probabilities.
