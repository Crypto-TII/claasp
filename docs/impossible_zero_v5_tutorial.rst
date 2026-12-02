Impossible differentials and zero-correlation hulls in v5
==========================================================

This guide adapts the endpoint searches and miss-in-the-middle examples from
the earlier CLAASP impossible-differential tutorial. A *distinguisher* is an
input/output pair. A *trace* records forward and backward propagation at an
internal cut. These are separate result types in the v5 API.

Migration from the earlier tutorial
-----------------------------------

The former ``SatXorDifferentialModel`` trail search is available through
``primitive.analysis.find_one_xor_differential_trail``. The former
``MznImpossibleXorDifferentialModel`` endpoint search maps to
``find_impossible_differential`` or ``find_impossible_differentials`` for
concrete endpoints, and ``find_truncated_impossible_differentials`` for
deterministic 0/1/? propagation. The latter also replaces the old wordwise
search by passing ``representation="wordwise"``. Use
``find_impossible_differential_clusters`` to maximize certified unknown
positions across a bounded domain. Zero-correlation searches now use the
parallel ``find_zero_correlation_linear_hull`` and
``find_zero_correlation_linear_hulls`` methods.

The old hybrid CP example was specific to PRESENT. The exact-support methods
below accept any primitive whose graph components have supported SAT trail
relations. They raise for unsupported components instead of making a claim
about a partly modeled primitive.

For a fixed key, an impossible differential :math:`(\Delta_{in},\Delta_{out})`
has no plaintext pair with that input and output difference. A
zero-correlation linear hull :math:`(\Gamma_{in},\Gamma_{out})` has zero
correlation when all plaintexts are considered. The latter is a property of
the entire hull: the signed contributions of individual linear trails may
cancel. The v5 certificate below uses the sufficient condition that **no
nonzero-correlation linear trail exists** for any key mask.

Fixed endpoint proofs
---------------------

The exact-support SAT models return a completed proof object. ``verified``
is true only after UNSAT. A SAT witness is retained as a characteristic; for
linear analysis that witness does not establish a nonzero hull correlation.
Key differences are zero in the single-key differential query. Linear key
masks remain unrestricted, so a zero certificate covers every fixed key.

.. code-block:: python

   from claasp.primitives import Identity

   primitive = Identity(2)
   impossible = primitive.analysis.verify_impossible_differential(1, 2)
   zero_hull = primitive.analysis.verify_zero_correlation_linear_hull(1, 2)
   assert impossible.verified and zero_hull.verified
   impossible.to_terminal()
   zero_hull.to_plot(show=False)

The proof is over the declared component relations. Unsupported graph
operations fail when the exact-support model is built. Solver interruption or
an unknown status raises an error rather than producing a proof.

Bounded endpoint discovery
--------------------------

Discovery examines concrete nonzero endpoint pairs. Use candidate lists on
wide primitives to keep the search finite. ``complete`` means that every
pair in the selected candidate domain was examined; ``limit`` can stop the
search early. ``minimize_weight=True`` orders pairs by the sum of input and
output Hamming weights before returning the first verified pair.

.. code-block:: python

   pairs = primitive.analysis.find_impossible_differentials(limit=2)
   assert len(pairs.proofs) == 2 and not pairs.complete
   lightest = primitive.analysis.find_zero_correlation_linear_hull(
       minimize_weight=True
   )
   assert lightest.verified

The longest-round functions test published prefixes of a configured
primitive, from its full round count downwards. They never claim anything
about rounds beyond that primitive.

Forward and backward contradiction traces
-----------------------------------------

The existing deterministic truncated SAT composition supplies the
round-by-round differential trace. Its forward and backward middle states
must disagree at a known bit or word. The exact endpoint proof and the
truncated trace answer different questions: the exact model can prove a pair
impossible even when the deterministic truncated model finds no cut.

.. code-block:: python

   from claasp.primitives import ToySpeck

   toy = ToySpeck(2)
   proof = toy.analysis.verify_impossible_differential(1, 2)
   trace = toy.analysis.find_impossible_differential_trail(
       input_diff=1, output_diff=2
   )
   assert proof.verified and trace.boundary.is_impossible
   assert toy.analysis.find_differential_contradiction_point(1, 2) == (
       trace.middle_round, trace.boundary.contradictory_positions
   )
   trace.to_terminal()
   trace.to_plot(show=False)

For linear analysis, ``find_zero_correlation_linear_trail`` exhausts the
middle mask domain at each tested split. It records the complete sets of
forward and backward masks supported by nonzero-correlation partial trails.
Disjoint sets certify a zero hull. The result is a set-valued trace because
there is no complete connecting trail. ``maximum_middle_masks`` bounds the
work and rejects larger states before asserting a local contradiction.

.. code-block:: python

   linear_trace = toy.analysis.find_zero_correlation_linear_trail(1, 2)
   assert linear_trace.is_contradictory
   assert toy.analysis.find_linear_contradiction_point(1, 2) == 1
   linear_trace.to_terminal()

Truncated clusters and multidimensional masks
----------------------------------------------

``find_impossible_differential_clusters`` and
``find_zero_correlation_linear_clusters`` maximize the number of ``?`` bits
only within their declared finite domain. Every concrete expansion of a
returned cluster has been checked by the corresponding exact-support model.
For linear bases, each nonzero XOR combination is rechecked: separate zero
hulls alone do not establish that their span consists of zero hulls.

.. code-block:: python

   clusters = primitive.analysis.find_impossible_differential_clusters(limit=10)
   assert clusters.maximum_unknown_count == 1
   basis = primitive.analysis.find_multidimensional_zero_correlation_basis(
       ((1, 2), (3, 1))
   )
   assert basis.dimension == 2

The deterministic miss-in-the-middle construction follows Biham, Biryukov,
and Shamir, `Miss in the Middle Attacks on IDEA and Khufu
<https://doi.org/10.1007/3-540-48519-8_10>`_. The treatment of
zero-correlation hulls follows Bogdanov and Rijmen, `Linear Hulls with
Correlation Zero and Linear Cryptanalysis of Block Ciphers
<https://eprint.iacr.org/2011/123>`_. The wordwise truncated states used by
CLAASP's existing model follow Sun, Gérault, Wang, and Wang, `On the Usage
of Deterministic (Related-Key) Truncated Differentials and Multidimensional
Linear Approximations for SPN Ciphers
<https://doi.org/10.13154/tosc.v2020.i3.262-287>`_. These citations describe
the methods; the small Identity and ToySpeck values above are checked by
the v5 tests rather than reproduced from those papers.
