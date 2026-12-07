Impossible differentials and zero-correlation hulls: verification
=================================================================

Endpoint verification
---------------------

``verify_impossible_differential()`` and
``verify_zero_correlation_linear_hull()`` check specified endpoints against
the supported component relations. The result has ``verified=True`` after a
completed unsatisfiability check. Unsupported components and incomplete
solver outcomes prevent a proof.

For a single-key impossible differential, the key difference is zero.
The certificate excludes any plaintext pair with the specified differences.
In the linear query, key masks remain unrestricted. Excluding every
nonzero-correlation trail therefore proves zero correlation for each fixed
key. A satisfiable linear query supplies one supported trail. Other signed
trail contributions can still cancel in the full hull.

.. doctest::

   >>> from claasp.primitives import Identity
   >>> analysis = Identity(2).analysis
   >>> same_mask = analysis.verify_zero_correlation_linear_hull(1, 1)
   >>> same_mask.verified, same_mask.counterexample is not None
   (False, True)

Characteristic validation
-------------------------

The deterministic truncated differential decoder checks both partial
characteristics and reconstructs the contradictory middle boundary. The
wordwise decoder validates its own boundary representation. An exact
endpoint proof can also succeed for pairs where deterministic propagation
finds no contradiction.

The linear trace checks the forward and backward support of every middle
mask at the reported cut. Disjoint support proves there is no connecting
trail. For a cluster, every concrete expansion must pass the corresponding
endpoint check. For a multidimensional basis, the search checks every
nonzero XOR combination. A sample with zero matching pairs gives a
probability estimate and does not certify impossibility.

References
----------

The miss-in-the-middle construction follows Biham, Biryukov, and Shamir,
`Miss in the Middle Attacks on IDEA and Khufu
<https://doi.org/10.1007/3-540-48519-8_10>`_. For zero-correlation hulls, see
Bogdanov and Rijmen, `Linear Hulls with Correlation Zero and Linear
Cryptanalysis of Block Ciphers <https://eprint.iacr.org/2011/123>`_. For
deterministic wordwise truncated states, see Sun, Gérault, Wang, and Wang,
`On the Usage of Deterministic (Related-Key) Truncated Differentials and
Multidimensional Linear Approximations for SPN Ciphers
<https://doi.org/10.13154/tosc.v2020.i3.262-287>`_. The Identity and ToySpeck
examples are checked by the CLAASP tests.
