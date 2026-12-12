API reference
=============

Unit types
----------

.. autoclass:: claasp.unit_types.base.UnitType
   :members:

.. automodule:: claasp.unit_types
   :members:

Primitive graph
----------------

.. automodule:: claasp.graph
   :members:

Graph transformations
---------------------

.. automodule:: claasp.transformations
   :members:

Semantics and annotations
-------------------------

.. autoclass:: claasp.semantics.cryptanalysis.trails.TrailSearchMetadata

.. autoclass:: claasp.semantics.cryptanalysis.trails.TrailComponentTransition

.. autoclass:: claasp.semantics.cryptanalysis.trails.TrailRoundTransition

.. automodule:: claasp.semantics
   :members:
   :exclude-members: TrailComponentTransition,TrailRoundTransition,TrailSearchMetadata

.. automodule:: claasp.annotations
   :members:

Representations and drivers
---------------------------

.. automodule:: claasp.provenance
   :members:

.. automodule:: claasp.representations
   :members:

.. automodule:: claasp.drivers
   :members:

Weighted MaxSAT
~~~~~~~~~~~~~~~

Use :class:`~claasp.drivers.solvers.maxsat.MaxSATSolver` with a solver
binary and its command-line options. Its ``command`` and
``parse_dimacs_result`` methods support externally managed runs.
The writer and witness checker use the top-weight WCNF format.

.. automodule:: claasp.drivers.solvers.maxsat
   :members:

.. automodule:: claasp.representations.constraints.sat.weighted_dimacs
   :members:

Boundary encodings
------------------

.. automodule:: claasp.encoding
   :members:

Components
----------

.. automodule:: claasp.components
   :members:

Composite blocks
----------------

.. automodule:: claasp.composites
   :members:

Authoring utilities
-------------------

.. automodule:: claasp.utils
   :members:

Evaluation
----------

.. automodule:: claasp.representations.execution
   :members:

Analysis
--------

.. automodule:: claasp.analysis
   :members:
   :exclude-members: BitPattern,ModularAddXorLinearSemantics,ModularAddTransitionSemantics,SBoxTransitionSemantics,Trail,TrailKind,TrailRoundTransition,TrailSearchResult,TrailStep,Transition,TruncatedBit,TruncatedXorDifference,XorDifference,XorMask,propagate_two_word_speck_round,truncated_modular_add

.. automodule:: claasp.drivers.analysis
   :members:

Primitives
----------

.. automodule:: claasp.primitives
   :members:

Parameter catalogues
--------------------

.. automodule:: claasp.parameters
   :members:

Catalogue discovery
-------------------

.. automodule:: claasp.catalogue
   :members:

Presentation
------------

.. automodule:: claasp.presentation
   :members:

Constraint model provenance
---------------------------

.. automodule:: claasp.representations.constraints
   :members:

Polynomial models
-----------------

.. automodule:: claasp.representations.constraints.polynomial
   :members:

.. automodule:: claasp.representations.constraints.milp.monomial
   :members:

.. automodule:: claasp.drivers.algebra
   :members:

Boolean models
--------------

.. automodule:: claasp.representations.constraints.sat
   :members:

.. automodule:: claasp.representations.constraints.sat.exporters
   :members:
   :no-index:

.. automodule:: claasp.drivers.solvers
   :members:

SMT models
----------

.. automodule:: claasp.representations.constraints.smt
   :members:

MILP models
-----------

.. automodule:: claasp.representations.constraints.milp
   :members:

Quasidifferential semantics
---------------------------

.. automodule:: claasp.semantics.cryptanalysis.quasidifferential
   :members:

Circle-differential semantics
------------------------------

.. automodule:: claasp.semantics.cryptanalysis.circle_differential
   :members:

Circle-linear semantics
-----------------------

.. automodule:: claasp.semantics.cryptanalysis.bibrace
   :members:

.. automodule:: claasp.semantics.cryptanalysis.circle_linear
   :members:

Complete public namespace index
-------------------------------

Every module that explicitly declares the public API is listed below. This
index is generated from the same mechanical authority used by the public API
closure gate.

.. include:: public_api_namespaces.rst
