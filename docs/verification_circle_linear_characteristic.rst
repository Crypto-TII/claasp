Circle-linear characteristic validation
=======================================

``CircleLinearTrailModel`` currently uses the ``perfect_subgroup_spn`` backend.
It validates the required S-box subgroup and diffusion structure when the
model is built. ``trail(output_code)`` reconstructs the canonical compatible
mask sequence, derives each round contribution and intersects its affine key
conditions. This is restricted canonical-trail reconstruction; it is not a
the direct component solver interface.

.. doctest::

   >>> from claasp.primitives import Craft
   >>> model = Craft(number_of_rounds=8).circle_linear_trail_model()
   >>> result = model.search()
   >>> trail = result.representative
   >>> model.trail(trail.output_code) == trail
   True
   >>> model.backend, result.scope
   ('perfect_subgroup_spn', 'four-element perfect subgroup')
   >>> trail.conditions.contains(0)
   True
   >>> abs(trail.contribution(0))
   Fraction(1, 256)

The retained round contributions can be multiplied for a concrete key,
including their signs and zero contributions outside their local key classes:

.. doctest::

   >>> from fractions import Fraction
   >>> product = Fraction(1)
   >>> for step in trail.round_transitions:
   ...     product *= step.sbox_sign * step.affine.coefficient(0)
   >>> product == trail.contribution(0)
   True

These operations validate or reconstruct the selected subgroup characteristic.
They do not prove a lower bound on the actual endpoint correlation. See
:doc:`basic_circle_linear_correlations` for exact and sampled endpoint evaluation.

Direct component solver witnesses
----------------------------------

``CircleLinearSATModel`` retains the complete original-component relations.
``decode_characteristic(assignment)`` checks the Boolean constraints and then
independently recomputes each signed circle correlation from the complete
component function. ``check_characteristic(witness)`` repeats this check on the
retained assignment and verifies the decoded patterns and coefficients.

.. doctest::

   >>> from claasp.primitives import BitVectorSBox
   >>> from claasp.representations.constraints.sat import CircleLinearSATModel
   >>> from claasp.drivers.solvers import KissatSolver
   >>> direct_model = CircleLinearSATModel(BitVectorSBox(2, (0, 1, 3, 2)), input_name="input")
   >>> solved = KissatSolver().solve(direct_model.cnf_formula())
   >>> witness = direct_model.decode_characteristic(solved.assignment)
   >>> direct_model.check_characteristic(witness)
   True

The witness uses internal coordinate labels; a search result reports original
packed differences and character masks. Validation certifies the local
component product. Endpoint correlation evaluation uses the original primitive.
