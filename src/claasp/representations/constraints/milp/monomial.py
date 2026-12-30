"""Compatibility imports for MILP monomial models."""

from claasp.representations.constraints.milp.components.monomial import (
    MonomialTransitionMILPModel as _MonomialTransitionMILPModel,
)
from claasp.representations.constraints.milp.lowering import (
    BooleanMonomialGraphMILPModel as _BooleanMonomialGraphMILPModel,
)
from claasp.representations.constraints.milp.trails import (
    MonomialTrailMILPModel as _MonomialTrailMILPModel,
)

BooleanMonomialGraphMILPModel = _BooleanMonomialGraphMILPModel
MonomialTransitionMILPModel = _MonomialTransitionMILPModel
MonomialTrailMILPModel = _MonomialTrailMILPModel
