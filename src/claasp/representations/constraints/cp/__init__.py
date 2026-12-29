"""Public constraint-programming model representations."""

from claasp.representations.constraints.cp.components import (
    HybridImpossibleBoundaryCPModel,
    HybridImpossibleBoundaryResult,
    HybridSBoxCPModel,
    HybridXorCPModel,
    ModularAddBoomerangCPModel,
)
from claasp.representations.constraints.cp.lowering import BooleanMiniZincLowerer
from claasp.representations.constraints.cp.model import MiniZincModel

__all__ = [
    "ContinuousDifferentialCPModel",
    "BooleanMiniZincLowerer",
    "HybridImpossibleBoundaryCPModel",
    "HybridImpossibleBoundaryResult",
    "HybridSBoxCPModel",
    "HybridXorCPModel",
    "ImpossibleBoundaryCPModel",
    "MiniZincModel",
    "ModularAddBoomerangCPModel",
    "ModularAddBoomerangTrailCPModel",
    "ModularAddBoomerangTrailResult",
    "ModularAddBoomerangSplitCPModel",
    "ModularAddDeterministicTruncatedCPModel",
    "PresentKeyScheduleXorDifferentialTrail",
    "PresentProbabilisticKeyScheduleCPModel",
    "PresentHybridImpossibleCPModel",
    "ProbabilisticTruncatedModularAddCPModel",
    "SBoxBoomerangCPModel",
    "SBoxBoomerangTrailCPModel",
    "SBoxBoomerangTrailResult",
    "SBoxDifferenceCPModel",
    "SBoxXorDifferentialCPModel",
    "SpeckXorDifferentialCPModel",
    "SpeckARXWindowXorDifferentialCPModel",
    "SpeckContinuousHeuristicCPModel",
    "SpeckContinuousMaskOptimizationCPModel",
    "ContinuousMaskOptimizationResult",
    "SpeckProbabilisticTruncatedCPModel",
    "SpeckWindowedProbabilisticTruncatedCPModel",
    "TruncatedDifferentialLinearModularAddTransition",
    "TruncatedXorDifferentialLinearTrail",
    "WordTruncatedXorDifferentialLinearCPModel",
    "WordwiseDifferenceCPModel",
    "WordwiseDeterministicTruncatedCPModel",
    "WordwiseImpossibleCPModel",
    "WordDeterministicTruncatedCPModel",
    "WordDeterministicXorDifferentialLinearCPModel",
    "WordActiveSBoxesCPModel",
    "WordFixedActiveSBoxesCPModel",
    "WordXorDifferentialCPModel",
    "WordXorLinearCPModel",
    "WordImpossibleCPModel",
    "WordWindowedProbabilisticXorDifferentialLinearCPModel",
]


from claasp.representations.constraints.cp.continuous_differential import (
    ContinuousDifferentialCPModel,
)


def __getattr__(name: str):
    """Load trail models lazily to avoid representation import cycles."""

    if name == "SpeckXorDifferentialCPModel":
        from claasp.representations.constraints.cp.trails import SpeckXorDifferentialCPModel

        return SpeckXorDifferentialCPModel
    if name == "SpeckARXWindowXorDifferentialCPModel":
        from claasp.representations.constraints.cp.trails import (
            SpeckARXWindowXorDifferentialCPModel,
        )

        return SpeckARXWindowXorDifferentialCPModel
    if name in {
        "ImpossibleBoundaryCPModel",
        "ModularAddDeterministicTruncatedCPModel",
        "ModularAddBoomerangSplitCPModel",
        "ModularAddBoomerangTrailCPModel",
        "ModularAddBoomerangTrailResult",
        "SBoxDifferenceCPModel",
        "SBoxBoomerangCPModel",
        "SBoxBoomerangTrailCPModel",
        "SBoxBoomerangTrailResult",
        "ProbabilisticTruncatedModularAddCPModel",
        "PresentHybridImpossibleCPModel",
        "PresentKeyScheduleXorDifferentialTrail",
        "PresentProbabilisticKeyScheduleCPModel",
        "SpeckContinuousHeuristicCPModel",
        "SpeckContinuousMaskOptimizationCPModel",
        "ContinuousMaskOptimizationResult",
        "SpeckProbabilisticTruncatedCPModel",
        "SpeckWindowedProbabilisticTruncatedCPModel",
        "WordwiseDifferenceCPModel",
        "WordwiseDeterministicTruncatedCPModel",
        "WordwiseImpossibleCPModel",
        "WordDeterministicTruncatedCPModel",
        "WordDeterministicXorDifferentialLinearCPModel",
        "WordActiveSBoxesCPModel",
        "WordFixedActiveSBoxesCPModel",
        "WordXorDifferentialCPModel",
        "WordXorLinearCPModel",
        "WordImpossibleCPModel",
        "WordWindowedProbabilisticXorDifferentialLinearCPModel",
    }:
        from claasp.representations.constraints.cp import trails

        return getattr(trails, name)
    if name in {
        "TruncatedDifferentialLinearModularAddTransition",
        "TruncatedXorDifferentialLinearTrail",
        "WordTruncatedXorDifferentialLinearCPModel",
    }:
        from claasp.representations.constraints.cp import truncated_differential_linear

        return getattr(truncated_differential_linear, name)
    if name == "SBoxXorDifferentialCPModel":
        from claasp.representations.constraints.cp.components import (
            SBoxXorDifferentialCPModel,
        )

        return SBoxXorDifferentialCPModel
    raise AttributeError(name)
