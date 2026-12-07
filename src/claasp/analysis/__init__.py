"""Backend-independent analysis problems, constraints, and results."""

from claasp._catalogue_metadata import _entry
from claasp.analysis._circle_coordinates import CircleCoordinateGraph, circle_coordinate_graph
from claasp.analysis.advanced_trails import (
    CPCharacteristicResult,
    TruncatedPropagationResult,
    find_impossible_xor_differential,
    find_probabilistic_truncated_xor_differential,
    find_sbox_boomerang_transition,
    propagate_truncated_xor_difference,
)
from claasp.analysis.algebraic import BooleanAlgebraicEvidence, analyze_boolean_algebra
from claasp.analysis.avalanche import (
    AvalancheCriteriaResult,
    AvalancheResult,
    avalanche_probabilities,
)
from claasp.analysis.boolean_system import (
    BooleanSystemAnalysis,
    GroebnerResult,
    PolynomialConnectionGraph,
)
from claasp.analysis.boomerang import (
    BoomerangExperimentResult,
    run_speck32_boomerang_experiment,
)
from claasp.analysis.boomerang_search import (
    BoomerangAnalysis,
    BoomerangSearchResult,
    BoomerangSearchStatus,
)
from claasp.analysis.circle_component_trails import CircleComponentTrailSearchResult
from claasp.analysis.circle_differential import (
    CircleDifferentialAnalysis,
    CircleDifferentialProbability,
    CircleDifferentialTrail,
)
from claasp.analysis.circle_linear import (
    CircleApproximation,
    CircleCorrelationEstimate,
    CircleLinearAnalysis,
)
from claasp.analysis.circle_linear_trails import (
    CircleLinearRoundTransition,
    CircleLinearTrail,
    CircleLinearTrailModel,
    CircleLinearTrailSearchResult,
)
from claasp.analysis.circle_trail_search import CircleTrailSearchResult, find_circle_characteristic
from claasp.analysis.component_inspection import (
    ComponentAnalysis,
    ComponentPropertiesResult,
    ComponentTableResult,
)
from claasp.analysis.component_properties import (
    ComponentAnalysisProvenance,
    ComponentAnalysisResult,
    ComponentGroup,
    ComponentOccurrence,
    ComponentProperty,
    ComponentPropertyResult,
    ComponentSemanticKey,
    DiagnosticCode,
    PropertyClaim,
    PropertyDiagnostic,
    PropertyDomain,
    PropertyRequest,
    analyze_component_property,
    analyze_lookup_table,
    semantic_component_groups,
    semantic_component_key,
)
from claasp.analysis.composed import (
    XorDifferentialLinearExperimentResult,
    XorDifferentialLinearFixture,
    check_speck32_xor_differential_linear_fixture,
    run_chacha_xor_differential_linear_experiment,
    run_speck32_xor_differential_linear_experiment,
    speck32_xor_differential_linear_legacy_fixture,
)
from claasp.analysis.composed_search import (
    ImpossibleCandidate,
    ImpossibleSearchResult,
    XorDifferentialLinearSearchResult,
    find_optimal_xor_differential_linear_trail,
    search_impossible_differentials,
)
from claasp.analysis.constraints import (
    Constraints,
    Equal,
    FixedValue,
    HammingWeight,
    Nonzero,
    NotEqual,
)
from claasp.analysis.continuous_differential import (
    ContinuousCorrelationResult,
    ContinuousDifferentialAnalysis,
)
from claasp.analysis.continuous_diffusion import ContinuousDiffusionResult, continuous_diffusion
from claasp.analysis.cube import CubeSumResult, evaluate_cube_sum
from claasp.analysis.datasets import (
    AvalancheDataset,
    AvalancheSample,
    EvaluationDataset,
    EvaluationSample,
    generate_avalanche_dataset,
    generate_random_dataset,
)
from claasp.analysis.division_property import DivisionPropertyPathSearch
from claasp.analysis.facade import Analysis, AnalysisResult, TrailSearchBackend
from claasp.analysis.legacy_evidence import (
    LegacyBoundedXorDifferentialCluster,
    ublock_three_round_legacy_cluster,
)
from claasp.analysis.minimax_differential import (
    MinimaxDifferentialAnalysis,
    MinimaxDifferentialResult,
)
from claasp.analysis.monomial import (
    MonomialParityResult,
    MonomialTrail,
    MonomialTrailStep,
    MultiRoundMonomialTrail,
    PresentMonomialSemantics,
    PresentRoundMonomialSemantics,
    SolutionPoolMonomialParityResult,
    enumerate_optimal_monomial_parity,
    project_optimal_pool_monomial_parity,
)
from claasp.analysis.monomial_workflows import (
    AlgebraicDegreeResult,
    ANFResult,
    SuperpolyAnalysisResult,
    analyze_anf,
    find_algebraic_degree,
    recover_superpoly,
)
from claasp.analysis.neural import (
    NeuralDataset,
    NeuralExperiment,
    NeuralExperimentResult,
    NeuralTrainingDriver,
    black_box_dataset,
    component_output_dataset,
    round_component_ids,
    xor_differential_component_dataset,
    xor_differential_dataset,
)
from claasp.analysis.neural_distinguisher import NeuralAnalysisResult, NeuralRoundTestResult
from claasp.analysis.neural_experiments import (
    DatasetPartition,
    NeuralRun,
    NeuralRunProvenance,
    dataset_digest,
    deterministic_partition,
)
from claasp.analysis.neural_workflows import (
    AutoNDResult,
    NeuralDifferenceCandidate,
    NeuralDifferenceSearchResult,
    NeuralRoundTrainingResult,
    NeuralStagedTrainingResult,
    find_good_input_difference,
    run_autond,
    train_staged_neural_distinguisher,
)
from claasp.analysis.problem import AnalysisProblem, MinimizeWeight
from claasp.analysis.quasidifferential import (
    FixedKeyProbabilityResult,
    QuasidifferentialAnalysis,
    QuasidifferentialEnumeration,
    QuasidifferentialTrail,
)
from claasp.analysis.spn_structure import SpnStructure, SubstitutionBox, SubstitutionLayer
from claasp.analysis.statistical import (
    StatisticalCampaignResult,
    StatisticalRoundResult,
    StatisticalSuiteDriver,
    run_statistical_campaign,
)
from claasp.analysis.statistical_datasets import (
    StatisticalDataset,
    StatisticalDatasetManifest,
    StatisticalRecord,
    SuppliedStatisticalDataset,
    avalanche_statistical_dataset,
    cbc_dataset,
    correlation_dataset,
    high_density_dataset,
    low_density_dataset,
    random_statistical_dataset,
)
from claasp.analysis.statistical_results import (
    DieharderObservation,
    DieharderReport,
    NISTFinalReport,
    NISTSummaryRow,
    StatisticalAssessment,
    StatisticalTestRun,
)
from claasp.analysis.targets import AttackTarget
from claasp.analysis.truncated import (
    TruncatedBit,
    TruncatedXorDifference,
    propagate_two_word_speck_round,
    truncated_modular_add,
)
from claasp.analysis.two_subset import TwoSubsetDivisionProperty, two_subset_transition_table
from claasp.analysis.wordwise_activity import ActiveSBoxResult, WordwiseActivityAnalysis
from claasp.semantics.cryptanalysis import (
    BitPattern,
    ModularAddTransitionSemantics,
    ModularAddXorLinearSemantics,
    SBoxTransitionSemantics,
    Trail,
    TrailKind,
    TrailRoundTransition,
    TrailSearchResult,
    TrailStep,
    Transition,
    XorDifference,
    XorMask,
)


def __getattr__(name):
    if name in {"SpeckHybridXorDifferentialProblem", "HybridXorDifferentialResult"}:
        from claasp.analysis import hybrid

        return getattr(hybrid, name)
    raise AttributeError(name)


__all__ = [
    "CircleComponentTrailSearchResult",
    "SpnStructure",
    "SubstitutionBox",
    "SubstitutionLayer",
    "Constraints",
    "ActiveSBoxResult",
    "WordwiseActivityAnalysis",
    "MinimaxDifferentialAnalysis",
    "MinimaxDifferentialResult",
    "BoomerangAnalysis",
    "BoomerangSearchResult",
    "BoomerangSearchStatus",
    "ContinuousDifferentialAnalysis",
    "ContinuousCorrelationResult",
    "CircleDifferentialAnalysis",
    "CircleDifferentialProbability",
    "CircleDifferentialTrail",
    "CircleApproximation",
    "CircleCorrelationEstimate",
    "CircleLinearAnalysis",
    "CircleLinearTrailModel",
    "CircleLinearRoundTransition",
    "CircleLinearTrailSearchResult",
    "CircleTrailSearchResult",
    "CircleCoordinateGraph",
    "CircleLinearTrail",
    "QuasidifferentialAnalysis",
    "QuasidifferentialTrail",
    "QuasidifferentialEnumeration",
    "FixedKeyProbabilityResult",
    "DivisionPropertyPathSearch",
    "TwoSubsetDivisionProperty",
    "two_subset_transition_table",
    "ContinuousDiffusionResult",
    "continuous_diffusion",
    "Analysis",
    "ANFResult",
    "AlgebraicDegreeResult",
    "SuperpolyAnalysisResult",
    "analyze_anf",
    "find_algebraic_degree",
    "recover_superpoly",
    "ImpossibleCandidate",
    "ImpossibleSearchResult",
    "XorDifferentialLinearSearchResult",
    "search_impossible_differentials",
    "find_optimal_xor_differential_linear_trail",
    "AnalysisProblem",
    "AnalysisResult",
    "TrailSearchBackend",
    "AttackTarget",
    "AutoNDResult",
    "AvalancheDataset",
    "AvalancheCriteriaResult",
    "AvalancheResult",
    "AvalancheSample",
    "BitPattern",
    "BooleanAlgebraicEvidence",
    "BooleanSystemAnalysis",
    "GroebnerResult",
    "PolynomialConnectionGraph",
    "BoomerangExperimentResult",
    "CPCharacteristicResult",
    "ComponentAnalysis",
    "ComponentPropertiesResult",
    "ComponentTableResult",
    "ComponentAnalysisProvenance",
    "ComponentAnalysisResult",
    "ComponentGroup",
    "ComponentOccurrence",
    "ComponentProperty",
    "ComponentPropertyResult",
    "ComponentSemanticKey",
    "CubeSumResult",
    "DatasetPartition",
    "DiagnosticCode",
    "DieharderObservation",
    "DieharderReport",
    "XorDifferentialLinearExperimentResult",
    "XorDifferentialLinearFixture",
    "Equal",
    "EvaluationDataset",
    "EvaluationSample",
    "FixedValue",
    "HammingWeight",
    "HybridXorDifferentialResult",
    "LegacyBoundedXorDifferentialCluster",
    "MinimizeWeight",
    "ModularAddXorLinearSemantics",
    "ModularAddTransitionSemantics",
    "MonomialParityResult",
    "MonomialTrail",
    "MonomialTrailStep",
    "MultiRoundMonomialTrail",
    "NISTFinalReport",
    "NISTSummaryRow",
    "NeuralDataset",
    "NeuralAnalysisResult",
    "NeuralRoundTestResult",
    "NeuralDifferenceCandidate",
    "NeuralDifferenceSearchResult",
    "NeuralExperiment",
    "NeuralExperimentResult",
    "NeuralRun",
    "NeuralRunProvenance",
    "NeuralRoundTrainingResult",
    "NeuralStagedTrainingResult",
    "NeuralTrainingDriver",
    "Nonzero",
    "NotEqual",
    "PresentMonomialSemantics",
    "PresentRoundMonomialSemantics",
    "SolutionPoolMonomialParityResult",
    "PropertyClaim",
    "PropertyDiagnostic",
    "PropertyDomain",
    "PropertyRequest",
    "SBoxTransitionSemantics",
    "SpeckHybridXorDifferentialProblem",
    "StatisticalAssessment",
    "StatisticalCampaignResult",
    "StatisticalDataset",
    "SuppliedStatisticalDataset",
    "StatisticalDatasetManifest",
    "StatisticalRecord",
    "StatisticalRoundResult",
    "StatisticalSuiteDriver",
    "StatisticalTestRun",
    "Trail",
    "TrailKind",
    "TrailRoundTransition",
    "TrailSearchResult",
    "TrailStep",
    "Transition",
    "TruncatedBit",
    "TruncatedPropagationResult",
    "TruncatedXorDifference",
    "XorDifference",
    "XorMask",
    "analyze_boolean_algebra",
    "analyze_component_property",
    "analyze_lookup_table",
    "avalanche_probabilities",
    "avalanche_statistical_dataset",
    "black_box_dataset",
    "cbc_dataset",
    "check_speck32_xor_differential_linear_fixture",
    "component_output_dataset",
    "correlation_dataset",
    "dataset_digest",
    "deterministic_partition",
    "enumerate_optimal_monomial_parity",
    "evaluate_cube_sum",
    "project_optimal_pool_monomial_parity",
    "generate_avalanche_dataset",
    "generate_random_dataset",
    "find_good_input_difference",
    "find_circle_characteristic",
    "circle_coordinate_graph",
    "find_impossible_xor_differential",
    "find_probabilistic_truncated_xor_differential",
    "find_sbox_boomerang_transition",
    "high_density_dataset",
    "low_density_dataset",
    "random_statistical_dataset",
    "run_statistical_campaign",
    "propagate_two_word_speck_round",
    "propagate_truncated_xor_difference",
    "round_component_ids",
    "run_chacha_xor_differential_linear_experiment",
    "run_autond",
    "run_speck32_boomerang_experiment",
    "run_speck32_xor_differential_linear_experiment",
    "semantic_component_groups",
    "semantic_component_key",
    "speck32_xor_differential_linear_legacy_fixture",
    "train_staged_neural_distinguisher",
    "truncated_modular_add",
    "ublock_three_round_legacy_cluster",
    "xor_differential_component_dataset",
    "xor_differential_dataset",
]


__catalogue__ = (
    _entry(
        "representation",
        analyze_component_property,
        name="component_properties",
        kind="analysis",
        components=(
            "BinaryAffineMap",
            "BitVectorSBox",
            "BitwiseAnd",
            "BitwiseNot",
            "BitwiseOr",
            "FeedbackRegister",
            "LinearMap",
            "ModularAdd",
            "Permutation",
            "Rotate",
            "SBox",
            "Shift",
            "Xor",
        ),
        domains=("BinaryExtensionField", "Bit", "PrimeField", "Word"),
        drivers=("component_bounded", "component_minizinc"),
        scope="component",
    ),
)
