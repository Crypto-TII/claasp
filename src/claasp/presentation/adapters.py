"""Adapters from typed analysis results to immutable presentation sections.

Adapters only read their inputs. They never execute a primitive, solver,
statistical tool, or machine-learning framework.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from math import isinf

from claasp.analysis.avalanche import AvalancheCriteriaResult, AvalancheResult
from claasp.analysis.component_inspection import ComponentPropertiesResult, ComponentTableResult
from claasp.analysis.component_properties import (
    ComponentAnalysisResult,
    ComponentPropertyResult,
    PropertyClaim,
)
from claasp.analysis.continuous_diffusion import ContinuousDiffusionResult
from claasp.analysis.neural import NeuralExperimentResult
from claasp.analysis.neural_distinguisher import NeuralAnalysisResult
from claasp.analysis.neural_experiments import NeuralRun
from claasp.analysis.neural_workflows import (
    NeuralDifferenceSearchResult,
    NeuralStagedTrainingResult,
)
from claasp.analysis.statistical_results import (
    DieharderReport,
    NISTFinalReport,
    StatisticalTestRun,
)
from claasp.annotations import ExecutionTrace
from claasp.catalogue.records import (
    AnalysisRecord,
    ComponentRecord,
    DriverRecord,
    PrimitiveRecord,
    RepresentationRecord,
)
from claasp.presentation.contracts import (
    Applicability,
    Citation,
    DiagnosticCode,
    EvidenceClass,
    PresentationDiagnostic,
    PresentationEvidence,
)
from claasp.presentation.formatting import FormatSpec, ValueKind
from claasp.presentation.model import (
    Alignment,
    ReportSection,
    Table,
    TableCell,
    TableColumn,
    TableRow,
)
from claasp.representations.constraints import ConstraintReferenceStatus
from claasp.semantics.cryptanalysis import BitPattern, Trail, TrailSearchResult
from claasp.semantics.cryptanalysis.continuous import ContinuousHeuristicResult


@dataclass(frozen=True, slots=True)
class AdaptationResult:
    """A section or a typed reason why adaptation was unsupported.

    EXAMPLES::

        >>> from dataclasses import fields
        >>> (AdaptationResult.__dataclass_params__.frozen, tuple(field.name for field in fields(AdaptationResult)))
        (True, ('section', 'diagnostic'))
    """

    section: ReportSection | None = None
    diagnostic: PresentationDiagnostic | None = None

    def __post_init__(self) -> None:
        if (self.section is None) == (self.diagnostic is None):
            raise ValueError("adaptation returns exactly one of section or diagnostic")


def _text(value: object, evidence: PresentationEvidence | None = None) -> TableCell:
    return TableCell(_canonical(value), FormatSpec(ValueKind.TEXT), evidence)


def _integer(value: int, evidence: PresentationEvidence | None = None) -> TableCell:
    return TableCell(value, FormatSpec(ValueKind.INTEGER), evidence)


def _number(
    value: float, kind: ValueKind, evidence: PresentationEvidence | None = None
) -> TableCell:
    return TableCell(value, FormatSpec(kind), evidence)


def _canonical(value: object) -> str:
    if value is None:
        return "—"
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        if isinstance(value, float) and isinf(value):
            return "infinity" if value > 0 else "-infinity"
        return str(value)
    if isinstance(value, dict) or hasattr(value, "items"):
        return (
            "{"
            + ", ".join(
                f"{key}: {_canonical(item)}"
                for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
            )
            + "}"
        )
    if isinstance(value, (tuple, list)):
        return "[" + ", ".join(_canonical(item) for item in value) + "]"
    if isinstance(value, (set, frozenset)):
        return "{" + ", ".join(sorted(_canonical(item) for item in value)) + "}"
    raise TypeError(f"unsupported presentation value {type(value).__name__}")


def _bit_pattern(pattern: BitPattern, value_format="hex") -> str:
    from claasp.presentation._trail_values import _format_trail_value

    return _format_trail_value(
        pattern.value, pattern.width, value_format=value_format, pad_hex=True
    )


def _ratio(numerator: int, denominator: int) -> str:
    reduced = Fraction(numerator, denominator)
    return f"{reduced.numerator}/{reduced.denominator}"


def _property_evidence(result: ComponentPropertyResult) -> PresentationEvidence:
    mapping = {
        PropertyClaim.EXACT: (EvidenceClass.EXACT, None),
        PropertyClaim.PROVED_LOWER_BOUND: (EvidenceClass.PROVED_BOUND, "lower"),
        PropertyClaim.PROVED_UPPER_BOUND: (EvidenceClass.PROVED_BOUND, "upper"),
        PropertyClaim.EMPIRICAL: (EvidenceClass.EMPIRICAL, None),
    }
    if result.claim is PropertyClaim.UNAVAILABLE:
        assert result.diagnostic is not None
        inapplicable = result.diagnostic.code.value == "inapplicable_domain"
        diagnostic = PresentationDiagnostic(
            DiagnosticCode.INAPPLICABLE if inapplicable else DiagnosticCode.MISSING_EVIDENCE,
            result.diagnostic.message,
            (("analysis_code", result.diagnostic.code.value),),
        )
        return PresentationEvidence(
            EvidenceClass.UNAVAILABLE,
            Applicability.INAPPLICABLE if inapplicable else Applicability.UNKNOWN,
            complete=result.complete,
            diagnostic=diagnostic,
        )
    classification, direction = mapping[result.claim]
    return PresentationEvidence(classification, complete=result.complete, bound_direction=direction)


def trail_section(
    result: Trail | TrailSearchResult,
    *,
    details: bool = False,
    value_format="hex",
    kind_label=None,
    component_boundaries=False,
) -> ReportSection:
    """Present round boundaries by default, or complete component evidence.

    EXAMPLES::

        >>> try:
        ...     trail_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    from claasp.presentation._trail_values import _validate_value_format

    _validate_value_format(value_format)
    if not details:
        section = _trail_overview_section(
            result, value_format=value_format, component_boundaries=component_boundaries
        )
        if kind_label is not None:
            from dataclasses import replace

            section = replace(section, title=kind_label)
        return section

    trail = result.trail if isinstance(result, TrailSearchResult) else result
    constraint_models = result.constraint_models if isinstance(result, TrailSearchResult) else ()
    references = {
        component_id: application.model.compact_reference
        for application in constraint_models
        for component_id in application.component_ids
    }
    show_references = bool(constraint_models)
    summary_rows = [
        TableRow((_text("kind"), _text(kind_label or trail.kind.value))),
        TableRow((_text("input"), _text(_bit_pattern(trail.input_pattern, value_format)))),
        TableRow((_text("output"), _text(_bit_pattern(trail.output_pattern, value_format)))),
        TableRow((_text("total weight"), _number(trail.total_weight, ValueKind.WEIGHT))),
    ]
    if isinstance(result, TrailSearchResult):
        evidence = PresentationEvidence(
            EvidenceClass.EXACT if result.is_optimal else EvidenceClass.PROVED_BOUND,
            complete=result.is_optimal,
            bound_direction=None if result.is_optimal else "lower",
        )
        summary_rows.extend(
            (
                TableRow(
                    (_text("lower bound"), _number(result.lower_bound, ValueKind.WEIGHT, evidence))
                ),
                TableRow(
                    (
                        _text("optimality"),
                        _text("proved optimal" if result.is_optimal else "not proved"),
                    )
                ),
                TableRow((_text("search method"), _text(result.metadata.technique))),
                TableRow((_text("solver"), _text(result.metadata.solver or "not used"))),
                TableRow(
                    (
                        _text("runtime"),
                        _text(
                            "not reported"
                            if result.metadata.runtime_seconds is None
                            else f"{result.metadata.runtime_seconds:.6f} seconds"
                        ),
                    )
                ),
                TableRow(
                    (
                        _text("peak memory"),
                        _text(
                            "not reported"
                            if result.metadata.peak_memory_bytes is None
                            else f"{result.metadata.peak_memory_bytes} bytes"
                        ),
                    )
                ),
            )
        )
        if result.metadata.solver_version is not None:
            summary_rows.insert(
                -2,
                TableRow((_text("solver version"), _text(result.metadata.solver_version))),
            )
    summary = Table(
        (TableColumn("field", "Field"), TableColumn("value", "Value", Alignment.RIGHT)),
        tuple(summary_rows),
        "Trail summary",
    )
    if isinstance(result, TrailSearchResult) and result.component_transitions:
        transition_rows = tuple(
            TableRow(
                (
                    _integer(component.round_number),
                    _text(component.component),
                    _text(
                        "—"
                        if component.input_pattern is None
                        else _bit_pattern(component.input_pattern, value_format)
                    ),
                    _text(_bit_pattern(component.output_pattern, value_format)),
                    _text(
                        "1/1"
                        if component.local_transition is None
                        else _ratio(
                            component.local_transition.numerator,
                            component.local_transition.denominator,
                        )
                    ),
                    _integer(
                        1 if component.local_transition is None else component.local_transition.sign
                    ),
                    _number(component.weight, ValueKind.WEIGHT),
                    _text(component.component_id),
                    *(
                        (_text(references.get(component.component_id, "not recorded")),)
                        if show_references
                        else ()
                    ),
                )
            )
            for component in result.component_transitions
        )
    else:
        transition_rows = tuple(
            TableRow(
                (
                    _text("—"),
                    _text(step.transition.kind.value),
                    _text(_bit_pattern(step.transition.input_pattern, value_format)),
                    _text(_bit_pattern(step.transition.output_pattern, value_format)),
                    _text(_ratio(step.transition.numerator, step.transition.denominator)),
                    _integer(step.transition.sign),
                    _number(step.transition.weight, ValueKind.WEIGHT),
                    _text(step.component_id),
                    *(
                        (_text(references.get(step.component_id, "not recorded")),)
                        if show_references
                        else ()
                    ),
                )
            )
            for step in trail.steps
        )
    steps = Table(
        (
            TableColumn("round", "Round", Alignment.RIGHT),
            TableColumn("component", "Component"),
            TableColumn("input", "Input"),
            TableColumn("output", "Output"),
            TableColumn("ratio", "Exact ratio", Alignment.RIGHT),
            TableColumn("sign", "Sign", Alignment.RIGHT),
            TableColumn("weight", "Weight", Alignment.RIGHT),
            TableColumn("component_id", "Component ID"),
        )
        + (
            (TableColumn("constraint_reference", "Constraint model reference"),)
            if show_references
            else ()
        ),
        transition_rows,
        "Component transitions",
    )
    citation_values = {
        (model.reference_identifier, model.reference_title, model.source_locator): Citation(
            model.reference_identifier, model.reference_title, model.source_locator
        )
        for model in dict.fromkeys(application.model for application in constraint_models)
        if model.reference_status is ConstraintReferenceStatus.VERIFIED
        and model.reference_identifier is not None
        and model.reference_title is not None
    }
    return ReportSection(
        "Trail",
        tables=(summary, steps, *_named_inputs(result, value_format=value_format)),
        citations=tuple(citation_values.values()),
    )


def _trail_overview_section(
    result: Trail | TrailSearchResult, *, value_format="hex", component_boundaries=False
) -> ReportSection:
    trail = result.trail if isinstance(result, TrailSearchResult) else result
    is_differential = trail.kind.value == "xor_differential"
    quantity = "probability" if is_differential else "correlation"
    pattern = "Difference" if is_differential else "Mask"
    rows = [
        TableRow(
            (
                _text("input"),
                _text(_bit_pattern(trail.input_pattern, value_format)),
                _text("1/1"),
                _text("1/1"),
            )
        )
    ]
    cumulative = Fraction(1)
    cumulative_sign = 1
    round_transitions = result.round_transitions if isinstance(result, TrailSearchResult) else ()
    if component_boundaries and isinstance(result, TrailSearchResult):
        for component in result.component_transitions:
            local = component.local_transition
            if local is None:
                continue
            relative = Fraction(local.numerator, local.denominator)
            cumulative *= relative
            cumulative_sign *= local.sign
            relative_text = _ratio(relative.numerator, relative.denominator)
            cumulative_text = _ratio(cumulative.numerator, cumulative.denominator)
            if not is_differential and local.sign < 0:
                relative_text = "-" + relative_text
            if not is_differential and cumulative_sign < 0:
                cumulative_text = "-" + cumulative_text
            rows.append(
                TableRow(
                    (
                        _text(component.component_id),
                        _text(_bit_pattern(component.output_pattern, value_format)),
                        _text(relative_text),
                        _text(cumulative_text),
                    )
                )
            )
    elif round_transitions:
        for transition in round_transitions:
            relative = Fraction(transition.numerator, transition.denominator)
            cumulative *= relative
            cumulative_sign *= transition.sign
            relative_text = _ratio(relative.numerator, relative.denominator)
            cumulative_text = _ratio(cumulative.numerator, cumulative.denominator)
            if not is_differential and transition.sign < 0:
                relative_text = "-" + relative_text
            if not is_differential and cumulative_sign < 0:
                cumulative_text = "-" + cumulative_text
            rows.append(
                TableRow(
                    (
                        _integer(transition.round_number + 1),
                        _text(_bit_pattern(transition.output_pattern, value_format)),
                        _text(relative_text),
                        _text(cumulative_text),
                    )
                )
            )
    else:
        for step in trail.steps:
            cumulative *= Fraction(step.transition.numerator, step.transition.denominator)
        rows.append(
            TableRow(
                (
                    _text("output"),
                    _text(_bit_pattern(trail.output_pattern, value_format)),
                    _text(_ratio(cumulative.numerator, cumulative.denominator)),
                    _text(_ratio(cumulative.numerator, cumulative.denominator)),
                )
            )
        )
    notes = [f"Total weight: {trail.total_weight:g}."]
    if isinstance(result, TrailSearchResult):
        notes.insert(0, "Proved optimal." if result.is_optimal else "Optimality not proved.")
    from claasp.presentation._trail import round_table

    table = round_table(
        rows,
        pattern=pattern,
        quantity=quantity,
        notes=notes,
        boundary_label="Component / structural map" if component_boundaries else "Round",
    )
    return ReportSection("Trail", tables=(table, *_named_inputs(result, value_format=value_format)))


def trace_section(trace: ExecutionTrace) -> ReportSection:
    """Present an execution trace in its annotation order.

    EXAMPLES::

        >>> try:
        ...     trace_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    rows = tuple(
        TableRow(
            (
                _integer(index),
                _text(entry.role.value),
                _text(_canonical(entry.value)),
                _text(entry.source_id),
            )
        )
        for index, entry in enumerate(trace.annotation.entries)
    )
    table = Table(
        (
            TableColumn("order", "Order", Alignment.RIGHT),
            TableColumn("role", "Role"),
            TableColumn("value", "Value"),
            TableColumn("component", "Component"),
        ),
        rows,
        "Concrete trace",
        (f"Realization: {trace.annotation.realization_identity}",),
    )
    return ReportSection("Execution trace", tables=(table,))


def component_property_section(
    results: tuple[ComponentPropertyResult, ...] | list[ComponentPropertyResult],
    *,
    details: bool = True,
    component=None,
) -> ReportSection:
    """Present component properties in caller-supplied semantic order.

    Use ``details=False`` for a compact table after selecting one component;
    the default retains component identities, graph references and methods.
    ``component`` supplies dimensions and field semantics for domain labels;
    without it the label describes the mathematical space without dimensions.

    EXAMPLES::

        >>> try:
        ...     component_property_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    rows = []
    for result in results:
        evidence = _property_evidence(result)
        value = (
            TableCell(evidence=evidence) if result.value is None else _text(result.value, evidence)
        )
        rows.append(
            TableRow(
                (
                    _text(result.provenance.semantic_identity),
                    _text(result.request.property.value),
                    _text(
                        _component_domain_description(
                            result.request.domain, component, details=details
                        )
                    ),
                    value,
                    _text(evidence.classification.value),
                    _text(evidence.applicability.value),
                    _text(result.provenance.analysis_method),
                    _text(result.provenance.graph_locations),
                )
            )
        )
    table = Table(
        (
            TableColumn("component", "Semantic component"),
            TableColumn("property", "Property"),
            TableColumn("domain", "Domain"),
            TableColumn("value", "Value", Alignment.RIGHT),
            TableColumn("evidence", "Evidence"),
            TableColumn("applicability", "Applicability"),
            TableColumn("method", "Method"),
            TableColumn("references", "Graph locations (evidence)"),
        ),
        tuple(rows),
        "Component properties",
    )
    if not details:
        columns = (1, 2, 3, 4)
        table = Table(
            tuple(
                TableColumn("domain", "Domain") if index == 2 else table.columns[index]
                for index in columns
            ),
            tuple(TableRow(tuple(row.cells[index] for index in columns)) for row in table.rows),
            table.title,
        )
    return ReportSection("Component properties", tables=(table,))


def _continuous_diffusion_section(
    result: ContinuousDiffusionResult, *, details: bool = False
) -> ReportSection:
    metadata = Table(
        (TableColumn("setting", "Setting"), TableColumn("value", "Value")),
        tuple(
            TableRow((_text(key), _text(str(value))))
            for key, value in (
                ("primitive", result.primitive_family),
                ("input", result.input_name),
                ("samples", len(result.samples[0])),
                ("seed", result.seed),
                ("lambda", result.lambda_value),
                ("decimal precision", result.precision),
                ("sampling", result.method),
                ("sampling engine", result.sampling_engine),
                ("claim", result.claim_kind),
            )
        ),
    )
    empirical = PresentationEvidence(EvidenceClass.EMPIRICAL, complete=False)
    table = Table(
        (TableColumn("round", "Round"), TableColumn("caf", "CAF")),
        tuple(
            TableRow((_integer(number), _text(f"{value:.6g}", empirical)))
            for number, value in zip(result.round_numbers, result.factors, strict=True)
        ),
    )
    tables = [metadata, table]
    if details:
        if not result.vectors:
            raise ValueError("per-output CAF vectors are not available for this result")
        for number, vector in zip(result.round_numbers, result.vectors, strict=True):
            tables.append(
                Table(
                    (
                        TableColumn("bit", "Output bit (MSB first)"),
                        TableColumn("contribution", "Mean signed distance"),
                    ),
                    tuple(
                        TableRow((_integer(bit), _text(f"{value:.6g}", empirical)))
                        for bit, value in enumerate(vector)
                    ),
                    f"CAF contributions — round {number}",
                )
            )
    return ReportSection("Continuous diffusion — continuous avalanche factor", tables=tuple(tables))


def _avalanche_criteria_section(result: AvalancheCriteriaResult) -> ReportSection:
    """Adapt precomputed criterion decisions without running an analysis."""
    columns = (
        ("round", "Round"),
        ("full_diffusion", "Full diffusion"),
        ("avalanche", "Avalanche"),
        ("strict_avalanche", "Strict avalanche"),
    )
    table = Table(
        tuple(TableColumn(key, title) for key, title in columns),
        tuple(
            TableRow(
                tuple(_text("unknown" if row[key] is None else str(row[key])) for key, _ in columns)
            )
            for row in result
        ),
    )
    return ReportSection("Avalanche criteria", tables=(table,))


def avalanche_section(
    result: AvalancheResult, *, details: bool = False, metric: str | None = None
) -> ReportSection:
    """Present empirical round statistics and, optionally, bit matrices.

    EXAMPLES::

        >>> from claasp.analysis.avalanche import AvalancheCriteriaResult, AvalancheResult
        >>> result = AvalancheResult("demo", "plaintext", 2, 9, ((0.5,),))
        >>> len(avalanche_section(result).tables), len(avalanche_section(result, details=True).tables)
        (2, 3)
    """
    from claasp.analysis.avalanche import (
        _comparison_count,
        _metric_matrix,
        _report_bounds,
        _report_label,
        _report_status,
        _round_data,
        _round_statistics,
        _validate_metric,
    )

    selected = _validate_metric(result.metric if metric is None else metric)
    lower, upper = _report_bounds(result, selected)
    empirical = PresentationEvidence(EvidenceClass.EMPIRICAL, complete=False)
    final_round = str(result.round_numbers[-1]) if result.round_numbers else "unknown"
    summary = Table(
        (TableColumn("field", "Field"), TableColumn("value", "Value", Alignment.RIGHT)),
        (
            TableRow((_text("primitive"), _text(result.primitive_family))),
            TableRow((_text("input"), _text(result.input_name))),
            TableRow((_text("samples"), _integer(result.sample_count, empirical))),
            TableRow((_text("seed"), _integer(result.seed, empirical))),
            TableRow((_text("method"), _text(f"avalanche_{selected}", empirical))),
            TableRow((_text("evaluation method"), _text(result.method, empirical))),
            TableRow((_text("final round"), _text(final_round))),
            TableRow(
                (
                    _text(f"maximum SAC bias (final round {final_round})"),
                    _number(result.maximum_sac_bias, ValueKind.PROBABILITY, empirical),
                )
            ),
            TableRow(
                (
                    _text("report check"),
                    _text(
                        f"all pairs in [{lower:.6g}, {upper:.6g}]",
                        empirical,
                    ),
                )
            ),
            *(
                (
                    TableRow(
                        (
                            _text("fixed tolerance"),
                            _number(result.threshold, ValueKind.PROBABILITY, empirical),
                        )
                    ),
                )
                if result.threshold is not None
                else (
                    TableRow(
                        (
                            _text("check method"),
                            _text(
                                "observed dependence"
                                if selected == "dependence"
                                else "Hoeffding + union bound"
                            ),
                        )
                    ),
                    *(
                        ()
                        if selected == "dependence"
                        else (
                            TableRow(
                                (
                                    _text("simultaneous confidence"),
                                    _text(f"{result.confidence:.1%}"),
                                )
                            ),
                            TableRow(
                                (
                                    _text("comparison scope"),
                                    _text(
                                        f"{_comparison_count(result)} pairs across all retained rounds"
                                    ),
                                )
                            ),
                            TableRow(
                                (_text("interpretation"), _text("consistent is not proof of SAC"))
                            ),
                        )
                    ),
                )
            ),
            *(
                (
                    TableRow(
                        (
                            _text("positions"),
                            _text("(input bit, output bit), MSB first; first 8 ties shown"),
                        )
                    ),
                )
                if details
                else ()
            ),
        ),
        "Avalanche summary",
    )

    def positions_text(positions):
        text = ", ".join(f"({i},{o})" for i, o in positions[:8])
        return text + (f" ... (+{len(positions) - 8})" if len(positions) > 8 else "")

    statistics = Table(
        tuple(
            TableColumn(key, label)
            for key, label in (
                ("round", "Round"),
                ("minimum", "Min"),
                *((("min_positions", "Min positions"),) if details else ()),
                ("maximum", "Max"),
                *((("max_positions", "Max positions"),) if details else ()),
                ("average", "Average"),
                ("criterion", _report_label(result, selected)),
            )
        ),
        tuple(
            TableRow(
                (
                    _text(str(item.number) if item.number is not None else "unknown"),
                    _number(item.minimum, ValueKind.PROBABILITY, empirical),
                    *((_text(positions_text(item.minimum_positions)),) if details else ()),
                    _number(item.maximum, ValueKind.PROBABILITY, empirical),
                    *((_text(positions_text(item.maximum_positions)),) if details else ()),
                    _number(item.average, ValueKind.PROBABILITY, empirical),
                    _text(_report_status(result, selected, item.satisfied), empirical),
                )
            )
            for item in _round_statistics(result, selected)
        ),
        f"Round statistics — avalanche {selected}",
    )
    matrices = []
    if details:
        for number, probabilities in _round_data(result):
            matrix = _metric_matrix(probabilities, selected)
            matrices.append(
                Table(
                    (TableColumn("input_bit", "Input bit", Alignment.RIGHT),)
                    + tuple(
                        TableColumn(f"output_{index}", f"Output {index}", Alignment.RIGHT)
                        for index in range(len(matrix[0]))
                    ),
                    tuple(
                        TableRow(
                            (_integer(index),)
                            + tuple(
                                _number(value, ValueKind.PROBABILITY, empirical) for value in row
                            )
                        )
                        for index, row in enumerate(matrix)
                    ),
                    f"Empirical avalanche {selected} — round {number if number is not None else 'unknown'}",
                )
            )
    return ReportSection("Avalanche", tables=(summary, statistics, *matrices))


def _statistical_payload(result):
    return result.report if isinstance(result, StatisticalTestRun) else result


def dieharder_section(
    result: DieharderReport | StatisticalTestRun[DieharderReport],
) -> ReportSection:
    """Present every Dieharder observation and preserve run provenance.

    EXAMPLES::

        >>> try:
        ...     dieharder_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    report = _statistical_payload(result)
    empirical = PresentationEvidence(EvidenceClass.EMPIRICAL, complete=True)
    rows = tuple(
        TableRow(
            (
                _integer(item.test_id),
                _text(item.test_name),
                _integer(item.ntuple),
                _integer(item.test_samples),
                _integer(item.pvalue_samples),
                _number(item.p_value, ValueKind.PROBABILITY, empirical),
                _text(item.assessment.value, empirical),
            )
        )
        for item in report.observations
    )
    notes = ()
    if isinstance(result, StatisticalTestRun):
        notes = (
            f"dataset sha256: {result.dataset_sha256}",
            f"suite: {result.suite} {result.suite_version}",
            "command: " + " ".join(result.command),
            f"runtime seconds: {result.runtime_seconds:.6g}",
        )
    table = Table(
        (
            TableColumn("id", "ID", Alignment.RIGHT),
            TableColumn("test", "Test"),
            TableColumn("ntuple", "Ntuple", Alignment.RIGHT),
            TableColumn("samples", "Test samples", Alignment.RIGHT),
            TableColumn("p_samples", "P-value samples", Alignment.RIGHT),
            TableColumn("p_value", "P-value", Alignment.RIGHT),
            TableColumn("assessment", "Assessment"),
        ),
        rows,
        "Dieharder observations",
        notes,
    )
    return ReportSection("Dieharder", tables=(table,))


def nist_section(result: NISTFinalReport | StatisticalTestRun[NISTFinalReport]) -> ReportSection:
    """Present every NIST STS row, including unavailable tests.

    EXAMPLES::

        >>> try:
        ...     nist_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    report = _statistical_payload(result)
    rows = []
    for index, item in enumerate(report.rows, 1):
        if item.uniformity_p_value is None or item.total_sequences == 0:
            diagnostic = PresentationDiagnostic(
                DiagnosticCode.MISSING_EVIDENCE, "NIST STS did not report this value"
            )
            p_value = TableCell(diagnostic=diagnostic)
            proportion = TableCell(diagnostic=diagnostic)
            evidence = PresentationEvidence(EvidenceClass.UNAVAILABLE, diagnostic=diagnostic)
        else:
            evidence = PresentationEvidence(EvidenceClass.EMPIRICAL)
            p_value = _number(item.uniformity_p_value, ValueKind.PROBABILITY, evidence)
            proportion = _number(item.proportion, ValueKind.PROBABILITY, evidence)
        rows.append(
            TableRow(
                (
                    _integer(index),
                    _text(item.test_name),
                    _text(item.normalized_name),
                    _text(item.bin_counts),
                    p_value,
                    _integer(item.passed_sequences, evidence),
                    _integer(item.total_sequences, evidence),
                    proportion,
                    _text(evidence.classification.value),
                )
            )
        )
    notes = ()
    if isinstance(result, StatisticalTestRun):
        notes = (
            f"dataset sha256: {result.dataset_sha256}",
            f"suite: {result.suite} {result.suite_version}",
            "command: " + " ".join(result.command),
            f"runtime seconds: {result.runtime_seconds:.6g}",
        )
    table = Table(
        (
            TableColumn("row", "Row", Alignment.RIGHT),
            TableColumn("test", "Test"),
            TableColumn("normalized", "Normalized name"),
            TableColumn("bins", "Uniformity bins"),
            TableColumn("p_value", "P-value", Alignment.RIGHT),
            TableColumn("passed", "Passed", Alignment.RIGHT),
            TableColumn("total", "Total", Alignment.RIGHT),
            TableColumn("proportion", "Proportion", Alignment.RIGHT),
            TableColumn("evidence", "Evidence"),
        ),
        tuple(rows),
        "NIST STS summary",
        notes,
    )
    return ReportSection("NIST STS", tables=(table,))


def neural_section(
    result: NeuralExperimentResult | None,
    run: NeuralRun,
    *,
    state: EvidenceClass = EvidenceClass.EMPIRICAL,
    diagnostic: PresentationDiagnostic | None = None,
) -> ReportSection:
    """Present a neural experiment without importing an ML framework.

    EXAMPLES::

        >>> try:
        ...     neural_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    if state in {EvidenceClass.INCOMPLETE, EvidenceClass.FAILED, EvidenceClass.SKIPPED}:
        evidence = PresentationEvidence(state, complete=False, diagnostic=diagnostic)
    elif result is None:
        raise ValueError("a successful neural summary requires a result")
    else:
        evidence = PresentationEvidence(EvidenceClass.EMPIRICAL, complete=True)
    provenance = run.provenance
    rows = [
        TableRow((_text("architecture"), _text(run.experiment.architecture))),
        TableRow((_text("dataset digest"), _text(provenance.dataset_digest))),
        TableRow((_text("dataset seed"), _integer(provenance.dataset_seed))),
        TableRow((_text("partition seed"), _integer(provenance.partition_seed))),
        TableRow((_text("driver"), _text(provenance.driver))),
        TableRow((_text("driver version"), _text(provenance.driver_version))),
        TableRow((_text("state"), _text(evidence.classification.value))),
    ]
    if result is not None:
        rows.extend(
            TableRow(
                (
                    _text(f"validation accuracy epoch {index}"),
                    _number(value, ValueKind.PROBABILITY, evidence),
                )
            )
            for index, value in enumerate(result.validation_accuracy, 1)
        )
    elif diagnostic is not None:
        rows.append(TableRow((_text("diagnostic"), TableCell(diagnostic=diagnostic))))
    table = Table(
        (TableColumn("field", "Field"), TableColumn("value", "Value", Alignment.RIGHT)),
        tuple(rows),
        "Neural experiment",
        (f"options: {_canonical(provenance.options)}",),
    )
    return ReportSection("Neural experiment", tables=(table,))


def continuous_section(result: ContinuousHeuristicResult) -> ReportSection:
    """Present continuous-analysis values only as incomplete heuristic evidence.

    EXAMPLES::

        >>> try:
        ...     continuous_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    evidence = PresentationEvidence(
        EvidenceClass.INCOMPLETE,
        complete=False,
        diagnostic=PresentationDiagnostic(
            DiagnosticCode.MISSING_EVIDENCE, "continuous model is heuristic, not a proof"
        ),
    )
    table = Table(
        (
            TableColumn("index", "Index", Alignment.RIGHT),
            TableColumn("correlation", "Correlation", Alignment.RIGHT),
        ),
        tuple(
            TableRow((_integer(index), _number(value, ValueKind.CORRELATION)))
            for index, value in enumerate(result.values)
        ),
        "Continuous heuristic values",
        (
            f"tolerance: {result.tolerance}",
            f"precision: {result.precision}",
            f"evidence: {evidence.classification.value}",
            f"provenance: {result.provenance}",
        ),
    )
    return ReportSection("Continuous heuristic", tables=(table,))


def catalogue_section(records: tuple[object, ...] | list[object]) -> ReportSection:
    """Present a conservative capability summary from immutable catalogue records.

    EXAMPLES::

        >>> try:
        ...     catalogue_section()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    rows = []
    for record in records:
        if isinstance(record, PrimitiveRecord):
            kind, name, capability, restriction = (
                "primitive",
                record.name,
                record.kind,
                record.authenticity,
            )
        elif isinstance(record, ComponentRecord):
            kind, name, capability, restriction = (
                "component",
                record.name,
                record.primitive_wrapper or "—",
                "—",
            )
        elif isinstance(record, RepresentationRecord):
            kind, name, capability, restriction = (
                "representation",
                record.name,
                record.kind,
                record.scope,
            )
        elif isinstance(record, AnalysisRecord):
            kind, name, capability, restriction = (
                "analysis",
                record.name,
                record.evidence,
                record.restriction or "—",
            )
        elif isinstance(record, DriverRecord):
            kind, name, capability, restriction = (
                "driver",
                record.name,
                record.kind,
                record.availability,
            )
        else:
            raise TypeError(f"unsupported catalogue record {type(record).__name__}")
        rows.append(TableRow((_text(kind), _text(name), _text(capability), _text(restriction))))
    table = Table(
        (
            TableColumn("record", "Record"),
            TableColumn("name", "Name"),
            TableColumn("capability", "Kind/capability"),
            TableColumn("restriction", "Restriction/authenticity"),
        ),
        tuple(rows),
        "Catalogue capabilities",
    )
    return ReportSection("Catalogue", tables=(table,))


def adapt_result(result: object) -> AdaptationResult:
    """Adapt a supported typed result or return a typed unsupported diagnostic.

    EXAMPLES::

        >>> try:
        ...     adapt_result()
        ... except TypeError:
        ...     print("required arguments rejected")
        required arguments rejected
    """

    if isinstance(result, NeuralAnalysisResult):
        return AdaptationResult(section=_neural_analysis_section(result))
    if isinstance(result, NeuralExperimentResult):
        return AdaptationResult(section=_neural_training_section(result))
    if isinstance(result, NeuralDifferenceSearchResult):
        return AdaptationResult(section=_neural_difference_section(result))
    if isinstance(result, NeuralStagedTrainingResult):
        return AdaptationResult(section=_neural_staged_section(result))
    if isinstance(result, ComponentPropertiesResult):
        return AdaptationResult(section=_component_properties_section(result))
    if isinstance(result, ComponentTableResult):
        return AdaptationResult(section=_component_table_section(result))
    if isinstance(result, ComponentAnalysisResult):
        return AdaptationResult(section=_component_analysis_section(result))
    dispatch = (
        ((Trail, TrailSearchResult), trail_section),
        ((ExecutionTrace,), trace_section),
        ((AvalancheResult,), avalanche_section),
        ((DieharderReport,), dieharder_section),
        ((NISTFinalReport,), nist_section),
        ((ContinuousHeuristicResult,), continuous_section),
    )
    for types, adapter in dispatch:
        if isinstance(result, types):
            return AdaptationResult(section=adapter(result))
    return AdaptationResult(
        diagnostic=PresentationDiagnostic(
            DiagnosticCode.UNSUPPORTED_RESULT,
            f"no presentation adapter for {type(result).__name__}",
            (("type", f"{type(result).__module__}.{type(result).__qualname__}"),),
        )
    )


def _component_parameters(component):
    from claasp.components import Constant

    width = component.output_type.encoded_bit_size
    description = f"{width} bits" if width is not None else str(component.output_type)
    if isinstance(component, Constant) and width is not None:
        value = 0
        unit_width = component.output_type.unit_type.encoded_bit_size
        if unit_width is not None:
            for unit in component.values:
                value = (value << unit_width) | unit
            return f"{description}; value=0x{value:x}"
    for name in ("table", "mapping"):
        values = getattr(component, name, None)
        if values is not None:
            preview = ", ".join(str(value) for value in values[:4])
            suffix = ", …" if len(values) > 4 else ""
            return f"{description}; {name}=[{preview}{suffix}]"
    return description


def _component_analysis_section(result: ComponentAnalysisResult, *, details=False) -> ReportSection:
    from claasp.analysis.component_inspection import _component_kind

    selector_counts: dict[str, int] = {}
    rows = []
    for group_number, (group, properties) in enumerate(
        zip(result.groups, result.properties, strict=True), 1
    ):
        kind = _component_kind(group.representative)
        selector_index = selector_counts.get(kind, 0)
        selector_counts[kind] = selector_index + 1
        rows.append(
            TableRow.of(
                str(group_number),
                kind,
                str(selector_index),
                _component_parameters(group.representative),
                str(group.count),
                "properties below" if properties else "no default requests",
            )
        )
    inventory = Table(
        (
            TableColumn("group", "Group"),
            TableColumn("component", "Component"),
            TableColumn("selector_index", "Selector index", Alignment.RIGHT),
            TableColumn("parameters", "Parameters"),
            TableColumn("count", "Occurrences", Alignment.RIGHT),
            TableColumn("analysis", "Analysis"),
        ),
        tuple(rows),
        f"{result.primitive_family} — component inventory",
    )
    tables = [inventory]
    for index, (group, properties) in enumerate(
        zip(result.groups, result.properties, strict=True), 1
    ):
        if details:
            for name in ("table", "mapping", "values"):
                values = getattr(group.representative, name, None)
                if values is None:
                    continue
                labels = {
                    "table": ("Input", "Output"),
                    "mapping": ("Output position", "Input position"),
                    "values": ("Unit index", "Value"),
                }[name]
                tables.append(
                    Table(
                        (TableColumn("index", labels[0]), TableColumn("value", labels[1])),
                        tuple(
                            TableRow.of(str(position), str(value))
                            for position, value in enumerate(values)
                        ),
                        f"Group {index}: {type(group.representative).__name__} — {name}",
                    )
                )
            if properties:
                tables.extend(
                    component_property_section(properties, component=group.representative).tables
                )
            continue
        if not properties:
            continue
        tables.append(
            Table(
                (
                    TableColumn("property", "Property"),
                    TableColumn("value", "Value", Alignment.RIGHT),
                    TableColumn("evidence", "Evidence"),
                ),
                tuple(
                    TableRow(
                        (
                            _text(item.request.property.value),
                            TableCell(evidence=_property_evidence(item))
                            if item.value is None
                            else _text(item.value, _property_evidence(item)),
                            _text(_property_evidence(item).classification.value),
                        )
                    )
                    for item in properties
                ),
                f"Group {index}: {type(group.representative).__name__} ({_component_domain_description(properties[0].request.domain, group.representative)})",
            )
        )
    return ReportSection("Component analysis", tables=tuple(tables))


def _component_properties_section(
    result: ComponentPropertiesResult, *, details=False
) -> ReportSection:
    component = result.group.representative if result.group is not None else None
    section = component_property_section(result.results, details=details, component=component)
    tables = tuple(Table(table.columns, table.rows) for table in section.tables)
    return ReportSection(f"{result.component_name} properties", tables=tables)


def _component_table_section(result: ComponentTableResult, *, include_zero=False) -> ReportSection:
    start = 0 if include_zero else 1
    evidence = PresentationEvidence(EvidenceClass.EXACT)
    table = Table(
        (TableColumn("input", "Input XOR"),)
        + tuple(
            TableColumn(f"output_{index}", str(index), Alignment.RIGHT)
            for index in range(1 << result.output_bit_size)
        ),
        tuple(
            TableRow(
                (_integer(index),)
                + tuple(_integer(value, evidence) for value in result.counts[index])
            )
            for index in range(start, len(result.counts))
        ),
    )
    return ReportSection(
        f"{result.component_name} differential counts (exact; out of {1 << result.input_bit_size})",
        tables=(table,),
    )


def _component_domain_description(domain, component=None, *, details=False):
    from claasp.components import BinaryAffineMap, SBox
    from claasp.unit_types import BinaryExtensionField, PrimeField

    category = domain.value
    inputs: int | None
    outputs: int | None
    if component is None:
        if category in {"word_linear", "finite_field_linear"}:
            return "Finite-field vectors; element weights"
        if category == "feedback_register":
            return "Register state vectors"
        return "Binary vectors; bit weights"

    input_types = tuple(selection.array_type for selection in component.inputs)
    output_type = component.output_type
    if isinstance(component, BinaryAffineMap):
        inputs, outputs = len(component.matrix[0]), len(component.matrix)
        scope = " (per unit)" if output_type.unit_count > 1 else ""
        return f"{inputs}-bit vectors → {outputs}-bit vectors; bit weights{scope}"
    if category == "feedback_register":
        return "Register state vectors"
    if category in {"word_linear", "finite_field_linear"}:
        if not input_types:
            return "Finite-field vectors; element weights"
        scalar = input_types[0].unit_type
        if isinstance(scalar, BinaryExtensionField):
            field = f"GF(2^{scalar.degree})"
            weights = "byte weights" if scalar.degree == 8 else "element weights"
            suffix = f"; modulus=0x{scalar.modulus:x}" if details else ""
        elif isinstance(scalar, PrimeField):
            field, weights, suffix = f"GF({scalar.modulus})", "element weights", ""
        else:
            return "Finite-field vectors; element weights"
        inputs = sum(array.unit_count for array in input_types)
        return f"{field}^{inputs} → {field}^{output_type.unit_count}; {weights}{suffix}"

    if category in {"lookup_table", "boolean"} and isinstance(component, SBox):
        inputs = input_types[0].unit_type.encoded_bit_size
        outputs = output_type.unit_type.encoded_bit_size
    else:
        widths = tuple(array.encoded_bit_size for array in input_types)
        if any(width is None for width in widths):
            return "State vectors with the declared unit types"
        inputs = sum(width for width in widths if width is not None)
        outputs = output_type.encoded_bit_size
    if inputs is None or outputs is None:
        return "Binary vectors; bit weights"
    scope = " (per lookup)" if isinstance(component, SBox) and output_type.unit_count > 1 else ""
    return f"{inputs}-bit vectors → {outputs}-bit vectors; bit weights{scope}"


def _neural_training_section(result: NeuralExperimentResult) -> ReportSection:
    evidence = PresentationEvidence(EvidenceClass.EMPIRICAL)
    table = Table(
        (
            TableColumn("epoch", "Epoch"),
            TableColumn("accuracy", "Validation accuracy", Alignment.RIGHT),
        ),
        tuple(
            TableRow((_integer(epoch), _number(value, ValueKind.PROBABILITY, evidence)))
            for epoch, value in enumerate(result.validation_accuracy, 1)
        ),
    )
    return ReportSection(
        "Neural training — empirical validation",
        paragraphs=(f"driver: {result.driver}",),
        tables=(table,),
    )


def _neural_round_table(rounds, threshold=None):
    evidence = PresentationEvidence(EvidenceClass.EMPIRICAL)
    rows = []
    for row in rounds:
        history = row.result.validation_accuracy
        if not history:
            continue
        cells: tuple[TableCell, ...] = (
            _integer(row.round_number),
            _number(history[-1], ValueKind.PROBABILITY, evidence),
            _number(max(history), ValueKind.PROBABILITY, evidence),
        )
        if threshold is not None:
            cells += (
                _text(
                    "continue"
                    if max(abs(value - 0.5) for value in history) >= threshold - 0.5
                    else "stop"
                ),
            )
        rows.append(TableRow(cells))
    columns: tuple[TableColumn, ...] = (
        TableColumn("round", "Round"),
        TableColumn("final", "Final validation accuracy", Alignment.RIGHT),
        TableColumn("peak", "Peak validation accuracy", Alignment.RIGHT),
    )
    if threshold is not None:
        columns += (TableColumn("decision", "Heuristic rule"),)
    return Table(columns, tuple(rows), "Validation by round")


def _neural_analysis_section(result: NeuralAnalysisResult, *, details=False) -> ReportSection:
    settings = [
        ("primitive", result.primitive_family),
        ("experiment", result.kind),
        ("training/validation samples per round", str(result.sample_count)),
        ("dataset seed", str(result.dataset_seed)),
        ("architecture", result.experiment.architecture),
        ("training driver", ", ".join(dict.fromkeys(row.result.driver for row in result.rounds))),
        ("epochs", str(result.experiment.epochs)),
        ("batch size", str(result.experiment.batch_size)),
        ("validation fraction", str(result.experiment.validation_fraction)),
        ("partition/training seed", str(result.experiment.seed)),
        (
            "accuracy evidence",
            "independent final-model test"
            if result.tests
            else "validation only; no independent test",
        ),
    ]
    if result.tests:
        test = result.tests[0]
        settings.extend(
            [
                ("test samples per round", str(test.samples)),
                ("independent test seed", str(test.seed)),
                ("family-wise confidence", f"{test.confidence:.1%}"),
                ("planned round comparisons", str(test.comparisons)),
                ("statistical check", "two-sided exact binomial; Bonferroni"),
            ]
        )
    if result.varied_input:
        settings.append(("input", result.varied_input))
    if result.input_differences:
        settings.append(
            (
                "XOR differences",
                ", ".join(f"{name}={value:#x}" for name, value in result.input_differences),
            )
        )
    if result.fixed_inputs:
        settings.append(
            ("fixed inputs", ", ".join(f"{name}={value:#x}" for name, value in result.fixed_inputs))
        )
    if result.threshold is not None:
        settings.append(("heuristic stopping threshold", f"{result.threshold:.6g}"))
    if result.difference_search is not None:
        settings.append(
            (
                "search population / generations / samples",
                f"{len(result.difference_search.candidates)} / {result.difference_search.generations} / {result.difference_search.samples}",
            )
        )
    tables = [
        Table(
            (TableColumn("setting", "Setting"), TableColumn("value", "Value")),
            tuple(TableRow.of(name, value) for name, value in settings),
        ),
        _neural_test_table(result)
        if result.tests
        else _neural_round_table(result.rounds, result.threshold),
    ]
    if details:
        for row in result.rounds:
            for table in _neural_training_section(row.result).tables:
                tables.append(
                    Table(table.columns, table.rows, f"Round {row.round_number} — epochs")
                )
        if result.dataset_digests:
            tables.append(
                Table(
                    (TableColumn("digest", "Dataset SHA-256"),),
                    tuple(TableRow.of(value) for value in result.dataset_digests),
                )
            )
    if details and result.tests:
        tables.append(
            Table(
                (
                    TableColumn("round", "Round"),
                    TableColumn("correct", "Correct / tested"),
                    TableColumn("digest", "Independent test SHA-256"),
                ),
                tuple(
                    TableRow.of(
                        test.round_number, f"{test.successes}/{test.samples}", test.dataset_digest
                    )
                    for test in result.tests
                ),
            )
        )
    return ReportSection(
        "Neural distinguisher", paragraphs=(_neural_conclusion(result),), tables=tuple(tables)
    )


def _neural_difference_section(result: NeuralDifferenceSearchResult) -> ReportSection:
    table = Table(
        (
            TableColumn("rank", "Rank (best first)"),
            TableColumn("difference", "XOR differences"),
            TableColumn("score", "Empirical bias score", Alignment.RIGHT),
            TableColumn("round", "Highest sampled round", Alignment.RIGHT),
        ),
        tuple(
            TableRow.of(
                str(index),
                ", ".join(f"{name}={value:#x}" for name, value in row.input_differences),
                f"{row.score:.6g}",
                str(row.highest_round),
            )
            for index, row in enumerate(reversed(result.candidates), 1)
        ),
    )
    return ReportSection(
        "Input-difference search",
        paragraphs=(
            f"seed={result.seed}; samples={result.samples}; generations={result.generations}",
            "Bias scores rank sampled candidates; they are not neural accuracies or optimality proofs.",
        ),
        tables=(table,),
    )


def _neural_staged_section(result: NeuralStagedTrainingResult) -> ReportSection:
    return ReportSection(
        "Staged neural training",
        paragraphs=(
            f"Validation-only heuristic: continue when some epoch has |accuracy - 0.5| >= {result.threshold - 0.5:.6g}. This is not a calibrated significance test.",
        ),
        tables=(_neural_round_table(result.rounds, result.threshold),),
    )


def _neural_test_table(result):
    evidence = PresentationEvidence(EvidenceClass.EMPIRICAL)
    return Table(
        (
            TableColumn("round", "Round"),
            TableColumn("accuracy", "Test accuracy", Alignment.RIGHT),
            TableColumn("band", "Chance band"),
            TableColumn("pvalue", "Adjusted p", Alignment.RIGHT),
            TableColumn("signal", "Evidence"),
        ),
        tuple(
            TableRow(
                (
                    _integer(test.round_number),
                    _number(test.accuracy, ValueKind.PROBABILITY, evidence),
                    _text(f"[{test.chance_lower:.4f}, {test.chance_upper:.4f}]"),
                    _number(test.adjusted_pvalue, ValueKind.PROBABILITY, evidence),
                    _text(
                        {
                            "direct": "above chance",
                            "inverted": "below chance",
                            "not detected": "not detected",
                        }[test.signal]
                    ),
                )
            )
            for test in result.tests
        ),
        "Independent final-model tests",
    )


def _neural_conclusion(result):
    if not result.tests:
        return "Conclusion: No independent test was performed; validation histories alone do not establish a distinguishing advantage."
    missing = [str(test.round_number) for test in result.tests if not test.detected]
    direct = [str(test.round_number) for test in result.tests if test.signal == "direct"]
    inverted = [str(test.round_number) for test in result.tests if test.signal == "inverted"]
    statements = []
    if direct:
        statements.append("Above-chance evidence at round(s) " + ", ".join(direct) + ".")
    if inverted:
        statements.append(
            "Below-chance evidence at round(s) "
            + ", ".join(inverted)
            + "; reversing predictions is a candidate distinguisher and needs fresh confirmation."
        )
    if missing:
        statements.append(
            "No statistically significant distinguishing advantage detected at round(s) "
            + ", ".join(missing)
            + " for this trained model and test budget."
        )
    from textwrap import fill

    statements.append(
        "These tests concern this fixed model and test budget; non-detection does not rule out other distinguishers."
    )
    return "Conclusion:\n" + fill(" ".join(statements), width=88)


def _named_inputs(result, *, value_format="hex"):
    if not isinstance(result, TrailSearchResult) or not result.input_patterns:
        return ()
    return (
        Table(
            (TableColumn("input", "Input"), TableColumn("pattern", "Mask / difference")),
            tuple(
                TableRow((_text(name), _text(_bit_pattern(pattern, value_format))))
                for name, pattern in result.input_patterns
            ),
            "External input patterns",
        ),
    )
