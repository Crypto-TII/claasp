"""Terminal sections for rotational-diffusion and invariant-resistance results.

Adapters only read precomputed results; they never repeat an analysis.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from claasp.presentation.adapters import _integer, _text
from claasp.presentation.contracts import EvidenceClass, PresentationEvidence
from claasp.presentation.model import ReportSection, Table, TableCell, TableColumn, TableRow

if TYPE_CHECKING:
    from claasp.analysis.invariants import InvariantResistanceResult
    from claasp.analysis.rotational_diffusion import RotationalDiffusionResult

_SETTING_COLUMNS = (TableColumn("setting", "Setting"), TableColumn("value", "Value"))


_EMPIRICAL = PresentationEvidence(EvidenceClass.EMPIRICAL, complete=False)
_CORRECTED_P = "Corrected p"


def _settings_table(items) -> Table:
    return Table(
        _SETTING_COLUMNS,
        tuple(TableRow((_text(key), _text(str(value)))) for key, value in items),
    )


def _bias(statistic) -> TableCell:
    return _text(None if statistic is None else f"{statistic.bias:+.4f}", _EMPIRICAL)


def _p_value(statistic) -> TableCell:
    return _text(None if statistic is None else f"{statistic.corrected_p_value:.3g}", _EMPIRICAL)


def _round_row(item) -> TableRow:
    best = item.best
    discovery = None if best is None else best.discovery
    validation = None if best is None else best.validation
    return TableRow(
        (
            _integer(item.round_number),
            _integer(item.tested_pairs),
            _bias(discovery),
            _p_value(discovery),
            _p_value(validation),
            _text(item.distinguisher_found),
        )
    )


def _candidate_table(item) -> Table:
    return Table(
        (
            TableColumn("rotation", "Rotation"),
            TableColumn("bit", "Output bit"),
            TableColumn("partner", "Partner bit"),
            TableColumn("bias", "Bias"),
            TableColumn("p", _CORRECTED_P),
            TableColumn("validation_bias", "Validation bias"),
        ),
        tuple(
            TableRow(
                (
                    _integer(candidate.rotation),
                    _integer(candidate.output_bit),
                    _integer(candidate.partner_output_bit),
                    _bias(candidate.discovery),
                    _p_value(candidate.discovery),
                    _bias(candidate.validation),
                )
            )
            for candidate in item.candidates
        ),
        f"Rotational candidates — round {item.round_number}",
    )


def _rotational_diffusion_section(
    result: RotationalDiffusionResult, *, details: bool = False
) -> ReportSection:
    """Adapt precomputed rotational biases without repeating the experiment."""
    settings = _settings_table(
        (
            ("primitive", result.primitive_family),
            ("rotated input", result.input_name),
            ("word size", result.word_size),
            ("output word size", result.output_word_size),
            ("rotations", ", ".join(map(str, result.rotations))),
            ("samples", result.sample_count),
            ("validation samples", result.validation_sample_count),
            ("seed", result.seed),
            ("significance level", result.significance_level),
            ("evaluation", result.method),
            ("claim", result.claim_kind),
        )
    )
    summary = Table(
        (
            TableColumn("round", "Round"),
            TableColumn("tested", "Tested pairs"),
            TableColumn("bias", "Best bias"),
            TableColumn("p", _CORRECTED_P),
            TableColumn("validation_p", "Validation corrected p"),
            TableColumn("distinguisher", "Distinguisher"),
        ),
        tuple(_round_row(item) for item in result.rounds),
    )
    tables = [settings, summary]
    if details:
        tables.extend(_candidate_table(item) for item in result.rounds)
    return ReportSection("Rotational diffusion — aligned output-bit biases", tables=tuple(tables))


def _invariant_resistance_section(result: InvariantResistanceResult) -> ReportSection:
    """Adapt a round-constant invariant-resistance verdict."""
    check = result.coset_check
    evidence = PresentationEvidence(EvidenceClass.EXACT) if result.is_proven else None
    items = [
        ("primitive", result.primitive_family),
        ("verdict", result.verdict.value),
        ("closure dimension", f"{result.closure_dimension} / {result.state_size}"),
        ("linear invariant in every layer", result.linear_invariant_in_every_layer),
        ("transitions skipped", len(result.transitions_skipped)),
        ("coset check", "not run" if check is None else check.status.value),
    ]
    if check is not None:
        items.extend(
            (
                ("coset codimension", check.codimension),
                ("cosets hit", "—" if check.cosets_hit is None else check.cosets_hit),
                ("points evaluated", check.samples),
                ("seed", result.seed),
            )
        )
    settings = Table(
        _SETTING_COLUMNS,
        tuple(
            TableRow((_text(key), _text(str(value), evidence if key == "verdict" else None)))
            for key, value in items
        ),
    )
    transitions = Table(
        (TableColumn("transition", "Transition"), TableColumn("dimension", "Closure dimension")),
        tuple(
            TableRow((_text(f"{first} -> {second}"), _integer(dimension)))
            for (first, second), dimension in result.closure_dimension_per_transition
        ),
        "Closure dimension after each constant difference",
    )
    return ReportSection(
        "Invariant resistance — round constants (BCLR17)", tables=(settings, transitions)
    )
