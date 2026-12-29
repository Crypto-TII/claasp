from dataclasses import replace
from io import StringIO

import pytest

from claasp.analysis import ActiveSBoxResult
from claasp.analysis.wordwise_activity import WordwiseActivityAnalysis
from claasp.primitives import UblockSingleLinearLayer
from claasp.representations.constraints.milp._word_activity import _WordActivityCompiler


def test_incomplete_objectives_never_become_primitive_lower_bounds():
    result = ActiveSBoxResult("feasible", 7, False)
    assert result.lower_bound is None
    with pytest.raises(ValueError, match="completed optimal"):
        replace(result, complete=True)
    stream = StringIO()
    result.to_terminal(file=stream)
    assert "candidate model objective" in stream.getvalue()
    assert "wordwise branch-number relaxation" in stream.getvalue()


def test_consolidated_layers_require_exact_matching_word_branch_results():
    from claasp.representations.constraints.milp import WordwiseBranchNumberActiveSBoxesMILPModel

    model = WordwiseBranchNumberActiveSBoxesMILPModel(
        UblockSingleLinearLayer(number_of_rounds=1, use_mix_column=False),
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    with pytest.raises(ValueError, match="exact branch result"):
        model.milp_model()


def test_malformed_word_sizes_fail_before_attempting_an_external_solver():
    analysis = WordwiseActivityAnalysis(
        UblockSingleLinearLayer(number_of_rounds=1, use_mix_column=False)
    )
    for size in (True, 0, 3):
        with pytest.raises(ValueError, match="word_size"):
            analysis.model(word_size=size)


def _seeded_activity(primitive, compiler, first, second):
    """Return the concrete activity of every part and gathered S-box input."""

    deltas = {}

    def active(source, bit):
        if source not in deltas:
            array = primitive.graph.unit_array(source).array_type
            a = primitive._encode_boundary(first.values[source], array)
            b = primitive._encode_boundary(second.values[source], array)
            assert isinstance(a, int) and isinstance(b, int)
            deltas[source] = (a ^ b, array.encoded_bit_size)
        delta, size = deltas[source]
        return delta >> (size - 1 - bit) & 1

    assignment = {
        name: int(any(active(*bit) for bit in bits))
        for name, bits in zip(compiler.part_names, compiler.part_bits)
    }
    for bit, readers in compiler._readers.items():
        for name in readers:
            assignment[name] = assignment.get(name, 0) | active(*bit)
    for constraint in compiler.constraints:
        if constraint.name.startswith("activate_"):
            terms = dict(constraint.expression.terms)
            indicator = next(name for name, value in terms.items() if value < 0)
            source = next(name for name, value in terms.items() if value > 0)
            assignment[indicator] = max(assignment.get(indicator, 0), assignment[source])
    return assignment


@pytest.mark.parametrize(
    ("family", "rounds"), (("Ublock", 2), ("Rectangle", 2), ("Present", 2), ("AES", 1))
)
def test_activity_relaxation_admits_concrete_seeded_differentials(family, rounds):
    from claasp import primitives

    primitive = getattr(primitives, family)(number_of_rounds=rounds)
    owner = WordwiseActivityAnalysis(primitive).model()
    compiler = _WordActivityCompiler(owner)
    model = compiler.build()
    size = primitive.graph.input_arrays["plaintext"].array_type.encoded_bit_size
    for plaintext, difference, key in (
        (0, 1, 0),
        (0x123456, 0x100, 0xABCD),
        ((1 << size) - 1, 1 << (size - 3), 0x9876),
    ):
        inputs = {name: 0 for name in primitive.graph.input_arrays}
        inputs.update(plaintext=plaintext, key=key)
        first = primitive.evaluate_with_trace(**inputs)
        inputs["plaintext"] ^= difference
        second = primitive.evaluate_with_trace(**inputs)
        assignment = _seeded_activity(primitive, compiler, first, second)
        assert model.is_feasible(assignment)


def test_activity_encoders_preserve_a_small_weighted_binary_model():
    from itertools import product

    from claasp.representations.constraints.milp._activity_exports import _cnf
    from claasp.representations.constraints.milp.model import (
        ConstraintSense,
        LinearConstraint,
        LinearExpression,
        LinearVariable,
        MILPModel,
        ObjectiveSense,
        VariableKind,
    )

    model = MILPModel(
        tuple(LinearVariable(name, VariableKind.BINARY) for name in ("x", "y")),
        (
            LinearConstraint(
                LinearExpression.from_terms({"x": 2, "y": -1}),
                ConstraintSense.GREATER_EQUAL,
                0,
            ),
        ),
        LinearExpression.from_terms({"x": 1, "y": 1}),
        ObjectiveSense.MINIMIZE,
    )
    for bound in (0, 1, 2):
        formula = _cnf(model, bound)
        auxiliary = formula.variables[2:]
        for x, y in product((0, 1), repeat=2):
            feasible = any(
                formula.is_satisfied({"x": x, "y": y, **dict(zip(auxiliary, values))})
                for values in product((0, 1), repeat=len(auxiliary))
            )
            assert feasible == (2 * x >= y and x + y <= bound)


class _EnumeratedWordBranches:
    """Certify the small, replicated binary matrix used by Midori-64."""

    def analyze(self, component, request):
        from itertools import product

        from claasp.analysis.component_properties import ComponentPropertyResult, PropertyClaim
        from claasp.drivers.analysis.branch_number import _identical_word_strands, _identity

        strand = _identical_word_strands(component.matrix, request.option_map["word_size"])
        assert strand is not None
        assert len(strand[0]) == 4

        def weight(bits):
            return sum(bits) + sum(
                sum(a * b for a, b in zip(row, bits, strict=True)) % 2 for row in strand
            )

        # Independent identical strands share their minimum word weight.
        # Their combined nonzero word positions contain the support of each strand.
        value = min(weight(bits) for bits in product((0, 1), repeat=4) if any(bits))
        provenance = _identity(component, request, None, "exhaustive_binary_strand")
        return ComponentPropertyResult(request, PropertyClaim.EXACT, value, True, provenance)


@pytest.mark.parametrize("rounds", (8, 12, 16))
def test_benchmark_activity_models_generate_without_solver_execution(rounds):
    from claasp.primitives import Craft, Midori
    from claasp.representations.constraints.smt.exporter import SMTLibExporter

    for primitive in (Craft(number_of_rounds=rounds), Midori(number_of_rounds=rounds)):
        analysis = WordwiseActivityAnalysis(primitive).model(
            active_input="plaintext", branch_driver=_EnumeratedWordBranches()
        )
        assert set(analysis.zero_difference_inputs) == set(primitive.graph.input_arrays) - {
            "plaintext"
        }
        milp = analysis.milp_model()
        assert len(milp.objective.terms) == 16 * rounds
        cnf = analysis.cnf_formula(maximum_activity=2)
        assert cnf.variables[: len(milp.variables)] == tuple(v.name for v in milp.variables)
        smt = analysis.smt_formula(maximum_activity=2)
        assert smt.to_cnf() == cnf
        assert SMTLibExporter().export(smt, include_values=False).endswith("(check-sat)\n")
        assert analysis.minizinc_model().solve.startswith("solve minimize")
        assert analysis.minizinc_model(maximum_activity=2).solve == "solve satisfy;"
