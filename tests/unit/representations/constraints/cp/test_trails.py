"""Complete CP trail assembly."""

from types import SimpleNamespace

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import Constraints
from claasp.components import ModularAdd
from claasp.primitives import Craft, Present, Speck, ToySpeck
from claasp.representations.constraints.cp import (
    HybridImpossibleCPModel,
    ModularAddBoomerangCPModel,
    ModularAddBoomerangSplitCPModel,
    ModularAddBoomerangTrailCPModel,
    ModularAddBoomerangTrailResult,
    SBoxBoomerangCPModel,
    SBoxBoomerangTrailCPModel,
    SBoxBoomerangTrailResult,
    WordActiveSBoxesCPModel,
    WordDeterministicTruncatedCPModel,
    WordDeterministicXorDifferentialLinearCPModel,
    WordFixedActiveSBoxesCPModel,
    WordImpossibleCPModel,
    WordWindowedProbabilisticTruncatedCPModel,
    WordWindowedProbabilisticXorDifferentialLinearCPModel,
    WordXorDifferentialCPModel,
    WordXorLinearCPModel,
)
from claasp.representations.constraints.sat import NWindowSATStrategy
from claasp.semantics import XOR_DIFFERENTIAL
from claasp.semantics.cryptanalysis import PropagationProblem
from claasp.unit_types import Word


def _single_add(name):
    primitive = Primitive(
        name,
        {
            "left": UnitArrayType(Word(4), (1,)),
            "right": UnitArrayType(Word(4), (1,)),
        },
    )
    primitive._builder.add_round()
    primitive._builder.set_output(
        primitive._builder.add_component(
            ModularAdd((primitive.graph.input("left"), primitive.graph.input("right")))
        )
    )
    return primitive


def _boomerang_model():
    options = {
        "maximum_weight": 3,
        "nonzero_input": "left",
        "fixed_input_differences": {"right": 0},
    }
    return ModularAddBoomerangTrailCPModel(
        WordXorDifferentialCPModel(_single_add("upper"), **options),
        WordXorDifferentialCPModel(_single_add("lower"), **options),
        ModularAddBoomerangCPModel(4),
        lower_input="left",
    )


def test_boomerang_results_separate_search_score_from_squared_trail_probability():
    upper = SimpleNamespace(total_weight=2)
    switch = SimpleNamespace(weight=1)
    lower = SimpleNamespace(total_weight=3)

    modular_add = ModularAddBoomerangTrailResult(upper, switch, lower)
    sbox = SBoxBoomerangTrailResult(upper, switch, lower, 0)

    assert (modular_add.search_weight, modular_add.total_weight) == (5, 11)
    assert (sbox.search_weight, sbox.total_weight) == (5, 11)


def test_modadd_boomerang_cp_namespaces_and_links_complete_trails():
    query = _boomerang_model().cp_model()
    assert query.solve.startswith("solve minimize")
    assert "constraint switch_delta_left[0] = bool2int(upper_" in query.source()
    assert "constraint switch_nabla_right[0] = bool2int(lower_" in query.source()
    assert query.constraint_models[0].model == ModularAddBoomerangTrailCPModel.model_provenance
    assert query.constraint_models[1].model == ModularAddBoomerangCPModel.model_provenance


def _present_trail(rounds=2):
    return WordXorDifferentialCPModel(
        Present(number_of_rounds=rounds),
        maximum_weight=8,
        nonzero_input="plaintext",
        fixed_input_differences={"key": 0},
    )


def _present_sbox(model):
    return next(
        component
        for component in model.primitive.graph.components
        if component.component_id == "sbox_1_0"
    )


def test_sbox_boomerang_cp_namespaces_and_links_complete_word_trails():
    upper, lower = _present_trail(), _present_trail()
    model = SBoxBoomerangTrailCPModel(
        upper, lower, SBoxBoomerangCPModel(_present_sbox(upper)), unit=3
    )
    query = model.cp_model()
    source = query.source()
    assert query.solve == "solve maximize switch_quartet_count;"
    assert "constraint switch_input_difference = 8 * bool2int(upper_" in source
    assert "constraint switch_output_difference = 8 * bool2int(lower_" in source
    assert query.constraint_models[0].model == model.model_provenance
    assert query.constraint_models[1].model == SBoxBoomerangCPModel.model_provenance


def test_sbox_boomerang_cp_rejects_invalid_compositions():
    upper = _present_trail()
    switch = SBoxBoomerangCPModel(_present_sbox(upper))
    with pytest.raises(TypeError, match="WordXorDifferentialCPModel"):
        SBoxBoomerangTrailCPModel(object(), upper, switch, unit=0)
    with pytest.raises(TypeError, match="SBoxBoomerangCPModel"):
        SBoxBoomerangTrailCPModel(upper, upper, object(), unit=0)
    fixed_switch = SBoxBoomerangCPModel(_present_sbox(upper), 1)
    with pytest.raises(ValueError, match="unconstrained BCT"):
        SBoxBoomerangTrailCPModel(upper, upper, fixed_switch, unit=0)
    with pytest.raises(ValueError, match="lower_input"):
        SBoxBoomerangTrailCPModel(upper, upper, switch, unit=0, lower_input="nonce")
    with pytest.raises(ValueError, match="unit must index"):
        SBoxBoomerangTrailCPModel(upper, upper, switch, unit=16)


def test_sbox_boomerang_cp_decoding_checks_both_switch_boundaries(monkeypatch):
    upper, lower = _present_trail(1), _present_trail(1)
    model = SBoxBoomerangTrailCPModel(
        upper, lower, SBoxBoomerangCPModel(_present_sbox(upper)), unit=15
    )
    with pytest.raises(ValueError, match="build the CP model"):
        model.decode_trail({})
    model.cp_model()
    entry = SimpleNamespace(
        input_difference=SimpleNamespace(value=0x3), output_difference=SimpleNamespace(value=0x5)
    )
    monkeypatch.setattr(model.switch, "decode", lambda assignment: entry)

    def decoded(output, plaintext):
        monkeypatch.setattr(
            upper,
            "decode_characteristic",
            lambda assignment: SimpleNamespace(output_difference=output),
        )
        monkeypatch.setattr(
            lower,
            "decode_characteristic",
            lambda assignment: SimpleNamespace(input_differences=(("plaintext", plaintext),)),
        )
        return model.decode_trail(
            {
                "upper::x": 0,
                "lower::y": 1,
                "switch_input_difference": 3,
                "switch_output_difference": 5,
                "switch_quartet_count": 16,
            }
        )

    assert decoded(0x13, 0x25).unit == 15
    with pytest.raises(ValueError, match="does not enter"):
        decoded(0x12, 0x25)
    with pytest.raises(ValueError, match="does not leave"):
        decoded(0x13, 0x24)


def test_speck_boomerang_cp_automatically_partitions_and_links_all_switch_words():
    model = ModularAddBoomerangSplitCPModel(
        Speck(number_of_rounds=3),
        switch_round=1,
        upper_maximum_weight=20,
        lower_maximum_weight=20,
    )
    query = model.cp_model()
    source = query.source()
    assert model.switch.component_id == "modular_add_1_1"
    assert model.upper_graph.graph.output.array_type.unit_count == 2
    assert tuple(model.lower_graph.graph.input_arrays) == ("switch_output", "switch_right", "key")
    assert "constraint switch_delta_right[0]" in source
    assert "constraint switch_nabla_output[0]" in source
    assert query.constraint_models[-1].model == model.model_provenance


def test_boomerang_split_selects_named_switches_and_rejects_bad_choices():
    explicit = ModularAddBoomerangSplitCPModel(
        ToySpeck(3),
        switch_component="modular_add_1_1",
        upper_maximum_weight=10,
        lower_maximum_weight=10,
    )
    assert explicit.switch.component_id == "modular_add_1_1"
    speck = Speck(number_of_rounds=2)
    weights = {"upper_maximum_weight": 1, "lower_maximum_weight": 1}
    with pytest.raises(ValueError, match="choose switch_round or switch_component"):
        ModularAddBoomerangSplitCPModel(speck, **weights)
    with pytest.raises(ValueError, match="must select a primitive round"):
        ModularAddBoomerangSplitCPModel(speck, switch_round=9, **weights)
    with pytest.raises(ValueError, match="two-operand modular addition"):
        ModularAddBoomerangSplitCPModel(speck, switch_component="rotate_0_0", **weights)


def test_generic_word_impossible_cp_preserves_complete_split_formula():
    model = WordImpossibleCPModel(
        Speck(number_of_rounds=3),
        middle_round=1,
        active_input="plaintext",
        zero_difference_inputs=("key",),
    )
    query = model.cp_model()
    assert (len(query.declarations), len(query.constraints)) == (1568, 5674)
    assert query.constraint_models[0].model == model.model_provenance


def test_word_xor_differential_cp_lowers_boundary_relations():
    options = {
        "maximum_weight": 6,
        "nonzero_input": "plaintext",
        "fixed_input_differences": {"key": 0},
    }
    base = WordXorDifferentialCPModel(ToySpeck(2), **options).cp_model()
    for constraints, label, extra in (
        (Constraints().same_as("plaintext", "output"), "trail_constraint_same", 16),
        (Constraints().differs_from("plaintext", "output"), "trail_constraint_differ", 17),
    ):
        related = WordXorDifferentialCPModel(
            ToySpeck(2), constraints=constraints, **options
        ).cp_model()
        added = len(related.constraints) - len(base.constraints)
        assert added == sum(item == label for item in related.provenance) == extra


def test_word_xor_differential_cp_adds_the_opt_in_window_heuristic():
    options = {
        "maximum_weight": 6,
        "nonzero_input": "plaintext",
        "fixed_input_differences": {"key": 0},
    }
    exact = WordXorDifferentialCPModel(ToySpeck(2), **options).cp_model()
    windowed = WordXorDifferentialCPModel(
        ToySpeck(2), n_window=NWindowSATStrategy(by_round=(1, 1)), **options
    ).cp_model()
    added = len(windowed.constraints) - len(exact.constraints)
    assert added == sum(label.startswith("n_window_") for label in windowed.provenance) == 96
    with pytest.raises(TypeError, match="NWindowSATStrategy"):
        WordXorDifferentialCPModel(ToySpeck(2), n_window=1, **options)


def test_hybrid_impossible_cp_cuts_present_into_forward_and_inverse_halves():
    model = HybridImpossibleCPModel(Present(number_of_rounds=2), middle_round=1)
    query = model.cp_model()
    assert model.nonlinear_groups[:2] == ((0, 16, 32, 48), (1, 17, 33, 49))
    assert model.nonlinear_groups[16] == (0, 1, 2, 3)
    assert (len(model.nonlinear_groups), model.maximum_tag) == (32, 320)
    assert query.constraint_models[0].model == model.model_provenance


def _zero_assignment(model):
    query = model.cp_model()
    assignment = {}
    for declaration in query.declarations:
        if declaration.startswith("array[0.."):
            size = int(declaration.split("..")[1].split("]")[0]) + 1
            assignment[declaration.rstrip(";").split()[-1]] = [0] * size
    return assignment


def test_hybrid_impossible_cp_decoding_rechecks_every_relation():
    model = HybridImpossibleCPModel(
        Craft(number_of_rounds=2), middle_round=1, active_input="plaintext"
    )
    assignment = _zero_assignment(model)
    with pytest.raises(ValueError, match="no independently verified contradiction"):
        model.decode_boundary(assignment)
    sbox = model._forward.sboxes[0]
    assignment[sbox.output_name] = [1] + [0] * (len(assignment[sbox.output_name]) - 1)
    with pytest.raises(ValueError, match="invalid forward hybrid S-box transition"):
        model.decode_boundary(assignment)


def test_hybrid_impossible_cp_rejects_bad_cuts_inputs_and_patterns():
    present = Present(number_of_rounds=2)
    with pytest.raises(ValueError, match="middle_round"):
        HybridImpossibleCPModel(present, middle_round=2)
    with pytest.raises(ValueError, match="several public inputs"):
        HybridImpossibleCPModel(Craft(number_of_rounds=2), middle_round=1)
    with pytest.raises(ValueError, match="one whole component output"):
        HybridImpossibleCPModel(Speck(number_of_rounds=3), middle_round=1)
    model = HybridImpossibleCPModel(present, middle_round=1)
    with pytest.raises(ValueError, match="build the CP model"):
        model.decode_boundary({})
    with pytest.raises(ValueError, match="64 ternary symbols"):
        model.cp_model(input_pattern=(1,))


def test_generic_differential_model_runs_on_an_extracted_key_schedule():
    schedule = Present(number_of_rounds=2).edit.extract_key_schedule().primitive
    model = WordXorDifferentialCPModel(
        schedule, maximum_weight=1, fixed_input_differences={"key": 1 << 18}
    )
    query = model.cp_model()
    sboxes = [c for c in schedule.graph.components if type(c).__name__ == "BitVectorSBox"]
    assert len(sboxes) == 2
    assert query.solve == "solve satisfy;"
    assert any("<= 1" in constraint for constraint in query.constraints)


def test_generic_active_sboxes_cp_adds_one_indicator_per_sbox():
    options = {"nonzero_input": "plaintext", "fixed_input_differences": {"key": 0}}
    model = WordActiveSBoxesCPModel(Present(number_of_rounds=2), **options)
    query = model.cp_model()
    assert query.provenance.count("active_sbox") == 34
    assert query.solve.startswith("solve minimize sum([bool2int(active_sbox_0)")
    assert query.constraint_models[0].model == WordActiveSBoxesCPModel.model_provenance


def test_generic_fixed_activity_cp_minimizes_weight():
    model = WordFixedActiveSBoxesCPModel(Present(number_of_rounds=2), active_sboxes=2)
    query = model.cp_model()
    assert query.provenance[-1] == "fixed_active_sbox_count"
    assert query.constraints[-1].endswith("= 2;")
    assert query.solve.startswith("solve minimize bool2int(")
    assert query.constraint_models[0].model == model.model_provenance


def test_generic_active_sboxes_cp_rejects_invalid_requests():
    with pytest.raises(ValueError, match="nonnegative integer"):
        WordFixedActiveSBoxesCPModel(Present(number_of_rounds=1), active_sboxes=-1)
    model = WordActiveSBoxesCPModel(ToySpeck(1))
    with pytest.raises(NotImplementedError, match="primitive with S-boxes"):
        model.cp_model()


def test_generic_active_sboxes_cp_requires_integer_weight_tables(monkeypatch):
    model = WordActiveSBoxesCPModel(Present(number_of_rounds=1))
    with pytest.raises(ValueError, match="build the CP model"):
        model.decode_characteristic({})
    with pytest.raises(ValueError, match="build the CP model"):
        model.check_characteristic(None)
    shared = model._differential._sat_model._shared
    original = shared.smt_formula

    def without_tables():
        formula = original()
        shared._lookup_tables = shared._lookup_tables[1:]
        return formula

    monkeypatch.setattr(shared, "smt_formula", without_tables)
    with pytest.raises(NotImplementedError, match="integer transition weights"):
        model.cp_model()


def test_windowed_probabilistic_truncated_cp_assembles_complete_speck_graph():
    model = WordWindowedProbabilisticTruncatedCPModel(
        Speck(number_of_rounds=2),
        "00000000011111001110000000000000",
        "???????????????1???????????????1",
    )
    query = model.cp_model()
    assert (len(query.declarations), len(query.constraints)) == (672, 3483)
    assert query.constraint_models[-1].model == model.model_provenance
    assert any(
        item.model.component_model == "ModularAddWindowedProbabilisticTruncatedSATModel"
        and item.model.reference_status.value == "TBD"
        for item in query.constraint_models
    )


def test_windowed_probabilistic_differential_linear_cp_assembles_complete_composition():
    model = WordWindowedProbabilisticXorDifferentialLinearCPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        middle_maximum_scaled_weight=None,
        linear_maximum_weight=16,
    )
    query = model.cp_model()
    assert (len(query.declarations), len(query.constraints)) == (2303, 6599)
    assert query.constraint_models[-1].model == model.model_provenance
    assert any(
        item.model.component_model == "ModularAddWindowedProbabilisticTruncatedSATModel"
        and item.model.reference_status.value == "TBD"
        for item in query.constraint_models
    )


def test_differential_linear_cp_assembles_complete_composition():
    model = WordDeterministicXorDifferentialLinearCPModel(
        Speck(number_of_rounds=3),
        prefix_rounds=1,
        middle_rounds=1,
        differential_maximum_weight=16,
        linear_maximum_weight=16,
    )
    query = model.cp_model()
    assert (len(query.declarations), len(query.constraints)) == (2543, 7151)
    assert query.constraint_models[0].model == model.model_provenance


def test_deterministic_truncated_cp_assembles_complete_word_graph():
    model = WordDeterministicTruncatedCPModel(
        ToySpeck(2),
        fixed_input_patterns={"plaintext": "00000001", "key": "0" * 16},
        output_pattern="???0????",
    )
    query = model.cp_model()
    assert len(query.declarations) == 200
    assert len(query.constraints) == 829
    assert query.constraint_models[0].model == model.model_provenance


def test_differential_cp_assembles_complete_word_graph():
    model = WordXorDifferentialCPModel(
        ToySpeck(2),
        fixed_weight=1,
        fixed_input_differences={"key": 0},
        nonzero_input="plaintext",
    )
    query = model.cp_model()
    assert (len(query.declarations), len(query.constraints)) == (187, 502)
    assert query.constraint_models[0].model == model.model_provenance


def test_linear_cp_assembles_complete_word_graph():
    model = WordXorLinearCPModel(
        ToySpeck(3), maximum_weight=1, fixed_inputs={"key": 0}, nonzero_input="plaintext"
    )
    query = model.cp_model()
    assert (len(query.declarations), len(query.constraints)) == (296, 707)
    assert query.constraint_models[0].model == model.model_provenance


def test_generic_cp_models_state_lookup_tables_and_weight_limits_redundantly():
    primitive = Present(number_of_rounds=1)
    linear = WordXorLinearCPModel(
        primitive, maximum_weight=2, nonzero_input="plaintext", fixed_inputs={"key": 0}
    )
    query = linear.cp_model()
    clauses = linear._sat_model.cnf_formula().clauses
    assert query.provenance.count("redundant_lookup_table") == 16
    assert query.provenance.count("redundant_weight_sum") == 1
    assert query.constraints[-1].startswith("constraint 0 <= ")
    assert query.constraints[-1].endswith("<= 2;")
    assert len(query.constraints) == len(clauses) + 17
    assert 'include "table.mzn";' in query.includes
    # Rows list the input bits, the output bits and two weight-threshold bits,
    # one row per nonzero entry of the PRESENT S-box correlation table.
    table = linear._sat_model._shared._lookup_tables[0]
    assert len(table.names) == 10
    assert all(len(row) == 10 for row in table.rows)
    assert len({row[:8] for row in table.rows}) == len(table.rows)

    differential = WordXorDifferentialCPModel(
        primitive, fixed_weight=4, nonzero_input="plaintext", fixed_input_differences={"key": 0}
    ).cp_model()
    assert differential.constraints[-1].startswith("constraint 4 <= ")
    assert differential.constraints[-1].endswith("<= 4;")

    speck = WordXorLinearCPModel(Speck(number_of_rounds=1), maximum_weight=1).cp_model()
    assert "redundant_lookup_table" not in speck.provenance
    assert 'include "table.mzn";' not in speck.includes


def _rotated_two_word_graph():
    """Two-word graph: a rotation, a constant, a three-input XOR and a zero-difference addend."""
    from claasp.components import Constant, Rotate, Xor

    words = UnitArrayType(Word(4), (2,))
    primitive = Primitive("rotated_words", {"x": words, "k": words})
    builder, graph = primitive._builder, primitive.graph
    builder.add_round()
    rotated = builder.add_component(Rotate(graph.input("x"), 1, "right"))
    constant = builder.add_component(Constant(words, [3, 5]))
    added = builder.add_component(ModularAdd((graph.input("x"), graph.input("k"))))
    builder.set_output(builder.add_component(Xor(added, rotated, constant)))
    return primitive


def _probabilistic_truncated_problem(primitive):
    from claasp.semantics import PROBABILISTIC_TRUNCATED_XOR

    return PropagationProblem(primitive, PROBABILISTIC_TRUNCATED_XOR)


def test_word_probabilistic_truncated_cp_composes_any_word_graph():
    from claasp.representations.constraints.cp import WordProbabilisticTruncatedCPModel
    from claasp.semantics.cryptanalysis import TruncatedXorDifference

    model = WordProbabilisticTruncatedCPModel(
        _probabilistic_truncated_problem(_rotated_two_word_graph()),
        TruncatedXorDifference.parse("00100000"),
        TruncatedXorDifference.parse("00110000"),
    )
    query = model.cp_model()
    additions = [c for c in query.constraints if "counter_based" in c]
    # one predicate per word; the secret addend has a literal zero difference
    assert len(additions) == 2
    assert all("array1d(0..3, [0, 0, 0, 0])" in addition for addition in additions)
    # the constant drops out, so each bit XORs only the sum and the rotated input
    xors = [c for c in query.constraints if "truncated_xor2(" in c]
    assert len(xors) == 8
    assert all(c.count("truncated_xor2(") == 1 for c in xors)
    assert query.constraints[-1].startswith("constraint scaled_weight = sum([")


def test_word_probabilistic_truncated_cp_validates_its_inputs():
    from claasp.components import BitwiseOr
    from claasp.representations.constraints.cp import WordProbabilisticTruncatedCPModel
    from claasp.semantics.cryptanalysis import TruncatedXorDifference

    problem = _probabilistic_truncated_problem(_rotated_two_word_graph())
    pattern = TruncatedXorDifference.parse("0" * 8)
    plain = PropagationProblem(_rotated_two_word_graph(), XOR_DIFFERENTIAL)
    with pytest.raises(ValueError, match="probabilistic-truncated"):
        WordProbabilisticTruncatedCPModel(plain, pattern, pattern)
    with pytest.raises(ValueError, match="active_input"):
        WordProbabilisticTruncatedCPModel(problem, pattern, pattern, active_input="y")
    short = TruncatedXorDifference.parse("0000")
    with pytest.raises(ValueError, match="8 input and 8 output bits"):
        WordProbabilisticTruncatedCPModel(problem, short, pattern)
    model = WordProbabilisticTruncatedCPModel(problem, pattern, pattern)
    with pytest.raises(ValueError, match="build the CP model"):
        model.decode_trail({})
    unsupported = Primitive("or", {"x": UnitArrayType(Word(4), (1,))})
    unsupported._builder.add_round()
    unsupported._builder.set_output(
        unsupported._builder.add_component(
            BitwiseOr((unsupported.graph.input("x"), unsupported.graph.input("x")))
        )
    )
    short_model = WordProbabilisticTruncatedCPModel(
        _probabilistic_truncated_problem(unsupported), short, short
    )
    with pytest.raises(NotImplementedError, match="BitwiseOr"):
        short_model.cp_model()


def _zero_probabilistic_assignment():
    """A MiniZinc answer for the all-zero trail of the rotated two-word graph."""

    assignment = {"v_x": [0] * 8, "scaled_weight": 0}
    for unit in range(2):
        for field in ("output", "carry", "costs"):
            assignment[f"v_modular_add_0_2_{field}_{unit}"] = [0] * 4
    for position in range(8):
        assignment[f"v_xor_0_3_{position}"] = 0
    return assignment


def _zero_probabilistic_model():
    from claasp.representations.constraints.cp import WordProbabilisticTruncatedCPModel
    from claasp.semantics.cryptanalysis import TruncatedXorDifference

    pattern = TruncatedXorDifference.parse("0" * 8)
    model = WordProbabilisticTruncatedCPModel(
        _probabilistic_truncated_problem(_rotated_two_word_graph()), pattern, pattern
    )
    model.cp_model()
    return model


def test_word_probabilistic_truncated_cp_decodes_a_composed_assignment():
    from claasp.semantics.cryptanalysis import TruncatedXorDifference

    trail = _zero_probabilistic_model().decode_trail(_zero_probabilistic_assignment())
    assert trail.input_pattern == TruncatedXorDifference.parse("0" * 8)
    assert trail.output_pattern == TruncatedXorDifference.parse("0" * 8)
    assert trail.scaled_weight == 0
    # one recounted transition per word of the single addition
    assert len(trail.transitions) == 2
    assert all(transition.costs == (0, 0, 0, 0) for transition in trail.transitions)


def test_word_probabilistic_truncated_cp_decoding_rechecks_every_component():
    model = _zero_probabilistic_model()
    broken = _zero_probabilistic_assignment()
    broken["v_xor_0_3_0"] = 1
    with pytest.raises(ValueError, match="invalid probabilistic truncated component"):
        model.decode_trail(broken)
    broken = _zero_probabilistic_assignment()
    broken["v_modular_add_0_2_output_0"] = [1, 0, 0, 0]
    with pytest.raises(ValueError, match="invalid probabilistic truncated addition"):
        model.decode_trail(broken)
    broken = _zero_probabilistic_assignment()
    broken["scaled_weight"] = 3
    with pytest.raises(ValueError, match="inconsistent composed scaled weight"):
        model.decode_trail(broken)
