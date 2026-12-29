"""Word activity on any SPN graph: linear rows, block branch numbers and parts."""

import random

import pytest

from claasp import primitives
from claasp.analysis.linear_properties import expand_binary_field_matrix
from claasp.analysis.wordwise_activity import WordwiseActivityAnalysis
from claasp.primitives import single_component_primitives
from claasp.representations.constraints.milp import WordwiseBranchNumberActiveSBoxesMILPModel
from claasp.representations.constraints.milp._word_activity import (
    _linear_rows,
    _WordActivityCompiler,
    pattern_branch_number,
)
from claasp.unit_types import BinaryExtensionField

AES_MIX_COLUMN = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))


def _block(matrix, width):
    """Return a square bit matrix as per-part row and column masks."""

    words = len(matrix) // width
    rows = tuple(
        tuple(
            sum(value << column for column, value in enumerate(matrix[word * width + bit]))
            for bit in range(width)
        )
        for word in range(words)
    )
    columns = tuple(((1 << width) - 1) << (word * width) for word in range(words))
    return rows, columns


def test_pattern_branch_numbers_match_known_linear_layers():
    field = BinaryExtensionField(8, 0x11B)
    assert pattern_branch_number(*_block(expand_binary_field_matrix(AES_MIX_COLUMN, field), 8)) == 5
    # A word permutation moves one active word to one active word.
    assert pattern_branch_number(((0b10,), (0b01,)), (0b01, 0b10)) == 2
    # A shift drops a bit, so an active input can leave every output inactive.
    assert pattern_branch_number(((0b10, 0),), (0b11,)) == 1


@pytest.mark.parametrize(
    "family",
    (
        "Add",
        "BinaryAffineMap",
        "BitwiseNot",
        "Identity",
        "LinearMap",
        "Permutation",
        "Rotate",
        "Shift",
        "Xor",
    ),
)
def test_linear_rows_reproduce_component_differences(family):
    primitive = getattr(single_component_primitives, family)()
    component = primitive.graph.components[-1]
    graph = primitive.graph
    bits = tuple(
        bit for selection in component.inputs for bit in graph.selection_bit_sources(selection)
    )
    rows = _linear_rows(component, tuple(range(len(bits))))
    assert rows is not None
    sizes = {name: array.array_type.encoded_bit_size for name, array in graph.input_arrays.items()}
    width = component.output_type.encoded_bit_size
    generator = random.Random(7)
    for _ in range(8):
        first = {name: generator.getrandbits(size) for name, size in sizes.items()}
        delta = {name: generator.getrandbits(size) for name, size in sizes.items()}
        second = {name: first[name] ^ delta[name] for name in sizes}
        observed = primitive.evaluate(first) ^ primitive.evaluate(second)
        for index, row in enumerate(rows):
            expected = 0
            for position in row:
                source, bit = bits[position]
                expected ^= delta[source] >> (sizes[source] - 1 - bit) & 1
            assert observed >> (width - 1 - index) & 1 == expected


def _compiler(primitive, **options):
    model = WordwiseBranchNumberActiveSBoxesMILPModel(
        primitive,
        active_input="plaintext",
        zero_difference_inputs=tuple(
            name for name in primitive.graph.input_arrays if name != "plaintext"
        ),
        **options,
    )
    compiler = _WordActivityCompiler(model)
    return compiler, compiler.build()


def test_aes_mix_columns_split_into_four_mds_columns_and_skip_the_key_schedule():
    compiler, model = _compiler(primitives.AES(number_of_rounds=2))
    branches = [
        constraint
        for constraint in model.constraints
        if constraint.name.startswith("branch_")
        and -5 in dict(constraint.expression.terms).values()
    ]
    # Two rounds of MixColumns, each split into four columns with branch number 5.
    assert len(branches) == 8
    assert len(model.objective.terms) == 32
    assert not any(bits[0][0] == "key" for bits in compiler.part_bits)


def test_bitsliced_rectangle_reads_whole_column_parts():
    compiler, model = _compiler(primitives.Rectangle(number_of_rounds=2))
    assert len(model.objective.terms) == 32
    # Every S-box reads one inferred column part, so no input is gathered.
    assert not any(v.name.startswith("activity_operand_") for v in compiler.variables)
    column = compiler.part_bits[compiler.part_of[("xor_0_0", 15)]]
    assert column == (("xor_0_0", 15), ("xor_0_0", 31), ("xor_0_0", 47), ("xor_0_0", 63))


def test_present_key_schedule_no_longer_blocks_the_model():
    _, model = _compiler(primitives.Present(number_of_rounds=2))
    assert len(model.objective.terms) == 32


def test_components_outside_gf2_linearity_are_rejected():
    with pytest.raises(NotImplementedError, match="ModularAdd"):
        _compiler(primitives.Fancy(number_of_rounds=2))


def test_analysis_requests_certificates_only_for_large_dense_maps():
    class _Refuse:
        def analyze(self, component, request):
            raise AssertionError("no certificate is needed")

    model = WordwiseActivityAnalysis(primitives.Midori(number_of_rounds=2)).model(
        branch_driver=_Refuse()
    )
    assert model.branch_numbers == {}
    layer = primitives.UblockSingleLinearLayer(number_of_rounds=1, use_mix_column=False)
    owner = WordwiseBranchNumberActiveSBoxesMILPModel(
        layer, active_input="plaintext", zero_difference_inputs=("key",)
    )
    compiler = _WordActivityCompiler(owner, collect_missing=True)
    compiler.build()
    assert len(set(compiler.missing)) == 1
