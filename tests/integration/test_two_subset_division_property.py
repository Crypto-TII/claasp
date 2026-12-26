"""Legacy division-property verdicts with a free, independently checked solver."""

import pytest

from claasp import Primitive, UnitArrayType
from claasp.analysis import TwoSubsetDivisionProperty, two_subset_transition_table
from claasp.components import ModularAdd
from claasp.drivers.solvers import GLPKSolver, HighsSolver
from claasp.primitives import Simon, Ublock
from claasp.unit_types import Word

pytestmark = pytest.mark.external


def test_two_bit_modular_addition_matches_atomic_todo_table():
    primitive = Primitive("adder", {"plaintext": UnitArrayType(Word(2), (2,))})
    primitive._builder.add_round()
    inputs = primitive.graph.input("plaintext")
    output = primitive._builder.add_component(ModularAdd(inputs[0], inputs[1]))
    primitive._builder.set_output(output)
    table = tuple(((x >> 2) + (x & 3)) & 3 for x in range(16))
    relation = two_subset_transition_table(table, 2)
    analysis = TwoSubsetDivisionProperty(primitive)
    for mask in range(1, 16):
        cube = [index for index in range(4) if mask & (1 << (3 - index))]
        verdicts = analysis.is_balanced_over_cube_scan([0, 1], cube)
        assert verdicts == {index: (mask, 1 << (1 - index)) not in relation for index in range(2)}


def test_legacy_five_round_ublock_balance_verdicts():
    cube = list(range(48, 64)) + list(range(112, 128))
    analysis = TwoSubsetDivisionProperty(Ublock(number_of_rounds=5))
    assert analysis.is_balanced_over_cube_scan(
        [0, 3], cube, solver=GLPKSolver(timeout_seconds=120)
    ) == {0: False, 3: True}


@pytest.mark.extended
def test_legacy_simon32_thirteen_round_integral():
    analysis = TwoSubsetDivisionProperty(Simon(number_of_rounds=13))
    verdicts = analysis.is_balanced_over_cube_scan(
        range(32), range(1, 32), solver=GLPKSolver(timeout_seconds=120)
    )
    assert [bit for bit, balanced in verdicts.items() if balanced] == list(range(16, 32))


def test_binary_affine_offsets_do_not_change_two_subset_balance():
    from claasp.components import BinaryAffineMap
    from claasp.unit_types import BinaryExtensionField

    for offset in range(4):
        primitive = Primitive(
            "affine", {"plaintext": UnitArrayType(BinaryExtensionField(2, 7), (2,))}
        )
        primitive._builder.add_round()
        output = primitive._builder.add_component(
            BinaryAffineMap(primitive.graph.input("plaintext"), ((0, 1), (1, 0)), offset)
        )
        primitive._builder.set_output(output)
        verdicts = TwoSubsetDivisionProperty(primitive).is_balanced_over_cube_scan(range(4), [0])
        assert verdicts == {0: True, 1: False, 2: True, 3: True}


@pytest.mark.extended
def test_legacy_keyless_ublock_and_lea_cases():
    from claasp.primitives import LEA

    cube = [index for index in range(128) if index not in (0, 1, 2, 3)]
    analysis = TwoSubsetDivisionProperty(Ublock(number_of_rounds=7), key_schedule="independent")
    assert analysis.is_balanced_at_specific_output_bit_over_cube(
        0, cube, solver=GLPKSolver(timeout_seconds=120)
    )
    analysis = TwoSubsetDivisionProperty(Ublock(number_of_rounds=6), key_schedule="removed")
    cube = list(range(36, 64)) + list(range(100, 128))
    assert not analysis.is_balanced_at_specific_output_bit_over_cube(
        1, cube, solver=GLPKSolver(timeout_seconds=300)
    )
    primitive = LEA(
        block_bit_size=128, key_bit_size=128, number_of_rounds=6, reorder_input_and_output=False
    )
    analysis = TwoSubsetDivisionProperty(primitive, key_schedule="removed")
    assert analysis.is_balanced_over_cube_scan(
        [36, 37], range(32), solver=HighsSolver(timeout_seconds=120)
    ) == {36: True, 37: False}


@pytest.mark.extended
def test_legacy_keccak100_three_round_cube():
    from claasp.primitives import KeccakSbox

    analysis = TwoSubsetDivisionProperty(KeccakSbox(number_of_rounds=3, word_size=4))
    assert analysis.is_balanced_at_all_output_bits_over_cube(
        [0, 4, 8, 12, 16, 20, 24], solver=GLPKSolver(timeout_seconds=120)
    )
    assert not analysis.is_balanced_at_all_output_bits_over_cube(
        range(7), solver=GLPKSolver(timeout_seconds=120)
    )


def _toy_spn(rounds):
    from claasp.components import BitVectorSBox, LinearMap
    from claasp.unit_types import Bit

    matrix = (
        (1, 0, 1, 0, 0, 1),
        (0, 1, 1, 0, 1, 1),
        (1, 1, 0, 1, 0, 1),
        (1, 0, 1, 1, 0, 1),
        (0, 0, 1, 1, 1, 0),
        (1, 0, 1, 1, 0, 0),
    )
    primitive = Primitive("toy_spn", {"plaintext": UnitArrayType(Bit(), (6,))})
    state = primitive.graph.input("plaintext")
    for _ in range(rounds):
        primitive._builder.add_round()
        boxes = [
            primitive._builder.add_component(
                BitVectorSBox(state[3 * index : 3 * index + 3], (0, 1, 3, 6, 7, 4, 5, 2))
            )
            for index in range(2)
        ]
        state = primitive._builder.add_component(LinearMap(primitive._builder.join(*boxes), matrix))
    primitive._builder.set_output(state)
    return primitive


def test_exact_linear_layers_prove_a_bit_that_copy_and_xor_cannot():
    primitive = _toy_spn(2)
    cube = (0, 1, 4, 5)
    relaxed = TwoSubsetDivisionProperty(primitive).is_balanced_over_cube_scan(range(6), cube)
    exact = TwoSubsetDivisionProperty(
        primitive, exact_linear_layers=True
    ).is_balanced_over_cube_scan(range(6), cube)
    assert not any(relaxed.values())
    assert [bit for bit, balanced in exact.items() if balanced] == [4]
    # independent check: the cube sum of every claimed bit is zero for each constant
    for constant in range(4):
        total = 0
        for point in range(16):
            value = constant << 2
            for index, position in enumerate(cube):
                value |= (point >> (3 - index) & 1) << (5 - position)
            total ^= primitive.evaluate(plaintext=value)
        assert all(not total >> (5 - bit) & 1 for bit, balanced in exact.items() if balanced)
