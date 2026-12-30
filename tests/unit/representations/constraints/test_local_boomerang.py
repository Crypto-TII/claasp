import pytest

from claasp import PrimitiveBuilder, UnitArrayType
from claasp.components import BitwiseAnd, ModularAdd, Rotate, Xor
from claasp.primitives import Speck
from claasp.representations.constraints.local_boomerang import (
    LocalBoomerangModel,
    LocalBoomerangMPS,
    _compile_mps,
    _smt,
)
from claasp.unit_types import Word

_PRODUCT = """NAME product
OBJSENSE
 MIN
ROWS
 N Obj
 E alias
 E product
 E choose
 E probability
COLUMNS
 MARK0 'MARKER' 'INTORG'
 k alias -1 choose 1
 MARK1 'MARKER' 'INTEND'
 c alias 1
 p probability 1
 z product -1 Obj 1
RHS
 rhs_set choose 3 probability 0.125
BOUNDS
 UP custom_bounds k 4
 UP custom_bounds c 4
 UP custom_bounds p 1
 UP custom_bounds z 4
QCMATRIX product
 p c 0.5
 c p 0.5
ENDATA
"""


def _toy_arx(rounds, *, chained=False, combine=ModularAdd, publish=True, whiten=False):
    """Return a three-word ARX toy with two key-dependent additions per round."""

    word = Word(4)
    builder = PrimitiveBuilder(
        "toy_arx", {"plaintext": UnitArrayType(word, (3,)), "key": UnitArrayType(word, (4,))}
    )
    plaintext = builder.input("plaintext")
    state: list = [plaintext[index] for index in range(3)]
    keys = [builder.input("key")[index] for index in range(4)]
    for number in range(rounds):
        builder.add_round()

        def keyed(value, offset, number=number):
            return builder.add_component(Xor((value, keys[(number + offset) % 4])))

        first = builder.add_component(combine((keyed(state[0], 0), keyed(state[1], 1))))
        source = first if chained else state[1]
        second = builder.add_component(ModularAdd((keyed(source, 2), keyed(state[2], 3))))
        if whiten and number == rounds - 1:
            second = builder.add_component(Xor((second, plaintext[1])))
        state = [
            builder.add_component(Rotate(first, 1, "left")),
            builder.add_component(Rotate(second, 1, "right")),
            state[0],
        ]
        if publish:
            builder.set_round_output(*state)
    return builder.build(tuple(state))


def test_speck_split_charges_only_the_outer_additions():
    model = LocalBoomerangModel(Speck(number_of_rounds=4), split=(2, 1, 1))
    query = model.cp_model()
    assert [(switch.kind, switch.component.component_id) for switch in model.switches] == [
        ("bct", "modular_add_2_1")
    ]
    assert (
        "var int: upper_weight = p_upper_modular_add_0_1_0 + p_upper_modular_add_1_1_0;"
        in query.declarations
    )
    assert "var int: lower_weight = p_lower_modular_add_3_1_0;" in query.declarations
    assert query.declarations[:2] == (
        "array[0..31] of var 0..1: upper_plaintext;",
        "array[0..31] of var 0..1: lower_state;",
    )
    assert "constraint sum(upper_plaintext) > 0;" in query.constraints
    assert [len(terms) for terms in model.switch_terms] == [4]


def test_parallel_additions_get_one_local_switch_each():
    model = LocalBoomerangModel(_toy_arx(4), split=(1, 2, 1))
    source = model.cp_model().source()
    assert [switch.kind for switch in model.switches] == ["ubct", "ubct", "lbct", "lbct"]
    assert [len(terms) for terms in model.switch_terms] == [5, 5, 5, 5]
    assert source.count("constraint ubct_compute(") == 2
    assert "array[0..3] of var 0..3200: middle_p;" in source
    assert "only_large_switch_lbct_enum(array1d(0..3, " in source


@pytest.mark.parametrize(
    ("split", "message"),
    [
        ([1, 1, 1], "three positive"),
        ((1, 0, 2), "three positive"),
        ((1, 1, 2), "cover the 3"),
        ((1, 1, 1, 0), "three positive"),
    ],
)
def test_split_validation(split, message):
    toy = _toy_arx(3)
    with pytest.raises(ValueError, match=message):
        LocalBoomerangModel(toy, split=split)


def test_three_middle_rounds_have_no_local_tables():
    toy = _toy_arx(5)
    with pytest.raises(ValueError, match="one or two middle rounds"):
        LocalBoomerangModel(toy, split=(1, 3, 1))


def test_nonzero_input_must_be_public():
    toy = _toy_arx(3)
    with pytest.raises(ValueError, match="public input"):
        LocalBoomerangModel(toy, split=(1, 1, 1), nonzero_input="key")


def test_chained_middle_additions_are_rejected():
    toy = _toy_arx(3, chained=True)
    with pytest.raises(ValueError, match="must be parallel"):
        LocalBoomerangModel(toy, split=(1, 1, 1))


def test_a_middle_round_needs_a_data_path_addition():
    toy = _toy_arx(3, combine=BitwiseAnd)
    model = LocalBoomerangModel(toy, split=(1, 1, 1))
    with pytest.raises(NotImplementedError, match="BitwiseAnd"):
        model.cp_model()


def test_the_split_state_must_be_published():
    model = LocalBoomerangModel(_toy_arx(3, publish=False), split=(1, 1, 1))
    with pytest.raises(ValueError, match="does not publish"):
        model.cp_model()


def test_the_lower_trail_cannot_read_the_plaintext():
    model = LocalBoomerangModel(_toy_arx(3, whiten=True), split=(1, 1, 1))
    with pytest.raises(ValueError, match="outside its rounds"):
        model.cp_model()


def test_mps_exports_linearize_products_and_reject_plain_models():
    exports = LocalBoomerangMPS(_PRODUCT)
    assert exports.product_count == 1
    assert exports.quadratic_mps() == _PRODUCT
    assert "QCMATRIX" not in exports.linear_mps()
    assert exports.smt_threshold("1").endswith("(check-sat)\n")
    with pytest.raises(ValueError, match="no quadratic switch rows"):
        LocalBoomerangMPS("NAME empty\nENDATA\n")
    with pytest.raises(ValueError, match="disaggregated linear model"):
        _smt(_PRODUCT, 1)


def test_failed_compilation_is_reported():
    with pytest.raises(RuntimeError, match="MiniZinc compilation failed"):
        _compile_mps("solve satisfy;\n", "false")
