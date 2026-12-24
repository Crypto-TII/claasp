import pytest

from claasp.components import BitVectorSBox
from claasp.primitives import ToySPN1
from claasp.representations.constraints.cp import SBoxBoomerangCPModel


def _sbox():
    primitive = ToySPN1(number_of_rounds=1)
    return next(item for item in primitive.graph.components if isinstance(item, BitVectorSBox))


@pytest.mark.parametrize(
    ("table", "columns"),
    [
        ("bct", ("input_difference", "output_difference")),
        ("ubct", ("input_difference", "upper_output_difference", "output_difference")),
        ("lbct", ("input_difference", "lower_input_difference", "output_difference")),
    ],
)
def test_switch_table_columns_follow_the_retained_differences(table, columns):
    model = SBoxBoomerangCPModel(_sbox(), table=table)
    query = model.cp_model()
    assert model.columns == columns
    assert query.declarations[0].startswith(
        f"array[0..{len(model.semantics.switch_counts(table)) - 1}"
    )
    assert query.constraints == (
        f"constraint table([{', '.join(columns)}, quartet_count], {table});",
    )


def test_switch_table_rejects_unretained_or_invalid_differences():
    sbox = _sbox()
    not_an_sbox = object()
    with pytest.raises(ValueError, match="not retained by the bct table"):
        SBoxBoomerangCPModel(sbox, upper_output_difference=1)
    with pytest.raises(ValueError, match="one of bct"):
        SBoxBoomerangCPModel(sbox, table="xbct")
    with pytest.raises(ValueError, match="fit the S-box width"):
        SBoxBoomerangCPModel(sbox, table="lbct", lower_input_difference=8)
    with pytest.raises(TypeError, match="BitVectorSBox"):
        SBoxBoomerangCPModel(not_an_sbox)
    model = SBoxBoomerangCPModel(sbox, table="lbct")
    with pytest.raises(ValueError, match="invalid boomerang table count"):
        model.decode(
            {
                "input_difference": 1,
                "lower_input_difference": 0,
                "output_difference": 1,
                "quartet_count": 8,
            }
        )
