import pytest

from claasp.representations.constraints.sat.weighted_dimacs import (
    weighted_dimacs_cost,
    weighted_dimacs_variable_count,
    write_weighted_dimacs,
)


def test_export_preserves_order_and_repeated_objective_bits(tmp_path):
    source = tmp_path / "model.cnf"
    model = tmp_path / "model.wcnf"
    source.write_text("c test\np cnf 3 2\n1 0\n2 3 0\n")

    assert write_weighted_dimacs(source, [3, 1, 3], model) == 3
    assert model.read_text() == "p wcnf 3 4 4\n4 1 0\n4 2 3 0\n2 -3 0\n1 -1 0\n"
    assert weighted_dimacs_variable_count(model) == 3
    assert weighted_dimacs_cost(model, [1, 2, -3]) == 1
    assert weighted_dimacs_cost(model, [1, -2, 3]) == 3
    with pytest.raises(ValueError, match="violates hard clause"):
        weighted_dimacs_cost(model, [-1, 2, 3])
    with pytest.raises(ValueError, match="unresolved"):
        weighted_dimacs_cost(model, [1, 2])


def test_invalid_input_does_not_replace_a_published_wcnf_file(tmp_path):
    source = tmp_path / "model.cnf"
    model = tmp_path / "model.wcnf"
    source.write_text("p cnf 3 2\n1 0\n")
    model.write_text("original")
    with pytest.raises(ValueError, match="clause count"):
        write_weighted_dimacs(source, [3], model)
    assert model.read_text() == "original"
