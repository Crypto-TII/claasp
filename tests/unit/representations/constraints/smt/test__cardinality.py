"""The SMT sequential counter allows exactly the assignments within its limit."""

from itertools import product

import pytest

from claasp.representations.constraints.smt._cardinality import _at_most


def _allowed(size, limit):
    names = [f"x{i}" for i in range(size)]
    variables, clauses = list(names), []
    indices = {name: i for i, name in enumerate(variables, 1)}

    def allocate(name):
        if name not in indices:
            variables.append(name)
            indices[name] = len(variables)
        return name

    _at_most(names, limit, allocate, indices, lambda clause, label: clauses.append(clause))
    allowed = set()
    for values in product((False, True), repeat=len(variables)):
        if all(any(values[abs(lit) - 1] == (lit > 0) for lit in clause) for clause in clauses):
            allowed.add(values[:size])
    return allowed


@pytest.mark.parametrize("size", range(4))
@pytest.mark.parametrize("limit", range(-1, 6))
def test_at_most_matches_a_brute_force_count(size, limit):
    expected = {values for values in product((False, True), repeat=size) if sum(values) <= limit}
    assert _allowed(size, limit) == expected
