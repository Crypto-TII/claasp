"""The SAT sequential counter allows exactly the assignments within its limit."""

from itertools import product

import pytest

from claasp.representations.constraints.sat.trails import _at_most


def _allowed(size, limit, *, at_least=False):
    names = [f"x{i}" for i in range(size)]
    variables, clauses = list(names), []
    indices = {name: i for i, name in enumerate(variables, 1)}

    def allocate(name):
        variables.append(name)
        indices[name] = len(variables)
        return name

    def add(clause, label):
        clauses.append(tuple(clause))

    counted = names
    if at_least:
        # At least ``limit`` ones is at most ``size - limit`` zeros.
        counted = [allocate(f"not_{name}") for name in names]
        for name, complement in zip(names, counted):
            add((indices[name], indices[complement]), "complement")
            add((-indices[name], -indices[complement]), "complement")
        limit = size - limit
    _at_most(counted, limit, allocate, indices, add, "counter")
    allowed = set()
    for values in product((False, True), repeat=len(variables)):
        if all(any(values[abs(lit) - 1] == (lit > 0) for lit in clause) for clause in clauses):
            allowed.add(values[:size])
    return allowed


@pytest.mark.parametrize("size", range(4))
@pytest.mark.parametrize("limit", range(-1, 6))
def test_at_most_and_at_least_match_a_brute_force_count(size, limit):
    assignments = set(product((False, True), repeat=size))
    assert _allowed(size, limit) == {values for values in assignments if sum(values) <= limit}
    assert _allowed(size, limit, at_least=True) == {
        values for values in assignments if sum(values) >= limit
    }
