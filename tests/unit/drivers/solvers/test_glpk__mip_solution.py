"""GLPK integer-solution records carry infeasibility whatever glpsol prints."""

import pytest

from claasp.drivers.solvers import GLPKSolver, MILPStatus
from claasp.representations.constraints.milp import cnf_to_milp
from claasp.representations.constraints.sat import CNFFormula


@pytest.mark.parametrize("code", ["n", "i"])
def test_mip_infeasibility_is_read_from_the_solution_record(code):
    # glpsol prints "PROBLEM HAS NO ..." after preprocessing or "LP HAS NO
    # PRIMAL FEASIBLE SOLUTION" after the relaxation; the record is the same.
    model = cnf_to_milp(CNFFormula(("x",), ((1,), (-1,)), ("test", "test")))
    text = f"s mip 2 1 {code} 0\ni 1 0\ni 2 0\nj 1 0\ne o f\n"
    assert GLPKSolver._parse_solution(text, model, {1: "x"}) == (MILPStatus.INFEASIBLE, None, None)
