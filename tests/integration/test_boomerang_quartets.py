"""Independent scalar checks for the develop quartet migration."""

from math import prod
from shutil import which

import pytest

from claasp.analysis.boomerang_quartets import BoomerangQuartetModel, find_rectangle_trail
from claasp.drivers.solvers import SatStatus, Z3Solver
from claasp.primitives import Identity, ToySpeck

pytestmark = pytest.mark.external


def test_retained_mask_and_first_plaintext_scope_against_complete_identity_quartets():
    if which("z3") is None:
        pytest.skip("Z3 executable required")
    primitive = Identity(3)
    selection = next(iter(primitive.graph.input_arrays.values()))[:]
    # The ignored low bit differs from the actual upper difference.
    terms = (("upper", selection, 0, 0b110),)
    model = BoomerangQuartetModel(
        primitive,
        1,
        2,
        retained=terms,
        fixed_input_bits=(1, 1, "first_plaintext"),
        exclude_returning=True,
    )
    expected = sum(
        x & 1 and ((x ^ (x ^ 1)) & 0b110) == 0 and y ^ x == 2 for x in range(8) for y in range(8)
    )
    solver = Z3Solver()
    assert model.check_feasibility(solver).status is SatStatus.SATISFIABLE
    assert model.count_projected(solver) == {"count": expected, "complete": True}
    assert model.count_projected(solver, rectangle=True) == {
        "count": expected,
        "complete": True,
    }
    impossible = BoomerangQuartetModel(primitive, 1, 2, retained=(("upper", selection, 0, 0b111),))
    assert impossible.count_projected(solver) == {"count": 0, "complete": True}


def test_rectangle_search_reports_crossing_factor_separately_from_the_outer_score():
    if which("z3") is None:
        pytest.skip("Z3 executable required")
    primitive = ToySpeck(3)
    solver = Z3Solver(timeout_seconds=30)
    result = find_rectangle_trail(primitive, switch_round=1, minimize_weight=True, solver=solver)
    trail = result["search"].trail
    assert trail is not None
    estimate = result["characteristic_estimate"]
    output = primitive.graph.output
    assert output is not None
    width = output.array_type.encoded_bit_size
    assert width is not None
    expected = prod(probability for _, _, probability in trail.switches) * 2 ** (
        -2 * trail.outer_weight - width
    )
    assert estimate["probability"] == pytest.approx(expected)
    assert estimate["crossing_difference_bits"] == width
    impossible = find_rectangle_trail(primitive, switch_round=1, input_difference=0, solver=solver)
    assert impossible["characteristic_estimate"] is None
