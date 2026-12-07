"""Independent scalar checks for the develop quartet migration."""

from shutil import which

import pytest

from claasp.analysis.boomerang_quartets import BoomerangQuartetModel

pytestmark = pytest.mark.external


def test_retained_mask_and_first_plaintext_scope_against_complete_identity_quartets():
    from claasp.drivers.solvers import KissatSolver
    from claasp.primitives import Identity

    if which("kissat") is None:
        pytest.skip("Kissat required")
    primitive = Identity(3)
    selection = next(iter(primitive.graph.input_arrays.values()))[:]
    # The ignored low bit differs from the actual upper difference.
    terms = (("upper", selection, 0, 0b110),)
    model = BoomerangQuartetModel(
        primitive, 1, 2, retained=terms, fixed_input_bits=(1, 1, "first_plaintext")
    )
    expected = sum(
        x & 1 and ((x ^ (x ^ 1)) & 0b110) == 0 and y ^ x == 2 for x in range(8) for y in range(8)
    )
    assert model.count_projected(KissatSolver()) == {"count": expected, "complete": True}
    assert model.count_projected(KissatSolver(), rectangle=True) == {
        "count": expected,
        "complete": True,
    }
    impossible = BoomerangQuartetModel(primitive, 1, 2, retained=(("upper", selection, 0, 0b111),))
    assert impossible.count_projected(KissatSolver()) == {"count": 0, "complete": True}
