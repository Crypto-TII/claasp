"""Check the same exact CLAASP MiniZinc code on CP-SAT."""

from shutil import which
from subprocess import run

import pytest

from claasp.drivers.solvers import CPStatus, MiniZincSolver
from claasp.primitives import KeccakSbox, Speck
from claasp.representations.constraints.cp.trails import (
    WordXorDifferentialCPModel,
    WordXorLinearCPModel,
)

pytestmark = pytest.mark.external


@pytest.mark.parametrize("kind", ("differential", "linear"))
@pytest.mark.parametrize(
    "primitive", (Speck(number_of_rounds=1), KeccakSbox(number_of_rounds=1, word_size=32))
)
def test_exact_cpsat_programs_accept_zero_path_and_reject_mismatched_endpoint(
    primitive, kind, tmp_path
):
    if which("minizinc") is None:
        pytest.skip("MiniZinc required")
    solvers = run(["minizinc", "--solvers"], capture_output=True, text=True, check=True)
    if "cp-sat" not in solvers.stdout:
        pytest.skip("CP-SAT MiniZinc solver required")
    fixed = dict.fromkeys(primitive.graph.input_arrays, 0)
    driver = MiniZincSolver("cp-sat", timeout_seconds=30)
    model: WordXorDifferentialCPModel | WordXorLinearCPModel
    for endpoint, expected in ((0, CPStatus.SATISFIED), (1, CPStatus.UNSATISFIABLE)):
        if kind == "differential":
            model = WordXorDifferentialCPModel(
                primitive,
                maximum_weight=0,
                fixed_input_differences=fixed,
                output_difference=endpoint,
            )
        else:
            model = WordXorLinearCPModel(
                primitive, maximum_weight=0, fixed_input_masks=fixed, output_mask=endpoint
            )
        query = model.cp_model()
        (tmp_path / "exact.mzn").write_text(query.source())
        run(
            ["minizinc", "-c", "--solver", "cp-sat", "exact.mzn"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
        assert driver.solve(query).status is expected
