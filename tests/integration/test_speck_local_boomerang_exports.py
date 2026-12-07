"""Check local products against rational arithmetic before testing benchmarks."""

import os
from fractions import Fraction
from pathlib import Path
from shutil import which
from subprocess import run

import pytest

from claasp.representations.constraints._local_boomerang_mps import _linearize, _read_mps
from claasp.representations.constraints.speck_local_boomerang import SpeckLocalBoomerangModel, _smt

pytestmark = pytest.mark.external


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


def test_selector_model_preserves_exact_product_and_objective_threshold():
    if which("z3") is None:
        pytest.skip("Z3 executable required")
    linear = _linearize(_PRODUCT)
    blocks, products, *_ = _read_mps(linear)
    assert not products
    assert {line.split()[0] for line in blocks["RHS"]} == {"rhs_set"}
    assert {line.split()[1] for line in blocks["BOUNDS"]} == {"custom_bounds"}
    exact_product = 3 * Fraction("0.125") / 100
    for bound, status in ((exact_product - Fraction(1, 100000), "unsat"), (exact_product, "sat")):
        result = run(
            ["z3", "-in"], input=_smt(linear, bound), capture_output=True, text=True, check=True
        )
        assert result.stdout.strip() == status


@pytest.mark.parametrize("split", [(2, 1, 1), (4, 2, 4)])
def test_reference_exports_parse_without_optimization(split):
    directory = os.environ.get("CLAASP_LOCAL_BOOMERANG_REFERENCE")
    if directory is None or which("z3") is None:
        pytest.skip("reference MPS directory and Z3 required")
    source = Path(directory) / ("boomerang-" + "-".join(map(str, split)) + ".mps")
    request = SpeckLocalBoomerangModel(source.read_text(encoding="utf-8"), split=split)
    assert request.quadratic_mps() == source.read_text(encoding="utf-8")
    assert not _read_mps(request.linear_mps())[1]
    query = request.smt_threshold("16").removesuffix("(check-sat)\n")
    result = run(
        ["z3", "-in"], input=query + '(echo "parsed")\n', capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "parsed"


@pytest.mark.parametrize(("split", "products"), [((2, 1, 1), 224), ((4, 2, 4), 448)])
def test_local_minizinc_compiles_to_native_mps_with_expected_products(split, products):
    if which("minizinc") is None:
        pytest.skip("MiniZinc with a SCIP target required")
    bundled = SpeckLocalBoomerangModel.from_split(split)
    assert len(_read_mps(bundled.quadratic_mps())[1]) == products
    assert not _read_mps(bundled.linear_mps())[1]

    directory = os.environ.get("CLAASP_LOCAL_BOOMERANG_REFERENCE")
    if directory is not None:
        filename = "boomerang-" + "-".join(map(str, split)) + ".mzn"
        source = (Path(directory) / filename).read_text(encoding="utf-8")
        legacy = SpeckLocalBoomerangModel.from_minizinc(source, split=split)
        assert bundled.quadratic_mps() == legacy.quadratic_mps()
        assert bundled.linear_mps() == legacy.linear_mps()
