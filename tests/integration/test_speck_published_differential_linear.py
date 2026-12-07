"""Check generation, parsing and threshold answers separately."""

import os
from shutil import which
from subprocess import run

import pytest

from claasp.representations.constraints._speck_dl_flatzinc import _threshold
from claasp.representations.constraints.speck_differential_linear import (
    SpeckDifferentialLinearModel,
)

pytestmark = pytest.mark.external


@pytest.mark.parametrize(("bound", "expected"), [("0.149", "unsat"), ("0.15", "sat")])
def test_finite_choice_and_quadratic_threshold(bound, expected):
    if which("z3") is None:
        pytest.skip("Z3 executable required")
    # The only nonzero choice is 1, so the product is exactly 3/20.
    source = """
var 0..1: choice;
var 0.0..1.0: probability = 0.15;
var 0.0..1.0: weight;
constraint int_lin_le([-1],[choice],-1);
constraint float_times(choice,probability,weight);
solve minimize weight;
"""
    result = run(
        ["z3", "-in"], input=_threshold(source, bound), capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(("condition", "value"), [("true", "0.25"), ("false", "0.75")])
def test_gecode_native_conditional_preserves_the_selected_weight(condition, value):
    from fractions import Fraction

    if which("z3") is None:
        pytest.skip("Z3 executable required")
    source = f"""
var 0.0..1.0: weight;
var bool: selected;
constraint gecode_bool_ite({condition},true,false,selected);
constraint gecode_float_ite(selected,0.25,0.75,weight);
constraint gecode_float_rel_imp_fzn(weight,4,0.5,selected);
solve minimize weight;
"""
    exact = Fraction(value)
    for bound, expected in ((exact - Fraction(1, 100), "unsat"), (exact, "sat")):
        result = run(
            ["z3", "-in"],
            input=_threshold(source, bound),
            capture_output=True,
            text=True,
            check=True,
        )
        assert result.stdout.strip() == expected


@pytest.mark.parametrize("top", (2, 3, 4))
def test_pinned_instance_compiles_and_parses(top):
    directory = os.environ.get("CLAASP_SPECK_DL_REFERENCE")
    if directory is None or which("minizinc") is None or which("z3") is None:
        pytest.skip("pinned MiniZinc source, MiniZinc and Z3 required")
    request = SpeckDifferentialLinearModel(directory, split=(top, 2, 3))
    source = request.smt_threshold("12.5")
    assert "(assert (> diffLin_corr 0))" in source
    # Z3 parses all assertions without starting a search.
    result = run(
        ["z3", "-in"],
        input=source.removesuffix("(check-sat)\n") + '(echo "parsed")\n',
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == "parsed"


@pytest.mark.parametrize("top", (2, 3, 4))
def test_pinned_instance_generates_native_quadratic_model(top):
    directory = os.environ.get("CLAASP_SPECK_DL_REFERENCE")
    if directory is None or which("minizinc") is None:
        pytest.skip("pinned MiniZinc source and the MiniZinc SCIP target required")
    request = SpeckDifferentialLinearModel(directory, split=(top, 2, 3))
    mps = request.quadratic_mps().splitlines()
    assert sum(line.startswith("QCMATRIX ") for line in mps) == 215
    assert mps[-1] == "ENDATA"
