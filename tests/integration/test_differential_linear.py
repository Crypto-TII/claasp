"""Check generation, parsing and threshold answers separately."""

import os
import re
from math import log2
from pathlib import Path
from shutil import which
from subprocess import run
from tempfile import TemporaryDirectory

import pytest

from claasp.primitives import Speck, ToySpeck
from claasp.representations.constraints._speck_dl_flatzinc import _threshold
from claasp.representations.constraints.cp import WordDifferentialLinearCPModel
from claasp.representations.constraints.cp.differential_linear import _SECANTS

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


def _enumerate(source, pairs, weight):
    """Return every (input, output, weight) the model admits, Gecode listing."""

    body = "\n".join(
        line
        for line in source.rsplit("solve", 1)[0].splitlines()
        if not line.startswith("constraint sum([")
    )
    packed = ",".join(
        "+".join(f"{bit}*{2 ** (len(bits) - index - 1)}" for index, bit in enumerate(bits))
        for bits in pairs
    )
    shown = packed.replace(",", "),\\(")
    query = f'{body}\nsolve satisfy;\noutput ["\\({shown}),\\({weight})\\n"];\n'
    # MiniZinc 2.8 does not read a model from standard input.
    with TemporaryDirectory(prefix="claasp-dl-") as directory:
        model = Path(directory, "model.mzn")
        model.write_text(query, encoding="utf-8")
        listing = run(
            ["minizinc", "--solver", "gecode", "-a", str(model)],
            capture_output=True,
            text=True,
            check=True,
            timeout=600,
        ).stdout
    return {
        tuple(int(part) for part in line.split(","))
        for line in listing.splitlines()
        if re.fullmatch(r"[\d,]+", line)
    }


def _parity(value):
    return bin(value).count("1") & 1


def test_one_round_linear_relation_matches_every_true_correlation():
    if which("minizinc") is None:
        pytest.skip("MiniZinc required")
    model = WordDifferentialLinearCPModel(ToySpeck(4), split=(2, 1, 1))
    values = [model.lower_graph.evaluate(state) for state in range(256)]
    expected = set()
    for mask in range(256):
        for output in range(256):
            total = sum(
                (-1) ** (_parity(mask & state) ^ _parity(output & values[state]))
                for state in range(256)
            )
            if total:
                expected.add((mask, output, round(log2(256 / abs(total)))))
    source = model.linear_query().source()
    found = _enumerate(source, (model._lower_input, model._lower_output), "linear_weight")
    assert found == expected


def test_one_round_differential_relation_matches_every_true_probability():
    if which("minizinc") is None:
        pytest.skip("MiniZinc required")
    model = WordDifferentialLinearCPModel(ToySpeck(4), split=(1, 1, 2))
    values = [model.upper_graph.evaluate(state) for state in range(256)]
    expected = set()
    for difference in range(256):
        counts: dict[int, int] = {}
        for state in range(256):
            output = values[state] ^ values[state ^ difference]
            counts[output] = counts.get(output, 0) + 1
        for output, count in counts.items():
            expected.add((difference, output, round(log2(256 / count))))
    source = model.differential_query().source()
    inputs = [f"diff_plaintext[{bit}]" for bit in range(8)]
    found = _enumerate(source, (inputs, model._upper_output), "differential_weight")
    assert found == expected


def test_speck_model_exports_a_quadratic_mps_and_a_parsing_smt_query():
    if which("minizinc") is None or which("z3") is None:
        pytest.skip("MiniZinc and Z3 required")
    model = WordDifferentialLinearCPModel(Speck(number_of_rounds=7), split=(2, 2, 3))
    mps = model.quadratic_mps().splitlines()
    assert sum(line.startswith("QCMATRIX ") for line in mps) == 125
    assert mps[-1] == "ENDATA"
    query = model.smt_threshold("12.5")
    assert "(assert (> diffLin_corr 0))" in query
    parsed = run(
        ["z3", "-in"],
        input=query.removesuffix("(check-sat)\n") + '(echo "parsed")\n',
        capture_output=True,
        text=True,
        check=True,
    )
    assert parsed.stdout.strip() == "parsed"


def test_published_objective_coefficients_match_the_pinned_source():
    directory = os.environ.get("CLAASP_SPECK_DL_REFERENCE")
    if directory is None:
        pytest.skip("pinned MiniZinc source required")
    published = Path(directory, "differential_linear_model_speck.mzn").read_text(encoding="utf-8")
    assert "int:nr_diffLin = 2;" in published
    for upper, lower, slope, offset in _SECANTS:
        assert repr(upper) in published
        if lower is not None:
            assert repr(lower) in published
        assert repr(slope) in published
        assert repr(offset) in published
