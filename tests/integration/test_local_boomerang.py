"""Check the generic local boomerang model against the legacy Speck sources."""

import math
import os
import re
from fractions import Fraction
from pathlib import Path
from shutil import which
from subprocess import run
from tempfile import TemporaryDirectory

import pytest

from claasp.primitives import Speck, ToySpeck
from claasp.representations.constraints._local_boomerang_mps import _linearize, _read_mps
from claasp.representations.constraints.local_boomerang import (
    LocalBoomerangModel,
    LocalBoomerangMPS,
    _compile_mps,
    _smt,
)

pytestmark = pytest.mark.external

_REFERENCE = Path(__file__).parents[1] / "fixtures" / "local_boomerang"

# A legacy 2/1/1 trail with switch weight 0.55: the upper plaintext, the lower
# start state and every data-path modular-addition output difference.
_LEGACY_TRAIL = {
    "plaintext": 0x00102000,
    "state": 0x28102010,
    "upper_modadd_0_1": 0x0000,
    "upper_modadd_1_7": 0x8000,
    "upper_modadd_2_7": 0x8102,
    "lower_modadd_2_7": 0x0040,
    "lower_modadd_3_7": 0x0000,
}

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


def _require(*executables):
    missing = [name for name in executables if which(name) is None]
    if missing:
        pytest.skip(f"{', '.join(missing)} required")


def _modern_minizinc():
    """Return whether MiniZinc decomposes all_equal over var comprehensions."""

    version = run(["minizinc", "--version"], capture_output=True, text=True, check=True).stdout
    found = re.search(r"version (\d+)\.(\d+)", version)
    if found is None:
        return False
    return (int(found.group(1)), int(found.group(2))) >= (2, 9)


def _solve(source):
    # MiniZinc 2.8 does not read a model from standard input.
    with TemporaryDirectory(prefix="claasp-boomerang-") as directory:
        model = Path(directory, "model.mzn")
        model.write_text(source, encoding="utf-8")
        result = run(
            ["minizinc", "--solver", "gecode", str(model)],
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _bits(value, width):
    return [(value >> (width - 1 - bit)) & 1 for bit in range(width)]


def _fix(name, value, width):
    return f"constraint {name} = array1d(0..{width - 1}, {_bits(value, width)});\n"


def _switch_probability(width, delta_left, delta_right, nabla_output, nabla_right):
    """Count returning pairs of (x, y) -> (x + y, y) by brute force."""

    mask = (1 << width) - 1
    hits = 0
    for x in range(1 << width):
        for y in range(1 << width):
            returned = []
            for left, right in ((x, y), (x ^ delta_left, y ^ delta_right)):
                output, kept = ((left + right) & mask) ^ nabla_output, right ^ nabla_right
                returned.append(((output - kept) & mask, kept))
            first, second = returned
            hits += (first[0] ^ second[0], first[1] ^ second[1]) == (delta_left, delta_right)
    return Fraction(hits, 1 << (2 * width))


def _legacy_score(probability):
    """Return the capped hundredth-bit secant weight of the legacy switch."""

    for exponent in range(1, 22):
        if probability >= Fraction(1, 2**exponent):
            return math.ceil((exponent + 1 - 2**exponent * probability) * 100)
    return 3200


def _found(pattern, text):
    match = re.search(pattern, text, re.M)
    assert match is not None, text
    return match.group(1)


def _weights(output, labels):
    return [int(_found(rf"^{label}weight = (\d+)$", output)) for label in labels]


def test_speck_optimum_matches_the_legacy_reference_model():
    _require("minizinc")
    if not _modern_minizinc():
        pytest.skip("the legacy reference needs MiniZinc 2.9 to decompose all_equal")
    reference = (_REFERENCE / "speck_local_2-1-1.mzn").read_text(encoding="utf-8")
    generated = LocalBoomerangModel(Speck(number_of_rounds=4), split=(2, 1, 1))
    assert _found(r"Trail weight = ([\d.]+)", _solve(reference)) == "2.0"
    assert _weights(_solve(generated.cp_model().source()), ("",)) == [200]


def test_speck_fixed_trail_matches_the_legacy_switch_weight():
    _require("minizinc")
    if not _modern_minizinc():
        pytest.skip("the legacy reference needs MiniZinc 2.9 to decompose all_equal")
    legacy = (_REFERENCE / "speck_local_2-1-1.mzn").read_text(encoding="utf-8")
    legacy += _fix("upper_plaintext", _LEGACY_TRAIL["plaintext"], 32)
    legacy += _fix("lower_intermediate_output_1_12", _LEGACY_TRAIL["state"], 32)
    generated = LocalBoomerangModel(Speck(number_of_rounds=4), split=(2, 1, 1)).cp_model().source()
    generated += _fix("upper_plaintext", _LEGACY_TRAIL["plaintext"], 32)
    generated += _fix("lower_state", _LEGACY_TRAIL["state"], 32)
    for name, value in _LEGACY_TRAIL.items():
        if "modadd" in name:
            side, _, round_number, _ = name.split("_")
            legacy += _fix(name, value, 16)
            generated += _fix(f"{side}_modular_add_{round_number}_1", value, 16)
    legacy_output = _solve(legacy)
    legacy_weights = [
        round(100 * float(_found(rf"{label} weight = ([\d.]+)", legacy_output)))
        for label in ("Upper", "Middle", "Lower", "Trail")
    ]
    assert legacy_weights == [100, 55, 0, 255]
    labels = ("upper_", "middle_", "lower_", "")
    assert _weights(_solve(generated), labels) == legacy_weights


@pytest.mark.parametrize(
    "differences", [(0, 1, 6, 6), (7, 6, 4, 12), (14, 2, 12, 9), (0, 8, 8, 13), (0, 5, 6, 1)]
)
def test_generated_bct_switch_matches_brute_force_on_four_bit_words(differences):
    _require("minizinc")
    model = LocalBoomerangModel(ToySpeck(3), split=(1, 1, 1))
    source = model.cp_model().source().replace("solve minimize weight;", "solve satisfy;")
    for terms, value in zip(model.switch_terms[0], differences):
        source += f"constraint [{', '.join(terms)}] = {_bits(value, 4)};\n"
    probability = _switch_probability(4, *differences)
    output = _solve(source)
    if probability == 0:
        assert "UNSATISFIABLE" in output
    else:
        assert int(_found(r"middle_p = \[(\d+)", output)) == _legacy_score(probability)


def test_generated_speck_model_compiles_with_the_legacy_product_count():
    _require("minizinc")
    if not _modern_minizinc():
        pytest.skip("the legacy reference needs MiniZinc 2.9 to decompose all_equal")
    source = (_REFERENCE / "speck_local_2-1-1.mzn").read_text(encoding="utf-8")
    legacy = LocalBoomerangMPS(_compile_mps(source, "minizinc"))
    generated = LocalBoomerangModel(Speck(number_of_rounds=4), split=(2, 1, 1)).mps()
    assert legacy.product_count == generated.product_count == 224
    assert not _read_mps(generated.linear_mps())[1]


def test_two_middle_rounds_call_the_legacy_ubct_and_lbct_switches():
    legacy = (_REFERENCE / "speck_local_4-2-4.mzn").read_text(encoding="utf-8")
    generated = LocalBoomerangModel(Speck(number_of_rounds=10), split=(4, 2, 4))
    source = generated.cp_model().source()

    def calls(text):
        found = re.findall(
            r"^constraint ((?:only_large_switch_)?[ul]bct_\w+)\((.*)\)(?: = true)?;$", text, re.M
        )
        return [
            (name, arguments.count("array1d"), arguments.rsplit(", ", 2)[-2:])
            for name, arguments in found
        ]

    assert calls(source) == calls(legacy)
    assert [len(terms) for terms in generated.switch_terms] == [5, 5]


def test_selector_model_preserves_exact_product_and_objective_threshold():
    _require("z3")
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
    request = LocalBoomerangMPS(source.read_text(encoding="utf-8"))
    assert request.quadratic_mps() == source.read_text(encoding="utf-8")
    assert not _read_mps(request.linear_mps())[1]
    query = request.smt_threshold("16").removesuffix("(check-sat)\n")
    result = run(
        ["z3", "-in"], input=query + '(echo "parsed")\n', capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "parsed"
