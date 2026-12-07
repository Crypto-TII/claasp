"""Portable exports of a local Hadipour SPECK32/64 reference formulation."""

from fractions import Fraction
from importlib.resources import files
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from claasp.representations.constraints._local_boomerang_mps import _linearize, _read_mps

_PRODUCT_COUNTS = {(2, 1, 1): 224, (4, 2, 4): 448}


def _validate_split(split):
    if split not in _PRODUCT_COUNTS:
        raise ValueError("supported SPECK32/64 splits are 2/1/1 and 4/2/4")


def _number(value):
    fraction = Fraction(value)
    numerator = abs(fraction.numerator)
    body = (
        str(numerator) if fraction.denominator == 1 else f"(/ {numerator} {fraction.denominator})"
    )
    return f"(- {body})" if fraction < 0 else body


def _affine(terms, names):
    products = [f"(* {_number(value)} {names[name]})" for name, value in terms.items()]
    return f"(+ {' '.join(products)})" if len(products) > 1 else next(iter(products), "0")


def _smt(source, maximum_weight):
    blocks, quadratic, rows, linear, rhs, integers, limits = _read_mps(source)
    if quadratic:
        raise ValueError("SMT thresholds require the disaggregated linear model")
    columns = dict.fromkeys(line.split()[0] for line in blocks["COLUMNS"] if "'MARKER'" not in line)
    names = {column: f"x{number}" for number, column in enumerate(columns)}
    lines = ["(set-logic QF_LIRA)"]
    row_operator = {"L": "<=", "G": ">=", "E": "="}
    for column, name in names.items():
        domain = "Int" if column in integers else "Real"
        lines.append(f"(declare-fun {name} () {domain})")
        if column in integers and column not in limits:
            raise ValueError(f"integer column lacks an explicit MPS bound: {column}")
        lower, upper = limits.get(column, (0, None))
        lines.append(f"(assert (<= {_number(lower)} {name}))")
        if upper is not None:
            lines.append(f"(assert (<= {name} {_number(upper)}))")
    objectives = [row for row, sense in rows.items() if sense == "N"]
    if len(objectives) != 1 or rhs.get(objectives[0], 0) != 0:
        raise ValueError("expected one objective without MPS objective offset")
    for row, sense in rows.items():
        if sense != "N":
            lines.append(
                f"(assert ({row_operator[sense]} {_affine(linear[row], names)} {_number(rhs.get(row, 0))}))"
            )
    # The reference MPS objective is in hundredths of one bit.
    lines.append(
        f"(assert (<= {_affine(linear[objectives[0]], names)} {_number(100 * Fraction(maximum_weight))}))"
    )
    return "\n".join((*lines, "(check-sat)", ""))


class SpeckLocalBoomerangModel:
    """Export one reference MIQCP, its exact MILP, and rational SMT thresholds.

    The source must be the SCIP MPS export of the local model with the
    specified round split. The score uses the legacy capped hundredth-bit
    switch approximation plus twice each outer differential weight.
    """

    def __init__(self, source_mps, *, split):
        _validate_split(split)
        _, products, *_ = _read_mps(source_mps)
        if len(products) != _PRODUCT_COUNTS[split]:
            raise ValueError("quadratic row count does not match the reference split")
        self.split = split
        self._source = source_mps
        self._linear = _linearize(source_mps)

    @classmethod
    def from_split(cls, split, *, executable="minizinc"):
        """Compile the bundled single-key benchmark for the specified round split."""
        _validate_split(split)
        filename = "speck_local_" + "-".join(map(str, split)) + ".mzn"
        source = (
            files(__package__)
            .joinpath("local_boomerang_models", filename)
            .read_text(encoding="utf-8")
        )
        return cls.from_minizinc(source, split=split, executable=executable)

    @classmethod
    def from_minizinc(cls, source, *, split, executable="minizinc"):
        """Compile an assembled legacy local model to MPS without solving."""
        from claasp.representations.constraints._speck_dl_mps import _native_mps

        _validate_split(split)
        with TemporaryDirectory(prefix="claasp-local-boomerang-") as directory:
            root = Path(directory)
            model = root / "local.mzn"
            target = root / "local.fzn"
            model.write_text(source, encoding="utf-8")
            completed = run(
                [
                    executable,
                    "--compile",
                    "-O0",
                    "--solver",
                    "scip",
                    "--output-fzn-to-file",
                    str(target),
                    str(model),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            if completed.returncode:
                raise RuntimeError(f"MiniZinc compilation failed: {completed.stderr.strip()}")
            return cls(_native_mps(target.read_text(encoding="utf-8")), split=split)

    def quadratic_mps(self):
        """Return the original SCIP/Gurobi quadratic MPS text."""
        return self._source

    def linear_mps(self):
        """Return MPS with each probability times table entry disaggregated."""
        return self._linear

    def smt_threshold(self, maximum_weight):
        """Export a rational Z3 threshold in bits for the same objective."""
        return _smt(self._linear, maximum_weight)
