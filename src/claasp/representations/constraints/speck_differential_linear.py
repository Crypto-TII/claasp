"""Compile the pinned published SPECK32/64 differential–linear model."""

from hashlib import sha256
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from claasp.representations.constraints._speck_dl_flatzinc import _threshold

_REFERENCE = {
    "common_operations.mzn": "564f6b3f29fae54844351cdf8d891b7742dfb12d4f73cc48567d8d252ac564fa",
    "continuous_operations.mzn": "bc60cc22acad5696945c2ffa4c7b8479f2e57c77a6897fd10a546ece3f233310",
    "differential_linear_model_speck.mzn": "da67e29e510ac15ac153d07be6624fba73d8335c32468d6cda5a38cc8166119c",
    "differential_operations.mzn": "edab54b3f0ad4af99f11b6105f4cc8e58ca9befcc52b8195cebe78588cbac2c9",
    "linear_operations.mzn": "4865d4750ce0672701fe9aa9af963e0cf04805e48b9ab6178a7282c05575c264",
}
_MAIN = "differential_linear_model_speck.mzn"
_SPLITS = ((2, 2, 3), (3, 2, 3), (4, 2, 3))


class SpeckDifferentialLinearModel:
    """Generate the published Speck model using a pinned MiniZinc source tree.

    The model uses the paper's independent carry/correlation approximations
    and preserves the piecewise objective including its fallback branch.

    EXAMPLES::

        >>> request = SpeckDifferentialLinearModel("/path/to/pinned/model", split=(3, 2, 3))
        >>> request.split
        (3, 2, 3)
    """

    def __init__(self, source_directory, *, split):
        if split not in _SPLITS:
            raise ValueError("supported SPECK32/64 splits are 2/2/3, 3/2/3 and 4/2/3")
        self.split = split
        self.source_directory = Path(source_directory)

    def _compile(self, solver, executable, *, rational=False):
        with TemporaryDirectory(prefix="claasp-speck-dl-") as directory:
            root = Path(directory)
            for name, expected in _REFERENCE.items():
                content = (self.source_directory / name).read_bytes()
                if sha256(content).hexdigest() != expected:
                    raise ValueError(f"reference digest mismatch for {name}")
                if name == _MAIN:
                    content = content.replace(
                        b"int: nr_diff = 4;", f"int: nr_diff = {self.split[0]};".encode()
                    )
                    if rational:
                        # FlatZinc 2.9 encodes >0 as a machine-float lower
                        # bound. Retain the strict comparison in the SMT query.
                        content = content.replace(b"constraint diffLin_corr != 0.0;", b"")
                (root / name).write_bytes(content)
            target = root / "speck.fzn"
            result = run(
                [
                    executable,
                    "--compile",
                    "-O0",
                    "--solver",
                    solver,
                    "--output-fzn-to-file",
                    str(target),
                    _MAIN,
                ],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode:
                raise RuntimeError(f"MiniZinc compilation failed: {result.stderr.strip()}")
            return target.read_text(encoding="utf-8")

    def quadratic_flatzinc(self, *, solver, executable="minizinc"):
        """Compile native quadratic input for MiniZinc's Gurobi or SCIP driver."""
        if solver not in ("gurobi", "scip"):
            raise ValueError("quadratic FlatZinc targets Gurobi or SCIP")
        return self._compile(solver, executable)

    def smt_threshold(self, maximum_weight, *, executable="minizinc"):
        """Interpret flattened decimals as exact rationals and bound the objective."""
        return _threshold(
            self._compile("gecode", executable, rational=True),
            maximum_weight,
            positive_correlation=True,
        )

    def quadratic_mps(self, *, executable="minizinc"):
        """Serialize the numerical MIQCP as Gurobi/SCIP MPS without solving."""
        from claasp.representations.constraints._speck_dl_mps import _native_mps

        return _native_mps(self.quadratic_flatzinc(solver="scip", executable=executable))
