"""Serialize MiniZinc's numerical MIP flattening without starting a solver."""

from collections import defaultdict
from decimal import Decimal, localcontext
from fractions import Fraction

from claasp.representations.constraints._speck_dl_flatzinc import (
    _NAME,
    _NUMBER,
    _arguments,
    _array,
    _groups,
)


def _mps_number(value):
    with localcontext() as context:
        context.prec = 400
        value = Fraction(value)
        return str(Decimal(value.numerator) / Decimal(value.denominator))


class _NumericalMIP:
    def __init__(self):
        self.variables: dict[str, tuple[str, str]] = {}
        self.arrays: dict[str, tuple[str, ...]] = {}
        self.rows: dict[str, tuple[str, Fraction]] = {}
        self.columns: dict[str, dict[str, Fraction]] = defaultdict(dict)
        self.products: dict[str, tuple[str, str]] = {}
        self.objective: str | None = None

    def row(self, sense, terms, bound=0):
        name = f"c{len(self.rows)}"
        rhs = Fraction(bound)
        coefficients: dict[str, Fraction] = defaultdict(Fraction)
        for coefficient, atom in terms:
            if atom in self.variables:
                coefficients[atom] += Fraction(coefficient)
            else:
                rhs -= Fraction(coefficient) * Fraction(atom)
        self.rows[name] = (sense, rhs)
        for variable, coefficient in coefficients.items():
            if coefficient:
                self.columns[variable][name] = coefficient
        return name

    def predicate(self, name, arguments):
        def items(argument):
            return _array(argument) if argument.startswith("[") else self.arrays[argument]

        if name == "int2float":
            left, right = arguments
            self.row("E", ((1, left), (-1, right)))
        elif name == "fzn_float_times":
            left, right, result = arguments
            if left not in self.variables or right not in self.variables:
                raise ValueError("quadratic predicate requires explicitly declared factors")
            row = self.row("E", ((-1, result),))
            self.products[row] = (left, right)
        elif name in ("int_lin_eq", "float_lin_eq", "int_lin_le", "float_lin_le"):
            coefficients, variables, bound = arguments
            self.row(
                "E" if name.endswith("_eq") else "L",
                zip(items(coefficients), items(variables), strict=True),
                bound,
            )
        else:
            raise ValueError(f"unsupported numerical FlatZinc predicate: {name}")

    def serialize(self):
        if self.objective not in self.variables:
            raise ValueError("missing numerical minimization objective")
        lines = ["NAME          speck_dl", "OBJSENSE", " MIN", "ROWS", " N  obj"]
        lines.extend(f" {sense}  {row}" for row, (sense, _) in self.rows.items())
        lines.append("COLUMNS")
        for integer in (True, False):
            if integer:
                lines.append("    MARK0  'MARKER'  'INTORG'")
            for name, (lower, upper) in self.variables.items():
                if integer != (lower.lstrip("-").isdigit() and upper.lstrip("-").isdigit()):
                    continue
                for row, coefficient in self.columns[name].items():
                    lines.append(f"    {name}  {row}  {_mps_number(coefficient)}")
                lines.append(f"    {name}  obj  {int(name == self.objective)}")
            if integer:
                lines.append("    MARK1  'MARKER'  'INTEND'")
        lines.append("RHS")
        lines.extend(
            f"    rhs  {row}  {_mps_number(rhs)}" for row, (_, rhs) in self.rows.items() if rhs
        )
        lines.append("BOUNDS")
        for name, (lower, upper) in self.variables.items():
            lines.append(f" LO bound  {name}  {lower}")
            lines.append(f" UP bound  {name}  {upper}")
        for row, (left, right) in self.products.items():
            lines.append(f"QCMATRIX  {row}")
            if left == right:
                lines.append(f"    {left}  {right}  1")
            else:
                lines.extend((f"    {left}  {right}  0.5", f"    {right}  {left}  0.5"))
        return "\n".join((*lines, "ENDATA", ""))


def _native_mps(flatzinc):
    model = _NumericalMIP()
    aliases = []
    predicates = []
    for line in flatzinc.splitlines():
        line = line.strip()
        if not line or line.startswith(("%", "predicate ")):
            continue
        if line.startswith("array "):
            name, values = _groups(rf":\s*({_NAME}).*?=\s*(\[.*\]);$", line)
            model.arrays[name] = _array(values)
        elif line.startswith("var "):
            if line.startswith("var bool:"):
                (name,) = _groups(rf"^var bool:\s*({_NAME})", line)
                lower, upper = "0", "1"
            else:
                lower, upper, name = _groups(
                    rf"^var\s+({_NUMBER})\.\.({_NUMBER}):\s*({_NAME})", line
                )
            model.variables[name] = (lower, upper)
            if " = " in line:
                value = line.rsplit(" = ", 1)[1].removesuffix(";")
                aliases.append((name, {"true": "1", "false": "0"}.get(value, value)))
        elif line.startswith("constraint "):
            predicate, arguments = _groups(rf"^constraint ({_NAME})\((.*?)\)(?:\s*::|;)", line)
            predicates.append((predicate, _arguments(arguments)))
        elif line.startswith("solve "):
            (model.objective,) = _groups(rf"minimize\s+({_NAME});$", line)
        else:
            raise ValueError(f"unsupported numerical FlatZinc item: {line}")
    for left, right in aliases:
        model.row("E", ((1, left), (-1, right)))
    for name, arguments in predicates:
        model.predicate(name, arguments)
    return model.serialize()
