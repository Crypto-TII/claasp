"""Exact rational interpretation of the predicates in the pinned Speck model."""

import re
from fractions import Fraction

_NAME = r"[A-Za-z_](?a:\w*)"
_NUMBER = r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?"


def _numeral(value):
    value = Fraction(value)
    magnitude = abs(value)
    literal = f"(/ {magnitude.numerator} {magnitude.denominator})"
    return f"(- {literal})" if value < 0 else literal


def _atom(value):
    if re.fullmatch(_NAME, value):
        return value
    if re.fullmatch(_NUMBER, value):
        return _numeral(value)
    raise ValueError(f"unsupported FlatZinc atom: {value}")


def _arguments(arguments):
    return tuple(part.strip() for part in re.findall(r"\[[^\]]*\]|[^,\[\]]+", arguments))


def _array(value):
    return tuple(part.strip() for part in value[1:-1].split(",") if part.strip())


def _operation(operator, terms, identity):
    terms = tuple(terms)
    if not terms:
        return identity
    if len(terms) == 1:
        return terms[0]
    return f"({operator} {' '.join(terms)})"


def _predicate(name, arguments, arrays):
    def items(argument):
        return _array(argument) if argument.startswith("[") else arrays[argument]

    if name == "array_bool_and":
        conditions, result = arguments
        return f"(= {result} {_operation('and', items(conditions), 'true')})"
    if name == "bool_clause":
        positive, negative = arguments
        return _operation(
            "or", (*items(positive), *(f"(not {x})" for x in items(negative))), "false"
        )
    comparison = {"eq": "=", "le": "<=", "lt": "<"}
    operation = name.removeprefix("float_").removeprefix("int_")
    if operation.startswith("lin_"):
        weights, variables, bound, *reified = arguments
        terms = (
            f"(* {_atom(weight)} {_atom(variable)})"
            for weight, variable in zip(items(weights), items(variables), strict=True)
        )
        expression = (
            f"({comparison[operation.split('_')[1]]} {_operation('+', terms, '0')} {_atom(bound)})"
        )
        return f"(= {reified[0]} {expression})" if reified else expression
    if operation.endswith("_reif"):
        left, right, boolean = map(_atom, arguments)
        return f"(= {boolean} ({comparison[operation.removesuffix('_reif')]} {left} {right}))"
    if name == "int2float":
        left, right = map(_atom, arguments)
        return f"(= {left} {right})"
    if name == "float_abs":
        value, result = map(_atom, arguments)
        return f"(= {result} (ite (>= {value} 0) {value} (- {value})))"
    if name == "float_times":
        left, right, result = map(_atom, arguments)
        return f"(= {result} (* {left} {right}))"
    if name in ("gecode_float_ite", "gecode_bool_ite"):
        condition, when_true, when_false, result = map(_atom, arguments)
        return f"(= {result} (ite {condition} {when_true} {when_false}))"
    if name == "gecode_float_rel_imp_fzn":
        return _gecode_implication(arguments)
    raise ValueError(f"unsupported FlatZinc predicate: {name}")


def _gecode_implication(arguments):
    left, relation, right, condition = arguments
    operator = {"1": "=", "2": "distinct", "3": "<=", "4": "<"}.get(relation)
    if operator is None:
        raise ValueError(f"unsupported Gecode relation: {relation}")
    return f"(=> {_atom(condition)} ({operator} {_atom(left)} {_atom(right)}))"


def _domain(name, domain):
    if domain == "bool":
        return "Bool", None
    lower, upper = domain.split("..")
    if all(re.fullmatch(r"-?\d+", limit) for limit in (lower, upper)):
        low, high = int(lower), int(upper)
        if not 0 <= high - low <= 512:
            raise ValueError("unsupported finite FlatZinc integer domain")
        return "Real", _operation(
            "or", (f"(= {name} {_numeral(i)})" for i in range(low, high + 1)), "false"
        )
    return "Real", f"(and (<= {_numeral(lower)} {name}) (<= {name} {_numeral(upper)}))"


def _groups(pattern, line):
    match = re.search(pattern, line)
    if match is None:
        raise ValueError(f"unrecognized FlatZinc item: {line}")
    return match.groups()


def _smt_variable(line, declarations, assertions):
    domain, name = _groups(rf"^var\s+([^:]+):\s*({_NAME})", line)
    sort, constraint = _domain(name, domain)
    declarations.append(f"(declare-fun {name} () {sort})")
    if constraint:
        assertions.append(constraint)
    if " = " in line:
        value = _atom(line.rsplit(" = ", 1)[1].removesuffix(";"))
        assertions.append(f"(= {name} {value})")


def _threshold(flatzinc, maximum_weight, *, positive_correlation=False):
    declarations: list[str] = []
    assertions: list[str] = []
    arrays: dict[str, tuple[str, ...]] = {}
    objective = None
    for line in flatzinc.splitlines():
        line = line.strip()
        if not line or line.startswith(("%", "predicate ")):
            continue
        if line.startswith("array "):
            name, values = _groups(rf":\s*({_NAME}).*?=\s*(\[.*\]);$", line)
            arrays[name] = _array(values)
        elif line.startswith("var "):
            _smt_variable(line, declarations, assertions)
        elif line.startswith("constraint "):
            name, arguments = _groups(rf"^constraint ({_NAME})\((.*?)\)(?:\s*::|;)", line)
            assertions.append(_predicate(name, _arguments(arguments), arrays))
        elif line.startswith("solve "):
            (objective,) = _groups(rf"minimize\s+({_NAME});$", line)
        else:
            raise ValueError(f"unsupported FlatZinc item: {line}")
    if objective is None:
        raise ValueError("expected a FlatZinc minimization objective")
    if positive_correlation:
        assertions.append("(> diffLin_corr 0)")
    assertions.append(f"(<= {objective} {_numeral(maximum_weight)})")
    return "\n".join(
        (
            "(set-logic QF_NRA)",
            *declarations,
            *(f"(assert {x})" for x in assertions),
            "(check-sat)",
            "",
        )
    )
