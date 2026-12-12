"""Exact translations of the binary activity abstraction."""

from claasp.representations.constraints.cp.model import MiniZincModel
from claasp.representations.constraints.milp.model import ConstraintSense, LinearConstraint
from claasp.representations.constraints.sat.model import CNFFormula


def _integer(value):
    result = int(value)
    if result != value:
        raise ValueError("activity export requires integer coefficients and bounds")
    return result


def _rows(model, maximum_activity):
    if maximum_activity is None:
        return model.constraints
    if type(maximum_activity) is not int or maximum_activity < 0:
        raise ValueError("maximum_activity must be a nonnegative integer")
    return (
        *model.constraints,
        LinearConstraint(
            model.objective, ConstraintSense.LESS_EQUAL, maximum_activity, "activity_threshold"
        ),
    )


def _at_most(literals, bound, fresh, emit):
    """An existential prefix counter for signed literals, including repetitions."""
    if bound < 0:
        impossible = fresh()
        emit((impossible,))
        emit((-impossible,))
    elif bound == 0:
        for literal in literals:
            emit((-literal,))
    elif bound == len(literals) - 1:
        emit(tuple(-literal for literal in literals))
    elif bound < len(literals):
        _prefix_counter(literals, bound, fresh, emit)


def _prefix_counter(literals, bound, fresh, emit):
    previous: tuple[int, ...] = ()
    for position, literal in enumerate(literals):
        current = tuple(fresh() for _ in range(min(position + 1, bound)))
        emit((-literal, current[0]))
        for count, earlier in enumerate(previous):
            emit((-earlier, current[count]))
            if count + 1 < len(current):
                emit((-literal, -earlier, current[count + 1]))
        if len(previous) == bound:
            emit((-literal, -previous[-1]))
        previous = current


def _cnf(model, maximum_activity):
    names = [variable.name for variable in model.variables]
    indices = {name: index for index, name in enumerate(names, 1)}
    clauses: list[tuple[int, ...]] = []
    labels = []

    def fresh():
        names.append(f"activity_counter_{len(names)}")
        return len(names)

    def inequality(row, orientation, label):
        bound = orientation * _integer(row.rhs - row.expression.constant)
        literals = []
        for name, coefficient in row.expression.terms:
            coefficient = orientation * _integer(coefficient)
            index = indices[name]
            if coefficient < 0:
                bound -= coefficient
                index = -index
            literals.extend([index] * abs(coefficient))
        first = len(clauses)
        _at_most(literals, bound, fresh, clauses.append)
        labels.extend([label] * (len(clauses) - first))

    for number, row in enumerate(_rows(model, maximum_activity)):
        label = row.name or f"activity_row_{number}"
        if row.sense is not ConstraintSense.GREATER_EQUAL:
            inequality(row, 1, label)
        if row.sense is not ConstraintSense.LESS_EQUAL:
            inequality(row, -1, label)
    return CNFFormula(tuple(names), tuple(clauses), tuple(labels), model.constraint_models)


def _minizinc(model, maximum_activity):
    names = {variable.name: f"activity_{index}" for index, variable in enumerate(model.variables)}

    def expression(affine):
        terms = [f"({_integer(value)}) * {names[name]}" for name, value in affine.terms]
        terms.append(str(_integer(affine.constant)))
        return " + ".join(terms)

    return MiniZincModel(
        tuple(f"var 0..1: {name};" for name in names.values()),
        tuple(
            f"constraint {expression(row.expression)} {row.sense.value} {_integer(row.rhs)};"
            for row in _rows(model, maximum_activity)
        ),
        f"solve minimize {expression(model.objective)};"
        if maximum_activity is None
        else "solve satisfy;",
        name_mapping=tuple((encoded, logical) for logical, encoded in names.items()),
        constraint_models=model.constraint_models,
    )
