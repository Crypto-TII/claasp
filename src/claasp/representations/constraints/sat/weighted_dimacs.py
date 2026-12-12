"""Read and write weighted DIMACS with a hard-clause top weight."""

from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from tempfile import NamedTemporaryFile

__all__ = ["weighted_dimacs_cost", "weighted_dimacs_variable_count", "write_weighted_dimacs"]


def _rows(lines: Iterable[str]) -> Iterator[str]:
    for line in lines:
        row = line.strip()
        if row and not row.startswith("c"):
            yield row


def _header(rows: Iterator[str], kind: str) -> tuple[int, ...]:
    tokens = next(rows, "").split()
    expected_length = 4 if kind == "cnf" else 5
    if len(tokens) != expected_length or tokens[:2] != ["p", kind]:
        raise ValueError(f"expected a DIMACS {kind} header")
    values = tuple(map(int, tokens[2:]))
    if any(value < 0 for value in values) or (kind == "wcnf" and values[2] == 0):
        raise ValueError(f"invalid DIMACS {kind} header")
    return values


def _clause(row: str, variables: int) -> list[int]:
    literals = list(map(int, row.split()))
    if (
        not literals
        or literals[-1] != 0
        or any(not 1 <= abs(literal) <= variables for literal in literals[:-1])
    ):
        raise ValueError("invalid DIMACS clause")
    return literals[:-1]


def write_weighted_dimacs(source: Path, objective: Iterable[int], destination: Path) -> int:
    """Make the staged CNF hard and minimize the number of true objective bits.

    Repeated positive, one-based DIMACS indices contribute repeated unit
    costs. The hard rows keep their order. Soft rows follow the first
    appearance of each index in the objective. Returns the variable count.

    EXAMPLES::

        >>> from tempfile import TemporaryDirectory
        >>> with TemporaryDirectory() as directory:
        ...     source = Path(directory) / "hard.cnf"
        ...     target = Path(directory) / "weighted.wcnf"
        ...     _ = source.write_text("p cnf 1 1\\n1 0\\n")
        ...     write_weighted_dimacs(source, [1, 1], target)
        ...     target.read_text().splitlines()
        1
        ['p wcnf 1 2 3', '3 1 0', '2 -1 0']
    """
    costs = Counter(iter(objective))
    if source.resolve() == destination.resolve():
        raise ValueError("the weighted DIMACS destination must differ from the source CNF")
    with source.open(encoding="ascii") as input_file:
        rows = _rows(input_file)
        variables, count = _header(rows, "cnf")
        if not costs or any(
            type(index) is not int or not 1 <= index <= variables for index in costs
        ):
            raise ValueError(
                "objective must contain positive DIMACS indices within the variable range"
            )
        top = sum(costs.values()) + 1
        output_file = NamedTemporaryFile(
            "w", encoding="ascii", dir=destination.parent, delete=False
        )
        staged = Path(output_file.name)
        try:
            with output_file:
                output_file.write(f"p wcnf {variables} {count + len(costs)} {top}\n")
                length = 0
                for row in rows:
                    _clause(row, variables)
                    output_file.write(f"{top} {row}\n")
                    length += 1
                if length != count:
                    raise ValueError("DIMACS clause count differs from its header")
                for index, cost in costs.items():
                    output_file.write(f"{cost} {-index} 0\n")
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
    return variables


def weighted_dimacs_variable_count(source: Path) -> int:
    """Return the number of variables declared in a top-weight WCNF file.

    EXAMPLES::

        >>> with NamedTemporaryFile("w") as source:
        ...     _ = source.write("p wcnf 4 0 1\\n")
        ...     source.flush()
        ...     weighted_dimacs_variable_count(Path(source.name))
        4
    """
    with source.open(encoding="ascii") as input_file:
        return _header(_rows(input_file), "wcnf")[0]


def weighted_dimacs_cost(source: Path, assignment: Iterable[int]) -> int:
    """Verify signed literals against a WCNF file and return their soft cost.

    A partial assignment must satisfy every hard clause and determine
    the cost of every soft clause.

    EXAMPLES::

        >>> with NamedTemporaryFile("w") as source:
        ...     _ = source.write("p wcnf 1 2 3\\n3 1 0\\n2 -1 0\\n")
        ...     source.flush()
        ...     weighted_dimacs_cost(Path(source.name), (1,))
        2
    """
    with source.open(encoding="ascii") as input_file:
        rows = _rows(input_file)
        variables, count, top = _header(rows, "wcnf")
        values: dict[int, bool] = {}
        for literal in assignment:
            index = abs(literal)
            if not 1 <= index <= variables or index in values:
                raise ValueError("unexpected or duplicate witness variable")
            values[index] = literal > 0
        cost = length = 0
        for length, row in enumerate(rows, 1):
            weight_text, clause_text = row.split(maxsplit=1)
            weight = int(weight_text)
            if weight <= 0:
                raise ValueError("WCNF clause weights must be positive")
            clause = _clause(clause_text, variables)
            if any(values.get(abs(literal)) == (literal > 0) for literal in clause):
                continue
            if weight >= top:
                raise ValueError(f"witness violates hard clause {length}")
            if any(abs(literal) not in values for literal in clause):
                raise ValueError(f"witness leaves soft clause {length} unresolved")
            cost += weight
        if length != count:
            raise ValueError("WCNF clause count differs from its header")
        return cost
